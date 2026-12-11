package inbound

import (
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/HagimeLab/SiphonGe/internal/outbound"
	"github.com/HagimeLab/SiphonGe/internal/rule"
	"github.com/HagimeLab/SiphonGe/internal/track"
)

func routeDirect(c *rule.Ctx) (*outbound.Lease, *track.Decision) {
	return outbound.NewLease(outbound.NewDirect("DIRECT"), nil), &track.Decision{Target: "DIRECT", Chains: []string{"DIRECT"}}
}

// flakyListener 前 left 次 Accept 返回资源类错误：模拟 FD 打满时内核持续返回 EMFILE。
type flakyListener struct {
	net.Listener
	left int32
}

func (f *flakyListener) Accept() (net.Conn, error) {
	if atomic.AddInt32(&f.left, -1) >= 0 {
		return nil, errors.New("accept tcp: too many open files")
	}
	return f.Listener.Accept()
}

// Accept 失败不能让入站退出：退避重试之后必须照常接连接。
func TestServeSurvivesAcceptError(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	m := NewMixed(&flakyListener{Listener: ln, left: 3}, routeDirect)
	go func() { _ = m.Serve() }()
	defer m.Close()

	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatal(err)
	}
	rsp := make([]byte, 2)
	if _, err := readFull(c, rsp); err != nil {
		t.Fatalf("Accept 失败后入站没有恢复: %v", err)
	}
	if rsp[0] != 0x05 || rsp[1] != 0x00 {
		t.Fatalf("握手应答不对: %v", rsp)
	}
	if n := m.acceptErrs.Load(); n != 3 {
		t.Fatalf("Accept 失败计数 = %d，期望 3", n)
	}
}

func TestNextAcceptBackoff(t *testing.T) {
	want := []time.Duration{10, 20, 40, 80, 160, 320, 640, 1000, 1000}
	var cur time.Duration
	for i, w := range want {
		cur = nextAcceptBackoff(cur)
		if cur != w*time.Millisecond {
			t.Fatalf("第 %d 次退避 = %v，期望 %v", i+1, cur, w*time.Millisecond)
		}
	}
}

// 名额占满时不再 Accept：新连接留在 backlog 里排队，等旧连接退出后再被接进来。
func TestMixedConnCapBlocksAccept(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	m := NewMixed(ln, routeDirect)
	m.sem = make(chan struct{}, 1)
	m.timeout = 5 * time.Second
	go func() { _ = m.Serve() }()
	defer m.Close()

	// c1 只连不发，一直占着唯一的名额。
	c1, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	time.Sleep(200 * time.Millisecond)

	c2, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	_ = c2.SetDeadline(time.Now().Add(300 * time.Millisecond))
	_, _ = c2.Write([]byte{0x05, 0x01, 0x00})
	rsp := make([]byte, 2)
	if _, err := readFull(c2, rsp); err == nil {
		t.Fatalf("名额已满仍然接了新连接: %v", rsp)
	}

	// 放掉 c1，名额归还后 c2 应该被接进来并完成握手。
	_ = c1.Close()
	_ = c2.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := readFull(c2, rsp); err != nil {
		t.Fatalf("名额释放后仍然没有接连接: %v", err)
	}
	if rsp[0] != 0x05 || rsp[1] != 0x00 {
		t.Fatalf("握手应答不对: %v", rsp)
	}
}

// 同一个目的地址的高 PPS 流量只路由一次，命中 byDst 后不再跑规则匹配。
func TestUDPSessionPoolCachesRouteByDst(t *testing.T) {
	var calls int32
	m := NewMixed(nil, func(c *rule.Ctx) (*outbound.Lease, *track.Decision) {
		atomic.AddInt32(&calls, 1)
		return routeDirect(c)
	})
	pool := newUDPSessionPool(m, func(string, []byte) {})
	defer pool.closeAll()
	pool.setSrc(&net.UDPAddr{IP: net.IP{127, 0, 0, 1}, Port: 5000})
	if src := pool.srcOf(); src != netip.MustParseAddrPort("127.0.0.1:5000") {
		t.Fatalf("来源没记上: %v", src)
	}

	a, err := pool.get("127.0.0.1:9")
	if err != nil {
		t.Fatal(err)
	}
	b, err := pool.get("127.0.0.1:9")
	if err != nil {
		t.Fatal(err)
	}
	if a != b {
		t.Fatal("同一目的地址复用了不同会话")
	}
	if n := atomic.LoadInt32(&calls); n != 1 {
		t.Fatalf("同一目的地址路由了 %d 次，期望 1", n)
	}

	// 换目的地址还是要重新路由（规则可能给出不同出站）。
	if _, err := pool.get("127.0.0.1:10"); err != nil {
		t.Fatal(err)
	}
	if n := atomic.LoadInt32(&calls); n != 2 {
		t.Fatalf("换目的地址后路由次数 = %d，期望 2", n)
	}

	// 会话被摘掉后，目的地址记忆要一起失效，不能指回已关闭的会话。
	pool.fail(a)
	if got := func() *pooledUDP {
		pool.mu.Lock()
		defer pool.mu.Unlock()
		return pool.byDst["127.0.0.1:9"]
	}(); got != nil {
		t.Fatal("会话被摘掉后 byDst 仍然留着旧映射")
	}
}
