package dnsx

// dns.listen 的独立 UDP/TCP 服务：能答、能复用同一个解析器、热重载后立刻换引擎。

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

// swapResolver 模拟 dnsReloader：每条查询现取当前引擎。
type swapResolver struct{ cur atomic.Pointer[Engine] }

func (s *swapResolver) Resolve(ctx context.Context, q []byte, dst netip.AddrPort) ([]byte, Source) {
	e := s.cur.Load()
	if e == nil {
		return nil, SourceFail
	}
	return e.Resolve(ctx, q, dst)
}

func newAnswerEngine(t *testing.T, ip string) *Engine {
	t.Helper()
	up := startUDPUpstream(t, answerWith(ip, 60), nil)
	cfg := Config{Nameservers: []string{"udp://" + up}, CacheMax: 16}
	return New(cfg, Deps{})
}

func udpQuery(t *testing.T, addr string, q []byte) []byte {
	t.Helper()
	c, err := net.Dial("udp", addr)
	if err != nil {
		t.Fatalf("连 %s 失败: %v", addr, err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Write(q); err != nil {
		t.Fatalf("写失败: %v", err)
	}
	buf := make([]byte, 4096)
	n, err := c.Read(buf)
	if err != nil {
		t.Fatalf("读失败: %v", err)
	}
	return buf[:n]
}

func tcpQuery(t *testing.T, c net.Conn, q []byte) []byte {
	t.Helper()
	out := make([]byte, 2+len(q))
	binary.BigEndian.PutUint16(out[:2], uint16(len(q)))
	copy(out[2:], q)
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Write(out); err != nil {
		t.Fatalf("TCP 写失败: %v", err)
	}
	var hdr [2]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		t.Fatalf("TCP 读长度失败: %v", err)
	}
	resp := make([]byte, int(binary.BigEndian.Uint16(hdr[:])))
	if _, err := io.ReadFull(c, resp); err != nil {
		t.Fatalf("TCP 读正文失败: %v", err)
	}
	return resp
}

func TestListenServesUDPAndTCP(t *testing.T) {
	r := &swapResolver{}
	r.cur.Store(newAnswerEngine(t, "203.0.113.7"))

	srv, err := StartListen("127.0.0.1:0", r, nil)
	if err != nil {
		t.Fatalf("启动失败: %v", err)
	}
	defer srv.Close()
	if srv.Addr() == "" {
		t.Fatal("Addr() 应返回实际绑定地址")
	}

	q := NewQuery("listen.test", TypeA)
	if q == nil {
		t.Fatal("造查询失败")
	}

	if got := answersIPs(udpQuery(t, srv.Addr(), q)); len(got) != 1 || got[0] != "203.0.113.7" {
		t.Fatalf("UDP 应答错误: %v", got)
	}

	c, err := net.Dial("tcp", srv.Addr())
	if err != nil {
		t.Fatalf("TCP 连接失败: %v", err)
	}
	defer c.Close()
	if got := answersIPs(tcpQuery(t, c, q)); len(got) != 1 || got[0] != "203.0.113.7" {
		t.Fatalf("TCP 应答错误: %v", got)
	}
}

// 关键语义：同一条已建立的 TCP 连接，在换引擎后必须立刻用新引擎答。
// 如果实现在 Accept/循环外缓存了引擎指针，这里会拿到旧答案。
func TestListenHotSwapAffectsEstablishedTCP(t *testing.T) {
	r := &swapResolver{}
	r.cur.Store(newAnswerEngine(t, "203.0.113.1"))

	srv, err := StartListen("127.0.0.1:0", r, nil)
	if err != nil {
		t.Fatalf("启动失败: %v", err)
	}
	defer srv.Close()

	c, err := net.Dial("tcp", srv.Addr())
	if err != nil {
		t.Fatalf("TCP 连接失败: %v", err)
	}
	defer c.Close()

	q := NewQuery("swap.test", TypeA)
	if got := answersIPs(tcpQuery(t, c, q)); len(got) != 1 || got[0] != "203.0.113.1" {
		t.Fatalf("换引擎前应答错误: %v", got)
	}

	r.cur.Store(newAnswerEngine(t, "203.0.113.2"))
	// 换的是同名域名的答案：新引擎缓存是空的，必须去上游拿 203.0.113.2
	if got := answersIPs(tcpQuery(t, c, q)); len(got) != 1 || got[0] != "203.0.113.2" {
		t.Fatalf("换引擎后仍返回旧答案（缓存了引擎指针？）: %v", got)
	}
}

func TestListenEmptyAddrAndIdempotentClose(t *testing.T) {
	srv, err := StartListen("", nil, nil)
	if err != nil || srv != nil {
		t.Fatalf("空地址应返回 (nil,nil)，实际 %v %v", srv, err)
	}
	r := &swapResolver{}
	r.cur.Store(newAnswerEngine(t, "203.0.113.9"))
	s, err := StartListen("127.0.0.1:0", r, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close 报错: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("第二次 Close 应无错误: %v", err)
	}
	// 关闭后端口必须真的不可连（UDP 无连接，只能看 TCP 是否被拒）
	if c, err := net.DialTimeout("tcp", s.Addr(), 500*time.Millisecond); err == nil {
		_ = c.Close()
		t.Fatal("Close 后 TCP 仍可连")
	}
}

func TestListenFramesRejectsBadLength(t *testing.T) {
	r := &swapResolver{}
	r.cur.Store(newAnswerEngine(t, "203.0.113.5"))
	srv, err := StartListen("127.0.0.1:0", r, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	c, err := net.Dial("tcp", srv.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	// 长度 1 是非法帧：服务端必须直接关连接，而不是按 1 字节去分配/解析
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Write([]byte{0x00, 0x01, 0x00}); err != nil {
		t.Fatalf("写失败: %v", err)
	}
	var b [1]byte
	if _, err := c.Read(b[:]); err == nil {
		t.Fatal("非法帧后连接应被关闭")
	}
}
