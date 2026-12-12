package dnsx

import (
	"context"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/HagimeLab/SiphonGe/internal/config"
)

// respect-rules 打开时，到 TCP 上游的连接必须走 RuleDial，而不是裸 netx 直连。
func TestRespectRulesUsesRuleDial(t *testing.T) {
	addr := startTCPUpstream(t, nil)
	var dials int32
	var lastAddr atomic.Value
	ruleDial := func(ctx context.Context, network, a string) (net.Conn, error) {
		atomic.AddInt32(&dials, 1)
		lastAddr.Store(a)
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}
	e := New(Config{Nameservers: []string{"tcp://" + addr}, RespectRules: true}, Deps{RuleDial: ruleDial})

	resp, src := resolveA(t, e, "rule.example.com")
	if src == SourceFail {
		t.Fatal("解析失败")
	}
	if got := answersIPs(resp); len(got) != 1 || got[0] != "4.4.4.4" {
		t.Fatalf("应答不对: %v", got)
	}
	if n := atomic.LoadInt32(&dials); n != 1 {
		t.Fatalf("RuleDial 应被调用 1 次，实际 %d", n)
	}
	if got := lastAddr.Load(); got != addr {
		t.Fatalf("RuleDial 收到的目标 = %v，期望 %v", got, addr)
	}
}

// respect-rules 关闭时即使注入了 RuleDial 也不能用：必须直连。
func TestRespectRulesOffIgnoresRuleDial(t *testing.T) {
	addr := startTCPUpstream(t, nil)
	var dials int32
	ruleDial := func(ctx context.Context, network, a string) (net.Conn, error) {
		atomic.AddInt32(&dials, 1)
		var d net.Dialer
		return d.DialContext(ctx, network, a)
	}
	e := New(Config{Nameservers: []string{"tcp://" + addr}}, Deps{RuleDial: ruleDial})

	resp, src := resolveA(t, e, "direct.example.com")
	if src == SourceFail {
		t.Fatal("解析失败")
	}
	if got := answersIPs(resp); len(got) != 1 || got[0] != "4.4.4.4" {
		t.Fatalf("应答不对: %v", got)
	}
	if n := atomic.LoadInt32(&dials); n != 0 {
		t.Fatalf("respect-rules 关闭时不该走 RuleDial，实际调用 %d 次", n)
	}
}

// respect-rules 下 DoH 的拨号目标必须是域名（交给 rules 匹配 / 落地机解析），
// 而不是 bootstrap 出来的 IP。TLS 握手这里必然失败，只看拨号目标。
func TestRespectRulesDoHTargetsHostname(t *testing.T) {
	var lastAddr atomic.Value
	ruleDial := func(ctx context.Context, network, a string) (net.Conn, error) {
		lastAddr.Store(a)
		return nil, io.ErrUnexpectedEOF // 只要拨号被调用，握手失败无所谓
	}
	e := New(Config{
		Nameservers:  []string{"https://doh.example.net/dns-query"},
		RespectRules: true,
	}, Deps{
		RuleDial: ruleDial,
		Bootstrap: func(ctx context.Context, host string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		},
	})
	_, _ = resolveA(t, e, "doh.example.com")
	if got, _ := lastAddr.Load().(string); got != "doh.example.net:443" {
		t.Fatalf("DoH 拨号目标 = %q，期望 doh.example.net:443（域名）", got)
	}
}

// FromConfig：开了 respect-rules 但没配 proxy-server-nameserver 必须告警，配了就不告警。
func TestFromConfigRespectRulesWarnings(t *testing.T) {
	base := config.DNSConfig{
		Enable:       true,
		Nameserver:   []string{"tcp://223.5.5.5:53"},
		RespectRules: true,
	}
	_, warns := FromConfig(base, Deps{RuleDial: func(context.Context, string, string) (net.Conn, error) { return nil, nil }})
	if !hasWarn(warns, "proxy-server-nameserver") {
		t.Fatalf("缺 proxy-server-nameserver 时应有告警，实际 %v", warns)
	}
	withProxy := base
	withProxy.ProxyServerNameserver = []string{"223.5.5.5", "119.29.29.29"}
	_, warns2 := FromConfig(withProxy, Deps{RuleDial: func(context.Context, string, string) (net.Conn, error) { return nil, nil }})
	if hasWarn(warns2, "proxy-server-nameserver") {
		t.Fatalf("配了 proxy-server-nameserver 不该再告警，实际 %v", warns2)
	}
	// 没接路由：同样要明确告警，别让用户以为生效了。
	_, warns3 := FromConfig(withProxy, Deps{})
	if !hasWarn(warns3, "未接上路由") {
		t.Fatalf("没注入 RuleDial 时应有告警，实际 %v", warns3)
	}
}

// proxy-server-nameserver 的上游列表必须排除 tunnel://（那是走当前节点，必然自环）。
func TestProxyUpsSkipsTunnel(t *testing.T) {
	e := New(Config{
		Nameservers:      []string{"tunnel://", "udp://1.1.1.1"},
		ProxyNameservers: []string{"tunnel://", "223.5.5.5", "https://doh.pub/dns-query"},
	}, Deps{})
	ups := e.proxyUps()
	if len(ups) != 2 {
		t.Fatalf("应只剩 2 条非 tunnel 上游，实际 %d", len(ups))
	}
	for _, u := range ups {
		if u.spec.Scheme == "tunnel" {
			t.Fatalf("proxyUps 里不该有 tunnel://")
		}
	}
}

func hasWarn(list []string, sub string) bool {
	for _, w := range list {
		if strings.Contains(w, sub) {
			return true
		}
	}
	return false
}

// ProxyResolverDial：Write 一条查询，Read 拿到上游的应答（UDP 上游，走 proxy-server-nameserver）。
func TestProxyResolverConnRoundTrip(t *testing.T) {
	var count int32
	addr := startUDPUpstream(t, answerWith("7.7.7.7", 60), &count)
	e := New(Config{
		Nameservers:      []string{"udp://1.1.1.1"},
		ProxyNameservers: []string{addr},
	}, Deps{})

	conn, err := e.ProxyResolverDial(context.Background(), "udp", "127.0.0.1:53")
	if err != nil {
		t.Fatalf("ProxyResolverDial 失败: %v", err)
	}
	defer conn.Close()
	q := NewQuery("node.example.net", TypeA)
	if q == nil {
		t.Fatal("造查询失败")
	}
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write(q); err != nil {
		t.Fatalf("Write 失败: %v", err)
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("Read 失败: %v", err)
	}
	if got := answersIPs(buf[:n]); len(got) != 1 || got[0] != "7.7.7.7" {
		t.Fatalf("应答不对: %v", got)
	}
	if atomic.LoadInt32(&count) != 1 {
		t.Fatalf("上游应收到 1 次查询，实际 %d", count)
	}
	// TCP 重试明确拒绝，而不是静默换链路。
	if _, err := e.ProxyResolverDial(context.Background(), "tcp", "127.0.0.1:53"); err == nil {
		t.Fatal("TCP 重试应明确报错")
	}
}

// startBlackholeUDP 起一个只收不回的 UDP 上游：用来验证取消 / Close 能否
// 打断正在等应答的查询（而不是等满 upstreamTimeout）。
func startBlackholeUDP(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			if _, _, err := pc.ReadFrom(buf); err != nil {
				return
			}
		}
	}()
	return pc.LocalAddr().String()
}

// Dial 传入的 ctx 必须带进连接：调用方取消（查询超时 / 热重载 / 换网重置）
// 要能立刻打断正在等上游应答的查询，而不是拖到 3s 超时。
func TestProxyResolverHonorsCallerCancel(t *testing.T) {
	addr := startBlackholeUDP(t)
	e := New(Config{
		Nameservers:      []string{"udp://1.1.1.1"},
		ProxyNameservers: []string{addr},
	}, Deps{})

	ctx, cancel := context.WithCancel(context.Background())
	conn, err := e.ProxyResolverDial(ctx, "udp", "127.0.0.1:53")
	if err != nil {
		t.Fatalf("ProxyResolverDial 失败: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	q := NewQuery("node.example.net", TypeA)
	go func() {
		time.Sleep(80 * time.Millisecond)
		cancel()
	}()

	start := time.Now()
	if _, err := conn.Write(q); err == nil {
		t.Fatal("调用方取消后 Write 应失败")
	}
	el := time.Since(start)
	t.Logf("取消后 Write 返回耗时 %v（上游 upstreamTimeout=3s）", el)
	if el > 1500*time.Millisecond {
		t.Fatalf("取消应立刻生效（上游 3s 超时），实际等了 %v", el)
	}
}

// Close 要能打断在飞查询，且不能因为写方持锁等上游而卡住。
func TestProxyResolverCloseCancelsInflight(t *testing.T) {
	addr := startBlackholeUDP(t)
	e := New(Config{
		Nameservers:      []string{"udp://1.1.1.1"},
		ProxyNameservers: []string{addr},
	}, Deps{})

	conn, err := e.ProxyResolverDial(context.Background(), "udp", "127.0.0.1:53")
	if err != nil {
		t.Fatalf("ProxyResolverDial 失败: %v", err)
	}
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	q := NewQuery("node.example.net", TypeA)
	done := make(chan error, 1)
	go func() {
		_, werr := conn.Write(q)
		done <- werr
	}()
	time.Sleep(100 * time.Millisecond)

	start := time.Now()
	if err := conn.Close(); err != nil {
		t.Fatalf("Close 失败: %v", err)
	}
	select {
	case werr := <-done:
		if werr == nil {
			t.Fatal("Close 后在飞的 Write 应失败")
		}
		el := time.Since(start)
		t.Logf("Close 到 Write 返回耗时 %v，错误 %v", el, werr)
		if el > 1500*time.Millisecond {
			t.Fatalf("Close 应立刻打断在飞查询，实际等了 %v", el)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Close 后 Write 仍卡住（锁或取消未生效）")
	}
}
