package router

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/HagimeLab/SiphonGe/internal/config"
	"github.com/HagimeLab/SiphonGe/internal/outbound"
)

func testSnapshot(t *testing.T, c *config.Config) *Snapshot {
	t.Helper()
	r := &Router{
		sel:    make(map[string]string),
		ret:    &retiredReg{},
		direct: outbound.NewDirect("DIRECT"),
		reject: outbound.NewReject("REJECT"),
	}
	s, err := r.build(c, nil)
	if err != nil {
		t.Fatalf("构建快照失败: %v", err)
	}
	return s
}

// hopServer 起一个假的 HTTP 代理当"前置跳板"：记下 CONNECT 的目标，回 200 后把隧道留着。
func hopServer(t *testing.T) (port int, targets chan string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	targets = make(chan string, 8)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				br := bufio.NewReader(c)
				line, err := br.ReadString('\n')
				if err != nil {
					return
				}
				select {
				case targets <- strings.TrimSpace(line):
				default:
				}
				for {
					l, err := br.ReadString('\n')
					if err != nil || l == "\r\n" || l == "\n" {
						break
					}
				}
				if _, err := c.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n")); err != nil {
					return
				}
				_, _ = io.Copy(io.Discard, c)
			}(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, targets
}

func ssNode(name, dialerProxy string) config.Proxy {
	return config.Proxy{
		Name: name, Type: "ss", Server: "10.0.0.1", Port: 1234,
		Cipher: "aes-256-gcm", Password: "pw", Network: "tcp",
		DialerProxy: dialerProxy,
	}
}

// 核心回归：带 dialer-proxy 的节点必须真的经下一跳拨号。
// 修复前 dialer-proxy 整条被忽略，节点自己直连服务端 —— 前置跳板等于没配。
func TestDialerProxyThroughHop(t *testing.T) {
	port, targets := hopServer(t)
	c := &config.Config{Proxies: []config.Proxy{
		{Name: "hop", Type: "http", Server: "127.0.0.1", Port: port},
		ssNode("A", "hop"),
	}}
	s := testSnapshot(t, c)
	if len(c.Stats.Warnings) != 0 {
		t.Fatalf("不该有告警: %v", c.Stats.Warnings)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := s.nodes["A"].Dial(ctx, "tcp", "example.com:80")
	if err != nil {
		t.Fatalf("经下一跳拨号失败: %v", err)
	}
	defer conn.Close()

	select {
	case line := <-targets:
		if !strings.Contains(line, "CONNECT 10.0.0.1:1234") {
			t.Fatalf("下一跳收到的 CONNECT 目标不对: %q", line)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("下一跳没有收到连接")
	}
}

// 下一跳是分组时，按分组当前的选择解析。
func TestDialerProxyGroupHop(t *testing.T) {
	port, targets := hopServer(t)
	c := &config.Config{
		Proxies: []config.Proxy{
			{Name: "hop", Type: "http", Server: "127.0.0.1", Port: port},
			ssNode("A", "G"),
		},
		ProxyGroups: []config.ProxyGroup{{Name: "G", Type: "select", Proxies: []string{"hop"}}},
	}
	s := testSnapshot(t, c)
	if len(c.Stats.Warnings) != 0 {
		t.Fatalf("不该有告警: %v", c.Stats.Warnings)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := s.nodes["A"].Dial(ctx, "tcp", "example.com:80")
	if err != nil {
		t.Fatalf("经分组下一跳拨号失败: %v", err)
	}
	defer conn.Close()

	select {
	case line := <-targets:
		if !strings.Contains(line, "CONNECT 10.0.0.1:1234") {
			t.Fatalf("下一跳收到的 CONNECT 目标不对: %q", line)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("下一跳没有收到连接")
	}
}

// 下一跳解析不到必须报错降级，绝不静默回落 DIRECT（那会让流量悄悄绕过前置）。
func TestDialerProxyUnknownHop(t *testing.T) {
	c := &config.Config{Proxies: []config.Proxy{ssNode("A", "不存在")}}
	s := testSnapshot(t, c)

	ob, ok := s.nodes["A"].(*outbound.Unsupported)
	if !ok {
		t.Fatalf("下一跳不存在时节点应降级为 Unsupported，实际 %T", s.nodes["A"])
	}
	if !strings.Contains(ob.Reason(), "找不到节点或分组") {
		t.Errorf("降级原因应说明找不到下一跳: %s", ob.Reason())
	}
	if len(c.Stats.Warnings) == 0 {
		t.Error("应记一条告警")
	}
	if _, err := s.nodes["A"].Dial(context.Background(), "tcp", "example.com:80"); err == nil {
		t.Error("降级后的节点拨号必须报错")
	}
}

// 空组的 Pick() 会返回 DIRECT —— 那是静默回落，必须拦掉。
func TestDialerProxyEmptyGroup(t *testing.T) {
	c := &config.Config{
		Proxies:     []config.Proxy{ssNode("A", "G")},
		ProxyGroups: []config.ProxyGroup{{Name: "G", Type: "select"}},
	}
	s := testSnapshot(t, c)
	ob, ok := s.nodes["A"].(*outbound.Unsupported)
	if !ok {
		t.Fatalf("空组下一跳应降级，实际 %T", s.nodes["A"])
	}
	if !strings.Contains(ob.Reason(), "没有成员") {
		t.Errorf("降级原因应说明空组: %s", ob.Reason())
	}
}

// 成环必须在构建期就拦掉：A → B → A 会无限递归拨号。
func TestDialerProxyCycle(t *testing.T) {
	c := &config.Config{Proxies: []config.Proxy{ssNode("A", "B"), ssNode("B", "A")}}
	s := testSnapshot(t, c)
	for _, name := range []string{"A", "B"} {
		ob, ok := s.nodes[name].(*outbound.Unsupported)
		if !ok {
			t.Fatalf("%s 应降级为 Unsupported，实际 %T", name, s.nodes[name])
		}
		if !strings.Contains(ob.Reason(), "成环") {
			t.Errorf("%s 的降级原因应提到成环: %s", name, ob.Reason())
		}
	}

	c = &config.Config{Proxies: []config.Proxy{ssNode("S", "S")}}
	s = testSnapshot(t, c)
	if ob, ok := s.nodes["S"].(*outbound.Unsupported); !ok || !strings.Contains(ob.Reason(), "指向自己") {
		t.Errorf("自引用应降级并说明原因: %v", s.nodes["S"])
	}
}

// 静态检测覆盖不到"A → 组 G（成员含 A）"这种动态环，靠运行时深度上限兜底。
func TestDialerProxyDynamicCycleDepthGuard(t *testing.T) {
	c := &config.Config{
		Proxies:     []config.Proxy{ssNode("A", "G")},
		ProxyGroups: []config.ProxyGroup{{Name: "G", Type: "select", Proxies: []string{"A"}}},
	}
	s := testSnapshot(t, c)
	if _, ok := s.nodes["A"].(*outbound.Unsupported); ok {
		t.Fatal("动态环在构建期查不出来，不该降级（应由运行时深度上限拦）")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := s.nodes["A"].Dial(ctx, "tcp", "example.com:80")
	if err == nil {
		t.Fatal("动态成环必须报错，不能无限递归")
	}
	if !strings.Contains(err.Error(), "超过") {
		t.Errorf("错误应说明链过深: %v", err)
	}
}

// QUIC 承载的出站（hysteria2 / tuic）不支持 dialer-proxy：连接建在 UDP 上，套不了 TCP 拨号。
func TestDialerProxyQUICUnsupported(t *testing.T) {
	c := &config.Config{Proxies: []config.Proxy{
		{Name: "hop", Type: "http", Server: "127.0.0.1", Port: 1},
		{Name: "H", Type: "hysteria2", Server: "1.2.3.4", Port: 443, Password: "pw", DialerProxy: "hop"},
	}}
	s := testSnapshot(t, c)
	ob, ok := s.nodes["H"].(*outbound.Unsupported)
	if !ok {
		t.Fatalf("QUIC 出站带 dialer-proxy 应降级，实际 %T", s.nodes["H"])
	}
	if !strings.Contains(ob.Reason(), "不支持 dialer-proxy") {
		t.Errorf("降级原因应说明不支持: %s", ob.Reason())
	}
}

// 没有 dialer-proxy 的节点不能被接线影响。
func TestDialerProxyAbsent(t *testing.T) {
	c := &config.Config{Proxies: []config.Proxy{ssNode("A", "")}}
	s := testSnapshot(t, c)
	if _, ok := s.nodes["A"].(*outbound.Unsupported); ok {
		t.Fatal("没配 dialer-proxy 的节点不该降级")
	}
	if len(c.Stats.Warnings) != 0 {
		t.Fatalf("不该有告警: %v", c.Stats.Warnings)
	}
}

// wgTestProxy 造一个能通过配置校验的 wireguard 节点（密钥只是格式合法的占位值）。
func wgTestProxy(name, dialerProxy string) config.Proxy {
	return config.Proxy{
		Name: name, Type: "wireguard", Server: "162.159.192.1", Port: 2408,
		DialerProxy: dialerProxy,
		WG: &config.WireGuardOpts{
			PrivateKey: "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=",
			PublicKey:  "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=",
			IPs:        []netip.Prefix{netip.MustParsePrefix("172.16.0.2/32")},
			AllowedIPs: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
			MTU:        1408, UDP: true,
		},
	}
}

// wireguard 是纯 UDP 出站，没有 TCP 拨号：dialer-proxy 必须走 UDP 钩子接上，
// 不能因为 SetDialer 报"不支持"就把整个节点降级（前置也一样会被绕过）。
func TestDialerProxyWireGuardUsesUDPHook(t *testing.T) {
	c := &config.Config{Proxies: []config.Proxy{
		{Name: "hop", Type: "http", Server: "127.0.0.1", Port: 1},
		wgTestProxy("W", "hop"),
	}}
	s := testSnapshot(t, c)
	if _, bad := s.nodes["W"].(*outbound.Unsupported); bad {
		t.Fatalf("wg 带 dialer-proxy 不该降级: %v", c.Stats.Warnings)
	}
	if _, ok := s.nodes["W"].(*outbound.WireGuard); !ok {
		t.Fatalf("节点类型不对: %T", s.nodes["W"])
	}
	if len(c.Stats.Warnings) != 0 {
		t.Fatalf("不该有告警: %v", c.Stats.Warnings)
	}
}

// wg 的下一跳解析同样要严格：查不到就降级，绝不静默直连。
func TestDialerProxyWireGuardUnknownHop(t *testing.T) {
	c := &config.Config{Proxies: []config.Proxy{wgTestProxy("W", "nope")}}
	s := testSnapshot(t, c)
	ob, ok := s.nodes["W"].(*outbound.Unsupported)
	if !ok {
		t.Fatalf("下一跳不存在应降级，实际 %T", s.nodes["W"])
	}
	if !strings.Contains(ob.Reason(), "找不到") {
		t.Errorf("降级原因应说明找不到下一跳: %s", ob.Reason())
	}
}
