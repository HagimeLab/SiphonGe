package router

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/HagimeLab/SiphonGe/internal/config"
	"github.com/HagimeLab/SiphonGe/internal/outbound"
)

// relayHop 是一个真的能转发的 HTTP CONNECT 代理，用来验证"多跳真的串起来了"。
// 只回 200、记下 CONNECT 目标是不够的：那样第二跳永远收不到流量，测试会假绿。
type relayHop struct {
	port    int
	targets chan string
}

func startRelayHop(t *testing.T) *relayHop {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	h := &relayHop{port: ln.Addr().(*net.TCPAddr).Port, targets: make(chan string, 8)}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go h.serve(c)
		}
	}()
	return h
}

func (h *relayHop) serve(c net.Conn) {
	defer c.Close()
	br := bufio.NewReader(c)
	line, err := br.ReadString('\n')
	if err != nil {
		return
	}
	line = strings.TrimSpace(line)
	select {
	case h.targets <- line:
	default:
	}
	for {
		l, err := br.ReadString('\n')
		if err != nil {
			return
		}
		if l == "\r\n" || l == "\n" {
			break
		}
	}
	if _, err := c.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n")); err != nil {
		return
	}

	target := strings.TrimPrefix(line, "CONNECT ")
	target = strings.TrimSuffix(target, " HTTP/1.1")
	// 终点用固定 banner 收尾：不再往外拨（测试里没有真实网络）
	if strings.HasPrefix(target, "example.com:") || strings.HasPrefix(target, "10.0.0.1:") {
		_, _ = c.Write([]byte("HOP-OK"))
		_, _ = io.Copy(io.Discard, br)
		return
	}

	up, err := net.Dial("tcp", target)
	if err != nil {
		return
	}
	defer up.Close()
	go io.Copy(up, br)
	_, _ = io.Copy(c, up)
}

func relayConfig(h1, h2 *relayHop) *config.Config {
	return &config.Config{
		Proxies: []config.Proxy{
			{Name: "P1", Type: "http", Server: "127.0.0.1", Port: h1.port},
			{Name: "P2", Type: "http", Server: "127.0.0.1", Port: h2.port},
		},
		ProxyGroups: []config.ProxyGroup{
			{Name: "R", Type: "relay", Proxies: []string{"P1", "P2"}},
		},
	}
}

// 核心回归：relay 组必须真的两跳串联。
// 判据是"两跳各自都收到了 CONNECT，且目标分别是下一跳服务器与最终目标"。
func TestRelayChainsTwoHops(t *testing.T) {
	h1, h2 := startRelayHop(t), startRelayHop(t)
	c := relayConfig(h1, h2)
	s := testSnapshot(t, c)
	if len(c.Stats.Warnings) != 0 {
		t.Fatalf("不该有告警: %v", c.Stats.Warnings)
	}

	ob := s.resolve("R", 0, "")
	if ob.Kind() != "relay" {
		t.Fatalf("relay 组解析出的不是链，而是 %T/%s", ob, ob.Kind())
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := ob.Dial(ctx, "tcp", "example.com:80")
	if err != nil {
		t.Fatalf("relay 拨号失败: %v", err)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 6)
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "HOP-OK" {
		t.Fatalf("没能穿过两跳读到 banner: %q err=%v", buf, err)
	}

	got1 := <-h1.targets
	if want := fmt.Sprintf("CONNECT 127.0.0.1:%d", h2.port); !strings.HasPrefix(got1, want) {
		t.Fatalf("第一跳的目标应是第二跳服务器，得到 %q（期望前缀 %q）", got1, want)
	}
	got2 := <-h2.targets
	if !strings.HasPrefix(got2, "CONNECT example.com:80") {
		t.Fatalf("第二跳的目标应是最终目标，得到 %q", got2)
	}
}

// relay 组本身也能当 dialer-proxy 的下一跳：注入点在最前一跳。
func TestRelayAsDialerProxyHop(t *testing.T) {
	h1, h2 := startRelayHop(t), startRelayHop(t)
	c := relayConfig(h1, h2)
	c.Proxies = append(c.Proxies, ssNode("A", "R"))
	s := testSnapshot(t, c)
	if len(c.Stats.Warnings) != 0 {
		t.Fatalf("不该有告警: %v", c.Stats.Warnings)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := s.nodes["A"].Dial(ctx, "tcp", "example.com:80")
	if err != nil {
		t.Fatalf("经 relay 组拨号失败: %v", err)
	}
	_ = conn.Close()

	if got := <-h1.targets; !strings.HasPrefix(got, fmt.Sprintf("CONNECT 127.0.0.1:%d", h2.port)) {
		t.Fatalf("第一跳目标不对: %q", got)
	}
	// A 的服务端 10.0.0.1:1234 必须由最后一跳去连
	if got := <-h2.targets; !strings.HasPrefix(got, "CONNECT 10.0.0.1:1234") {
		t.Fatalf("第二跳应连节点 A 的服务器，得到 %q", got)
	}
}

// UDP 必须走 OpenUDP 判定：串链靠的是前一跳的 TCP 隧道，UDP 放过去就是绕过前置节点。
func TestRelayRejectsUDP(t *testing.T) {
	h1, h2 := startRelayHop(t), startRelayHop(t)
	s := testSnapshot(t, relayConfig(h1, h2))
	ob := s.resolve("R", 0, "")
	if _, err := ob.Dial(context.Background(), "udp", "8.8.8.8:53"); err == nil {
		t.Fatal("relay 的 UDP 应该直接报错，不能静默放行")
	} else if !strings.Contains(err.Error(), "只接受 tcp") {
		t.Fatalf("错误信息应说明 Dial 只接受 tcp，得到 %v", err)
	}
	// http 出站的 UDP 是逐请求直连，不走 TCP 流，链里必须拒绝。
	uo, ok := ob.(outbound.UDPOutbound)
	if !ok {
		t.Fatal("relay 组现在应实现 UDPOutbound")
	}
	if _, err := uo.OpenUDP(context.Background()); err == nil {
		t.Fatal("最后一跳是 http 出站时，OpenUDP 必须报错")
	}
}

// 成员是策略组 / 不存在 / 空组：一律降级成 Unsupported 并留告警，绝不静默回落到 DIRECT。
func TestRelayBadMembersDegrade(t *testing.T) {
	cases := []struct {
		name  string
		group config.ProxyGroup
		want  string
	}{
		{"嵌套分组", config.ProxyGroup{Name: "R", Type: "relay", Proxies: []string{"S"}}, "策略组"},
		{"成员不存在", config.ProxyGroup{Name: "R", Type: "relay", Proxies: []string{"NOPE"}}, "不存在"},
		{"空组", config.ProxyGroup{Name: "R", Type: "relay"}, "没有成员"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := &config.Config{
				Proxies: []config.Proxy{{Name: "P1", Type: "http", Server: "127.0.0.1", Port: 1}},
				ProxyGroups: []config.ProxyGroup{
					{Name: "S", Type: "select", Proxies: []string{"P1"}},
					tc.group,
				},
			}
			s := testSnapshot(t, c)
			ob, ok := s.relays["R"].(*outbound.Unsupported)
			if !ok {
				t.Fatalf("应降级成 Unsupported，实际 %T", s.relays["R"])
			}
			if !strings.Contains(ob.Reason(), tc.want) {
				t.Fatalf("原因应含 %q，得到 %q", tc.want, ob.Reason())
			}
			if _, err := s.resolve("R", 0, "").Dial(context.Background(), "tcp", "x:1"); err == nil {
				t.Fatal("降级后拨号必须报错")
			}
		})
	}
}

// fakeHop 是可控的出站：记住被拨的地址，并且一旦被 SetDialer 注入就改走注入函数。
type fakeHop struct {
	tag    string
	server string
	closes atomic.Int32

	mu   sync.Mutex
	last string
	fn   outbound.DialFunc
}

func (f *fakeHop) Tag() string  { return f.tag }
func (f *fakeHop) Kind() string { return "fake" }
func (f *fakeHop) Close() error { f.closes.Add(1); return nil }

func (f *fakeHop) SetDialer(fn outbound.DialFunc) {
	f.mu.Lock()
	f.fn = fn
	f.mu.Unlock()
}

func (f *fakeHop) Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	f.mu.Lock()
	fn := f.fn
	f.mu.Unlock()
	if fn != nil {
		// 注入后：我自己的服务器地址交给上一跳去连
		return fn(ctx, network, f.server)
	}
	f.mu.Lock()
	f.last = addr
	f.mu.Unlock()
	return nil, fmt.Errorf("fake %s 没有注入拨号", f.tag)
}

// 串链顺序必须成立：最后一跳被拨，且它是经上一跳连到自己的服务器。
func TestRelayChainWiresHops(t *testing.T) {
	a := &fakeHop{tag: "a", server: "a:1"}
	b := &fakeHop{tag: "b", server: "b:2"}
	chain, err := newRelayChain("R", []outbound.Outbound{a, b})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := chain.Dial(context.Background(), "tcp", "target:80"); err == nil {
		t.Fatal("fake 出站不该真的连上")
	}
	a.mu.Lock()
	got := a.last
	a.mu.Unlock()
	if got != "b:2" {
		t.Fatalf("第一跳应被要求连第二跳的服务器，实际 %q", got)
	}
}

// 退休时必须关掉链上的每个成员，而且只关一次（Close 幂等）。
func TestRelayChainClosesHopsOnce(t *testing.T) {
	a := &fakeHop{tag: "a", server: "a:1"}
	b := &fakeHop{tag: "b", server: "b:2"}
	chain, err := newRelayChain("R", []outbound.Outbound{a, b})
	if err != nil {
		t.Fatal(err)
	}
	_ = chain.Close()
	_ = chain.Close()
	if a.closes.Load() != 1 || b.closes.Load() != 1 {
		t.Fatalf("每跳应各关一次，实际 a=%d b=%d", a.closes.Load(), b.closes.Load())
	}
}
