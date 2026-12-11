package router

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/HagimeLab/SiphonGe/internal/outbound"
)

// streamUDPHop 是"UDP 走自己到服务器的 TCP 流"的假出站（相当于 trojan / vless / vmess）。
type streamUDPHop struct {
	fakeHop
	opens atomic.Int32
}

func (h *streamUDPHop) OpenUDP(context.Context) (outbound.UDPSession, error) {
	h.opens.Add(1)
	return &nopUDPSession{}, nil
}

func (h *streamUDPHop) UDPOverStream() {}

// bareUDPHop 是"UDP 直接冲自己服务器"的假出站（相当于 ss 的裸 UDP）。
type bareUDPHop struct {
	fakeHop
	opens atomic.Int32
}

func (h *bareUDPHop) OpenUDP(context.Context) (outbound.UDPSession, error) {
	h.opens.Add(1)
	return &nopUDPSession{}, nil
}

type nopUDPSession struct{}

func (s *nopUDPSession) WriteTo([]byte, string) error         { return nil }
func (s *nopUDPSession) ReadFrom([]byte) (int, string, error) { return 0, "", nil }
func (s *nopUDPSession) SetReadDeadline(time.Time) error      { return nil }
func (s *nopUDPSession) Close() error                         { return nil }

// 最后跳是 trojan/vless/vmess 这类"UDP over TCP 流"的出站时，链要放行 UDP。
func TestRelayOpenUDPAllowedForStreamFinalHop(t *testing.T) {
	a := &fakeHop{tag: "a", server: "a:1"}
	b := &streamUDPHop{}
	b.tag, b.server = "b", "b:2"
	chain, err := newRelayChain("R", []outbound.Outbound{a, b})
	if err != nil {
		t.Fatal(err)
	}
	sess, err := chain.OpenUDP(context.Background())
	if err != nil {
		t.Fatalf("最后跳支持流式 UDP，应放行: %v", err)
	}
	if sess == nil {
		t.Fatal("应返回会话")
	}
	if b.opens.Load() != 1 {
		t.Fatalf("应只打开一次最后跳的 UDP 会话，实际 %d", b.opens.Load())
	}
}

// 最后跳是 ss 那种裸 UDP：必须拒绝，不能悄悄绕开前置直连。
func TestRelayOpenUDPRejectsBareUDPFinalHop(t *testing.T) {
	a := &fakeHop{tag: "a", server: "a:1"}
	b := &bareUDPHop{}
	b.tag, b.server = "b", "b:2"
	chain, err := newRelayChain("R", []outbound.Outbound{a, b})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := chain.OpenUDP(context.Background()); err == nil {
		t.Fatal("裸 UDP 最后跳必须被拒绝")
	}
	if b.opens.Load() != 0 {
		t.Fatal("被拒绝时不该真的打开会话")
	}
}

// 最后跳完全不支持 UDP：报"不支持"，别再打开。
func TestRelayOpenUDPRejectsNoUDPFinalHop(t *testing.T) {
	a := &fakeHop{tag: "a", server: "a:1"}
	b := &fakeHop{tag: "b", server: "b:2"}
	chain, err := newRelayChain("R", []outbound.Outbound{a, b})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := chain.OpenUDP(context.Background()); err == nil {
		t.Fatal("不支持 UDP 的最后跳必须报错")
	}
}

// 单成员链（等价于单跳）也按同一规则判断。
func TestRelayOpenUDPSingleStreamHop(t *testing.T) {
	b := &streamUDPHop{}
	b.tag, b.server = "b", "b:2"
	chain, err := newRelayChain("R", []outbound.Outbound{b})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := chain.OpenUDP(context.Background()); err != nil {
		t.Fatalf("单跳流式 UDP 应放行: %v", err)
	}
	// Dial 仍然只认 tcp
	if _, err := chain.Dial(context.Background(), "udp", "x:1"); err == nil {
		t.Fatal("Dial 收到 udp 网络必须报错，UDP 走 OpenUDP")
	}
}
