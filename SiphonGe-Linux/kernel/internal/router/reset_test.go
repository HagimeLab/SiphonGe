package router

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/HagimeLab/SiphonGe/internal/config"
	"github.com/HagimeLab/SiphonGe/internal/outbound"
)

// fakeResetter 是一个带换网清理能力的假出站，用来验证 Router 的遍历范围。
type fakeResetter struct {
	tag       string
	resets    atomic.Int32
	closedCnt atomic.Int32
}

func (f *fakeResetter) Tag() string  { return f.tag }
func (f *fakeResetter) Kind() string { return "fake" }
func (f *fakeResetter) Close() error { f.closedCnt.Add(1); return nil }
func (f *fakeResetter) Dial(context.Context, string, string) (net.Conn, error) {
	return nil, errors.New("fake")
}
func (f *fakeResetter) ResetNetwork() { f.resets.Add(1) }

// plainFake 没有实现 NetworkResetter：换网时必须被安静跳过。
type plainFake struct{ tag string }

func (p *plainFake) Tag() string  { return p.tag }
func (p *plainFake) Kind() string { return "plain" }
func (p *plainFake) Close() error { return nil }
func (p *plainFake) Dial(context.Context, string, string) (net.Conn, error) {
	return nil, errors.New("plain")
}

// SetDialer 让 plainFake 能被塞进 relay 链（链要求每跳支持串联），但它仍不实现换网清理。
func (p *plainFake) SetDialer(outbound.DialFunc) {}

func TestRouterResetNetworkCoversNodesAndRelays(t *testing.T) {
	a := &fakeResetter{tag: "a"}
	b := &fakeResetter{tag: "b"}
	plain := &plainFake{tag: "p"}
	chain, err := newRelayChain("R", []outbound.Outbound{a, plain})
	if err != nil {
		t.Fatal(err)
	}

	var r Router
	r.cur.Store(&Snapshot{
		// "a" 同时以节点和链首跳出现：同一实例只能清一次（链内部自己再下传）。
		nodes:  map[string]outbound.Outbound{"a": a, "b": b, "p": plain},
		relays: map[string]outbound.Outbound{"R": chain},
	})

	if n := r.ResetNetwork(); n != 3 {
		t.Fatalf("ResetNetwork 应清 a/b/R 三个出站，实际 %d", n)
	}
	if got := a.resets.Load(); got != 2 {
		t.Errorf("a 应被清 2 次（节点 1 次 + 链首跳 1 次），实际 %d", got)
	}
	if got := b.resets.Load(); got != 1 {
		t.Errorf("b 应被清 1 次，实际 %d", got)
	}
	if a.closedCnt.Load() != 0 || b.closedCnt.Load() != 0 {
		t.Error("换网清理不能顺手 Close 出站")
	}

	// 可以重复调用（多次换网）：不影响出站可用性。
	if n := r.ResetNetwork(); n != 3 {
		t.Fatalf("第二次 ResetNetwork 应为 3，实际 %d", n)
	}
	if a.resets.Load() != 4 || b.resets.Load() != 2 {
		t.Errorf("重复调用计数不对: a=%d b=%d", a.resets.Load(), b.resets.Load())
	}

	var empty Router
	if n := empty.ResetNetwork(); n != 0 {
		t.Fatalf("没有快照时应返回 0，实际 %d", n)
	}
}

// 端到端：真的按配置构建出 hy2 节点 + relay 组，确认"清理列表"覆盖到链和真出站，
// 而不是只有顶层 map 里那几个。
func TestRouterResetNetworkOnBuiltSnapshot(t *testing.T) {
	r := &Router{
		sel:    make(map[string]string),
		ret:    &retiredReg{},
		direct: outbound.NewDirect("DIRECT"),
		reject: outbound.NewReject("REJECT"),
	}
	c := &config.Config{
		Proxies: []config.Proxy{
			{Name: "H", Type: "hysteria2", Server: "127.0.0.1", Port: 1, Password: "pw"},
			{Name: "P1", Type: "ss", Server: "127.0.0.1", Port: 2, Cipher: "aes-256-gcm", Password: "pw"},
			{Name: "P2", Type: "ss", Server: "127.0.0.1", Port: 3, Cipher: "aes-256-gcm", Password: "pw"},
		},
		ProxyGroups: []config.ProxyGroup{
			{Name: "R", Type: "relay", Proxies: []string{"P1", "P2"}},
		},
	}
	s, err := r.build(c, nil)
	if err != nil {
		t.Fatalf("构建快照失败: %v", err)
	}
	r.cur.Store(s)

	if _, ok := s.nodes["H"].(outbound.NetworkResetter); !ok {
		t.Fatalf("hy2 节点应实现 NetworkResetter，实际 %T", s.nodes["H"])
	}
	if _, ok := s.relays["R"].(outbound.NetworkResetter); !ok {
		t.Fatalf("relay 链应实现 NetworkResetter，实际 %T", s.relays["R"])
	}
	if n := r.ResetNetwork(); n != 2 {
		t.Fatalf("应清 hy2 节点与 relay 链共 2 个，实际 %d", n)
	}
	// 清完还得能继续用（hy2 会话为空时是空操作，不该把出站弄坏）。
	if n := r.ResetNetwork(); n != 2 {
		t.Fatalf("重复清理应仍为 2，实际 %d", n)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	if _, err := s.nodes["H"].Dial(ctx, "tcp", "example.com:443"); err == nil {
		t.Error("指向 127.0.0.1:1 的拨号不该成功")
	}
}
