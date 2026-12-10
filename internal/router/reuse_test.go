package router

import (
	"testing"

	"github.com/HagimeLab/SiphonGe/internal/config"
	"github.com/HagimeLab/SiphonGe/internal/rule"
)

func hy2Config(port int) *config.Config {
	return &config.Config{
		Mode: "rule",
		Proxies: []config.Proxy{{
			Name:     "h1",
			Type:     "hysteria2",
			Server:   "node.example.net",
			Port:     port,
			Password: "secret",
		}},
		Rules: []string{"MATCH,h1"},
	}
}

// 规则改了、节点没改：hy2 出站应当原样复用，不能重新握手。
func TestReloadReusesUnchangedQUICOutbound(t *testing.T) {
	r, err := New(hy2Config(443), rule.Compile([]string{"MATCH,h1"}))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	r.healthOn.Store(false)
	defer r.Close()

	before := r.cur.Load().nodes["h1"]
	if before == nil {
		t.Fatal("节点没建出来")
	}
	// 只改规则
	c2 := hy2Config(443)
	err = r.Reload(c2, rule.Compile([]string{"DOMAIN-SUFFIX,example.com,h1", "MATCH,h1"}), false)
	if err != nil {
		t.Fatalf("Reload: %v", err)
	}
	after := r.cur.Load().nodes["h1"]
	if after != before {
		t.Fatal("配置未变却重建了 hy2 出站（会话白握手一次）")
	}
}

// 节点配置改了（端口变了）：必须重建，不能继续用旧会话。
func TestReloadRebuildsChangedOutbound(t *testing.T) {
	r, err := New(hy2Config(443), rule.Compile([]string{"MATCH,h1"}))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	r.healthOn.Store(false)
	defer r.Close()

	before := r.cur.Load().nodes["h1"]
	if err := r.Reload(hy2Config(8443), rule.Compile([]string{"MATCH,h1"}), false); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	after := r.cur.Load().nodes["h1"]
	if after == before {
		t.Fatal("端口改了还在用旧出站")
	}
}

// 新快照被丢弃时，继承来的出站要还回去，否则上一代永远不关它们。
func TestDiscardReturnsInherited(t *testing.T) {
	r, err := New(hy2Config(443), rule.Compile([]string{"MATCH,h1"}))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	r.healthOn.Store(false)
	defer r.Close()

	prev := r.cur.Load()
	ns, err := r.build(hy2Config(443), rule.Compile([]string{"MATCH,h1"}))
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	ob := ns.nodes["h1"]
	if ob == nil || len(ns.inherited) != 1 {
		t.Fatalf("应继承 1 个出站，实际 %d", len(ns.inherited))
	}
	ns.discard()
	prev.ownMu.Lock()
	stillAdopted := prev.adopted[ob]
	prev.ownMu.Unlock()
	if stillAdopted {
		t.Fatal("丢弃后仍标记为已过户，出站会泄漏")
	}
}
