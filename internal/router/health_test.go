package router

import (
	"testing"
	"time"

	"github.com/HagimeLab/SiphonGe/internal/outbound"
)

// 造一个只含分组与健康计数的快照，用来单测"探测结果如何变成选路"。
// 不碰真实出站：applyHealth 只读 stats 与 group 字段。
func testRouter(groups ...*Group) (*Router, *Snapshot) {
	r := &Router{}
	s := &Snapshot{
		groups: map[string]*Group{},
		nodes:  map[string]outbound.Outbound{},
		done:   make(chan struct{}),
	}
	for _, g := range groups {
		s.groups[g.Name] = g
	}
	return r, s
}

func mark(r *Router, name string, ms int, ok bool) {
	if ok {
		r.stat(name).record(true, time.Duration(ms)*time.Millisecond)
	} else {
		r.stat(name).record(false, 0)
	}
}

func TestURLTestPicksFastest(t *testing.T) {
	g := &Group{Name: "auto", Type: "url-test", Members: []string{"A", "B", "C"}}
	r, s := testRouter(g)
	mark(r, "A", 300, true)
	mark(r, "B", 100, true)
	mark(r, "C", 200, true)

	r.applyHealth(s)
	if got := g.Pick(); got != "B" {
		t.Fatalf("url-test 应选最低延迟 B，实际 %s", got)
	}
}

func TestURLTestToleranceDoesNotFlap(t *testing.T) {
	g := &Group{Name: "auto", Type: "url-test", Members: []string{"A", "B"}}
	r, s := testRouter(g)
	mark(r, "A", 100, true)
	mark(r, "B", 120, true)

	// 先让 A 当选
	mark(r, "B", 130, true)
	r.applyHealth(s)
	if g.Pick() != "A" {
		t.Fatalf("首轮应选 A，实际 %s", g.Pick())
	}

	// B 快 20ms，小于默认 50ms 迟滞 → 不该来回跳
	mark(r, "B", 80, true)
	r.applyHealth(s)
	if g.Pick() != "A" {
		t.Fatalf("差异在迟滞内不应切换，实际切到了 %s", g.Pick())
	}

	// B 快 100ms，超出迟滞 → 该切
	mark(r, "B", 20, true)
	r.applyHealth(s)
	if g.Pick() != "B" {
		t.Fatalf("差异超过迟滞应切换，实际 %s", g.Pick())
	}
}

func TestFallbackKeepsMemberOrder(t *testing.T) {
	g := &Group{Name: "fb", Type: "fallback", Members: []string{"A", "B", "C"}}
	r, s := testRouter(g)
	mark(r, "A", 0, false) // 死
	mark(r, "B", 900, true)
	mark(r, "C", 50, true) // 更快，但 fallback 看顺序不看速度

	r.applyHealth(s)
	if got := g.Pick(); got != "B" {
		t.Fatalf("fallback 应选顺序上第一个活的 B，实际 %s", got)
	}
}

func TestLoadBalanceRotatesAlive(t *testing.T) {
	g := &Group{Name: "lb", Type: "load-balance", Members: []string{"A", "B", "C"}}
	r, s := testRouter(g)
	mark(r, "A", 100, true)
	mark(r, "B", 0, false) // 死
	mark(r, "C", 200, true)

	r.applyHealth(s)
	seen := map[string]int{}
	for i := 0; i < 4; i++ {
		seen[g.Pick()]++
	}
	if seen["B"] != 0 {
		t.Fatalf("死节点不该被轮询到")
	}
	if seen["A"] != 2 || seen["C"] != 2 {
		t.Fatalf("两个活节点应各轮一半，实际 %v", seen)
	}
}

func TestPinWinsOverHealth(t *testing.T) {
	g := &Group{Name: "auto", Type: "url-test", Members: []string{"A", "B"}}
	r, s := testRouter(g)
	mark(r, "A", 500, true)
	mark(r, "B", 10, true)

	g.set("A") // 用户手动选
	r.applyHealth(s)
	if got := g.Pick(); got != "A" {
		t.Fatalf("用户钉住应压过健康检查，实际 %s", got)
	}

	g.clearPin()
	if got := g.Pick(); got != "B" {
		t.Fatalf("取消钉住后应回到自动（B），实际 %s", got)
	}
}

func TestAllDeadKeepsPreviousChoice(t *testing.T) {
	g := &Group{Name: "auto", Type: "url-test", Members: []string{"A", "B"}}
	r, s := testRouter(g)
	mark(r, "A", 0, false)
	mark(r, "B", 30, true)
	r.applyHealth(s)
	if g.Pick() != "B" {
		t.Fatalf("应选 B，实际 %s", g.Pick())
	}

	// 一轮全挂：不能把用户踢到 Members[0]，应保持上次的 B
	mark(r, "B", 0, false)
	r.applyHealth(s)
	if got := g.Pick(); got != "B" {
		t.Fatalf("全挂时应保持上次选择 B，实际 %s", got)
	}
}

func TestLeaseOfRefusesRetiredSnapshot(t *testing.T) {
	_, s := testRouter()
	s.retired.Store(true)
	if ob, rel := s.leaseOf("A"); ob != nil {
		t.Fatal("已退休快照不应再借出出站")
	} else {
		rel() // 不应 panic
	}
}
