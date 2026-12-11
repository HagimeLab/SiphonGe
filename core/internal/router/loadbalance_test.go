package router

import (
	"fmt"
	"testing"
)

func lbGroup(members ...string) *Group {
	return &Group{Name: "lb", Type: "load-balance", Members: members, Strategy: "consistent-hashing"}
}

// 同一个目标域名必须稳定落在同一节点上。
func TestLoadBalanceConsistentHashingIsSticky(t *testing.T) {
	g := lbGroup("A", "B", "C", "D")
	first := g.PickKey("www.example.com")
	for i := 0; i < 100; i++ {
		if got := g.PickKey("www.example.com"); got != first {
			t.Fatalf("同一域名应固定落点：首次 %s，第 %d 次 %s", first, i, got)
		}
	}
}

// 分布不能太偏：1000 个域名里每个节点都要分到足够份额。
func TestLoadBalanceHashSpreads(t *testing.T) {
	g := lbGroup("A", "B", "C", "D")
	count := map[string]int{}
	for i := 0; i < 1000; i++ {
		count[g.PickKey(fmt.Sprintf("host%d.example.com", i))]++
	}
	for _, m := range g.Members {
		if count[m] < 150 {
			t.Fatalf("节点 %s 只分到 %d 个域名（共 1000），分布过偏: %v", m, count[m], count)
		}
	}
}

// 成员增减只应影响一小段：4 → 5 个成员时，重映射比例要明显低于轮询的"全换"。
func TestLoadBalanceHashRemapsFewOnMemberChange(t *testing.T) {
	before := lbGroup("A", "B", "C", "D")
	after := lbGroup("A", "B", "C", "D", "E")
	const n = 1000
	moved := 0
	for i := 0; i < n; i++ {
		k := fmt.Sprintf("h%d.example.com", i)
		if before.PickKey(k) != after.PickKey(k) {
			moved++
		}
	}
	if moved > 400 {
		t.Fatalf("加一个成员后重映射 %d/%d，一致性太差", moved, n)
	}
	if moved == 0 {
		t.Fatal("加成员后必须有部分 key 迁移，否则环没生效")
	}
}

// 单成员：怎么问都是它。
func TestLoadBalanceHashSingleMember(t *testing.T) {
	g := lbGroup("A")
	for i := 0; i < 10; i++ {
		if got := g.PickKey(fmt.Sprintf("h%d", i)); got != "A" {
			t.Fatalf("单成员应恒为 A，实际 %s", got)
		}
	}
}

// key 为空（不按目标分流）时退回轮询，不能全压到一个节点。
func TestLoadBalanceEmptyKeyFallsBackToRoundRobin(t *testing.T) {
	g := lbGroup("A", "B", "C")
	seen := map[string]bool{}
	for i := 0; i < 6; i++ {
		seen[g.PickKey("")] = true
	}
	if len(seen) != 3 {
		t.Fatalf("空 key 应轮询到全部 3 个成员，实际 %v", seen)
	}
}

// 默认策略（不写 strategy）仍是轮询，且不受 key 影响。
func TestLoadBalanceRoundRobinIgnoresKey(t *testing.T) {
	g := &Group{Name: "lb", Type: "load-balance", Members: []string{"A", "B"}}
	for i, want := range []string{"A", "B", "A", "B"} {
		if got := g.PickKey("same.example.com"); got != want {
			t.Fatalf("第 %d 次应为 %s，实际 %s", i, want, got)
		}
	}
}

// 用户手动钉住优先于一致性哈希。
func TestLoadBalancePinWins(t *testing.T) {
	g := lbGroup("A", "B", "C")
	g.set("C")
	for i := 0; i < 20; i++ {
		if got := g.PickKey(fmt.Sprintf("h%d", i)); got != "C" {
			t.Fatalf("钉住 C 后应恒为 C，实际 %s", got)
		}
	}
}

// 存活列表变化时环要重建（成员被健康检查摘掉后不再分到它）。
func TestLoadBalanceRingRebuildsOnAliveChange(t *testing.T) {
	g := lbGroup("A", "B", "C")
	g.setAlive([]string{"A", "B"})
	for i := 0; i < 200; i++ {
		if got := g.PickKey(fmt.Sprintf("h%d.example.com", i)); got == "C" {
			t.Fatalf("C 已不在存活列表里，仍然被选中（第 %d 个域名）", i)
		}
	}
}
