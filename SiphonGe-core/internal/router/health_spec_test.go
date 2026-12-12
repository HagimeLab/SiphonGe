package router

import (
	"testing"
	"time"

	"github.com/HagimeLab/SiphonGe/internal/outbound"
)

// 每组用自己的探测规格：配了 url / timeout 的组不能拽着别的组一起变。
func TestProbeJobsPerGroupSpec(t *testing.T) {
	def := &Group{Name: "auto", Type: "url-test", Members: []string{"A", "B"}}
	custom := &Group{
		Name:    "special",
		Type:    "fallback",
		Members: []string{"B", "C"},
		URL:     "http://cp.cloudflare.com/generate_204",
		Timeout: 1500,
	}
	s := &Snapshot{
		groups: map[string]*Group{"auto": def, "special": custom},
		nodes:  map[string]outbound.Outbound{"A": nil, "B": nil, "C": nil},
		order:  []string{"auto", "special"},
	}
	def.probeKey = groupProbeSpec(def).key
	custom.probeKey = groupProbeSpec(custom).key
	if def.probeKey != "" {
		t.Fatalf("默认规格的 key 应为空，实际 %q", def.probeKey)
	}
	if custom.probeKey == "" {
		t.Fatal("自定义规格应有独立 key")
	}

	jobs := s.probeJobs()
	if len(jobs) != 2 {
		t.Fatalf("应拆成 2 个探测任务，实际 %d", len(jobs))
	}
	if jobs[0].spec.url != defaultProbeURL || jobs[0].spec.timeout != defaultProbeTimeout {
		t.Fatalf("第一个任务应使用默认规格，实际 %+v", jobs[0].spec)
	}
	if jobs[1].spec.url != custom.URL || jobs[1].spec.timeout != 1500*time.Millisecond {
		t.Fatalf("第二个任务应使用 special 组自己的规格，实际 %+v", jobs[1].spec)
	}
	if len(jobs[1].names) != 2 || jobs[1].names[0] != "B" || jobs[1].names[1] != "C" {
		t.Fatalf("special 任务应只含 B/C，实际 %v", jobs[1].names)
	}
}

// 同一规格的多个组合并成一轮，节点不重复探。
func TestProbeJobsMergeSameSpec(t *testing.T) {
	g1 := &Group{Name: "g1", Type: "url-test", Members: []string{"A", "B"}}
	g2 := &Group{Name: "g2", Type: "fallback", Members: []string{"B", "C"}}
	s := &Snapshot{
		groups: map[string]*Group{"g1": g1, "g2": g2},
		nodes:  map[string]outbound.Outbound{"A": nil, "B": nil, "C": nil},
		order:  []string{"g1", "g2"},
	}
	jobs := s.probeJobs()
	if len(jobs) != 1 {
		t.Fatalf("默认规格应合并成 1 个任务，实际 %d", len(jobs))
	}
	if len(jobs[0].names) != 3 {
		t.Fatalf("应去重后剩 A/B/C，实际 %v", jobs[0].names)
	}
}

// 分组专用规格的统计单独存，applyHealth 只看自己那份。
func TestApplyHealthUsesOwnSpec(t *testing.T) {
	def := &Group{Name: "auto", Type: "url-test", Members: []string{"A", "B"}}
	custom := &Group{Name: "special", Type: "url-test", Members: []string{"A", "B"}, URL: "http://probe.example.com/"}
	def.probeKey = groupProbeSpec(def).key
	custom.probeKey = groupProbeSpec(custom).key

	r, s := testRouter(def, custom)
	s.order = []string{"auto", "special"}

	// 默认规格：A 快；专用规格：B 快
	mark(r, "A", 50, true)
	mark(r, "B", 300, true)
	r.specStat(custom.probeKey, "A").record(true, 300*time.Millisecond)
	r.specStat(custom.probeKey, "B").record(true, 60*time.Millisecond)

	r.applyHealth(s)

	if got := def.Pick(); got != "A" {
		t.Fatalf("auto 组应选 A，实际 %s", got)
	}
	if got := custom.Pick(); got != "B" {
		t.Fatalf("special 组应选 B，实际 %s", got)
	}
}
