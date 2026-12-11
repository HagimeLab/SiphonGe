package rule

import (
	"net/netip"
	"os"
	"strings"
	"testing"
)

// 需要真的 geosite.dat：PV_GEOSITE_TEST 指向文件路径，没设置就跳过。
func TestGeoSiteRealFile(t *testing.T) {
	path := os.Getenv("PV_GEOSITE_TEST")
	if path == "" {
		t.Skip("未设置 PV_GEOSITE_TEST，跳过")
	}
	g, err := LoadGeoSite(path)
	if err != nil || g == nil {
		t.Fatalf("加载失败: %v", err)
	}
	if len(g.Codes()) < 100 {
		t.Fatalf("分类数量异常: %d", len(g.Codes()))
	}
	cn := g.Domains("cn")
	if len(cn) < 1000 {
		t.Fatalf("cn 分类域名数量异常: %d", len(cn))
	}
	t.Logf("分类 %d 个，cn 域名 %d 条", len(g.Codes()), len(cn))

	// 端到端：GEOSITE,cn 应该命中中国站点，且不误伤境外站点
	eng := CompileWithSources([]string{"GEOSITE,cn,DIRECT", "MATCH,PROXY"}, nil, g)
	if eng.stats.Unsupported != 0 {
		t.Fatalf("不该有未实现规则: %+v", eng.stats.UnsupportedK)
	}
	if eng.stats.Expanded < 1000 {
		t.Fatalf("未展开 GEOSITE: %+v", eng.stats)
	}
	cases := []struct {
		host string
		want string
	}{
		{"www.qq.com", "DIRECT"},
		{"www.baidu.com", "DIRECT"},
		{"www.google.com", "PROXY"},
		{"nonexistent.example.invalid", "PROXY"},
	}
	for _, c := range cases {
		res := eng.Match(&Ctx{Host: c.host, DstPort: 443, Network: "tcp"})
		if res.Target != c.want {
			t.Errorf("%s 应命中 %s，实际 %+v（规则 %s）", c.host, c.want, res.Target, res.Rule)
		}
	}
}

// 没有 geosite.dat 时，GEOSITE 必须计入未实现，绝不能静默变成"永不命中"。
func TestGeoSiteWithoutData(t *testing.T) {
	eng := Compile([]string{"GEOSITE,cn,DIRECT", "MATCH,PROXY"})
	if eng.stats.UnsupportedK[KGeoSite] != 1 {
		t.Fatalf("应统计 1 条未实现 GEOSITE: %+v", eng.stats.UnsupportedK)
	}
	if eng.stats.Expanded != 0 {
		t.Fatalf("没有数据时不该有展开项: %+v", eng.stats)
	}
}

// RULE-SET 展开后仍然保持"第一条命中"的顺序语义，并且同下标不会互相覆盖。
func TestRuleSetOrdering(t *testing.T) {
	src := fakeSources{
		rs: map[string]*Set{
			"ads": {Domains: []Domain{{Kind: DSuffix, Value: "doubleclick.net"}}},
			"cn":  {Domains: []Domain{{Kind: DSuffix, Value: "qq.com"}}},
		},
	}
	eng := CompileWithSources([]string{
		"RULE-SET,ads,REJECT",
		"RULE-SET,cn,DIRECT",
		"MATCH,PROXY",
	}, nil, src)

	res := eng.Match(&Ctx{Host: "ad.doubleclick.net", DstPort: 443, Network: "tcp"})
	if res.Target != "REJECT" {
		t.Fatalf("ads 集合未命中: %+v", res)
	}
	res = eng.Match(&Ctx{Host: "www.qq.com", DstPort: 443, Network: "tcp"})
	if res.Target != "DIRECT" {
		t.Fatalf("cn 集合未命中: %+v", res)
	}
	// 顺序关键：同一域名同时出现在两个集合里时，靠前的那条必须赢
	src.rs["cn"].Domains = append(src.rs["cn"].Domains, Domain{Kind: DSuffix, Value: "doubleclick.net"})
	res = eng.Match(&Ctx{Host: "x.doubleclick.net", DstPort: 443, Network: "tcp"})
	if res.Target != "REJECT" {
		t.Fatalf("顺序语义被破坏: %+v", res)
	}
	if !strings.Contains(res.Rule, "RULE-SET") {
		t.Fatalf("结果应指回原始规则: %q", res.Rule)
	}
}

// RULE-SET 里带 IP 段时必须被算作"依赖真实 DstIP"。
func TestRuleSetWithIPCountsAsIPRule(t *testing.T) {
	src := fakeSources{
		rs: map[string]*Set{
			"block": {Prefixes: mustPrefixes(t, "23.0.0.0/8")},
		},
	}
	eng := CompileWithSources([]string{"RULE-SET,block,REJECT", "MATCH,PROXY"}, nil, src)
	if !eng.NeedsIPBefore(1) {
		t.Fatalf("RULE-SET 含 IP 段时 NeedsIPBefore 应为 true")
	}
}

type fakeSources struct {
	rs map[string]*Set
}

func (f fakeSources) GeoSite(string) *Set { return nil }
func (f fakeSources) RuleSet(tag string) *Set {
	return f.rs[tag]
}

func mustPrefixes(t *testing.T, ss ...string) []netip.Prefix {
	t.Helper()
	out := make([]netip.Prefix, 0, len(ss))
	for _, s := range ss {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, p)
	}
	return out
}
