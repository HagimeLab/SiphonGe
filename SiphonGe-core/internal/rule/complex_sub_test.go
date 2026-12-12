package rule

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

// subSources 同时提供 GEOSITE 与 RULE-SET，覆盖复杂规则子表达式的两条集合路径。
type subSources struct {
	geo map[string]*Set
	rs  map[string]*Set
}

func (s subSources) GeoSite(code string) *Set { return s.geo[code] }
func (s subSources) RuleSet(tag string) *Set  { return s.rs[tag] }

// writeTinyGeoIP 手工造一个最小 geoip.dat：GeoIPList{ GeoIP{ country_code=1, CIDR{ ip=1, prefix=2 } } }。
// 不依赖仓库外的 14MB 数据集，子表达式里的 GEOIP 也能进单测。
func writeTinyGeoIP(t *testing.T, code, cidr string) *GeoIP {
	t.Helper()
	p := netip.MustParsePrefix(cidr)
	ip := p.Addr().AsSlice()

	var cidrMsg []byte
	cidrMsg = append(cidrMsg, 0x0A, byte(len(ip)))
	cidrMsg = append(cidrMsg, ip...)
	cidrMsg = append(cidrMsg, 0x10, byte(p.Bits()))

	var entry []byte
	entry = append(entry, 0x0A, byte(len(code)))
	entry = append(entry, code...)
	entry = append(entry, 0x12, byte(len(cidrMsg)))
	entry = append(entry, cidrMsg...)

	var list []byte
	list = append(list, 0x0A, byte(len(entry)))
	list = append(list, entry...)

	path := filepath.Join(t.TempDir(), "geoip.dat")
	if err := os.WriteFile(path, list, 0o600); err != nil {
		t.Fatal(err)
	}
	g, err := LoadGeoIP(path)
	if err != nil || g == nil {
		t.Fatalf("加载迷你 geoip.dat 失败: %v", err)
	}
	return g
}

// 回归：子表达式里的 RULE-SET 必须真的参与匹配。
// 修复前 evalEntry 拿不到集合，RULE-SET 恒为 false：AND 永不命中、NOT 永远命中。
func TestComplexSubExprRuleSet(t *testing.T) {
	src := subSources{rs: map[string]*Set{
		"ads": {Domains: []Domain{
			{Kind: DSuffix, Value: "doubleclick.net"},
			{Kind: DSuffix, Value: "example.com"},
		}},
	}}
	eng := CompileWithSources([]string{
		"AND,((DOMAIN-SUFFIX,example.com),(RULE-SET,ads)),REJECT",
		"NOT,((RULE-SET,ads)),PROXY",
		"MATCH,DIRECT",
	}, nil, src)

	if eng.stats.Unsupported != 0 {
		t.Fatalf("子表达式不该有未实现项: %+v", eng.stats.UnsupportedK)
	}

	cases := []struct {
		host string
		want string
		why  string
	}{
		{"a.example.com", "REJECT", "AND 两个子条件都满足"},
		{"ad.doubleclick.net", "DIRECT", "AND 缺域名条件、NOT 被集合命中"},
		{"other.org", "PROXY", "NOT 生效：不在集合里就走代理"},
	}
	for _, c := range cases {
		res := eng.Match(&Ctx{Host: c.host, DstPort: 443, Network: "tcp"})
		if res.Target != c.want {
			t.Errorf("%s（%s）应命中 %s，实际 %s（规则 %q）", c.host, c.why, c.want, res.Target, res.Rule)
		}
	}
}

// 回归：子表达式里的 GEOSITE 与 GEOIP 必须真的参与匹配。
func TestComplexSubExprGeoSiteAndGeoIP(t *testing.T) {
	src := subSources{geo: map[string]*Set{
		"cn": {Domains: []Domain{{Kind: DSuffix, Value: "qq.com"}}},
	}}
	g := writeTinyGeoIP(t, "CN", "223.5.5.0/24")
	eng := CompileWithSources([]string{
		"AND,((GEOSITE,cn),(GEOIP,cn)),DIRECT",
		"MATCH,PROXY",
	}, g, src)

	if eng.stats.Unsupported != 0 {
		t.Fatalf("子表达式不该有未实现项: %+v", eng.stats.UnsupportedK)
	}

	cn := netip.MustParseAddr("223.5.5.5").AsSlice()
	us := netip.MustParseAddr("1.1.1.1").AsSlice()

	if res := eng.Match(&Ctx{Host: "www.qq.com", DstIP: cn, DstPort: 443, Network: "tcp"}); res.Target != "DIRECT" {
		t.Errorf("域名与 IP 都满足时应命中 DIRECT，实际 %s", res.Target)
	}
	if res := eng.Match(&Ctx{Host: "www.qq.com", DstIP: us, DstPort: 443, Network: "tcp"}); res.Target != "PROXY" {
		t.Errorf("只有域名满足时应落到 MATCH，实际 %s", res.Target)
	}
	if res := eng.Match(&Ctx{Host: "www.google.com", DstIP: cn, DstPort: 443, Network: "tcp"}); res.Target != "PROXY" {
		t.Errorf("只有 IP 满足时应落到 MATCH，实际 %s", res.Target)
	}
}

// OR 的任一分支（集合 / GEO）都要能单独命中。
func TestComplexSubExprOr(t *testing.T) {
	src := subSources{rs: map[string]*Set{
		"ads": {Domains: []Domain{{Kind: DKeyword, Value: "ads"}}},
	}}
	g := writeTinyGeoIP(t, "CN", "223.5.5.0/24")
	eng := CompileWithSources([]string{
		"OR,((RULE-SET,ads),(GEOIP,cn)),DIRECT",
		"MATCH,PROXY",
	}, g, src)

	cn := netip.MustParseAddr("223.5.5.5").AsSlice()
	us := netip.MustParseAddr("1.1.1.1").AsSlice()

	if res := eng.Match(&Ctx{Host: "x.ads.example", DstIP: us, DstPort: 443, Network: "tcp"}); res.Target != "DIRECT" {
		t.Errorf("集合分支应命中 DIRECT，实际 %s", res.Target)
	}
	if res := eng.Match(&Ctx{Host: "plain.example", DstIP: cn, DstPort: 443, Network: "tcp"}); res.Target != "DIRECT" {
		t.Errorf("GEOIP 分支应命中 DIRECT，实际 %s", res.Target)
	}
	if res := eng.Match(&Ctx{Host: "plain.example", DstIP: us, DstPort: 443, Network: "tcp"}); res.Target != "PROXY" {
		t.Errorf("两个分支都不满足时应落到 MATCH，实际 %s", res.Target)
	}
}

// 解析不了（没有 geoip.dat / 集合不存在）的子表达式必须计入未实现，不能静默失效。
func TestComplexSubExprUnsupportedCounted(t *testing.T) {
	eng := Compile([]string{
		"AND,((GEOIP,cn),(DOMAIN,x.com)),DIRECT",
		"MATCH,PROXY",
	})
	if eng.stats.UnsupportedK[KGeoIP] != 1 {
		t.Fatalf("子表达式里解析失败的 GEOIP 应计入未实现: %+v", eng.stats.UnsupportedK)
	}
	res := eng.Match(&Ctx{Host: "x.com", DstPort: 443, Network: "tcp"})
	if res.Target != "PROXY" {
		t.Fatalf("解析失败时 AND 不该命中，实际 %s", res.Target)
	}
}
