package rule

import (
	"strings"
	"testing"
)

// 回归：DST-PORT / SRC-PORT 必须支持范围与多段（mihomo 语义）。
// 修复前 Parse 只做 strconv.Atoi，"10001-65535" 直接被判"端口非法"整条规则被丢掉，
// 分流表里这类规则会静默变成"不存在"，用户以为在分流其实没有。
func TestPortRangeParse(t *testing.T) {
	ok := []string{"80", "10001-65535", "80/443/8000-8010", " 1000 - 2000 ", "0", "65535"}
	for _, s := range ok {
		if _, err := parsePortRanges(s); err != nil {
			t.Errorf("%q 应合法: %v", s, err)
		}
	}
	bad := []string{"", "abc", "70000", "-1", "2000-1000", "80-", "-80", "1-2-3", "80/x", "65536"}
	for _, s := range bad {
		if rs, err := parsePortRanges(s); err == nil {
			t.Errorf("%q 应报错，实际解析出 %v", s, rs)
		}
	}
	// 段数上限与 mihomo 一致（28），超了要报错而不是静默截断
	if _, err := parsePortRanges(strings.Repeat("80/", 28) + "80"); err == nil {
		t.Error("29 段应超过上限并报错")
	}
	if _, err := parsePortRanges(strings.Repeat("80/", 27) + "80"); err != nil {
		t.Errorf("28 段应合法: %v", err)
	}
}

// 顶层规则：范围、多段、单端口三种写法混用，且必须保持"原始顺序第一条命中优先"。
func TestPortRangeMatch(t *testing.T) {
	eng := Compile([]string{
		"DST-PORT,10001-65535,REJECT",     // 0
		"DST-PORT,80/443/8000-8010,PROXY", // 1
		"DST-PORT,443,DIRECT",             // 2
		"MATCH,DIRECT",                    // 3
	})
	if eng.stats.Unsupported != 0 {
		t.Fatalf("不该有未实现项: %+v", eng.stats.UnsupportedK)
	}

	cases := []struct {
		port uint16
		want string
		why  string
	}{
		{443, "PROXY", "443 同时命中多段规则(1)与单端口规则(2)，应取下标更小的 1"},
		{80, "PROXY", "多段里的单端口"},
		{8000, "PROXY", "范围下界"},
		{8010, "PROXY", "范围上界"},
		{8011, "DIRECT", "超出多段范围，落到 MATCH"},
		{10001, "REJECT", "大范围下界"},
		{65535, "REJECT", "大范围上界"},
		{10000, "DIRECT", "大范围之外"},
		{8080, "DIRECT", "不命中任何端口规则"},
	}
	for _, c := range cases {
		ctx := &Ctx{Host: "a.com", DstPort: c.port, Network: "tcp"}
		res := eng.Match(ctx)
		if res.Target != c.want {
			t.Errorf("DstPort=%d（%s）应命中 %s，实际 %s（规则 %q）", c.port, c.why, c.want, res.Target, res.Rule)
		}
		// MatchLinear 是参照实现，两者结论必须一致
		if lin := eng.MatchLinear(ctx); lin.Index != res.Index {
			t.Errorf("DstPort=%d: Match 下标 %d 与 MatchLinear 下标 %d 不一致", c.port, res.Index, lin.Index)
		}
	}
}

func TestSrcPortRange(t *testing.T) {
	eng := Compile([]string{
		"SRC-PORT,6000-6500,PROXY",
		"MATCH,DIRECT",
	})
	if res := eng.Match(&Ctx{Host: "a.com", DstPort: 443, SrcPort: 6200, Network: "tcp"}); res.Target != "PROXY" {
		t.Errorf("SrcPort=6200 应命中范围，实际 %s", res.Target)
	}
	for _, p := range []uint16{5999, 6501} {
		if res := eng.Match(&Ctx{Host: "a.com", DstPort: 443, SrcPort: p, Network: "tcp"}); res.Target != "DIRECT" {
			t.Errorf("SrcPort=%d 不在范围内，应落到 MATCH，实际 %s", p, res.Target)
		}
	}
}

// 子表达式里的端口范围：evalEntry 走的是另一条路径，必须一起生效。
func TestPortRangeInSubExpr(t *testing.T) {
	eng := Compile([]string{
		"AND,((DST-PORT,6000-6500),(NETWORK,tcp)),PROXY",    // 0
		"OR,((DST-PORT,10001-65535),(DOMAIN,x.com)),REJECT", // 1
		"NOT,((DST-PORT,5000-5100)),DIRECT",                 // 2
		"MATCH,DIRECT",                                      // 3
	})
	if eng.stats.Unsupported != 0 {
		t.Fatalf("不该有未实现项: %+v", eng.stats.UnsupportedK)
	}

	cases := []struct {
		host string
		port uint16
		net  string
		want string
		why  string
	}{
		{"a.com", 6200, "tcp", "PROXY", "AND 两个子条件都满足"},
		{"a.com", 5050, "tcp", "DIRECT", "NOT 的端口条件命中 → NOT 不成立 → 落到 MATCH"},
		{"a.com", 20000, "udp", "REJECT", "OR 的端口分支成立"},
		{"x.com", 443, "tcp", "REJECT", "OR 的域名分支成立"},
		{"a.com", 443, "tcp", "DIRECT", "NOT 成立（443 不在 5000-5100）"},
	}
	for _, c := range cases {
		ctx := &Ctx{Host: c.host, DstPort: c.port, Network: c.net}
		res := eng.Match(ctx)
		if res.Target != c.want {
			t.Errorf("%s:%d/%s（%s）应命中 %s，实际 %s（规则 %q）", c.host, c.port, c.net, c.why, c.want, res.Target, res.Rule)
		}
		if lin := eng.MatchLinear(ctx); lin.Index != res.Index {
			t.Errorf("%s:%d/%s: Match 下标 %d 与 MatchLinear 下标 %d 不一致", c.host, c.port, c.net, res.Index, lin.Index)
		}
	}
}

// 端口写法非法时必须计入未实现，不能让整张规则表静默少一条。
func TestPortRangeInvalidCounted(t *testing.T) {
	eng := Compile([]string{
		"DST-PORT,abc,PROXY",
		"DST-PORT,2000-1000,PROXY",
		"MATCH,DIRECT",
	})
	if got := eng.stats.UnsupportedK[Kind("PARSE-ERROR")]; got != 2 {
		t.Fatalf("两条非法端口规则应各计一次未实现，实际 %d（%+v）", got, eng.stats.UnsupportedK)
	}
	if res := eng.Match(&Ctx{Host: "a.com", DstPort: 1500, Network: "tcp"}); res.Target != "DIRECT" {
		t.Fatalf("非法规则不该参与匹配，实际 %s", res.Target)
	}
}
