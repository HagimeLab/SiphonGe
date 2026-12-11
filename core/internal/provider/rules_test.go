package provider

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/HagimeLab/SiphonGe/internal/config"
	"github.com/HagimeLab/SiphonGe/internal/rule"
)

func TestDomainBehaviorSemantics(t *testing.T) {
	set, err := parseDomainProvider([]byte("payload:\n  - \"+.a.com\"\n  - \".b.com\"\n  - c.com\n"))
	if err != nil {
		t.Fatal(err)
	}
	if set.Len() != 3 {
		t.Fatalf("应解析 3 条，实际 %d", set.Len())
	}
	// 对齐 mihomo：+. / . 开头是后缀（含子域），裸域名是精确匹配
	kinds := map[string]rule.DomainKind{}
	for _, d := range set.Domains {
		kinds[d.Value] = d.Kind
	}
	if kinds["a.com"] != rule.DSuffix || kinds["b.com"] != rule.DSuffix {
		t.Fatalf("后缀语义错误: %+v", kinds)
	}
	if kinds["c.com"] != rule.DExact {
		t.Fatalf("裸域名应为精确匹配: %+v", kinds)
	}
}

func TestPlainTextDomainProvider(t *testing.T) {
	// 纯文本（无 payload: 头）+ 注释 + CRLF：机场的 text 型 provider 就是这种
	body := "# comment\r\n.example.org\r\nplain.org\r\n\r\n"
	set, err := parseDomainProvider([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	if set.Len() != 2 {
		t.Fatalf("应解析 2 条，实际 %d: %+v", set.Len(), set.Domains)
	}
}

func TestIPCIDRProvider(t *testing.T) {
	set, err := parseIPProvider([]byte("payload:\n  - 1.2.0.0/16\n  - 2001:db8::/32\n  - not-a-cidr\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(set.Prefixes) != 2 {
		t.Fatalf("应解析 2 个网段，实际 %d", len(set.Prefixes))
	}
}

func TestClassicalProvider(t *testing.T) {
	body := "DOMAIN-SUFFIX,google.com\nDOMAIN,exact.com\nIP-CIDR,10.0.0.0/8\nPROCESS-NAME,chrome.exe\n"
	set, err := parseClassicalProvider([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	if set.Len() != 3 {
		t.Fatalf("应得到 2 域名 + 1 IP 段，实际 %d: %+v", set.Len(), set)
	}
}

func TestMRSRuleProviderLoads(t *testing.T) {
	dir := t.TempDir()
	// 用 mihomo 生成的真实 mrs 作为 rule-provider 的内容，走完整加载链路。
	src := readFixture(t, "domains.mrs")
	path := filepath.Join(dir, "ads.mrs")
	if err := os.WriteFile(path, src, 0o644); err != nil {
		t.Fatal(err)
	}

	m := NewRules(map[string]config.RuleProvider{
		"ads": {Type: "file", Behavior: "domain", Format: "mrs", Path: path},
	}, dir, t.Logf)
	if got := m.Bootstrap(context.Background()); got != 1 {
		t.Fatalf("mrs provider 应加载成功，实际 %d", got)
	}
	set := m.RuleSet("ads")
	if set == nil || set.Len() == 0 {
		t.Fatalf("mrs provider 应产出集合，实际 %v", set)
	}
	st := m.Status()["ads"].(map[string]any)
	if st["lastError"] != "" {
		t.Fatalf("不该有错误: %v", st["lastError"])
	}
	if st["count"].(int) != set.Len() {
		t.Fatalf("count 应为 %d，实际 %v", set.Len(), st["count"])
	}
}

func TestMRSBadFileReportsError(t *testing.T) {
	dir := t.TempDir()
	// 声明成 mrs 但内容不是 mrs：必须显式报错，不能静默成空集合。
	path := filepath.Join(dir, "bad.mrs")
	os.WriteFile(path, []byte("payload:\n  - a.com\n"), 0o644)

	m := NewRules(map[string]config.RuleProvider{
		"ads": {Type: "file", Behavior: "domain", Format: "mrs", Path: path},
	}, dir, t.Logf)
	if got := m.Bootstrap(context.Background()); got != 0 {
		t.Fatalf("坏 mrs 不该被算作加载成功")
	}
	if m.RuleSet("ads") != nil {
		t.Fatalf("坏 mrs 不该产出集合")
	}
	if m.Status()["ads"].(map[string]any)["lastError"] == "" {
		t.Fatalf("坏 mrs 必须显式报错，不能静默")
	}
}

func TestRuleProviderLoadAndUse(t *testing.T) {
	dir := t.TempDir()
	ads := filepath.Join(dir, "ads.yaml")
	os.WriteFile(ads, []byte("payload:\n  - \"+.doubleclick.net\"\n"), 0o644)

	m := NewRules(map[string]config.RuleProvider{
		"ads": {Type: "file", Behavior: "domain", Path: ads},
	}, dir, t.Logf)
	if got := m.Bootstrap(context.Background()); got != 1 {
		t.Fatalf("应加载 1 个 rule-provider，实际 %d", got)
	}

	eng := rule.CompileWithSources([]string{"RULE-SET,ads,REJECT", "MATCH,PROXY"}, nil, &Sources{Rules: m})
	res := eng.Match(&rule.Ctx{Host: "ad.doubleclick.net", DstPort: 443, Network: "tcp"})
	if res.Target != "REJECT" {
		t.Fatalf("RULE-SET 未生效: %+v", res)
	}
	if eng.Stats().Expanded != 1 {
		t.Fatalf("展开统计错误: %+v", eng.Stats())
	}
}
