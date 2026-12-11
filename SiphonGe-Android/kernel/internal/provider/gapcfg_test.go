package provider

// 本轮补齐的 mihomo 配置面测试：provider/group 的 exclude-type、
// provider override、classical 规则里不支持类型的可见告警、ipcidr 裸 IP。

import (
	"strings"
	"testing"

	"github.com/HagimeLab/SiphonGe/internal/config"
	"github.com/HagimeLab/SiphonGe/internal/rule"
)

func TestSplitTypesAndExclusion(t *testing.T) {
	set := splitTypes(" SS | vmess ")
	if !set["ss"] || !set["vmess"] {
		t.Fatalf("拆解失败: %+v", set)
	}
	if !typeExcluded("VMess", set) {
		t.Fatal("类型匹配应大小写不敏感")
	}
	if typeExcluded(" trojan", set) {
		t.Fatal("trojan 不该被剔除")
	}
	if typeExcluded("ssr", set) {
		t.Fatal("ss 不该匹配 ssr（必须精确类型名）")
	}
	if splitTypes("  ") != nil {
		t.Fatal("空串应返回 nil")
	}
}

func TestProviderFilterExcludeType(t *testing.T) {
	it := &Item{Name: "p", Spec: config.ProxyProvider{ExcludeType: "ss|http"}}
	list := []config.Proxy{
		{Name: "a", Type: "ss"},
		{Name: "b", Type: "vmess"},
		{Name: "c", Type: "http"},
		{Name: "d", Type: "trojan"},
	}
	out := it.filter(list)
	if len(out) != 2 || out[0].Name != "b" || out[1].Name != "d" {
		t.Fatalf("exclude-type 过滤结果错误: %+v", out)
	}
}

func TestProviderFilterRegexPlusExcludeType(t *testing.T) {
	it := &Item{Name: "p", Spec: config.ProxyProvider{
		Filter:        `^hk`,
		ExcludeFilter: `-ip$`,
		ExcludeType:   "ss",
	}}
	list := []config.Proxy{
		{Name: "hk-01", Type: "vmess"},
		{Name: "hk-02-ip", Type: "vmess"},
		{Name: "hk-03", Type: "ss"},
		{Name: "us-01", Type: "vmess"},
	}
	out := it.filter(list)
	if len(out) != 1 || out[0].Name != "hk-01" {
		t.Fatalf("三者叠加结果错误: %+v", out)
	}
}

func TestApplyOverrideNamesAndFields(t *testing.T) {
	skip := true
	p := config.Proxy{Name: "JP-1", Type: "vmess"}
	got := applyOverride(p, &config.ProviderOverride{
		AdditionalPrefix: "[机场A] ",
		AdditionalSuffix: " ⚡",
		DialerProxy:      "前置",
		SkipCertVerify:   &skip,
	})
	if got.Name != "[机场A] JP-1 ⚡" {
		t.Fatalf("前后缀错误: %q", got.Name)
	}
	if got.DialerProxy != "前置" {
		t.Fatalf("dialer-proxy 未覆盖: %q", got.DialerProxy)
	}
	if !got.SkipCertVerify {
		t.Fatal("skip-cert-verify 未覆盖")
	}
	// 原节点不能被就地改掉，否则热重载会叠加前缀
	if p.Name != "JP-1" || p.DialerProxy != "" {
		t.Fatalf("原始节点被污染: %+v", p)
	}
	if applyOverride(p, nil).Name != "JP-1" {
		t.Fatal("nil override 应原样返回")
	}
}

func TestClassicalProviderWarnsUnsupportedKinds(t *testing.T) {
	body := "payload:\n" +
		"  - 'DOMAIN-SUFFIX,google.com'\n" +
		"  - 'IP-CIDR,10.0.0.0/8,no-resolve'\n" +
		"  - 'IP-CIDR,192.168.1.1'\n" +
		"  - 'DST-PORT,443'\n" +
		"  - 'PROCESS-NAME,chrome.exe'\n" +
		"  - 'AND,((DOMAIN,a.com),(NETWORK,UDP))'\n"
	set, err := parseClassicalProvider([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	if set.Len() != 3 {
		t.Fatalf("应保留 3 条（域名1+网段2），实际 %d: %+v", set.Len(), set)
	}
	if set.Skipped != 3 {
		t.Fatalf("应记 3 条跳过，实际 %d", set.Skipped)
	}
	for _, want := range []string{"DST-PORT×1", "PROCESS-NAME×1", "AND×1"} {
		if !strings.Contains(set.SkippedDetail, want) {
			t.Fatalf("跳过明细缺少 %s: %s", want, set.SkippedDetail)
		}
	}
	// 裸 IP 要按 /32 收进来，不能静默丢
	var has24, has32 bool
	for _, p := range set.Prefixes {
		if p.String() == "10.0.0.0/8" {
			has24 = true
		}
		if p.String() == "192.168.1.1/32" {
			has32 = true
		}
	}
	if !has24 || !has32 {
		t.Fatalf("网段解析错误: %+v", set.Prefixes)
	}
}

func TestIPCIDRBareAddress(t *testing.T) {
	set, err := parseIPProvider([]byte("8.8.8.8\n2001:4860::8888\n10.0.0.0/8\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(set.Prefixes) != 3 {
		t.Fatalf("裸 IP 应补成单主机前缀，实际 %d: %+v", len(set.Prefixes), set.Prefixes)
	}
	got := map[string]bool{}
	for _, p := range set.Prefixes {
		got[p.String()] = true
	}
	if !got["8.8.8.8/32"] || !got["2001:4860::8888/128"] || !got["10.0.0.0/8"] {
		t.Fatalf("前缀错误: %+v", got)
	}
}

func TestGroupExcludeTypeExpansion(t *testing.T) {
	c := &config.Config{
		ProxyGroups: []config.ProxyGroup{
			{Name: "G", Type: "select", IncludeAll: true, ExcludeType: "ss|trojan"},
			{Name: "H", Type: "select", Use: []string{"pp"}, ExcludeType: "vmess"},
		},
	}
	m := New(map[string]config.ProxyProvider{"pp": {Type: "file"}}, "", func(string, ...any) {})
	// 直接塞节点，绕开网络/磁盘
	m.items["pp"].Proxies = []config.Proxy{
		{Name: "n1", Type: "ss"},
		{Name: "n2", Type: "vmess"},
		{Name: "n3", Type: "trojan"},
	}
	if m.Apply(c) != 3 {
		t.Fatalf("应注入 3 个节点，实际 %d", len(c.Proxies))
	}
	if got := c.ProxyGroups[0].Proxies; len(got) != 1 || got[0] != "n2" {
		t.Fatalf("include-all + exclude-type 错误: %+v", got)
	}
	if got := c.ProxyGroups[1].Proxies; len(got) != 2 || got[0] != "n1" || got[1] != "n3" {
		t.Fatalf("use + exclude-type 错误: %+v", got)
	}
}

func TestRuleSetSkippedZeroByDefault(t *testing.T) {
	s := &rule.Set{}
	if s.Skipped != 0 || s.SkippedDetail != "" {
		t.Fatal("默认不应有跳过记录")
	}
}
