package router

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/HagimeLab/SiphonGe/internal/config"
	"github.com/HagimeLab/SiphonGe/internal/procinfo"
	"github.com/HagimeLab/SiphonGe/internal/rule"
)

func processRuleCfg(rules []string) *config.Config {
	return &config.Config{
		Mode:        "rule",
		Rules:       rules,
		ProxyGroups: []config.ProxyGroup{{Name: "P", Type: "select", Proxies: []string{"DIRECT"}}},
	}
}

// TestWarnProcessRulesAndroid 没有进程反查能力时，PROCESS-* 必须明确告警，
// Android 还要提示改用 per-app 名单。
func TestWarnProcessRulesAndroid(t *testing.T) {
	rules := []string{
		"PROCESS-NAME,chrome.exe,DIRECT",
		"PROCESS-NAME,WeChat.exe,DIRECT",
		"PROCESS-PATH,C:\\a.exe,DIRECT",
		"PROCESS-NAME,qq.exe,DIRECT",
		"MATCH,DIRECT",
	}
	c := processRuleCfg(rules)
	eng := rule.Compile(rules)
	warnProcessRules("android", c, eng)

	if len(c.Stats.Warnings) != 1 {
		t.Fatalf("应有 1 条告警，实际 %d：%v", len(c.Stats.Warnings), c.Stats.Warnings)
	}
	w := c.Stats.Warnings[0]
	for _, want := range []string{"4 条", "PROCESS-NAME,chrome.exe", "per-app"} {
		if !strings.Contains(w, want) {
			t.Fatalf("告警应包含 %q，实际 %q", want, w)
		}
	}
	// 只列前 3 条，避免一条告警刷屏
	if strings.Contains(w, "qq.exe") {
		t.Fatalf("告警只该列前 3 条，实际 %q", w)
	}
}

// TestWarnProcessRulesUnavailableOtherOS 内核自身没有进程反查能力时，
// Windows / Linux / macOS 同样要告警——能力是注入的，不再按 GOOS 假设"一定有"。
func TestWarnProcessRulesUnavailableOtherOS(t *testing.T) {
	procinfo.SetLookup(nil, nil) // 确保后面注入的假实现不影响这条用例
	rules := []string{"PROCESS-NAME,chrome.exe,DIRECT", "MATCH,DIRECT"}
	for _, goos := range []string{"windows", "linux", "darwin"} {
		c := processRuleCfg(rules)
		warnProcessRules(goos, c, rule.Compile(rules))
		if len(c.Stats.Warnings) != 1 {
			t.Fatalf("%s 上没有反查能力应当告警：%v", goos, c.Stats.Warnings)
		}
		if strings.Contains(c.Stats.Warnings[0], "per-app") {
			t.Fatalf("%s 的告警不该提 per-app（那是 Android 专属建议）：%v", goos, c.Stats.Warnings[0])
		}
	}
}

// TestWarnProcessRulesInjected 平台层注入反查能力后不再告警。
func TestWarnProcessRulesInjected(t *testing.T) {
	procinfo.SetLookup(
		func(netip.AddrPort) (string, bool) { return "/usr/bin/curl", true },
		func(netip.AddrPort) (string, bool) { return "/usr/bin/curl", true },
	)
	t.Cleanup(func() { procinfo.SetLookup(nil, nil) })

	rules := []string{"PROCESS-NAME,curl,DIRECT", "MATCH,DIRECT"}
	c := processRuleCfg(rules)
	warnProcessRules("linux", c, rule.Compile(rules))
	if len(c.Stats.Warnings) != 0 {
		t.Fatalf("注入了反查能力不该告警：%v", c.Stats.Warnings)
	}
}

// TestWarnProcessRulesNoProcessRules 配置里没有进程规则时不该告警。
func TestWarnProcessRulesNoProcessRules(t *testing.T) {
	rules := []string{"DOMAIN-SUFFIX,example.com,DIRECT", "MATCH,DIRECT"}
	c := processRuleCfg(rules)
	warnProcessRules("android", c, rule.Compile(rules))
	if len(c.Stats.Warnings) != 0 {
		t.Fatalf("不该告警：%v", c.Stats.Warnings)
	}
}
