package router

import (
	"strings"
	"testing"

	"github.com/HagimeLab/SiphonGe/internal/config"
	"github.com/HagimeLab/SiphonGe/internal/rule"
)

func processRuleCfg(rules []string) *config.Config {
	return &config.Config{
		Mode:        "rule",
		Rules:       rules,
		ProxyGroups: []config.ProxyGroup{{Name: "P", Type: "select", Proxies: []string{"DIRECT"}}},
	}
}

// TestWarnProcessRulesAndroid Android 上加载到 PROCESS-* 必须明确告警，并提示改用 per-app 名单。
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

// TestWarnProcessRulesOtherOS Windows / Linux 不告警：这些平台进程名是真能取到的。
func TestWarnProcessRulesOtherOS(t *testing.T) {
	rules := []string{"PROCESS-NAME,chrome.exe,DIRECT", "MATCH,DIRECT"}
	for _, goos := range []string{"windows", "linux", "darwin"} {
		c := processRuleCfg(rules)
		warnProcessRules(goos, c, rule.Compile(rules))
		if len(c.Stats.Warnings) != 0 {
			t.Fatalf("%s 上不该告警：%v", goos, c.Stats.Warnings)
		}
	}
}

// TestWarnProcessRulesNoProcessRules Android 上但配置里没有进程规则时不该告警。
func TestWarnProcessRulesNoProcessRules(t *testing.T) {
	rules := []string{"DOMAIN-SUFFIX,example.com,DIRECT", "MATCH,DIRECT"}
	c := processRuleCfg(rules)
	warnProcessRules("android", c, rule.Compile(rules))
	if len(c.Stats.Warnings) != 0 {
		t.Fatalf("不该告警：%v", c.Stats.Warnings)
	}
}
