package rule

import "testing"

// TestProcessRules 枚举 PROCESS-NAME / PROCESS-PATH，供 Android 等取不到进程名的平台告警。
func TestProcessRules(t *testing.T) {
	e := Compile([]string{
		"DOMAIN-SUFFIX,example.com,DIRECT",
		"PROCESS-NAME,chrome.exe,Proxy",
		"RULE-SET,ads,REJECT",
		"PROCESS-NAME,WeChat.exe,Proxy",
		"PROCESS-PATH,C:\\Tools\\cli.exe,Proxy",
		"MATCH,DIRECT",
	})
	got := e.ProcessRules()
	want := []string{
		"PROCESS-NAME,chrome.exe,Proxy",
		"PROCESS-NAME,WeChat.exe,Proxy",
		"PROCESS-PATH,C:\\Tools\\cli.exe,Proxy",
	}
	if len(got) != len(want) {
		t.Fatalf("应枚举 %d 条，实际 %d：%v", len(want), len(got), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("第 %d 条应为 %q，实际 %q", i, want[i], got[i])
		}
	}
}

// TestProcessRulesNone 没有进程类规则时返回空，调用方据此避免无谓告警。
func TestProcessRulesNone(t *testing.T) {
	e := Compile([]string{"DOMAIN-SUFFIX,example.com,DIRECT", "MATCH,DIRECT"})
	if got := e.ProcessRules(); len(got) != 0 {
		t.Fatalf("不该有进程规则，实际 %v", got)
	}
}
