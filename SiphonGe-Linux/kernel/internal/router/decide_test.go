package router

import (
	"testing"

	"github.com/HagimeLab/SiphonGe/internal/config"
	"github.com/HagimeLab/SiphonGe/internal/rule"
)

func decideRouter(t *testing.T, c *config.Config, rules []string) *Router {
	t.Helper()
	r, err := New(c, rule.Compile(rules))
	if err != nil {
		t.Fatalf("建路由失败: %v", err)
	}
	t.Cleanup(func() { _ = r.Close() })
	return r
}

func testDecideConfig() *config.Config {
	return &config.Config{
		Mode: "rule",
		Proxies: []config.Proxy{
			{Name: "N1", Type: "socks5", Server: "127.0.0.1", Port: 1},
			{Name: "N2", Type: "socks5", Server: "127.0.0.1", Port: 2, DialerProxy: "N1"},
		},
		ProxyGroups: []config.ProxyGroup{
			{Name: "PROXY", Type: "select", Proxies: []string{"N1", "N2"}},
		},
	}
}

func TestDecideRuleAndChain(t *testing.T) {
	r := decideRouter(t, testDecideConfig(), []string{
		"DOMAIN-SUFFIX,example.com,PROXY",
		"MATCH,DIRECT",
	})

	ls, d := r.Decide(&rule.Ctx{Network: "tcp", Host: "www.example.com", DstPort: 443})
	if ls.OB == nil {
		t.Fatal("没有出站")
	}
	ls.Release()

	if d.Rule != "DOMAIN-SUFFIX" || d.RulePayload != "example.com" {
		t.Fatalf("规则信息错误: %+v", d)
	}
	if d.Target != "PROXY" {
		t.Fatalf("规则目标应为 PROXY，实际 %q", d.Target)
	}
	if len(d.Chains) != 2 || d.Chains[0] != "PROXY" || d.Chains[1] != "N1" {
		t.Fatalf("链路应为 [PROXY N1]，实际 %v", d.Chains)
	}
	if d.DialerProxy != "" {
		t.Fatalf("N1 没有 dialer-proxy，实际 %q", d.DialerProxy)
	}

	// 落到 MATCH：目标 DIRECT，链路只有一层。
	ls2, d2 := r.Decide(&rule.Ctx{Network: "tcp", Host: "other.org", DstPort: 80})
	ls2.Release()
	if d2.Rule != "MATCH" || d2.Target != "DIRECT" {
		t.Fatalf("兜底规则错误: %+v", d2)
	}
	if len(d2.Chains) != 1 || d2.Chains[0] != "DIRECT" {
		t.Fatalf("直连链路错误: %v", d2.Chains)
	}
}

func TestDecideReportsDialerProxy(t *testing.T) {
	r := decideRouter(t, testDecideConfig(), []string{"MATCH,PROXY"})

	if !r.SelectGroup("PROXY", "N2") {
		t.Fatal("切不到 N2")
	}
	ls, d := r.Decide(&rule.Ctx{Network: "tcp", Host: "x.test", DstPort: 443})
	ls.Release()

	if len(d.Chains) != 2 || d.Chains[1] != "N2" {
		t.Fatalf("链路应指向 N2，实际 %v", d.Chains)
	}
	if d.DialerProxy != "N1" {
		t.Fatalf("应报告 dialer-proxy=N1，实际 %q", d.DialerProxy)
	}
}

func TestDecideModes(t *testing.T) {
	r := decideRouter(t, testDecideConfig(), []string{"DOMAIN-SUFFIX,example.com,PROXY"})

	r.SetMode("direct")
	ls, d := r.Decide(&rule.Ctx{Network: "tcp", Host: "www.example.com", DstPort: 443})
	ls.Release()
	if d.Target != "DIRECT" || len(d.Chains) != 1 || d.Chains[0] != "DIRECT" {
		t.Fatalf("direct 模式应直连: %+v", d)
	}
	if d.Rule != "" {
		t.Fatalf("direct 模式不该带规则: %+v", d)
	}

	// 没有 GLOBAL 组时走主选择器（这里唯一的 selector 是 PROXY）。
	r.SetMode("global")
	ls2, d2 := r.Decide(&rule.Ctx{Network: "tcp", Host: "www.example.com", DstPort: 443})
	ls2.Release()
	if d2.Target != "GLOBAL" {
		t.Fatalf("global 模式目标应为 GLOBAL，实际 %q", d2.Target)
	}
	if len(d2.Chains) != 2 || d2.Chains[0] != "PROXY" {
		t.Fatalf("global 链路错误: %v", d2.Chains)
	}
}

func TestDecideIdxSkipsDNSWhenNoIPRuleBefore(t *testing.T) {
	r := decideRouter(t, testDecideConfig(), []string{
		"DOMAIN-SUFFIX,example.com,PROXY",
		"GEOIP,CN,DIRECT",
		"MATCH,DIRECT",
	})

	// 命中域名规则（下标 0），它前面没有 IP 类规则 → 不需要真 IP。
	ls, idx, d := r.DecideIdx(&rule.Ctx{Network: "tcp", Host: "www.example.com", DstPort: 443})
	ls.Release()
	if idx != 0 {
		t.Fatalf("应命中下标 0，实际 %d", idx)
	}
	if r.NeedsIPBefore(idx) {
		t.Fatal("下标 0 之前没有 IP 类规则，不该要求真 IP")
	}
	if d.Rule != "DOMAIN-SUFFIX" {
		t.Fatalf("规则错误: %+v", d)
	}

	// 没带域名的连接会落到 GEOIP（下标 1），此时前面没有 IP 规则但自己就是 IP 规则。
	_, idx2, _ := r.DecideIdx(&rule.Ctx{Network: "tcp", DstPort: 443})
	if idx2 != 1 && idx2 != 2 {
		t.Fatalf("无 DstIP 时应落到后续规则，实际下标 %d", idx2)
	}
}
