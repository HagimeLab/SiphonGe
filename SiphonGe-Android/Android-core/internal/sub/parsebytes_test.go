package sub

import "testing"

// 只有 rules、没有节点/分组/provider 的 clash 配置也是合法配置（纯 DIRECT/REJECT 分流），
// 以前 looksLikeYAML 认它、ParseBytes 最后一步又按"认不出订阅格式"扔掉。
func TestParseBytesRulesOnlyConfig(t *testing.T) {
	cfg := []byte("mixed-port: 7894\nexternal-controller: 127.0.0.1:9094\nproxies: []\nproxy-groups: []\nrules:\n  - MATCH,DIRECT\n")
	c, err := ParseBytes(cfg, "rules-only.yaml")
	if err != nil {
		t.Fatalf("纯规则配置被判成认不出格式: %v", err)
	}
	if c.Stats.Rules != 1 {
		t.Fatalf("规则数 = %d，期望 1", c.Stats.Rules)
	}
	if c.MixedPort != 7894 {
		t.Fatalf("混合端口 = %d，期望 7894", c.MixedPort)
	}
	if c.Stats.Proxies != 0 || c.Stats.ProxyProviders != 0 || len(c.ProxyGroups) != 0 {
		t.Fatalf("期望没有节点/分组/provider: %+v", c.Stats)
	}

	// 真·无法识别的内容仍要报错，别把判空放宽成"什么都收"。
	if _, err := ParseBytes([]byte("这不是配置，也不是订阅"), "garbage.yaml"); err == nil {
		t.Fatal("垃圾内容不应被当成配置收下")
	}
	// 分享链接列表照旧走 URI 分支。
	c2, err := ParseBytes([]byte("ss://YWVzLTEyOC1nY206cGFzcw@127.0.0.1:8388#n1"), "links.txt")
	if err != nil {
		t.Fatalf("分享链接解析失败: %v", err)
	}
	if c2.Stats.Proxies != 1 {
		t.Fatalf("分享链接节点数 = %d，期望 1", c2.Stats.Proxies)
	}
}
