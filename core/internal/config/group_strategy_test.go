package config

import "testing"

// load-balance 的 strategy 必须被读进来，否则一致性哈希永远退回轮询。
func TestParseGroupStrategy(t *testing.T) {
	c, err := Parse([]byte(`
proxy-groups:
  - {name: LB, type: load-balance, strategy: consistent-hashing, proxies: [A, B]}
  - {name: RR, type: load-balance, proxies: [A, B]}
`))
	if err != nil {
		t.Fatalf("解析失败: %v", err)
	}
	if len(c.ProxyGroups) != 2 {
		t.Fatalf("应解析出 2 个分组，实际 %d", len(c.ProxyGroups))
	}
	if c.ProxyGroups[0].Strategy != "consistent-hashing" {
		t.Fatalf("strategy 没读进来: %q", c.ProxyGroups[0].Strategy)
	}
	if c.ProxyGroups[1].Strategy != "" {
		t.Fatalf("没写 strategy 时应为空，实际 %q", c.ProxyGroups[1].Strategy)
	}
}
