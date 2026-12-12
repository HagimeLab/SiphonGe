package outbound

// 锁死"provider override 的 *bool → config.Proxy.SkipCertVerify → 出站实际使用值"整条链。
// 只断言 Apply 后的字段是不够的：真正的风险是出站构建时读错字段（或某个协议忘读）。

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/HagimeLab/SiphonGe/internal/config"
	"github.com/HagimeLab/SiphonGe/internal/provider"
)

func TestProviderOverrideSkipCertVerifyReachesOutbound(t *testing.T) {
	no, yes := false, true

	cases := []struct {
		name string
		// 节点原始 yaml（带 skip-cert-verify: true），override 覆盖成 false 时必须真的关掉
		yaml   string
		field  func(Outbound) bool
		expect bool
	}{
		{
			name: "trojan",
			yaml: "proxies:\n  - name: t1\n    type: trojan\n    server: 192.0.2.10\n    port: 443\n" +
				"    password: pw\n    skip-cert-verify: true\n",
			field:  func(o Outbound) bool { return o.(*Trojan).skipVerify },
			expect: false,
		},
		{
			name: "socks5",
			yaml: "proxies:\n  - name: s1\n    type: socks5\n    server: 192.0.2.11\n    port: 1080\n" +
				"    skip-cert-verify: true\n",
			field:  func(o Outbound) bool { return o.(*SOCKS5).skipVerify },
			expect: true, // override 明确给 true，保持开启
		},
	}

	for i, tc := range cases {
		dir := t.TempDir()
		p := filepath.Join(dir, "pp.yaml")
		if err := os.WriteFile(p, []byte(tc.yaml), 0o644); err != nil {
			t.Fatal(err)
		}

		ov := &config.ProviderOverride{}
		if i%2 == 0 {
			ov.SkipCertVerify = &no
		} else {
			ov.SkipCertVerify = &yes
		}

		c := &config.Config{
			ProxyProviders: map[string]config.ProxyProvider{
				"pp": {Type: "file", Path: p, Override: ov},
			},
		}
		m := provider.New(c.ProxyProviders, "", func(string, ...any) {})
		if n := m.Bootstrap(context.Background()); n != 1 {
			t.Fatalf("%s: 应加载 1 个节点，实际 %d", tc.name, n)
		}
		if n := m.Apply(c); n != 1 {
			t.Fatalf("%s: 应注入 1 个节点，实际 %d", tc.name, n)
		}
		if c.Proxies[0].SkipCertVerify != tc.expect {
			t.Fatalf("%s: 注入后的 Proxy.SkipCertVerify=%v，期望 %v",
				tc.name, c.Proxies[0].SkipCertVerify, tc.expect)
		}

		o, err := New(c.Proxies[0])
		if err != nil {
			t.Fatalf("%s: 构建出站失败: %v", tc.name, err)
		}
		if got := tc.field(o); got != tc.expect {
			t.Fatalf("%s: 出站实际 skipVerify=%v，期望 %v（override→Proxy→出站链路断了）",
				tc.name, got, tc.expect)
		}
		o.Close()
	}
}
