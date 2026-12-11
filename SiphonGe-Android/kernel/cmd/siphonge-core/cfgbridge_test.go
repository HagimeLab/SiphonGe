package main

import (
	"strings"
	"testing"

	"github.com/HagimeLab/SiphonGe/internal/config"
)

// 配置面契约：显式 flag > YAML > flag 默认值。
func TestResolveTunOverridesFromYAML(t *testing.T) {
	cfg := &config.Config{IPv6: true}
	cfg.DNSOpts = config.DNSConfig{
		Enable:       true,
		EnhancedMode: "fake-ip",
		Nameserver:   []string{"udp://223.5.5.5"},
		FakeIPRange:  "198.20.0.0/16",
	}
	o := resolveTunOverrides(cfg, false, true, "198.19.0.0/16", map[string]bool{})
	if !o.IPv6 {
		t.Fatal("YAML ipv6: true 应生效（命令行没显式给 -tun-ipv6）")
	}
	if o.FakeIPRange != "198.20.0.0/16" {
		t.Fatalf("YAML dns.fake-ip-range 应生效，得到 %q", o.FakeIPRange)
	}
	if !o.FakeIP {
		t.Fatal("enhanced-mode: fake-ip 应保持 fake-ip 开启")
	}
}

func TestResolveTunOverridesFlagWins(t *testing.T) {
	cfg := &config.Config{IPv6: true}
	cfg.DNSOpts = config.DNSConfig{
		Enable:       true,
		EnhancedMode: "redir-host",
		Nameserver:   []string{"udp://223.5.5.5"},
		FakeIPRange:  "198.20.0.0/16",
	}
	set := map[string]bool{"tun-ipv6": true, "tun-fakeip": true, "tun-fakeip-range": true}
	o := resolveTunOverrides(cfg, false, true, "10.0.0.0/16", set)
	if o.IPv6 {
		t.Fatal("-tun-ipv6=false 应覆盖 YAML ipv6: true")
	}
	if !o.FakeIP {
		t.Fatal("-tun-fakeip=true 应覆盖 enhanced-mode: redir-host")
	}
	if o.FakeIPRange != "10.0.0.0/16" {
		t.Fatalf("-tun-fakeip-range 应覆盖 YAML，得到 %q", o.FakeIPRange)
	}
}

// enhanced-mode 是 TUN 侧要不要分假 IP 的语义来源；没写 dns: 段时不干预。
func TestFakeIPFollowsEnhancedMode(t *testing.T) {
	redir := &config.Config{}
	redir.DNSOpts = config.DNSConfig{Enable: true, EnhancedMode: "redir-host", Nameserver: []string{"udp://1.1.1.1"}}
	if o := resolveTunOverrides(redir, false, true, "198.19.0.0/16", map[string]bool{}); o.FakeIP {
		t.Fatal("enhanced-mode: redir-host 时 TUN 不应再分配假 IP")
	}

	none := &config.Config{}
	if o := resolveTunOverrides(none, false, true, "198.19.0.0/16", map[string]bool{}); !o.FakeIP {
		t.Fatal("没写 dns: 段时应沿用 -tun-fakeip")
	}

	fake := &config.Config{}
	fake.DNSOpts = config.DNSConfig{Enable: true, EnhancedMode: "fake-ip", Nameserver: []string{"udp://1.1.1.1"}}
	if o := resolveTunOverrides(fake, false, false, "198.19.0.0/16", map[string]bool{}); !o.FakeIP {
		t.Fatal("enhanced-mode: fake-ip 时即使 -tun-fakeip=false 也应按配置分假 IP")
	}
}

// 配了但内核不做的字段必须说出来，不能静默吞掉。
func TestConfigAuditListsUnimplementedFields(t *testing.T) {
	cfg := &config.Config{RedirPort: 9050, LogLevel: "warning"}
	cfg.DNSOpts = config.DNSConfig{Enable: true, EnhancedMode: "redir-host", Nameserver: []string{"udp://1.1.1.1"}}
	lines := configAudit(cfg, tunOverrides{FakeIP: false, FakeIPRange: "198.19.0.0/16"})

	var joined string
	for _, l := range lines {
		joined += l + "\n"
	}
	for _, want := range []string{"redir-port", "log-level", "redir-host"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("审计应包含 %q，实际：\n%s", want, joined)
		}
	}

	clean := configAudit(&config.Config{LogLevel: "info"}, tunOverrides{FakeIP: true})
	if len(clean) != 0 {
		t.Fatalf("干净的配置不应产生审计项，实际 %v", clean)
	}
}

// 安全项：配成公开可用却没设任何凭据，必须报出来。
func TestConfigAuditSecurity(t *testing.T) {
	cfg := &config.Config{AllowLan: true, ExternalController: "0.0.0.0:9090"}
	lines := strings.Join(configAudit(cfg, tunOverrides{FakeIP: true}), "\n")
	if !strings.Contains(lines, "开放代理") {
		t.Fatalf("allow-lan + 无鉴权应告警，实际：\n%s", lines)
	}
	if !strings.Contains(lines, "控制面 API") {
		t.Fatalf("API 绑非回环 + 无 secret 应告警，实际：\n%s", lines)
	}

	safe := &config.Config{AllowLan: true, Secret: "s3", ExternalController: "127.0.0.1:9090"}
	if got := configAudit(safe, tunOverrides{FakeIP: true}); len(got) != 0 {
		t.Fatalf("有 secret 且 API 只在回环不应告警，实际 %v", got)
	}

	// 只监听回环的 API 没有 secret 是 mihomo 的默认状态，不算问题。
	loopOnly := &config.Config{ExternalController: "127.0.0.1:9090"}
	if got := configAudit(loopOnly, tunOverrides{FakeIP: true}); len(got) != 0 {
		t.Fatalf("回环 API 无 secret 不应告警，实际 %v", got)
	}
}

func TestPubliclyBound(t *testing.T) {
	cases := map[string]bool{
		"127.0.0.1:9090":   false,
		"localhost:9090":   false,
		"[::1]:9090":       false,
		"0.0.0.0:9090":     true,
		":9090":            true,
		"192.168.1.5:9090": true,
		"[::]:9090":        true,
		"":                 false,
		"not-an-addr":      false,
	}
	for addr, want := range cases {
		if got := publiclyBound(addr); got != want {
			t.Fatalf("publiclyBound(%q)=%v，应为 %v", addr, got, want)
		}
	}
}

// allow-lan 的监听地址：只有显式 bind-address 才认，没写按 mihomo 听 0.0.0.0。
func TestResolveBindHost(t *testing.T) {
	if got := resolveBindHost(&config.Config{AllowLan: true}); got != "0.0.0.0" {
		t.Fatalf("allow-lan 未写 bind-address 应听 0.0.0.0，得到 %q", got)
	}
	if got := resolveBindHost(&config.Config{AllowLan: true, BindAddress: "*"}); got != "0.0.0.0" {
		t.Fatalf("bind-address: \"*\" 等同 0.0.0.0，得到 %q", got)
	}
	if got := resolveBindHost(&config.Config{AllowLan: true, BindAddress: "127.0.0.1", BindAddressSet: true}); got != "127.0.0.1" {
		t.Fatalf("显式 bind-address 应原样使用，得到 %q", got)
	}
	if got := resolveBindHost(&config.Config{BindAddress: "0.0.0.0", BindAddressSet: true}); got != "127.0.0.1" {
		t.Fatalf("没开 allow-lan 必须只听回环，得到 %q", got)
	}
}
