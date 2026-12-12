package config

import "testing"

// dns: 段的关键语义：写了就默认接管、boost 字段容错降级、hosts 归一化、cache-max 兜底。
func TestParseDNSConfig(t *testing.T) {
	raw := map[string]any{
		"enhanced-mode": "Fake-IP",
		"nameserver":    "1.1.1.1", // 单值也要能收
		"fallback":      []any{"tls://8.8.8.8", "https://doh.pub/dns-query"},
		"fallback-filter": map[string]any{
			"geoip":  true,
			"ipcidr": []any{"240.0.0.0/4"},
		},
		"nameserver-policy": map[string]any{
			"+.corp.example": []any{"192.168.1.1"},
			"bad.example":    "notalist", // 单值照收，真正的非法交给 ParseSpec 告警
		},
		"hosts": map[string]any{
			"Router.LAN.": "192.168.1.1",
		},
	}
	var st ParseStats
	d := parseDNSConfig(raw, &st)
	if !d.Enable {
		t.Fatal("写了 dns: 应默认 Enable")
	}
	if d.EnhancedMode != "fake-ip" {
		t.Fatalf("enhanced-mode 应小写归一，得到 %q", d.EnhancedMode)
	}
	if len(d.Nameserver) != 1 || d.Nameserver[0] != "1.1.1.1" {
		t.Fatalf("nameserver 单值没收到: %v", d.Nameserver)
	}
	if len(d.Fallback) != 2 {
		t.Fatalf("fallback 应为 2 条: %v", d.Fallback)
	}
	if !d.FallbackFilter.GeoIP || d.FallbackFilter.GeoIPCode != "CN" {
		t.Fatalf("fallback-filter 默认值不对: %+v", d.FallbackFilter)
	}
	if len(d.NameserverPolicy) != 2 {
		t.Fatalf("policy 应收下 2 条（单值也照收）: %v", d.NameserverPolicy)
	}
	if got := d.NameserverPolicy["+.corp.example"]; len(got) != 1 || got[0] != "192.168.1.1" {
		t.Fatalf("policy 值不对: %v", got)
	}
	if got := d.Hosts["router.lan"]; len(got) != 1 || got[0] != "192.168.1.1" {
		t.Fatalf("hosts 应小写去尾点: %v", d.Hosts)
	}
	if d.CacheMax != 4096 {
		t.Fatalf("cache-max 缺省应为 4096，得到 %d", d.CacheMax)
	}
	if !d.Enabled() {
		t.Fatal("有 nameserver 就该 Enabled")
	}
}

// enable: false 才是关；只有 fake-ip-range 的空壳配置不算接管。
func TestDNSConfigEnabled(t *testing.T) {
	var st ParseStats
	d := parseDNSConfig(map[string]any{"enable": false, "nameserver": []any{"1.1.1.1"}}, &st)
	if d.Enabled() {
		t.Fatal("显式 enable: false 应关闭")
	}
	d2 := parseDNSConfig(map[string]any{"fake-ip-range": "198.18.0.1/16"}, &st)
	if d2.Enabled() {
		t.Fatal("没有上游也没有 hosts 不该接管 DNS")
	}
	if parseDNSConfig(nil, &st).Enabled() {
		t.Fatal("没有 dns: 段不该接管")
	}
}

// 不认识的 enhanced-mode 降级成 fake-ip 并告警，绝不能整体失败。
func TestParseDNSConfigBadMode(t *testing.T) {
	var st ParseStats
	d := parseDNSConfig(map[string]any{"enhanced-mode": "weird", "nameserver": []any{"1.1.1.1"}}, &st)
	if d.EnhancedMode != "fake-ip" {
		t.Fatalf("非法模式应降级为 fake-ip，得到 %q", d.EnhancedMode)
	}
	if len(st.Warnings) == 0 {
		t.Fatal("应产生一条告警")
	}
}

// 从完整 YAML 走一遍 Parse，确认 dns: 段接到了 DNSOpts 上。
func TestParseConfigWiresDNS(t *testing.T) {
	yml := []byte(`
mode: rule
dns:
  nameserver:
    - https://doh.pub/dns-query
  fallback:
    - tls://8.8.8.8
  fake-ip-filter:
    - "+.lan"
rules:
  - MATCH,DIRECT
`)
	c, err := Parse(yml)
	if err != nil {
		t.Fatalf("解析配置失败: %v", err)
	}
	if !c.DNSOpts.Enabled() {
		t.Fatalf("dns 段没接上: %+v", c.DNSOpts)
	}
	if c.DNSOpts.Nameserver[0] != "https://doh.pub/dns-query" {
		t.Fatalf("nameserver 不对: %v", c.DNSOpts.Nameserver)
	}
	if len(c.DNSOpts.FakeIPFilter) != 1 {
		t.Fatalf("fake-ip-filter 不对: %v", c.DNSOpts.FakeIPFilter)
	}
}
