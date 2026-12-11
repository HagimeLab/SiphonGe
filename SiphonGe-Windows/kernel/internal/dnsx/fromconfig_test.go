package dnsx

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/HagimeLab/SiphonGe/internal/config"
)

// FromConfig：容错降级 + policy 按具体程度排序 + DoH bootstrap 兜底。
func TestFromConfig(t *testing.T) {
	c := config.DNSConfig{
		Enable:     true,
		Nameserver: []string{"https://doh.pub/dns-query"},
		Fallback:   []string{"tls://8.8.8.8"},
		CacheMax:   2048,
		FallbackFilter: config.FallbackFilterConfig{
			GeoIP:  true,
			IPCIDR: []string{"240.0.0.0/4", "not-a-cidr"},
		},
		NameserverPolicy: map[string][]string{
			"+.example.com":     {"1.1.1.1"},
			"+.a.example.com":   {"2.2.2.2"},
			"+.b.a.example.com": {"3.3.3.3"},
		},
	}
	deps := Deps{CountryPrefixes: func(string) []netip.Prefix { return nil }}
	cfg, warns := FromConfig(c, deps)

	if len(cfg.Policy) != 3 {
		t.Fatalf("policy 应有 3 条，实际 %d", len(cfg.Policy))
	}
	if cfg.Policy[0][0] != "+.b.a.example.com" || cfg.Policy[2][0] != "+.example.com" {
		t.Fatalf("policy 应按 pattern 长度降序: %v", cfg.Policy)
	}
	if len(cfg.FallbackFilter.IPCIDR) != 1 {
		t.Fatalf("非法 ipcidr 应被丢掉，实际 %v", cfg.FallbackFilter.IPCIDR)
	}
	if cfg.FallbackFilter.GeoIPCode != "CN" {
		t.Fatalf("geoip-code 缺省应为 CN，得到 %q", cfg.FallbackFilter.GeoIPCode)
	}
	if cfg.CacheMax != 2048 || cfg.TTLMax == 0 || cfg.NegTTL == 0 {
		t.Fatalf("缓存参数没透传: %+v", cfg)
	}
	// 用了 https/tls 但没配 default-nameserver → 内置一组纯 IP 并告警
	if len(cfg.DefaultNameservers) == 0 {
		t.Fatal("应补上内置 default-nameserver")
	}
	var gotIPCIDR, gotBoot bool
	for _, w := range warns {
		if len(w) > 0 {
			gotIPCIDR = gotIPCIDR || contains(w, "ipcidr")
			gotBoot = gotBoot || contains(w, "default-nameserver")
		}
	}
	if !gotIPCIDR || !gotBoot {
		t.Fatalf("应同时有 ipcidr 与 bootstrap 两条告警: %v", warns)
	}
}

// geoip 打开但没注入国家数据 → 必须告警（否则用户以为 fallback 在工作）。
func TestFromConfigGeoWarning(t *testing.T) {
	c := config.DNSConfig{
		Enable:         true,
		Nameserver:     []string{"1.1.1.1"},
		Fallback:       []string{"8.8.8.8"},
		FallbackFilter: config.FallbackFilterConfig{GeoIP: true},
	}
	_, warns := FromConfig(c, Deps{})
	if !contains(stringsJoin(warns), "geoip") {
		t.Fatalf("应告警 geoip 无数据: %v", warns)
	}
	// 注入了就不该告警
	_, warns2 := FromConfig(c, Deps{CountryPrefixes: func(string) []netip.Prefix { return nil }})
	if contains(stringsJoin(warns2), "geoip") {
		t.Fatalf("注入了国家数据不该再告警: %v", warns2)
	}
}

// 纯 IP 上游不需要 bootstrap，不该乱加 default-nameserver。
func TestFromConfigNoBootstrapNeeded(t *testing.T) {
	c := config.DNSConfig{Enable: true, Nameserver: []string{"1.1.1.1", "udp://8.8.8.8"}, Hosts: nil}
	cfg, warns := FromConfig(c, Deps{})
	if len(cfg.DefaultNameservers) != 0 {
		t.Fatalf("纯 IP 上游不该补 bootstrap: %v", cfg.DefaultNameservers)
	}
	if contains(stringsJoin(warns), "default-nameserver") {
		t.Fatalf("不该有 bootstrap 告警: %v", warns)
	}
}

// bootstrap 用注入的纯 IP 上游解析 DoH 域名。
func TestEngineBootstrap(t *testing.T) {
	addr := startUDPUpstream(t, answerWith("9.9.9.9", 60), new(int32))
	// 直接用 IP 形式的假上游当 default-nameserver
	e := New(Config{Nameservers: []string{"https://doh.example/dns-query"}, DefaultNameservers: []string{addr}}, Deps{})
	addrs, err := e.bootstrap(t.Context(), "doh.example")
	if err != nil {
		t.Fatalf("bootstrap 失败: %v", err)
	}
	if len(addrs) == 0 || addrs[0].String() != "9.9.9.9" {
		t.Fatalf("bootstrap 结果不对: %v", addrs)
	}
	// 本身是 IP 就不再查
	got, err := e.bootstrap(t.Context(), "1.2.3.4")
	if err != nil || len(got) != 1 || got[0].String() != "1.2.3.4" {
		t.Fatalf("IP 字面量应直接返回: %v %v", got, err)
	}
}

func contains(s, sub string) bool { return strings.Contains(s, sub) }

func stringsJoin(list []string) string { return strings.Join(list, "\n") }
