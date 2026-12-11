package tun

import (
	"net/netip"
	"testing"
)

func TestSniffWantSniff(t *testing.T) {
	src := netip.MustParseAddrPort("10.0.0.2:5555")
	dst := netip.MustParseAddrPort("93.184.216.34:443")
	http := netip.MustParseAddrPort("93.184.216.34:80")
	ssh := netip.MustParseAddrPort("93.184.216.34:22")

	s := DefaultSniffConfig()
	cases := []struct {
		name string
		host string
		dst  netip.AddrPort
		want bool
	}{
		{"TLS 443 无域名上下文", "", dst, true},
		{"HTTP 80", "", http, true},
		{"8443", "", netip.MustParseAddrPort("93.184.216.34:8443"), true},
		{"8080", "", netip.MustParseAddrPort("93.184.216.34:8080"), true},
		{"SSH 22 不该嗅探", "", ssh, false},
		{"已有域名（fake-ip 反查）默认不再嗅探", "a.example", dst, false},
	}
	for _, c := range cases {
		if got := s.wantSniff(c.host, src, c.dst, true); got != c.want {
			t.Errorf("%s: wantSniff(%q,%v) = %v，期望 %v", c.name, c.host, c.dst, got, c.want)
		}
	}

	// force-dns-mapping：已有映射域名也强制嗅探。
	s.ForceDNSMapping = true
	if !s.wantSniff("a.example", src, dst, true) {
		t.Error("force-dns-mapping 打开后，已有域名也该嗅探")
	}

	// parse-pure-ip: false：纯 IP 不嗅探。
	s = DefaultSniffConfig()
	s.ParsePureIP = false
	if s.wantSniff("", src, dst, true) {
		t.Error("parse-pure-ip: false 时纯 IP 不该嗅探")
	}

	// skip-src-address / skip-dst-address。
	s = DefaultSniffConfig()
	s.SkipSrcPrefixes = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	if s.wantSniff("", src, dst, true) {
		t.Error("源地址命中 skip-src-address 时不该嗅探")
	}
	s = DefaultSniffConfig()
	s.SkipDstPrefixes = []netip.Prefix{netip.MustParsePrefix("93.184.216.0/24")}
	if s.wantSniff("", src, dst, true) {
		t.Error("目的地址命中 skip-dst-address 时不该嗅探")
	}

	// QUIC：只认 QUICPorts，且只在 UDP 侧。
	s = DefaultSniffConfig()
	udp443 := netip.MustParseAddrPort("93.184.216.34:443")
	if !s.wantSniff("", src, udp443, false) {
		t.Error("UDP 443 应走 QUIC 嗅探")
	}
	if s.wantSniff("", src, http, false) {
		t.Error("UDP 80 不在 QUIC 端口里")
	}
	s.QUICPorts = []int{8443}
	if s.wantSniff("", src, udp443, false) {
		t.Error("QUICPorts 改成 8443 后 443 不该嗅探")
	}

	s = DefaultSniffConfig()
	s.Enable = false
	if s.wantSniff("", src, dst, true) {
		t.Error("enable: false 时不该嗅探")
	}
	s = DefaultSniffConfig()
	s.TLSPorts = []int{9443}
	if s.wantSniff("", src, dst, true) {
		t.Error("端口不在 TLS 列表里时不该嗅探")
	}
	if !s.wantSniff("", src, netip.MustParseAddrPort("93.184.216.34:9443"), true) {
		t.Error("自定义端口应生效")
	}
}

func TestSniffOverride(t *testing.T) {
	s := DefaultSniffConfig()
	if !s.Override("tls", "a.example") {
		t.Error("默认应覆盖目的地")
	}
	if s.Override("tls", "") {
		t.Error("没有域名时不该覆盖")
	}

	s.OverrideDestination = false
	if s.Override("tls", "a.example") {
		t.Error("override-destination: false 时应保留原 IP")
	}

	// 协议级 override-destination 优先于全局。
	yes := true
	s.TLSOverride = &yes
	if !s.Override("tls", "a.example") {
		t.Error("sniff.TLS.override-destination: true 应覆盖全局 false")
	}
	if s.Override("http", "a.example") {
		t.Error("HTTP 仍应沿用全局 false")
	}

	s.SkipDomain = []string{"+.apple.com"}
	if s.Override("tls", "gateway.icloud.apple.com") {
		t.Error("skip-domain 命中不该覆盖")
	}

	s.ForceDomain = []string{"+.force.example"}
	if !s.Override("tls", "x.force.example") {
		t.Error("force-domain 命中应强制覆盖（即使 override-destination 为 false）")
	}
	// skip 优先于 force：两个都命中时用户显式排除的更可信
	s.SkipDomain = []string{"+.force.example"}
	if s.Override("tls", "x.force.example") {
		t.Error("skip-domain 应优先于 force-domain")
	}
	s.SkipDomain = nil
}
