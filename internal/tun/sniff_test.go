package tun

import "testing"

func TestSniffWantSniff(t *testing.T) {
	s := DefaultSniffConfig()
	cases := []struct {
		name string
		host string
		port uint16
		want bool
	}{
		{"TLS 443 无域名上下文", "", 443, true},
		{"HTTP 80", "", 80, true},
		{"8443", "", 8443, true},
		{"8080", "", 8080, true},
		{"SSH 22 不该嗅探", "", 22, false},
		{"已有域名（fake-ip 反查）不再嗅探", "a.example", 443, false},
	}
	for _, c := range cases {
		if got := s.wantSniff(c.host, c.port); got != c.want {
			t.Errorf("%s: wantSniff(%q,%d) = %v，期望 %v", c.name, c.host, c.port, got, c.want)
		}
	}
	s.Enable = false
	if s.wantSniff("", 443) {
		t.Error("enable: false 时不该嗅探")
	}
	s = DefaultSniffConfig()
	s.TLSPorts = []int{9443}
	if s.wantSniff("", 443) {
		t.Error("端口不在 TLS 列表里时不该嗅探")
	}
	if !s.wantSniff("", 9443) {
		t.Error("自定义端口应生效")
	}
}

func TestSniffOverride(t *testing.T) {
	s := DefaultSniffConfig()
	if !s.Override("a.example") {
		t.Error("默认应覆盖目的地")
	}
	if s.Override("") {
		t.Error("没有域名时不该覆盖")
	}

	s.OverrideDestination = false
	if s.Override("a.example") {
		t.Error("override-destination: false 时应保留原 IP")
	}

	s.SkipDomain = []string{"+.apple.com"}
	if s.Override("gateway.icloud.apple.com") {
		t.Error("skip-domain 命中不该覆盖")
	}

	s.ForceDomain = []string{"+.force.example"}
	if !s.Override("x.force.example") {
		t.Error("force-domain 命中应强制覆盖（即使 override-destination 为 false）")
	}
	// skip 优先于 force：两个都命中时用户显式排除的更可信
	s.SkipDomain = []string{"+.force.example"}
	if s.Override("x.force.example") {
		t.Error("skip-domain 应优先于 force-domain")
	}
	s.SkipDomain = nil
}
