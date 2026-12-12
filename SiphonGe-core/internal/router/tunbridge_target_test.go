package router

import (
	"net/netip"
	"testing"
)

// byHost 由 TUN 侧判定（sniffer.override-destination / skip / force / fake-ip），
// 桥接层只照办：真则拨域名，假则拨原 IP。
func TestTargetOf(t *testing.T) {
	dst := netip.MustParseAddrPort("1.2.3.4:443")
	cases := []struct {
		name   string
		host   string
		byHost bool
		want   string
	}{
		{"按域名拨", "a.example", true, "a.example:443"},
		{"按 IP 拨（域名只用于分流）", "a.example", false, "1.2.3.4:443"},
		{"没有域名上下文", "", true, "1.2.3.4:443"},
		{"没有域名也没有决定", "", false, "1.2.3.4:443"},
	}
	for _, c := range cases {
		if got := targetOf(dst, c.host, c.byHost); got != c.want {
			t.Errorf("%s: targetOf(%q,%v) = %q，期望 %q", c.name, c.host, c.byHost, got, c.want)
		}
	}
}
