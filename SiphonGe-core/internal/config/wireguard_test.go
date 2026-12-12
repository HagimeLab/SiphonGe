package config

import (
	"bytes"
	"net/netip"
	"strings"
	"testing"
)

// 一对固定的测试密钥（wireguard-go 的官方示例值），只是为了让校验能过。
const (
	wgTestPriv = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk="
	wgTestPeer = "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg="
)

func wgBase() map[string]any {
	return map[string]any{
		"private-key": wgTestPriv,
		"public-key":  wgTestPeer,
		"ip":          "10.66.0.1/32",
	}
}

func TestParseWireGuardDefaults(t *testing.T) {
	o, err := parseWireGuard(wgBase())
	if err != nil {
		t.Fatalf("解析失败: %v", err)
	}
	if o.MTU != 1408 {
		t.Errorf("mtu 默认应为 1408，实际 %d", o.MTU)
	}
	// 不写 allowed-ips 就是全走隧道，与 mihomo 一致。
	if len(o.AllowedIPs) != 2 ||
		o.AllowedIPs[0] != netip.MustParsePrefix("0.0.0.0/0") ||
		o.AllowedIPs[1] != netip.MustParsePrefix("::/0") {
		t.Errorf("allowed-ips 缺省值不对: %v", o.AllowedIPs)
	}
	if len(o.IPs) != 1 || o.IPs[0].Addr() != netip.MustParseAddr("10.66.0.1") {
		t.Errorf("本端地址不对: %v", o.IPs)
	}
	if o.Reserved != nil {
		t.Errorf("没写 reserved 应为 nil，实际 %v", o.Reserved)
	}
	// remote-dns-resolve 为 false 时不许自己塞 DNS：那会让人以为在走隧道解析。
	if len(o.DNS) != 0 {
		t.Errorf("未开 remote-dns-resolve 时 dns 应为空，实际 %v", o.DNS)
	}
}

func TestParseWireGuardRemoteDNSDefault(t *testing.T) {
	m := wgBase()
	m["remote-dns-resolve"] = true
	o, err := parseWireGuard(m)
	if err != nil {
		t.Fatalf("解析失败: %v", err)
	}
	// 开了却漏写 dns：必须补默认值，否则会静默退回本地 DNS（泄漏）。
	if len(o.DNS) != 1 || o.DNS[0] != "1.1.1.1" {
		t.Errorf("remote-dns-resolve 缺 dns 应补 1.1.1.1，实际 %v", o.DNS)
	}

	m["dns"] = "8.8.8.8"
	if o, err = parseWireGuard(m); err != nil {
		t.Fatalf("解析失败: %v", err)
	}
	if len(o.DNS) != 1 || o.DNS[0] != "8.8.8.8" {
		t.Errorf("显式 dns 被覆盖: %v", o.DNS)
	}
}

func TestParseWireGuardErrors(t *testing.T) {
	cases := []struct {
		name string
		mut  func(map[string]any)
		want string
	}{
		{"缺私钥", func(m map[string]any) { delete(m, "private-key") }, "private-key"},
		{"缺对端公钥", func(m map[string]any) { delete(m, "public-key") }, "public-key"},
		{"私钥非 base64", func(m map[string]any) { m["private-key"] = "not-base64!!" }, "private-key"},
		{"私钥长度不对", func(m map[string]any) { m["private-key"] = "AQID" }, "32"},
		{"缺本端地址", func(m map[string]any) { delete(m, "ip") }, "ip / ipv6"},
		{"地址非法", func(m map[string]any) { m["ip"] = "10.66.0.999" }, "非法"},
		{"allowed-ips 非法", func(m map[string]any) { m["allowed-ips"] = []any{"0.0.0.0/-1"} }, "allowed-ips"},
		{"mtu 过小", func(m map[string]any) { m["mtu"] = 100 }, "mtu"},
		{"reserved 长度不对", func(m map[string]any) { m["reserved"] = []any{1, 2} }, "3 字节"},
	}
	for _, c := range cases {
		m := wgBase()
		c.mut(m)
		if _, err := parseWireGuard(m); err == nil {
			t.Errorf("%s: 期望报错，实际通过", c.name)
		} else if !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: 错误信息应含 %q，实际 %q", c.name, c.want, err)
		}
	}
}

func TestParseWireGuardReserved(t *testing.T) {
	m := wgBase()
	m["reserved"] = []any{1, 2, 3}
	o, err := parseWireGuard(m)
	if err != nil {
		t.Fatalf("列表写法解析失败: %v", err)
	}
	if !bytes.Equal(o.Reserved, []byte{1, 2, 3}) {
		t.Errorf("reserved 列表写法不对: %v", o.Reserved)
	}

	m["reserved"] = "AQID" // base64(1,2,3)
	if o, err = parseWireGuard(m); err != nil {
		t.Fatalf("base64 写法解析失败: %v", err)
	}
	if !bytes.Equal(o.Reserved, []byte{1, 2, 3}) {
		t.Errorf("reserved base64 写法不对: %v", o.Reserved)
	}

	m["reserved"] = "0,0,0" // 常见于 WARP 分享链接
	if o, err = parseWireGuard(m); err != nil {
		t.Fatalf("逗号写法解析失败: %v", err)
	}
	if !bytes.Equal(o.Reserved, []byte{0, 0, 0}) {
		t.Errorf("reserved 逗号写法不对: %v", o.Reserved)
	}
}

func TestParseWireGuardIPv6Only(t *testing.T) {
	m := wgBase()
	delete(m, "ip")
	m["ipv6"] = "fd00::2"
	o, err := parseWireGuard(m)
	if err != nil {
		t.Fatalf("解析失败: %v", err)
	}
	if len(o.IPs) != 1 || !o.IPs[0].Addr().Is6() || o.IPs[0].Bits() != 128 {
		t.Errorf("裸 ipv6 地址应按 /128 处理，实际 %v", o.IPs)
	}
}

// 走一遍完整 YAML：确认 type: wireguard / wg 都能进 parseProxy 的新分支。
func TestParseConfigWireGuardProxy(t *testing.T) {
	yml := `
proxies:
  - name: wg-a
    type: wireguard
    server: 162.159.192.1
    port: 2408
    private-key: ` + wgTestPriv + `
    public-key: ` + wgTestPeer + `
    ip: 172.16.0.2
    reserved: [0, 0, 0]
  - name: wg-b
    type: wg
    server: 162.159.192.1
    port: 2408
    private-key: ` + wgTestPriv + `
    public-key: ` + wgTestPeer + `
    ip: 172.16.0.3
`
	c, err := Parse([]byte(yml))
	if err != nil {
		t.Fatalf("解析失败: %v", err)
	}
	if len(c.Proxies) != 2 {
		t.Fatalf("节点数不对: %d", len(c.Proxies))
	}
	for _, p := range c.Proxies {
		if p.WG == nil {
			t.Fatalf("%s: WG 参数没解析出来", p.Name)
		}
		if p.Server != "162.159.192.1" || p.Port != 2408 {
			t.Errorf("%s: endpoint 解析错: %s:%d", p.Name, p.Server, p.Port)
		}
		if p.WG.MTU != 1408 {
			t.Errorf("%s: mtu 默认值没生效: %d", p.Name, p.WG.MTU)
		}
	}
	if !bytes.Equal(c.Proxies[0].WG.Reserved, []byte{0, 0, 0}) {
		t.Errorf("reserved 没解析: %v", c.Proxies[0].WG.Reserved)
	}
	// 有 reserved 但内容是 0：仍要按 3 字节原样覆写（WARP 就是这么用的）。
	if len(c.Proxies[1].WG.Reserved) != 0 {
		t.Errorf("没写 reserved 的节点不该有值: %v", c.Proxies[1].WG.Reserved)
	}
}
