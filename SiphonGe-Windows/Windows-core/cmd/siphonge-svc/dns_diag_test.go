//go:build windows

package main

import (
	"strings"
	"testing"
)

// 真实发生过的那份配置：内网引导 DNS + TUN 劫持 any:53 = 引导自噬。
func TestDiagnoseBootstrapHijackLoop(t *testing.T) {
	cfg := `dns:
  enable: true
  listen: 0.0.0.0:1053
  enhanced-mode: redir-host
  default-nameserver: [10.10.1.246]
  proxy-server-nameserver: [10.10.1.246]
  nameserver: [https://dns.google/dns-query]
tun:
  enable: true
  device: siphonmi
  auto-route: true
  dns-hijack: [any:53]
`
	d := diagnoseConfig([]byte(cfg), "test.yaml")
	if d.Level != "error" {
		t.Fatalf("应判为 ERROR，实际 %s（%v）", d.Level, d.Findings)
	}
	found := false
	for _, f := range d.Findings {
		if f.Code == "dns_bootstrap_hijack_loop" {
			found = true
			if f.AffectedValue != "10.10.1.246" {
				t.Fatalf("应点名内网地址，得到 %q", f.AffectedValue)
			}
			if f.SuggestedAction == "" {
				t.Fatal("必须给出修复建议")
			}
		}
	}
	if !found {
		t.Fatalf("缺少 dns_bootstrap_hijack_loop: %+v", d.Findings)
	}
}

// 现在机器上实际在用的配置（公网 IP 引导 + IP 形式 DoH）应当没有 ERROR。
func TestDiagnoseCurrentPublicDNSConfig(t *testing.T) {
	cfg := `dns:
  enable: true
  listen: 0.0.0.0:1053
  enhanced-mode: redir-host
  default-nameserver: [223.5.5.5]
  proxy-server-nameserver: [223.5.5.5]
  nameserver: [https://223.5.5.5/dns-query]
  fallback: [https://cloudflare-dns.com/dns-query]
tun:
  enable: true
  device: siphonmi
  auto-route: true
  dns-hijack: [any:53]
`
	d := diagnoseConfig([]byte(cfg), "config.yaml")
	if d.Level == "error" {
		t.Fatalf("公网 IP 引导不应判 ERROR: %+v", d.Findings)
	}
}

// TUN 关闭时，内网引导 DNS 只算 INFO：用户可能就是在企业网里。
func TestDiagnosePrivateBootstrapWithoutTunIsInfo(t *testing.T) {
	cfg := `dns:
  enable: true
  default-nameserver: [10.10.1.246]
  nameserver: [10.10.1.246]
tun:
  enable: false
  dns-hijack: [any:53]
`
	d := diagnoseConfig([]byte(cfg), "test.yaml")
	if d.Level == "error" {
		t.Fatalf("TUN 未开启不应判 ERROR: %+v", d.Findings)
	}
}

// 只有域名型引导 DNS：依赖链不闭合，应给 WARNING。
func TestDiagnoseHostnameOnlyBootstrap(t *testing.T) {
	cfg := `dns:
  enable: true
  default-nameserver: [dns.google]
  nameserver: [https://dns.google/dns-query]
tun:
  enable: true
  dns-hijack: [any:53]
`
	d := diagnoseConfig([]byte(cfg), "test.yaml")
	if d.Level != "warning" {
		t.Fatalf("应判 WARNING，实际 %s（%v）", d.Level, d.Findings)
	}
}

// nameserver 指向自己监听的地址（主机 + 端口都一致）= 解析回环，必须 ERROR。
func TestDiagnoseSelfReference(t *testing.T) {
	cfg := `dns:
  enable: true
  listen: 127.0.0.1:1053
  default-nameserver: [223.5.5.5]
  nameserver: ["127.0.0.1:1053"]
tun:
  enable: false
`
	d := diagnoseConfig([]byte(cfg), "test.yaml")
	if d.Level != "error" {
		t.Fatalf("自指应判 ERROR: %+v", d.Findings)
	}
}

// 同一主机、不同端口不是自指：listen 1053，nameserver :53 是另一个服务。
func TestDiagnoseSelfReferenceDifferentPort(t *testing.T) {
	cfg := `dns:
  enable: true
  listen: 127.0.0.1:1053
  default-nameserver: [223.5.5.5]
  nameserver: [127.0.0.1]
tun:
  enable: false
`
	d := diagnoseConfig([]byte(cfg), "test.yaml")
	for _, f := range d.Findings {
		if f.Code == "dns_self_reference" {
			t.Fatalf("不同端口不应判自指: %+v", f)
		}
	}
}

// 通配监听 + 回环地址 + 同端口：等价于自指。
func TestDiagnoseSelfReferenceWildcardLoopback(t *testing.T) {
	cfg := `dns:
  enable: true
  listen: 0.0.0.0:1053
  default-nameserver: [223.5.5.5]
  nameserver: ["127.0.0.1:1053"]
tun:
  enable: false
`
	d := diagnoseConfig([]byte(cfg), "test.yaml")
	if d.Level != "error" {
		t.Fatalf("通配监听下的同端口回环应判 ERROR: %+v", d.Findings)
	}
}

// 两个引导字段必须各自归因：只改 proxy-server-nameserver 的 Finding 不能标成 default。
func TestDiagnoseBootstrapFieldAttribution(t *testing.T) {
	cfg := `dns:
  enable: true
  default-nameserver: [223.5.5.5]
  proxy-server-nameserver: [10.10.1.246]
  nameserver: [https://223.5.5.5/dns-query]
tun:
  enable: true
  dns-hijack: [any:53]
`
	d := diagnoseConfig([]byte(cfg), "test.yaml")
	if d.Level != "error" {
		t.Fatalf("proxy-server 内网引导 + 劫持应判 ERROR: %+v", d.Findings)
	}
	for _, f := range d.Findings {
		if f.Code == "dns_bootstrap_hijack_loop" && f.AffectedField != "dns.proxy-server-nameserver" {
			t.Fatalf("Finding 归因错误，应为 dns.proxy-server-nameserver，实际 %q", f.AffectedField)
		}
	}
}

// 企业内网 DNS：TUN 开但只劫持内网网段，不构成自噬 → WARNING，不误判 ERROR。
func TestDiagnosePrivateBootstrapTunWithoutHijackIsWarning(t *testing.T) {
	cfg := `dns:
  enable: true
  default-nameserver: [10.10.1.246]
  nameserver: [10.10.1.246]
tun:
  enable: true
  dns-hijack: ["10.10.0.0/16:53"]
`
	d := diagnoseConfig([]byte(cfg), "test.yaml")
	if d.Level != "warning" {
		t.Fatalf("应判 WARNING 而非 ERROR: %+v", d.Findings)
	}
}

// direct-nameserver 的内网地址在 TUN + any:53 下是"可能不可达"，WARNING 且字段归因正确。
func TestDiagnoseDirectNameserverRisk(t *testing.T) {
	cfg := `dns:
  enable: true
  default-nameserver: [223.5.5.5]
  nameserver: [https://223.5.5.5/dns-query]
  direct-nameserver: [10.10.1.246]
tun:
  enable: true
  dns-hijack: [any:53]
`
	d := diagnoseConfig([]byte(cfg), "test.yaml")
	if d.Level != "warning" {
		t.Fatalf("direct 内网地址应判 WARNING: %+v", d.Findings)
	}
	found := false
	for _, f := range d.Findings {
		if f.Code == "dns_direct_private_under_tun" {
			found = true
			if f.AffectedField != "dns.direct-nameserver" || f.AffectedValue != "10.10.1.246" {
				t.Fatalf("direct Finding 归因错误: %+v", f)
			}
		}
	}
	if !found {
		t.Fatalf("缺少 dns_direct_private_under_tun: %+v", d.Findings)
	}
}

// direct-nameserver 用域名但没有 IP 引导 → 依赖链不闭合。
func TestDiagnoseDirectHostnameWithoutBootstrap(t *testing.T) {
	cfg := `dns:
  enable: true
  default-nameserver: [dns.google]
  nameserver: [https://dns.google/dns-query]
  direct-nameserver: [tls://dot.example.com]
tun:
  enable: true
`
	d := diagnoseConfig([]byte(cfg), "test.yaml")
	found := false
	for _, f := range d.Findings {
		if f.Code == "dns_direct_hostname_without_bootstrap" && f.AffectedField == "dns.direct-nameserver" {
			found = true
		}
	}
	if !found {
		t.Fatalf("缺少 direct 域名引导告警: %+v", d.Findings)
	}
}

func TestHijackCoversAll53(t *testing.T) {
	cases := map[string]bool{
		"any:53":       true,
		"0.0.0.0:53":   true,
		"tcp://any:53": true,
		"any:5353":     false,
		"127.0.0.1:53": false,
		"":             false,
	}
	for in, want := range cases {
		if got := hijackCoversAll53([]string{in}); got != want {
			t.Fatalf("%q 期望 %v，得到 %v", in, want, got)
		}
	}
}

func TestSplitNS(t *testing.T) {
	cases := []struct{ in, scheme, host string }{
		{"223.5.5.5", "", "223.5.5.5"},
		{"udp://1.1.1.1", "udp", "1.1.1.1"},
		{"https://dns.google/dns-query", "https", "dns.google"},
		{"tls://dns.google:853", "tls", "dns.google"},
		{"https://223.5.5.5/dns-query", "https", "223.5.5.5"},
	}
	for _, c := range cases {
		s, h := splitNS(c.in)
		if s != c.scheme || h != c.host {
			t.Fatalf("%q 解析为 (%q,%q)，期望 (%q,%q)", c.in, s, h, c.scheme, c.host)
		}
	}
}

func TestDiagnoseSummaryMentionsCode(t *testing.T) {
	d := &dnsDiagnostics{Level: "error", Findings: []dnsFinding{{Severity: "ERROR", Code: "x", Message: "boom"}}}
	if s := d.summary(); !strings.Contains(s, "x") || !strings.Contains(s, "boom") {
		t.Fatalf("摘要应含代码与信息: %s", s)
	}
}
