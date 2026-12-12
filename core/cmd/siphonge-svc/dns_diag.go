//go:build windows

package main

import (
	"fmt"
	"net"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// 配置静态诊断：专门盯"开启 TUN 之后 DNS 会把自己绕死"这一类问题。
//
// 真实故障背景：订阅里 dns.default-nameserver 指向内网 10.10.1.246，
// 同时 tun.dns-hijack 接管 any:53。TUN 一起来，内核为了解析节点域名去查
// 223.5.5.5→不对，去查 10.10.1.246，而这个查询本身又被自己的 :53 劫持——
// 引导查询永远等不到答案，表现为"TUN 开了，全网上不去"。
//
// 这里的职责是"在应用之前把话说清楚"，不是替用户改配置：
//   - ERROR   确定没法工作（引导循环/自指），默认阻止应用；
//   - WARNING 可疑但可能是有意的（企业内网 DNS、域名式 DoH 依赖），允许继续但要回传；
//   - INFO    可用，但有可优化项。
//
// 绝不自动把内网 DNS 改成公共 DNS：内网 DNS 是企业环境的正常配置，
// 一刀切会把"能用的内网解析"改坏。

const (
	dnsSeverityError   = "ERROR"
	dnsSeverityWarning = "WARNING"
	dnsSeverityInfo    = "INFO"
)

type dnsFinding struct {
	Severity        string `json:"severity"`
	Code            string `json:"code"`
	Message         string `json:"message"`
	AffectedField   string `json:"affected_field,omitempty"`
	AffectedValue   string `json:"affected_value,omitempty"`
	SuggestedAction string `json:"suggested_action,omitempty"`
}

type dnsDiagnostics struct {
	CheckedAt string       `json:"checked_at"`
	Source    string       `json:"source,omitempty"`
	Level     string       `json:"level"` // error / warning / info / ok
	TunOn     bool         `json:"tun_on"`
	HijackAny bool         `json:"hijack_any_53"`
	Findings  []dnsFinding `json:"findings"`
}

func (d *dnsDiagnostics) hasError() bool { return d != nil && d.Level == "error" }

func (d *dnsDiagnostics) summary() string {
	if d == nil {
		return "未诊断"
	}
	if len(d.Findings) == 0 {
		return "无风险项"
	}
	f := d.Findings[0]
	s := fmt.Sprintf("%s %s：%s", f.Severity, f.Code, f.Message)
	if len(d.Findings) > 1 {
		s += fmt.Sprintf("（另有 %d 条）", len(d.Findings)-1)
	}
	return s
}

// diagShape 只解析诊断需要的字段。
type diagShape struct {
	DNS struct {
		Enable                bool     `yaml:"enable"`
		Listen                string   `yaml:"listen"`
		EnhancedMode          string   `yaml:"enhanced-mode"`
		IPv6                  bool     `yaml:"ipv6"`
		DefaultNameserver     []string `yaml:"default-nameserver"`
		ProxyServerNameserver []string `yaml:"proxy-server-nameserver"`
		Nameserver            []string `yaml:"nameserver"`
		DirectNameserver      []string `yaml:"direct-nameserver"`
		Fallback              []string `yaml:"fallback"`
	} `yaml:"dns"`
	Tun struct {
		Enable    bool     `yaml:"enable"`
		AutoRoute bool     `yaml:"auto-route"`
		DNSHijack []string `yaml:"dns-hijack"`
	} `yaml:"tun"`
}

// splitNS 把一条 nameserver 拆成 scheme 与 host。
//
// 支持 mihomo 的常见写法：纯 IP、udp://1.1.1.1、tcp://...、https://dns.google/dns-query、
// tls://dns.google:853、dhcp://en0、system。
func splitNS(entry string) (scheme, host string) {
	e := strings.TrimSpace(entry)
	if e == "" {
		return "", ""
	}
	if i := strings.Index(e, "://"); i > 0 {
		scheme, e = strings.ToLower(e[:i]), e[i+3:]
	}
	// 去掉路径与参数（DoH 的 /dns-query 等）
	if i := strings.IndexAny(e, "/?#"); i >= 0 {
		e = e[:i]
	}
	// 去掉端口；IPv6 字面量带方括号时按括号处理
	if strings.HasPrefix(e, "[") {
		if j := strings.Index(e, "]"); j > 0 {
			return scheme, e[1:j]
		}
	}
	if h, _, err := net.SplitHostPort(e); err == nil {
		return scheme, h
	}
	return scheme, e
}

// isPrivateHost 判断是否为 RFC1918/回环/链路本地地址（hostname 返回 false）。
func isPrivateHost(host string) bool {
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	return ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast()
}

// hijackCoversAll53 判断劫持规则是否接管"任意地址的 53 端口"。
func hijackCoversAll53(rules []string) bool {
	for _, r := range rules {
		e := strings.TrimSpace(strings.ToLower(r))
		if e == "" {
			continue
		}
		if i := strings.Index(e, "://"); i >= 0 {
			e = e[i+3:]
		}
		host, port, err := net.SplitHostPort(e)
		if err != nil {
			// 只写了 "any:53" 之外的形式，交给下面的后缀判断
			host, port = "", ""
			if j := strings.LastIndex(e, ":"); j >= 0 {
				host, port = e[:j], e[j+1:]
			}
		}
		if port != "53" {
			continue
		}
		switch host {
		case "", "any", "0.0.0.0", "::":
			return true
		}
	}
	return false
}

func newDiag(source string) *dnsDiagnostics {
	return &dnsDiagnostics{CheckedAt: time.Now().Format(time.RFC3339), Source: source, Level: "ok"}
}

func (d *dnsDiagnostics) add(sev, code, msg, field, value, action string) {
	d.Findings = append(d.Findings, dnsFinding{
		Severity: sev, Code: code, Message: msg,
		AffectedField: field, AffectedValue: value, SuggestedAction: action,
	})
}

// diagnoseConfig 对一份配置做 DNS 引导依赖诊断。
func diagnoseConfig(b []byte, source string) *dnsDiagnostics {
	d := newDiag(source)
	var s diagShape
	if err := yaml.Unmarshal(b, &s); err != nil {
		d.add(dnsSeverityError, "config_unparsable", "配置无法解析，无法评估 DNS 依赖: "+err.Error(), "", "", "修正 YAML 语法后重试")
		d.Level = "error"
		return d
	}
	d.TunOn = s.Tun.Enable
	d.HijackAny = hijackCoversAll53(s.Tun.DNSHijack)

	if !s.DNS.Enable {
		if s.Tun.Enable && strings.EqualFold(s.DNS.EnhancedMode, "fake-ip") {
			d.add(dnsSeverityError, "fakeip_without_dns", "tun 开启且 enhanced-mode=fake-ip，但 dns.enable=false，域名无法解析",
				"dns.enable", "false", "启用 dns，或把 enhanced-mode 改回 redir-host")
		} else {
			d.add(dnsSeverityInfo, "dns_disabled", "dns.enable=false：依赖系统 DNS，TUN 开启时解析行为不可控", "dns.enable", "false",
				"需要 TUN + 域名分流时启用 dns 并配置引导 DNS")
		}
	}

	// 1) 引导 DNS：这两个字段的查询发生在"代理/DNS 代理还没建立"之前，
	//    因此它们必须能在 TUN 接管前就被解析/直连到。
	bootstrap := append(append([]string{}, s.DNS.DefaultNameserver...), s.DNS.ProxyServerNameserver...)
	hasIPBootstrap := false
	var bootstrapHostnames []string
	for _, e := range bootstrap {
		_, host := splitNS(e)
		if host == "" {
			continue
		}
		if net.ParseIP(host) != nil {
			hasIPBootstrap = true
		} else if host != "system" && !strings.HasPrefix(host, "dhcp") {
			bootstrapHostnames = append(bootstrapHostnames, host)
		}
	}

	for _, e := range bootstrap {
		_, host := splitNS(e)
		if host == "" || net.ParseIP(host) == nil {
			continue
		}
		if !isPrivateHost(host) {
			continue
		}
		switch {
		case s.Tun.Enable && d.HijackAny:
			d.add(dnsSeverityError, "dns_bootstrap_hijack_loop",
				fmt.Sprintf("引导 DNS 指向内网地址 %s，而 tun.dns-hijack 接管 any:53：TUN 启动后该查询会被内核自身劫持，引导解析形成死循环", host),
				"dns.default-nameserver", host,
				"把 default-nameserver/proxy-server-nameserver 改成公网可达的 IP（如 223.5.5.5），内网 DNS 放到 nameserver 或 direct-nameserver 里")
		case s.Tun.Enable:
			d.add(dnsSeverityWarning, "dns_bootstrap_private_with_tun",
				fmt.Sprintf("引导 DNS 指向内网地址 %s，TUN 开启后该地址可能因路由接管而不可达", host),
				"dns.default-nameserver", host,
				"确认该内网 DNS 在 TUN 路由下仍可达；不确定时改用公网 IP 作引导")
		default:
			d.add(dnsSeverityInfo, "dns_bootstrap_private",
				fmt.Sprintf("引导 DNS 指向内网地址 %s（当前 TUN 未开启，无劫持风险）", host),
				"dns.default-nameserver", host, "开启 TUN 前需重新评估")
		}
	}

	if len(bootstrapHostnames) > 0 && !hasIPBootstrap {
		d.add(dnsSeverityWarning, "dns_bootstrap_hostname_only",
			"引导 DNS 只有域名形式（"+strings.Join(bootstrapHostnames, ",")+"），自身也需要先被解析：依赖链不闭合",
			"dns.default-nameserver", strings.Join(bootstrapHostnames, ","),
			"至少保留一个 IP 形式的引导 DNS")
	}

	// 2) nameserver/fallback 里的域名式 DoH 依赖引导 DNS。
	var hostnameNS []string
	for _, e := range append(append([]string{}, s.DNS.Nameserver...), s.DNS.Fallback...) {
		scheme, host := splitNS(e)
		if host == "" || net.ParseIP(host) != nil {
			continue
		}
		if scheme == "https" || scheme == "tls" || scheme == "h3" || scheme == "quic" {
			hostnameNS = append(hostnameNS, host)
		}
	}
	if len(hostnameNS) > 0 && !hasIPBootstrap {
		d.add(dnsSeverityWarning, "dns_doh_hostname_without_bootstrap",
			"使用了域名形式的加密 DNS（"+strings.Join(hostnameNS, ",")+"）但没有 IP 形式的引导 DNS",
			"dns.nameserver", strings.Join(hostnameNS, ","),
			"配置一个 IP 形式的 default-nameserver")
	}

	// 3) 自指：nameserver 指向 dns.listen 自己的地址。
	if s.DNS.Listen != "" {
		if lhost, lport, err := net.SplitHostPort(s.DNS.Listen); err == nil {
			for _, e := range s.DNS.Nameserver {
				_, host := splitNS(e)
				loopbackOfListen := lhost == "0.0.0.0" || lhost == "::"
				if host == lhost || (loopbackOfListen && (host == "127.0.0.1" || host == "::1")) {
					d.add(dnsSeverityError, "dns_self_reference",
						fmt.Sprintf("dns.nameserver 指向自身监听 %s:%s，会形成解析回环", lhost, lport),
						"dns.nameserver", e, "改为上游 DNS，不要把 dns.listen 自己填进 nameserver")
					break
				}
			}
		}
	}

	// 4) TUN 开但没劫持 53：桌面应用的 DNS 仍走系统 DNS，可能出现"域名解析绕过分流"。
	if s.Tun.Enable && !d.HijackAny && len(s.Tun.DNSHijack) == 0 {
		d.add(dnsSeverityInfo, "tun_without_dns_hijack",
			"TUN 已开启但没有 dns-hijack：应用仍用系统 DNS，域名分流与 fake-ip 不会生效",
			"tun.dns-hijack", "", "需要按域名分流时加上 any:53")
	}

	for _, f := range d.Findings {
		if f.Severity == dnsSeverityError {
			d.Level = "error"
			return d
		}
		if f.Severity == dnsSeverityWarning && d.Level != "error" {
			d.Level = "warning"
		}
	}
	return d
}
