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

// nsHostPort 把一条 nameserver 拆成 scheme/host/port，端口取协议默认值。
//
// 支持 mihomo 的常见写法：纯 IP、1.1.1.1:53、udp://1.1.1.1、
// https://dns.google/dns-query、tls://dns.google:853、dhcp://en0、system。
// 拆端口是为了"自指判定必须主机+端口一起比"：同一个主机不同端口不是回环。
func nsHostPort(entry string) (scheme, host, port string) {
	e := strings.TrimSpace(entry)
	if e == "" {
		return "", "", ""
	}
	if i := strings.Index(e, "://"); i > 0 {
		scheme, e = strings.ToLower(e[:i]), e[i+3:]
	}
	if i := strings.IndexAny(e, "/?#"); i >= 0 {
		e = e[:i]
	}
	if strings.HasPrefix(e, "[") {
		if j := strings.Index(e, "]"); j > 0 {
			host, port = e[1:j], strings.TrimPrefix(e[j+1:], ":")
		}
	} else if h, p, err := net.SplitHostPort(e); err == nil {
		host, port = h, p
	} else {
		host = e
	}
	if port == "" {
		switch scheme {
		case "https", "h3", "quic", "doh":
			port = "443"
		case "tls", "dot":
			port = "853"
		default:
			port = "53"
		}
	}
	return scheme, host, port
}

// splitNS 只要 host（兼容旧调用点）。
func splitNS(entry string) (scheme, host string) {
	scheme, host, _ = nsHostPort(entry)
	return scheme, host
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

// isPlainHostname 排除 system / dhcp:// 这类交给系统处理的值。
func isPlainHostname(host string) bool {
	if host == "" || host == "system" || strings.HasPrefix(host, "dhcp") {
		return false
	}
	return net.ParseIP(host) == nil
}

// checkBootstrapField 判定一个引导 DNS 字段的风险，字段名按真实来源回传。
//
// default-nameserver 与 proxy-server-nameserver 的引导时机不同（前者给所有
// 上游解析做 bootstrap，后者只给"解析代理节点域名"用），但两者的共同点是：
// 查询发生在代理/DNS 代理建立之前，且会被 any:53 劫持规则覆盖。
// 因此不能把它们合并成一条 Finding——排查时必须知道该改哪一个字段。
func (d *dnsDiagnostics) checkBootstrapField(field string, entries []string, tunOn, hijackAny bool) (hostnames []string, hasIP bool) {
	for _, e := range entries {
		_, host := splitNS(e)
		if host == "" {
			continue
		}
		if net.ParseIP(host) == nil {
			if isPlainHostname(host) {
				hostnames = append(hostnames, host)
			}
			continue
		}
		hasIP = true
		if !isPrivateHost(host) {
			continue
		}
		switch {
		case tunOn && hijackAny:
			d.add(dnsSeverityError, "dns_bootstrap_hijack_loop",
				fmt.Sprintf("%s 指向内网地址 %s，而 tun.dns-hijack 接管 any:53：TUN 启动后该查询会被内核自身劫持，引导解析形成死循环", field, host),
				field, e,
				"把该字段改成公网可达的 IP（如 223.5.5.5）；内网 DNS 放到 nameserver 或 direct-nameserver")
		case tunOn:
			d.add(dnsSeverityWarning, "dns_bootstrap_private_with_tun",
				fmt.Sprintf("%s 指向内网地址 %s，TUN 开启后该地址可能因路由接管而不可达", field, host),
				field, e,
				"确认该内网 DNS 在 TUN 路由下仍可达；不确定时改用公网 IP 作引导")
		default:
			d.add(dnsSeverityInfo, "dns_bootstrap_private",
				fmt.Sprintf("%s 指向内网地址 %s（当前 TUN 未开启，无劫持风险）", field, host),
				field, e, "开启 TUN 前需重新评估")
		}
	}
	return hostnames, hasIP
}

// checkDirectField 检查 direct-nameserver。
//
// 这个字段只影响"直连解析"：它不走代理，但在 TUN + any:53 下同样会被劫持到内核，
// 而内核处理这条查询时仍要向上游要答案——所以内网地址在 TUN 下是"可能拿不到结果"，
// 不是"一定死循环"，判 WARNING 而不是 ERROR，避免把企业内网配置一刀切拒掉。
func (d *dnsDiagnostics) checkDirectField(entries []string, tunOn, hijackAny bool) (hostnames []string) {
	for _, e := range entries {
		_, host := splitNS(e)
		if host == "" {
			continue
		}
		if net.ParseIP(host) == nil {
			if isPlainHostname(host) {
				hostnames = append(hostnames, host)
			}
			continue
		}
		if !isPrivateHost(host) {
			continue
		}
		switch {
		case tunOn && hijackAny:
			d.add(dnsSeverityWarning, "dns_direct_private_under_tun",
				fmt.Sprintf("direct-nameserver 指向内网地址 %s：TUN 开启且接管 any:53 时，直连解析会被劫持到内核，再向上游查询该内网地址可能不可达", host),
				"dns.direct-nameserver", e,
				"确认该内网 DNS 在 TUN 路由下可达；否则为直连场景配置公网 DNS")
		case tunOn:
			d.add(dnsSeverityWarning, "dns_direct_private_route_risk",
				fmt.Sprintf("direct-nameserver 指向内网地址 %s：TUN 开启后直连流量走内核路由，该地址可能不可达", host),
				"dns.direct-nameserver", e,
				"确认 TUN 路由不会吞掉该内网网段（必要时加 bypass）")
		default:
			d.add(dnsSeverityInfo, "dns_direct_private",
				fmt.Sprintf("direct-nameserver 指向内网地址 %s（当前 TUN 未开启，可正常直连）", host),
				"dns.direct-nameserver", e, "开启 TUN 前重新评估该地址可达性")
		}
	}
	return hostnames
}

// checkResolverDoH 检查 nameserver/fallback 里"域名形式加密 DNS"的引导依赖。
func (d *dnsDiagnostics) checkResolverDoH(field string, entries []string, hasIPBootstrap bool) {
	var hostnameNS []string
	for _, e := range entries {
		scheme, host := splitNS(e)
		if !isPlainHostname(host) {
			continue
		}
		switch scheme {
		case "https", "tls", "h3", "quic", "doh", "dot":
			hostnameNS = append(hostnameNS, host)
		}
	}
	if len(hostnameNS) > 0 && !hasIPBootstrap {
		d.add(dnsSeverityWarning, "dns_doh_hostname_without_bootstrap",
			fmt.Sprintf("%s 使用域名形式的加密 DNS（%s），但没有 IP 形式的 default-nameserver/proxy-server-nameserver：解析自身依赖链不闭合", field, strings.Join(hostnameNS, ",")),
			field, strings.Join(hostnameNS, ","),
			"至少配置一个 IP 形式的引导 DNS")
	}
}

// checkSelfReference 判定 nameserver 是否指回 dns.listen 自身。
//
// 必须主机和端口同时一致才算自指：listen 在 127.0.0.1:1053 而 nameserver 写
// 127.0.0.1:53（或省略端口=53）其实是另一个服务，只看主机会误报。
func (d *dnsDiagnostics) checkSelfReference(listen string, nameservers []string) {
	if listen == "" {
		return
	}
	lhost, lport, err := net.SplitHostPort(listen)
	if err != nil {
		return
	}
	wildcard := lhost == "0.0.0.0" || lhost == "::" || lhost == ""
	for _, e := range nameservers {
		_, host, port := nsHostPort(e)
		if host == "" || port != lport {
			continue
		}
		same := host == lhost || (wildcard && (host == "127.0.0.1" || host == "::1"))
		if !same {
			continue
		}
		d.add(dnsSeverityError, "dns_self_reference",
			fmt.Sprintf("dns.nameserver 指向自身监听 %s:%s，会形成解析回环", lhost, lport),
			"dns.nameserver", e, "改为上游 DNS，不要把 dns.listen 自己填进 nameserver")
		return
	}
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

	// 1) 两个引导字段分别诊断，Finding 归因到真实字段。
	dh, hasIPDefault := d.checkBootstrapField("dns.default-nameserver", s.DNS.DefaultNameserver, s.Tun.Enable, d.HijackAny)
	ph, hasIPProxy := d.checkBootstrapField("dns.proxy-server-nameserver", s.DNS.ProxyServerNameserver, s.Tun.Enable, d.HijackAny)
	hasIPBootstrap := hasIPDefault || hasIPProxy

	// 2) 域名形式的引导 DNS：自身解析依赖链不闭合。
	if len(dh)+len(ph) > 0 && !hasIPBootstrap {
		field := "dns.default-nameserver"
		names := dh
		if len(dh) == 0 {
			field, names = "dns.proxy-server-nameserver", ph
		}
		d.add(dnsSeverityWarning, "dns_bootstrap_hostname_only",
			"引导 DNS 只有域名形式（"+strings.Join(names, ",")+"），自身也需要先被解析：依赖链不闭合",
			field, strings.Join(names, ","),
			"至少保留一个 IP 形式的引导 DNS")
	}

	// 3) direct-nameserver：只服务直连解析，独立判定。
	directHosts := d.checkDirectField(s.DNS.DirectNameserver, s.Tun.Enable, d.HijackAny)
	if len(directHosts) > 0 && !hasIPBootstrap {
		d.add(dnsSeverityWarning, "dns_direct_hostname_without_bootstrap",
			"direct-nameserver 使用域名形式（"+strings.Join(directHosts, ",")+"）但缺少 IP 形式引导 DNS：解析自身依赖链不闭合",
			"dns.direct-nameserver", strings.Join(directHosts, ","),
			"至少配置一个 IP 形式的 default-nameserver")
	}

	// 4) nameserver/fallback 的域名式加密 DNS 依赖引导。
	d.checkResolverDoH("dns.nameserver", s.DNS.Nameserver, hasIPBootstrap)
	d.checkResolverDoH("dns.fallback", s.DNS.Fallback, hasIPBootstrap)

	// 5) 自指：主机 + 端口同时一致才算。
	d.checkSelfReference(s.DNS.Listen, s.DNS.Nameserver)

	// 6) TUN 开但没劫持 53：桌面应用的 DNS 仍走系统 DNS，可能出现"域名解析绕过分流"。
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
