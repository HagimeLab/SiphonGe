package config

import (
	"fmt"
	"strings"
)

// DNSConfig 是 `dns:` 段的强类型表示。
//
// 为什么不在 model.go 里直接给字段打 yaml tag：mihomo 的 dns 段字段名带连字符、
// 且同一字段允许字符串或列表两种写法（nameserver: 1.1.1.1 与 nameserver: [1.1.1.1]），
// 用 map[string]any 收再在这里统一归一，坏值可以降级成 Warnings 而不是整体解析失败——
// 一份带 dns: 的订阅不该因为一个拼错的字段就让整个内核起不来。
type DNSConfig struct {
	Enable       bool
	Listen       string
	IPv6         bool
	EnhancedMode string // fake-ip | redir-host

	FakeIPRange  string
	FakeIPFilter []string

	// 上游。字符串形式与 mihomo 一致：udp:// tcp:// tls:// https://，
	// 另外认我们自己加的 tunnel://（走当前代理节点直问 :53）。
	DefaultNameserver     []string
	Nameserver            []string
	ProxyServerNameserver []string
	Fallback              []string

	// RespectRules：nameserver / fallback / nameserver-policy 里到 DNS 服务器的连接
	// 是否按 rules 匹配（走代理或直连）。false 时一律直连（绑物理网卡），与历史行为一致。
	// mihomo 要求开启时 proxy-server-nameserver 非空，否则解析代理服务器域名会绕回
	// 自己的 DNS 成环——这里降级成告警而不是拒绝加载。
	RespectRules bool

	FallbackFilter   FallbackFilterConfig
	NameserverPolicy map[string][]string
	Hosts            map[string][]string
	CacheMax         int
}

// FallbackFilterConfig 对应 fallback-filter 段。
type FallbackFilterConfig struct {
	GeoIP     bool
	GeoIPCode string
	IPCIDR    []string
	Domain    []string
}

// Enabled 表示这份配置要不要接管 DNS。
//
// 语义：写了 dns: 段就默认接管（mihomo 里 dns.enable 常被省略），显式 enable: false 才关。
func (d DNSConfig) Enabled() bool {
	if !d.Enable {
		return false
	}
	// 只有 fake-ip-range 之类的空壳配置不算"配了 DNS"：至少得有一个上游或 hosts。
	return len(d.Nameserver) > 0 || len(d.Fallback) > 0 || len(d.Hosts) > 0
}

func parseDNSConfig(raw map[string]any, st *ParseStats) DNSConfig {
	if len(raw) == 0 {
		return DNSConfig{}
	}
	d := DNSConfig{
		Enable:                true,
		Listen:                str(raw, "listen"),
		IPv6:                  boolean(raw, "ipv6"),
		EnhancedMode:          strings.ToLower(str(raw, "enhanced-mode")),
		FakeIPRange:           str(raw, "fake-ip-range"),
		FakeIPFilter:          strList(raw["fake-ip-filter"]),
		DefaultNameserver:     strList(raw["default-nameserver"]),
		Nameserver:            strList(raw["nameserver"]),
		ProxyServerNameserver: strList(raw["proxy-server-nameserver"]),
		Fallback:              strList(raw["fallback"]),
		CacheMax:              num(raw, "cache-max"),
		RespectRules:          boolean(raw, "respect-rules"),
	}
	if _, ok := raw["enable"]; ok {
		d.Enable = boolean(raw, "enable")
	}
	switch d.EnhancedMode {
	case "":
		d.EnhancedMode = "fake-ip"
	case "fake-ip", "redir-host":
	default:
		if st != nil {
			st.Warnings = append(st.Warnings,
				fmt.Sprintf("dns.enhanced-mode=%q 不认识，按 fake-ip 处理", d.EnhancedMode))
		}
		d.EnhancedMode = "fake-ip"
	}

	if m, ok := raw["fallback-filter"].(map[string]any); ok {
		d.FallbackFilter = FallbackFilterConfig{
			GeoIP:     boolean(m, "geoip"),
			GeoIPCode: strings.ToUpper(firstNonEmpty(str(m, "geoip-code"), "CN")),
			IPCIDR:    strList(m["ipcidr"]),
			Domain:    strList(m["domain"]),
		}
	} else if d.FallbackFilter.GeoIPCode == "" {
		d.FallbackFilter.GeoIPCode = "CN"
	}

	if m, ok := raw["nameserver-policy"].(map[string]any); ok {
		d.NameserverPolicy = make(map[string][]string, len(m))
		for k, v := range m {
			if list := strList(v); len(list) > 0 {
				d.NameserverPolicy[k] = list
			}
		}
	}
	if m, ok := raw["hosts"].(map[string]any); ok {
		d.Hosts = make(map[string][]string, len(m))
		for k, v := range m {
			if list := strList(v); len(list) > 0 {
				d.Hosts[strings.ToLower(strings.TrimSuffix(strings.TrimSpace(k), "."))] = list
			}
		}
	}
	if d.CacheMax <= 0 {
		d.CacheMax = 4096
	}
	return d
}
