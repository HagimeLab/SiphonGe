package config

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// SnifferConfig 是 `sniffer:` 段的强类型表示（mihomo 同名字段）。
//
// 与 dns 段同样的取舍：字段名带连字符、端口允许 int / 字符串 / 范围 / 列表混写，
// 统一在这里归一；坏值降级成 Warnings，不让整个内核起不来。
type SnifferConfig struct {
	Enable bool
	// OverrideDestination：嗅探出域名后，拨号目标是否换成域名。
	// true（默认）= mihomo 默认行为；false = 域名只用于规则分流，拨号仍按原 dst IP。
	OverrideDestination bool

	// ForceDNSMapping：对已经有 DNS 映射域名的连接（fake-ip 反查 / redir-host）也强制嗅探，
	// 并用嗅探结果覆盖映射域名。mihomo 同名开关，默认 false。
	ForceDNSMapping bool
	// ParsePureIP：对没有任何域名上下文的纯 IP 流量也嗅探。
	// 本实现默认 true（历史行为就是"纯 IP 就嗅探"），显式写 false 才关。
	ParsePureIP bool

	// 只在对应的协议端口上嗅探。默认 TLS 443/8443、HTTP 80/8080、QUIC 443。
	TLSPorts  []int
	HTTPPorts []int
	QUICPorts []int

	// 协议级 override-destination：nil 表示沿用全局值（mihomo 的 sniff.<PROTO>.override-destination）。
	TLSOverride  *bool
	HTTPOverride *bool
	QUICOverride *bool

	// SkipDomain：命中就不嗅探（例如本就按 IP 分流的服务）。
	// ForceDomain：命中就强制嗅探，忽略端口判断。
	SkipDomain  []string
	ForceDomain []string

	// 来源 / 目标地址命中这些 CIDR 就跳过嗅探（mihomo 的 skip-src-address / skip-dst-address）。
	SkipSrcAddress []string
	SkipDstAddress []string
}

// Enabled 表示要不要在 TUN 侧做首包嗅探。
func (s SnifferConfig) Enabled() bool { return s.Enable }

// defaultSniffer 返回 mihomo 的默认端口集合。
func defaultSniffer() SnifferConfig {
	return SnifferConfig{
		Enable:              true,
		OverrideDestination: true,
		ParsePureIP:         true,
		TLSPorts:            []int{443, 8443},
		HTTPPorts:           []int{80, 8080},
		QUICPorts:           []int{443},
	}
}

func parseSniffer(raw map[string]any, st *ParseStats) SnifferConfig {
	s := defaultSniffer()
	if raw == nil {
		return SnifferConfig{}
	}
	// 写了 sniffer: 段就默认开（mihomo 里 enable 常被省略），显式 enable: false 才关。
	if v, ok := raw["enable"]; ok && v != nil {
		s.Enable = boolean(raw, "enable")
	}
	if v, ok := raw["override-destination"]; ok && v != nil {
		s.OverrideDestination = boolean(raw, "override-destination")
	}
	if v, ok := raw["force-dns-mapping"]; ok && v != nil {
		s.ForceDNSMapping = boolean(raw, "force-dns-mapping")
	}
	if v, ok := raw["parse-pure-ip"]; ok && v != nil {
		s.ParsePureIP = boolean(raw, "parse-pure-ip")
	}
	s.SkipDomain = strList(raw["skip-domain"])
	s.ForceDomain = strList(raw["force-domain"])
	s.SkipSrcAddress = strList(raw["skip-src-address"])
	s.SkipDstAddress = strList(raw["skip-dst-address"])

	// sniff.TLS / HTTP / QUIC 三段：键名大小写在不同配置里不一致（TLS / tls）。
	if sub, ok := raw["sniff"].(map[string]any); ok {
		for k, v := range sub {
			proto := strings.ToUpper(k)
			m, ok := v.(map[string]any)
			if !ok {
				continue
			}
			// 协议级 override-destination：显式写了才覆盖全局。
			if ov, has := m["override-destination"]; has && ov != nil {
				b := boolean(m, "override-destination")
				switch proto {
				case "TLS":
					s.TLSOverride = &b
				case "HTTP":
					s.HTTPOverride = &b
				case "QUIC":
					s.QUICOverride = &b
				}
			}
			pv, has := m["ports"]
			if !has {
				continue
			}
			ports, bad := parsePortList(pv)
			for _, b := range bad {
				st.Warnings = append(st.Warnings, fmt.Sprintf("sniffer.sniff.%s.ports 里的 %q 无法解析，已忽略", k, b))
			}
			if len(ports) == 0 {
				continue
			}
			switch proto {
			case "TLS":
				s.TLSPorts = ports
			case "HTTP":
				s.HTTPPorts = ports
			case "QUIC":
				s.QUICPorts = ports
			default:
				// 其它协议（如 SSH 之类）本内核不做嗅探，配置里出现不算错，静默收下。
			}
		}
	}
	return s
}

// parsePortList 把 [80, "8080-8880", 443] 这种混写展开成端口集合（去重、排序）。
// 返回无法解析的原始项，供上层拼告警。
func parsePortList(v any) ([]int, []string) {
	var raw []any
	switch t := v.(type) {
	case []any:
		raw = t
	default:
		raw = []any{v}
	}
	seen := map[int]struct{}{}
	var out []int
	var bad []string
	add := func(p int) {
		if p <= 0 || p > 65535 {
			return
		}
		if _, ok := seen[p]; ok {
			return
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}
	for _, e := range raw {
		switch t := e.(type) {
		case int:
			add(t)
		case int64:
			add(int(t))
		case float64:
			add(int(t))
		case string:
			str := strings.TrimSpace(t)
			if i := strings.IndexByte(str, '-'); i > 0 {
				lo, err1 := strconv.Atoi(strings.TrimSpace(str[:i]))
				hi, err2 := strconv.Atoi(strings.TrimSpace(str[i+1:]))
				if err1 != nil || err2 != nil || lo > hi || hi-lo > 65535 {
					bad = append(bad, t)
					continue
				}
				for p := lo; p <= hi; p++ {
					add(p)
				}
				continue
			}
			p, err := strconv.Atoi(str)
			if err != nil {
				bad = append(bad, t)
				continue
			}
			add(p)
		default:
			bad = append(bad, fmt.Sprint(e))
		}
	}
	sort.Ints(out)
	return out, bad
}
