package tun

import (
	"net/netip"

	"github.com/HagimeLab/SiphonGe/internal/dnsx"
)

// SniffConfig 是 `sniffer:` 段在 TUN 侧的执行形态。
//
// 为什么单独一个类型而不是把字段摊进 Config：嗅探策略会在热重载时换，
// 而 Config 里其它字段（网卡名、MTU、网段）换了就得重建网卡；分开才好按需替换。
type SniffConfig struct {
	// Enable 总开关。
	Enable bool
	// OverrideDestination：嗅探出的域名是否作为拨号目标。
	// true（默认）= 交给出站按域名拨（代理落地机自己解析）；
	// false = 域名只用于规则分流，拨号仍用原来的 dst IP。
	OverrideDestination bool

	// ForceDNSMapping：已有 DNS 映射域名（fake-ip 反查）的连接也强制嗅探并覆盖。
	ForceDNSMapping bool
	// ParsePureIP：没有任何域名上下文的纯 IP 也嗅探（本实现默认开）。
	ParsePureIP bool

	// 只在对应协议端口上嗅探（TLS/HTTP 用于 TCP，QUIC 用于 UDP）。
	TLSPorts  []int
	HTTPPorts []int
	QUICPorts []int

	// 协议级 override-destination：nil 表示沿用全局值。
	TLSOverride  *bool
	HTTPOverride *bool
	QUICOverride *bool

	// SkipDomain 命中即不嗅探（读完首包也丢掉域名，只按 IP 走）。
	// ForceDomain 命中即强制把域名当拨号目标，无视 override-destination。
	SkipDomain  []string
	ForceDomain []string

	// 源 / 目的地址命中这些前缀就完全跳过嗅探（mihomo 的 skip-src-address / skip-dst-address）。
	// 编译成前缀而不是留字符串：这段在每条连接的首包路径上跑。
	SkipSrcPrefixes []netip.Prefix
	SkipDstPrefixes []netip.Prefix
}

// DefaultSniffConfig 是内置默认（等价于 mihomo 没写 sniffer 段时的行为）。
func DefaultSniffConfig() SniffConfig {
	return SniffConfig{
		Enable:              true,
		OverrideDestination: true,
		ParsePureIP:         true,
		TLSPorts:            []int{443, 8443},
		HTTPPorts:           []int{80, 8080},
		QUICPorts:           []int{443},
	}
}

// sniffer 取当前生效的嗅探策略（热重载后立刻换）。
func (t *Tun) sniffer() SniffConfig {
	if t.cfg.SnifferFn != nil {
		return t.cfg.SnifferFn()
	}
	return t.cfg.Sniffer
}

// wantSniff 判断这条连接要不要读首包。
//
// 判断顺序对齐 mihomo：
//  1. 总开关关 → 不嗅；
//  2. 源 / 目的地址命中 skip-src-address / skip-dst-address → 不嗅；
//  3. 已有 DNS 映射域名（fake-ip 反查）且没开 force-dns-mapping → 不嗅（省 200ms）；
//  4. 纯 IP 且 parse-pure-ip 关了 → 不嗅；
//  5. 端口不在 TLS/HTTP 列表里 → 不嗅（服务端先说话的协议会白等超时）。
func (s SniffConfig) wantSniff(host string, src, dst netip.AddrPort, tcp bool) bool {
	if !s.Enable {
		return false
	}
	if s.skipAddr(s.SkipSrcPrefixes, src.Addr()) || s.skipAddr(s.SkipDstPrefixes, dst.Addr()) {
		return false
	}
	if host != "" && !s.ForceDNSMapping {
		return false
	}
	if host == "" && !s.ParsePureIP {
		return false
	}
	p := int(dst.Port())
	if tcp {
		return containsPort(s.TLSPorts, p) || containsPort(s.HTTPPorts, p)
	}
	return containsPort(s.QUICPorts, p)
}

func (s SniffConfig) skipAddr(list []netip.Prefix, ip netip.Addr) bool {
	if len(list) == 0 || !ip.IsValid() {
		return false
	}
	ip = ip.Unmap()
	for _, pfx := range list {
		if pfx.Contains(ip) {
			return true
		}
	}
	return false
}

// Skipped 判断嗅探出的域名是否属于 skip-domain（命中就当没嗅到）。
func (s SniffConfig) Skipped(host string) bool {
	return matchAny(s.SkipDomain, host)
}

// Forced 判断域名是否属于 force-domain（命中即强制按域名拨号）。
func (s SniffConfig) Forced(host string) bool {
	return matchAny(s.ForceDomain, host)
}

// Override 综合 override-destination（含协议级覆盖）与 skip/force 名单，
// 决定这条连接要不要按嗅探出的域名拨。proto 取 "tls" / "http" / "quic"。
func (s SniffConfig) Override(proto, host string) bool {
	if host == "" {
		return false
	}
	if s.Skipped(host) {
		return false
	}
	if s.Forced(host) {
		return true
	}
	switch proto {
	case "tls":
		if s.TLSOverride != nil {
			return *s.TLSOverride
		}
	case "http":
		if s.HTTPOverride != nil {
			return *s.HTTPOverride
		}
	case "quic":
		if s.QUICOverride != nil {
			return *s.QUICOverride
		}
	}
	return s.OverrideDestination
}

func matchAny(patterns []string, host string) bool {
	if host == "" {
		return false
	}
	for _, p := range patterns {
		if dnsx.MatchDomain(p, host) {
			return true
		}
	}
	return false
}

func containsPort(list []int, p int) bool {
	for _, v := range list {
		if v == p {
			return true
		}
	}
	return false
}
