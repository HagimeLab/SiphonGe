package tun

import (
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

	// 只在对应协议端口上嗅探（TLS/HTTP 两套，mihomo 口径）。
	TLSPorts  []int
	HTTPPorts []int

	// SkipDomain 命中即不嗅探（读完首包也丢掉域名，只按 IP 走）。
	// ForceDomain 命中即强制把域名当拨号目标，无视 override-destination。
	SkipDomain  []string
	ForceDomain []string
}

// DefaultSniffConfig 是内置默认（等价于 mihomo 没写 sniffer 段时的行为）。
func DefaultSniffConfig() SniffConfig {
	return SniffConfig{
		Enable:              true,
		OverrideDestination: true,
		TLSPorts:            []int{443, 8443},
		HTTPPorts:           []int{80, 8080},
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
// host 非空说明 fake-ip 已经反查出了域名，再读一遍纯属浪费 200ms；
// 端口不在列表里时，服务端先说话的协议（SSH/SMTP）会白等一个超时。
func (s SniffConfig) wantSniff(host string, port uint16) bool {
	if !s.Enable || host != "" {
		return false
	}
	p := int(port)
	return containsPort(s.TLSPorts, p) || containsPort(s.HTTPPorts, p)
}

// Skipped 判断嗅探出的域名是否属于 skip-domain（命中就当没嗅到）。
func (s SniffConfig) Skipped(host string) bool {
	return matchAny(s.SkipDomain, host)
}

// Forced 判断域名是否属于 force-domain（命中即强制按域名拨号）。
func (s SniffConfig) Forced(host string) bool {
	return matchAny(s.ForceDomain, host)
}

// Override 综合 override-destination 与 skip/force 名单，决定这条连接要不要按域名拨。
func (s SniffConfig) Override(host string) bool {
	if host == "" {
		return false
	}
	if s.Skipped(host) {
		return false
	}
	if s.Forced(host) {
		return true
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
