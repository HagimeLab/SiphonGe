package dnsx

import (
	"context"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/HagimeLab/SiphonGe/internal/config"
)

// FromConfig 把 config.DNSConfig 转成引擎配置，返回需要上报给用户的告警。
//
// 容错原则与 mihomo 一致：单个字段写错只降级该字段，不让整份配置起不来——
// 用户是从别处拷来的 YAML，一个拼错的 ipcidr 不该让内核拒绝启动。
func FromConfig(c config.DNSConfig, deps Deps) (Config, []string) {
	var warns []string
	cfg := Config{
		Nameservers:        c.Nameserver,
		Fallback:           c.Fallback,
		DefaultNameservers: c.DefaultNameserver,
		ProxyNameservers:   c.ProxyServerNameserver,
		RespectRules:       c.RespectRules,
		Hosts:              c.Hosts,
		CacheMax:           c.CacheMax,
		TTLMax:             2 * time.Minute,
		NegTTL:             10 * time.Second,
	}

	ff := FallbackFilter{
		GeoIP:     c.FallbackFilter.GeoIP,
		GeoIPCode: c.FallbackFilter.GeoIPCode,
		Domain:    c.FallbackFilter.Domain,
	}
	if ff.GeoIPCode == "" {
		ff.GeoIPCode = "CN"
	}
	for _, s := range c.FallbackFilter.IPCIDR {
		p, err := netip.ParsePrefix(strings.TrimSpace(s))
		if err != nil {
			warns = append(warns, fmt.Sprintf("dns.fallback-filter.ipcidr %q 非法，已忽略", s))
			continue
		}
		ff.IPCIDR = append(ff.IPCIDR, p.Masked())
	}
	// geoip 打开但没有国家数据（没加载 geoip.dat）时，污染判定会永远不命中，
	// 用户会以为 fallback 在工作。这里明确告警一次。
	if ff.GeoIP && deps.CountryPrefixes == nil {
		warns = append(warns, "dns.fallback-filter.geoip 已开启但没加载 geoip.dat，geoip 污染判定不生效")
	}
	cfg.FallbackFilter = ff

	// nameserver-policy：map 在解析阶段已经丢了顺序，这里按"最长那一项"的长度从长到短排，
	// 保证更具体的规则先命中（"+.a.example.com" 先于 "+.example.com"），结果确定。
	// 一个键可以写多项（逗号分隔），所以取最长项而不是整串长度。
	if len(c.NameserverPolicy) > 0 {
		keys := make([]string, 0, len(c.NameserverPolicy))
		for k := range c.NameserverPolicy {
			keys = append(keys, k)
		}
		weight := func(k string) int {
			longest := 0
			for _, one := range SplitPolicyKey(k) {
				if len(one) > longest {
					longest = len(one)
				}
			}
			return longest
		}
		sort.Slice(keys, func(i, j int) bool {
			if wi, wj := weight(keys[i]), weight(keys[j]); wi != wj {
				return wi > wj
			}
			return keys[i] < keys[j]
		})
		for _, k := range keys {
			cfg.Policy = append(cfg.Policy, [2]any{k, c.NameserverPolicy[k]})
		}
	}

	// respect-rules：到 DNS 服务器的连接按 rules 拨。三个前置条件缺一个都会让功能
	// "看着开了实际没生效"，所以逐条告警（不拒绝启动：DNS 是可选链路）：
	//   1. 没注入 RuleDial（路由还没建好 / 没接）；
	//   2. 没配 proxy-server-nameserver —— 解析代理服务器域名会绕回自己的 DNS 成环；
	//   3. nameserver 里只有裸 udp 上游 —— 我们的 UDP 上游不经过 rules（与 mihomo 一致，
	//      它也只对 stream 类上游走 proxy adapter）。
	if cfg.RespectRules {
		if deps.RuleDial == nil {
			warns = append(warns, "dns.respect-rules 已开启但未接上路由，DNS 上游仍将直连")
		}
		if len(cfg.ProxyNameservers) == 0 {
			warns = append(warns, "dns.respect-rules 已开启但没配 proxy-server-nameserver，代理服务器域名解析可能绕回本机 DNS（建议配一组纯 IP 上游）")
		}
	}

	// DoH/DoT 的主机名必须先解析：没配 default-nameserver 就给一组纯 IP 兜底，
	// 否则第一次解析 DoH 域名时会退到 netx.Resolve（系统 DNS），在 TUN 下多绕一圈。
	if len(cfg.DefaultNameservers) == 0 && needsBootstrap(cfg.Nameservers, cfg.Fallback) {
		cfg.DefaultNameservers = []string{"223.5.5.5", "119.29.29.29"}
		warns = append(warns, "dns 里用了 https:// 或 tls:// 上游但没配 default-nameserver，已用内置 223.5.5.5 / 119.29.29.29 做 bootstrap")
	}

	return cfg, warns
}

func needsBootstrap(lists ...[]string) bool {
	for _, list := range lists {
		for _, s := range list {
			s = strings.ToLower(strings.TrimSpace(s))
			if strings.HasPrefix(s, "https://") || strings.HasPrefix(s, "tls://") {
				return true
			}
		}
	}
	return false
}

// bootstrap 用 default-nameserver（纯 IP 的 UDP 上游）解析 DoH/DoT 的主机名。
// 没有可用 default-nameserver 时交给 netx.Resolve（物理网卡绑定的系统解析）。
func (e *Engine) bootstrap(ctx context.Context, host string) ([]netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{ip}, nil
	}
	for _, u := range e.boot {
		if u.spec.Scheme != "udp" {
			continue
		}
		if !u.ready(ctx, &Deps{}) {
			continue
		}
		q := NewQuery(host, TypeA)
		if q == nil {
			return nil, errBadName
		}
		ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		resp := u.exchangeUDP(ctx, q)
		cancel()
		if resp == nil {
			continue
		}
		var out []netip.Addr
		for _, a := range Answers(resp) {
			if a.IP.IsValid() {
				out = append(out, a.IP)
			}
		}
		if len(out) > 0 {
			return out, nil
		}
	}
	return nil, fmt.Errorf("bootstrap %q 失败（default-nameserver 不可用）", host)
}
