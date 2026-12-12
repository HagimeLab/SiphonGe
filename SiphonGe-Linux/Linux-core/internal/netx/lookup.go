package netx

import (
	"context"
	"net/netip"
	"sync"
)

// Lookup 是"应用侧域名解析"的统一入口，和 Resolve（系统解析器 + 物理网卡绑定）分开。
//
// 为什么必须分成两个函数：
//
//	Resolve 被 DNS 引擎自己的 bootstrap、节点探测、订阅下载用着——它们绝不能回头问
//	DNS 引擎，否则"解析要解析"就成环了。Lookup 只给**直连流量**用（Direct 出站、
//	TUNBridge 反查），它优先把活交给注入的 DNS 引擎（DoH/DoT/fallback-filter/policy
//	全都生效），引擎没注入或解析失败时才退回 Resolve。
//
//	代理出站（SS/VLESS/VMess/Trojan/Hy2/TUIC）不用 Lookup：它们把 host:port 写进
//	协议头交给落地机解析，本地提前解成 IP 会让 CDN/GeoDNS 按本地位置分配、按 Host
//	分流的服务端只看得到 IP。
type LookupFunc func(ctx context.Context, host string) ([]netip.Addr, error)

var (
	lookupMu sync.RWMutex
	lookupFn LookupFunc
)

// SetLookup 注入解析实现（由 dnsx.Engine 提供）。传 nil 恢复系统解析。
func SetLookup(fn LookupFunc) {
	lookupMu.Lock()
	lookupFn = fn
	lookupMu.Unlock()
}

type lookupBypassKey struct{}

// WithoutLookup 标记"这次解析发生在 DNS 引擎内部，不要再问引擎"。
//
// 目前引擎只用 Resolve（不带钩子），这个函数是给未来引擎内部要走 Lookup 的地方
// 留的保险；有它就不存在"钩子调到自己"的死循环。
func WithoutLookup(ctx context.Context) context.Context {
	return context.WithValue(ctx, lookupBypassKey{}, true)
}

// Lookup 解析域名：IP 字面量直接返回；有引擎回调就先用，失败退回系统解析。
//
// 返回值已 Unmap（IPv4 映射地址还原成 4 字节形式），调用方可以直接 AsSlice。
func Lookup(ctx context.Context, host string) ([]netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{ip.Unmap()}, nil
	}
	lookupMu.RLock()
	fn := lookupFn
	lookupMu.RUnlock()
	if fn != nil && ctx.Value(lookupBypassKey{}) == nil {
		if addrs, err := fn(WithoutLookup(ctx), host); err == nil && len(addrs) > 0 {
			out := make([]netip.Addr, 0, len(addrs))
			for _, a := range addrs {
				out = append(out, a.Unmap())
			}
			return out, nil
		}
	}
	return Resolve(ctx, host)
}

// PreferIPv4 从候选里挑一个适合这条连接的地址：网络只支持 v4 时挑 v4，
// 只支持 v6 时挑 v6，其余按原顺序取第一个。
func PreferIPv4(addrs []netip.Addr, network string) (netip.Addr, bool) {
	if len(addrs) == 0 {
		return netip.Addr{}, false
	}
	want4 := network == "tcp4" || network == "udp4"
	want6 := network == "tcp6" || network == "udp6"
	for _, a := range addrs {
		switch {
		case want4 && a.Is4():
			return a, true
		case want6 && !a.Is4():
			return a, true
		}
	}
	if want4 || want6 {
		return netip.Addr{}, false
	}
	return addrs[0], true
}
