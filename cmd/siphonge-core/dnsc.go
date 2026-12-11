package main

import (
	"context"
	"log"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/HagimeLab/SiphonGe/internal/config"
	"github.com/HagimeLab/SiphonGe/internal/dnsx"
	"github.com/HagimeLab/SiphonGe/internal/netx"
	"github.com/HagimeLab/SiphonGe/internal/tun"
)

// dnsReloader 是 `dns:` 段热重载用的薄代理。
//
// 为什么要有它：DNS 引擎在启动时构建一次，但引用它的地方有四处——
// netx 的解析钩子、TUN 的 :53 入站、API 的 /dns/query 与 /cache/dns/flush、
// TUN 的 fake-ip-filter。重载时逐处换指针既容易漏，又会有"一半新一半旧"的窗口。
// 这里把"当前引擎"收进一个 atomic.Pointer，四处都只拿这个代理，
// 重载时一次 Swap 全部生效，正在跑的查询继续用旧引擎自己跑完。
type dnsReloader struct {
	deps   dnsx.Deps
	legacy dnsx.Config // 配置里没有 dns: 段时的内置路径（隧道 → 直连兜底）

	cur    atomic.Pointer[dnsx.Engine]
	filter atomic.Pointer[[]string]
	mu     sync.Mutex // 串行化重建，避免两次重载交叉 Swap
}

// set 安装初始引擎与其 fake-ip-filter。
func (h *dnsReloader) set(e *dnsx.Engine, filter []string) {
	h.cur.Store(e)
	f := append([]string(nil), filter...)
	h.filter.Store(&f)
}

// Load 返回当前引擎（可能为 nil，调用方要判空）。
func (h *dnsReloader) Load() *dnsx.Engine { return h.cur.Load() }

// Rebuild 按新配置重建引擎并原子切换。失败只影响 dns 段，不动路由快照。
func (h *dnsReloader) Rebuild(c *config.Config) {
	if c == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()

	var (
		e      *dnsx.Engine
		filter []string
		warns  []string
	)
	if c.DNSOpts.Enabled() {
		dc, w := dnsx.FromConfig(c.DNSOpts, h.deps)
		warns = w
		e = dnsx.New(dc, h.deps)
		filter = c.DNSOpts.FakeIPFilter
	} else {
		e = dnsx.New(h.legacy, h.deps)
	}
	old := h.cur.Swap(e)
	f := append([]string(nil), filter...)
	h.filter.Store(&f)
	// proxy-server-nameserver 变化也要跟着切：配了就用新引擎解析代理服务器域名，
	// 取消配置就退回各平台默认（系统 DNS / SetDNSServer）。
	if len(c.DNSOpts.ProxyServerNameserver) > 0 {
		netx.SetResolverDial(h.ProxyResolverDial)
	} else {
		netx.SetResolverDial(nil)
	}
	for _, w := range warns {
		log.Printf("[DNS 热重载] 告警: %s", w)
	}
	// old 不显式关闭：在途查询还在用它，交给 GC。日志里报一下规模差异便于排障。
	_ = old
	log.Printf("[DNS 热重载] 已切换到新引擎（启用=%v nameserver %d / fallback %d / policy %d / hosts %d / fake-ip-filter %d）",
		c.DNSOpts.Enabled(), len(c.DNSOpts.Nameserver), len(c.DNSOpts.Fallback),
		len(c.DNSOpts.NameserverPolicy), len(c.DNSOpts.Hosts), len(filter))
}

// FakeIPFilter 每次现取，供热重载后的 TUN 判定使用。
func (h *dnsReloader) FakeIPFilter() []string {
	if p := h.filter.Load(); p != nil {
		return *p
	}
	return nil
}

// LookupIP 给 netx 的解析钩子用（DIRECT 拨号 + TUNBridge 反查）。
func (h *dnsReloader) LookupIP(ctx context.Context, host string) ([]netip.Addr, error) {
	e := h.cur.Load()
	if e == nil {
		return nil, errNoDNS
	}
	return e.LookupIP(ctx, host)
}

// HostsAnswer / Resolve 满足 tun.Engine。
func (h *dnsReloader) HostsAnswer(q []byte) []byte {
	e := h.cur.Load()
	if e == nil {
		return nil
	}
	return e.HostsAnswer(q)
}

func (h *dnsReloader) Resolve(ctx context.Context, q []byte, dst netip.AddrPort) ([]byte, dnsx.Source) {
	e := h.cur.Load()
	if e == nil {
		return nil, dnsx.SourceFail
	}
	return e.Resolve(ctx, q, dst)
}

// ProxyResolverDial 给 netx.SetResolverDial 用：解析代理服务器域名（proxy-server-nameserver）。
// 每次现取当前引擎：热重载改了 proxy-server-nameserver 立刻生效。
func (h *dnsReloader) ProxyResolverDial(ctx context.Context, network, address string) (net.Conn, error) {
	e := h.cur.Load()
	if e == nil {
		return nil, errNoDNS
	}
	return e.ProxyResolverDial(ctx, network, address)
}

// Query / FlushCache / CacheLen 满足 api.DNSQuerier。
func (h *dnsReloader) Query(ctx context.Context, name string, qtype uint16) ([]dnsx.Answer, int, error) {
	e := h.cur.Load()
	if e == nil {
		return nil, 0, errNoDNS
	}
	return e.Query(ctx, name, qtype)
}

func (h *dnsReloader) FlushCache() int {
	e := h.cur.Load()
	if e == nil {
		return 0
	}
	return e.FlushCache()
}

func (h *dnsReloader) CacheLen() int {
	e := h.cur.Load()
	if e == nil {
		return 0
	}
	return e.CacheLen()
}

var errNoDNS = &dnsErr{"dns 引擎未初始化"}

type dnsErr struct{ s string }

func (e *dnsErr) Error() string { return e.s }

// dnsListen 管 `dns.listen` 的独立 UDP/TCP 服务。
//
// 为什么单独抽一个：热重载时端口可能不变、也可能变，而"先开新再关旧"在
// 端口相同、地址不同（127.0.0.1:1053 → 0.0.0.0:1053）时必撞
// address already in use，所以这里统一串行化成"先关旧、再绑新"。
// 同时记住上次尝试过的地址，避免同一个坏地址在每次热重载时刷一遍同样的错误。
type dnsListen struct {
	mu    sync.Mutex
	srv   *dnsx.Server
	tried string
	last  string // 上次的失败原因，仅用于"只在变化时打日志"
}

// Apply 让监听器对齐配置里的 dns.listen：地址没变就什么都不做。
func (d *dnsListen) Apply(addr string, r dnsx.Resolver) {
	d.mu.Lock()
	defer d.mu.Unlock()
	addr = strings.TrimSpace(addr)
	if addr == d.tried {
		return // 同一地址（已起或已失败过）不重复绑定
	}
	// 先关旧：端口可能相同，先开后关会 address already in use。
	if d.srv != nil {
		_ = d.srv.Close()
		d.srv = nil
	}
	d.tried = addr
	if addr == "" {
		return // 没配就不监听，用 TUN 内联 / API 那条路径
	}
	srv, err := dnsx.StartListen(addr, r, log.Printf)
	if err != nil {
		// 起不来只影响这一个可选入口，不能让内核退出：把原因说清楚，等配置改对再重试。
		log.Printf("[DNS] listen %s 启动失败: %v", addr, err)
		d.last = err.Error()
		return
	}
	d.srv = srv
	d.last = ""
}

// Close 退出时收尾。
func (d *dnsListen) Close() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.srv != nil {
		_ = d.srv.Close()
		d.srv = nil
	}
	d.tried = ""
}

// sniffCfgFrom 把 config 的 sniffer 段翻译成 TUN 侧执行形态。
//
// 没写 sniffer: 段时沿用 -tun-sniff 开关 + 内置端口（等价于 v1 的嗅探行为）；
// 写了就完全按配置走，enable: false 也尊重。
func sniffCfgFrom(c *config.Config, fallbackOn bool) tun.SniffConfig {
	if c != nil && c.HasSniffer {
		s := c.Sniffer
		out := tun.SniffConfig{
			Enable:              s.Enable,
			OverrideDestination: s.OverrideDestination,
			ForceDNSMapping:     s.ForceDNSMapping,
			ParsePureIP:         s.ParsePureIP,
			TLSPorts:            s.TLSPorts,
			HTTPPorts:           s.HTTPPorts,
			QUICPorts:           s.QUICPorts,
			TLSOverride:         s.TLSOverride,
			HTTPOverride:        s.HTTPOverride,
			QUICOverride:        s.QUICOverride,
			SkipDomain:          s.SkipDomain,
			ForceDomain:         s.ForceDomain,
		}
		// CIDR 在这里编译一次：这段在每条连接的首包路径上跑，不能每次现解析字符串。
		for _, item := range s.SkipSrcAddress {
			if p, err := netip.ParsePrefix(strings.TrimSpace(item)); err == nil {
				out.SkipSrcPrefixes = append(out.SkipSrcPrefixes, p)
			} else {
				log.Printf("[sniffer] skip-src-address 里的 %q 不是 CIDR，已忽略", item)
			}
		}
		for _, item := range s.SkipDstAddress {
			if p, err := netip.ParsePrefix(strings.TrimSpace(item)); err == nil {
				out.SkipDstPrefixes = append(out.SkipDstPrefixes, p)
			} else {
				log.Printf("[sniffer] skip-dst-address 里的 %q 不是 CIDR，已忽略", item)
			}
		}
		return out
	}
	d := tun.DefaultSniffConfig()
	d.Enable = fallbackOn
	return d
}
