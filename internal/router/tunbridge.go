package router

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/HagimeLab/SiphonGe/internal/netx"
	"github.com/HagimeLab/SiphonGe/internal/outbound"
	"github.com/HagimeLab/SiphonGe/internal/procinfo"
	"github.com/HagimeLab/SiphonGe/internal/rule"
	"github.com/HagimeLab/SiphonGe/internal/track"
	"github.com/HagimeLab/SiphonGe/internal/tun"
)

// TUNBridge 把 TUN 里的每一条连接接到路由上：
// 用目的地址（fake-ip 时用反查出来的域名）构造匹配上下文 → 选路拿租约 → 拨号 → 把租约绑到连接生命周期。
//
// 这样 TUN 和 Mixed 入站走的是**同一套规则与同一套出站**，
// 不会出现"浏览器走代理是一个节点、游戏走 TUN 是另一个节点"的割裂。
type TUNBridge struct {
	R *Router

	// 域名 → 真实 IP 的短缓存。fake-ip 场景下 DstIP 是假的，
	// 而 GEOIP / IP-CIDR 规则（本机订阅 123 + 11 + 2 条）必须拿真 IP 才能判对，
	// 所以按域名解析一次，5 分钟内复用。解析走 netx.Resolve（绑物理网卡，不会回环进 TUN）。
	mu  sync.Mutex
	ips map[string]dnsIP
	// pending 合并同域名的并发解析：一个页面几十个请求同时打到同一个新域名时，
	// 只该发一次 DNS。后来的等前一个出结果，超时上限由解析本身（3s）兜住。
	pending map[string]*resolveCall
}

type resolveCall struct {
	done chan struct{}
	ip   netip.Addr
}

type dnsIP struct {
	ip  netip.Addr
	exp time.Time
}

var _ tun.Handler = (*TUNBridge)(nil)

func (b *TUNBridge) resolve(host string) netip.Addr {
	b.mu.Lock()
	if e, ok := b.ips[host]; ok && time.Now().Before(e.exp) {
		b.mu.Unlock()
		return e.ip
	}
	if c := b.pending[host]; c != nil {
		b.mu.Unlock()
		<-c.done // 最多等 3 秒（解析自己的超时），比并发打一遍 DNS 便宜
		return c.ip
	}
	c := &resolveCall{done: make(chan struct{})}
	if b.pending == nil {
		b.pending = make(map[string]*resolveCall, 8)
	}
	b.pending[host] = c
	b.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	var ip netip.Addr
	// 优先问 DNS 引擎（DoH/fallback-filter/policy 全生效），没注入或失败退回物理网卡解析。
	if addrs, err := netx.Lookup(ctx, host); err == nil && len(addrs) > 0 {
		ip = addrs[0]
	}

	b.mu.Lock()
	delete(b.pending, host)
	if ip.IsValid() {
		if b.ips == nil {
			b.ips = make(map[string]dnsIP, 256)
		}
		if len(b.ips) > 8192 {
			// 只清过期项；一个都没过期才整表回卷（缓存可丢，但别每次都丢）
			now := time.Now()
			for k, v := range b.ips {
				if !now.Before(v.exp) {
					delete(b.ips, k)
				}
			}
			if len(b.ips) > 8192 {
				b.ips = make(map[string]dnsIP, 256)
			}
		}
		b.ips[host] = dnsIP{ip: ip, exp: time.Now().Add(5 * time.Minute)}
	}
	c.ip = ip
	b.mu.Unlock()
	close(c.done)
	return ip
}

// target 生成真正要拨的目标：byHost 为真时拨域名（由出站或直连自己解析），
// 否则拨原始 IP —— 域名只用于规则分流（sniffer.override-destination: false）。
// 是否 byHost 由 TUN 侧判定后传下来，这里不再重复读配置。
func targetOf(dst netip.AddrPort, host string, byHost bool) string {
	if byHost && host != "" {
		return net.JoinHostPort(host, strconv.Itoa(int(dst.Port())))
	}
	return dst.String()
}

// fillDst 把目的地址填进匹配上下文（4 字节 / 16 字节，规则引擎按长度区分 IPv4/IPv6）。
func fillDst(c *rule.Ctx, a netip.Addr) {
	ip := a.Unmap()
	if ip.Is4() {
		c.DstIP = ip.AsSlice()
		return
	}
	a16 := ip.As16()
	c.DstIP = a16[:]
}

// route 选路，并返回给面板看的决策。域名场景走两段：
//
//	第一段：不带 DstIP 直接匹配。命中的规则前面没有 IP 类规则时，结果就是最终结果，
//	        一次 DNS 都不用做（被墙域名的系统解析要 2 秒超时才失败，白等）。
//	第二段：命中位置之前存在 GEOIP/IP-CIDR 这类规则，必须拿真 IP 才能判对，
//	        解析一次（5 分钟缓存）后重新匹配。
func (b *TUNBridge) route(src, dst netip.AddrPort, host, network string) (*outbound.Lease, *track.Decision) {
	c := &rule.Ctx{Network: network, DstPort: dst.Port(), Host: host, Inbound: "TUN"}
	if src.IsValid() {
		// TUN 侧拿到的是 app 真实的源端点，正好能反查出是哪个进程发的包，
		// 让 PROCESS-NAME / PROCESS-PATH 在全局接管路径上生效。
		c.SrcPort = src.Port()
		if src.Addr().Is4() {
			a := src.Addr().As4()
			c.SrcIP = a[:]
		} else {
			a := src.Addr().As16()
			c.SrcIP = a[:]
		}
		if network == "udp" {
			if p, ok := procinfo.LookupUDP(src); ok {
				c.Process = p
			}
		} else if p, ok := procinfo.LookupTCP(src); ok {
			c.Process = p
		}
	}
	if host == "" {
		fillDst(c, dst.Addr())
		return b.R.Decide(c)
	}

	first, idx, d := b.R.DecideIdx(c)
	if idx >= 0 && !b.R.NeedsIPBefore(idx) {
		return first, d
	}
	first.Release()

	if real := b.resolve(host); real.IsValid() {
		fillDst(c, real)
	}
	return b.R.Decide(c)
}

func addrString(a netip.Addr) string {
	if !a.IsValid() {
		return ""
	}
	return a.Unmap().String()
}

func (b *TUNBridge) DialTCP(ctx context.Context, src, dst netip.AddrPort, host string, byHost bool) (net.Conn, func(), error) {
	ls, d := b.route(src, dst, host, "tcp")
	if ls == nil {
		return nil, nil, fmt.Errorf("没有可用出站")
	}
	conn, err := ls.OB.Dial(ctx, "tcp", targetOf(dst, host, byHost))
	if err != nil {
		ls.Release()
		return nil, nil, fmt.Errorf("%s: %w", ls.OB.Tag(), err)
	}
	tc := track.Default().Add(track.Meta{
		Network:  "tcp",
		Type:     "TUN",
		SrcIP:    addrString(src.Addr()),
		SrcPort:  src.Port(),
		DstIP:    addrString(dst.Addr()),
		DstPort:  dst.Port(),
		Host:     host,
		Decision: *d,
	}, func() error { return conn.Close() })
	// TUN 侧只拿得到远端连接：写 = 上行，读 = 下行。
	wrapped := track.WrapRemote(conn, tc)
	release := func() {
		tc.Done()
		ls.Release()
	}
	return wrapped, release, nil
}

func (b *TUNBridge) OpenUDP(ctx context.Context, src, dst netip.AddrPort, host string, byHost bool) (tun.UDPSession, func(), error) {
	ls, d := b.route(src, dst, host, "udp")
	if ls == nil {
		return nil, nil, fmt.Errorf("没有可用出站")
	}
	uo, ok := ls.OB.(outbound.UDPOutbound)
	if !ok {
		ls.Release()
		return nil, nil, fmt.Errorf("出站 %s 不支持 UDP", ls.OB.Tag())
	}
	s, err := uo.OpenUDP(ctx)
	if err != nil {
		ls.Release()
		return nil, nil, fmt.Errorf("%s: %w", ls.OB.Tag(), err)
	}
	tc := track.Default().Add(track.Meta{
		Network:  "udp",
		Type:     "TUN-UDP",
		SrcIP:    addrString(src.Addr()),
		SrcPort:  src.Port(),
		DstIP:    addrString(dst.Addr()),
		DstPort:  dst.Port(),
		Host:     host,
		Decision: *d,
	}, func() error { return s.Close() })
	wrapped := track.WrapSession(s, tc)
	release := func() {
		tc.Done()
		ls.Release()
	}
	return wrapped, release, nil
}
