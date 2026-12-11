package tun

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"

	"github.com/HagimeLab/SiphonGe/internal/dnsx"
	"github.com/HagimeLab/SiphonGe/internal/netx"
)

// TUN 模式下的 DNS 处理（入站侧）。
//
// 分工：
//   - 本文件只管**入站**：抓 :53（UDP 与 TCP）、限流、把报文交给解析引擎、把应答写回应用；
//   - 真正的解析（hosts / 策略选上游 / DoH / DoT / 缓存 / single-flight / fallback 污染判定）
//     全部在 internal/dnsx，那里可以脱离 TUN 单测；
//   - fake-ip 池留在本包：反查跑在 handleTCP 热路径上，/cache/fakeip/flush 也挂在 Tun 上。
//
// 背景（实测踩出来的）：TUN 把 /1 抓进来以后，Windows 的 DNS 客户端会拿它自己那套
// DNS 服务器（223.5.5.5 / 119.29.29.29）狂问；每次问都是新的源端口 = 新的 UDP 会话 =
// 一次完整"开端点 + 拨节点 + 转发"。一次没及时回包系统就换端口重试，放大到
// 1400 查询/秒、8000+ 会话、1.9GB 内存。所以入站必须有独立额度、必须缓存、
// 必须 single-flight、彻底失败要立刻回 SERVFAIL。

const (
	dnsMaxLive = 256 // DNS 自己的并发上限，与数据面 UDP 完全隔离
)

// Engine 是 TUN 侧对解析引擎的最小需求，*dnsx.Engine 与 cmd 里的热重载代理都满足它。
//
// 定义成接口的原因：`dns:` 段热重载时要换引擎实例，但网卡（和它上面所有在途连接）
// 不应该跟着重建，所以这里只要求"能问一条"。
type Engine interface {
	// HostsAnswer 命中 hosts 静态映射时直接给应答；未命中返回 nil。
	HostsAnswer(q []byte) []byte
	// Resolve 走完整解析链（缓存 / policy / 上游 / fallback），返回应答报文与来源。
	Resolve(ctx context.Context, q []byte, dst netip.AddrPort) ([]byte, dnsx.Source)
}

const (
	// DNS over TCP：单次读的超时、单条连接处理的查询数上限、单条报文长度上限。
	// 查询数上限是为了让客户端复用连接时不会把 goroutine 长期占住；到上限就主动关，
	// 客户端会自己重开一条（DoT/DoH 那种长连接本来也不走 :53/tcp）。
	dnsTCPIdle       = 10 * time.Second
	dnsTCPMaxQueries = 8
	dnsTCPMaxMsg     = 4096
)

// fakeIPAllowed 判断这个域名的 A 查询能不能合成假 IP。
//
// 内核自己要解析的域名（节点服务端、dialer-proxy 下一跳、订阅/规则集下载）必须排除：
// 拿到假 IP 的出站拨号必然 i/o timeout（实测 TUN + fake-ip 下 627 次拨号失败里 600 次是这个）。
func (t *Tun) fakeIPAllowed(name string) bool {
	return !t.fakeFiltered(name) && !netx.IsSelfHost(name)
}

// fakeFiltered 判断哪些域名不该用假 IP。
// 原则：直连判定（NCIS 连通性检查）、本地域名、反查域名一旦被假 IP 劫持会直接表现为"没网"。
// 用户配置的 fake-ip-filter 在这之后叠加：命中即绕过假 IP。
func (t *Tun) fakeFiltered(domain string) bool {
	if fakeBuiltinFiltered(domain) {
		return true
	}
	filter := t.cfg.FakeIPFilter
	if t.cfg.FakeIPFilterFn != nil {
		filter = t.cfg.FakeIPFilterFn()
	}
	for _, pat := range filter {
		if dnsx.MatchDomain(pat, domain) {
			return true
		}
	}
	return false
}

// fakeBuiltinFiltered 是内置名单（与用户配置无关）。
func fakeBuiltinFiltered(domain string) bool {
	d := strings.TrimSuffix(domain, ".")
	for _, s := range []string{"local", "lan", "localhost", "home.arpa", "in-addr.arpa", "ip6.arpa"} {
		if d == s || strings.HasSuffix(d, "."+s) {
			return true
		}
	}
	for _, s := range []string{"msftconnecttest.com", "msftncsi.com", "windowsupdate.com"} {
		if d == s || strings.HasSuffix(d, "."+s) {
			return true
		}
	}
	return false
}

// handleDNS 处理一条发往 :53 的 UDP 查询。
//
// 注意：DNS 必须有自己的并发额度，不能和普通 UDP 共用。
// 实测（fake-ip 首轮）：国内 App 的 QUIC 在校园网里连不上，10 秒内对同一个
// 112.47.x.x:443 开出 2000+ 个 5 元组，把 MaxUDP=2048 吃满；
// DNS 排在同一个计数器后面，于是**全机的域名解析被 QUIC 挤死**，
// 表现就是浏览器/curl 全部 12 秒超时、但代理本身好好的。
func (t *Tun) handleDNS(r *udp.ForwarderRequest, dst netip.AddrPort) {
	if n := atomic.AddInt64(&t.dnsLive, 1); n > dnsMaxLive {
		atomic.AddInt64(&t.dnsLive, -1)
		atomic.AddInt64(&t.udpDrop, 1)
		return
	}
	defer atomic.AddInt64(&t.dnsLive, -1)
	t.noteDst(dst)

	var wq waiter.Queue
	ep, gerr := r.CreateEndpoint(&wq)
	if gerr != nil {
		return
	}
	local := gonet.NewUDPConn(&wq, ep)
	defer local.Close()

	buf := t.getBuf()
	defer t.putBuf(buf)
	_ = local.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, err := local.Read(buf)
	if err != nil || n < 12 {
		return
	}
	q := append([]byte(nil), buf[:n]...)
	resp := t.answerDNS(q, dst)
	if resp == nil {
		resp = dnsx.ServFail(q)
	}
	if resp != nil {
		_, _ = local.Write(resp)
	}
}

// answerDNS 是一条查询在 TUN 侧的完整应答路径：hosts → fake-ip → 解析引擎。
// 返回 nil 表示彻底失败（调用方回 SERVFAIL）。
//
// UDP 与 TCP(:53) 两条入站共用它：语义必须完全一致，否则"UDP 回 fake-ip、
// TCP 回真 IP"会让应用看到两套互相矛盾的解析结果（同一域名在不同协议下不同 IP）。
func (t *Tun) answerDNS(q []byte, dst netip.AddrPort) []byte {
	eng := t.cfg.Engine

	// hosts 必须排在 fake-ip 前面：用户显式写的静态映射被假 IP 盖掉，等于配置没生效。
	if eng != nil {
		if resp := eng.HostsAnswer(q); resp != nil {
			atomic.AddInt64(&t.dnsHit, 1)
			return resp
		}
	}

	// fake-ip：A 直接回假 IP，AAAA 回空（逼应用走 IPv4）。
	// 这一步把 DNS 从"一到两跳隧道往返"变成"0 跳"，顺带把域名带进了规则匹配。
	if t.fake != nil {
		if qq, okq := dnsx.ParseQuestion(q); okq && !t.fakeFiltered(qq.Name) {
			switch qq.QType {
			case dnsx.TypeA:
				if !t.fakeIPAllowed(qq.Name) {
					// 内核自己的域名：不做假 IP，落到下面的真实解析
					atomic.AddInt64(&t.selfBypass, 1)
					break
				}
				if resp := dnsx.FakeAAnswer(q, qq.End, t.fake.Get(qq.Name), 60); resp != nil {
					atomic.AddInt64(&t.fakeHit, 1)
					return resp
				}
			case dnsx.TypeAAAA:
				// AAAA 一律回空逼 IPv4（内核自己的域名也一样，别让出站去拨 IPv6）
				if resp := dnsx.EmptyAnswer(q, qq.End); resp != nil {
					atomic.AddInt64(&t.fakeHit, 1)
					return resp
				}
			}
		}
	}

	if eng == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	resp, src := eng.Resolve(ctx, q, dst)
	switch src {
	case dnsx.SourceCache:
		atomic.AddInt64(&t.dnsHit, 1)
	case dnsx.SourceTunnel:
		atomic.AddInt64(&t.dnsProxyOK, 1)
	case dnsx.SourceDirect:
		atomic.AddInt64(&t.dnsDirectHit, 1)
	}
	return resp
}

// handleTCPDNS 处理回退到 TCP 的 DNS（UDP 被丢/超时后，Windows 与多数解析器会自动改走 :53/tcp）。
//
// 不接管这条路的后果很具体：TCP:53 会被当成普通 TCP 连接拨到上游，一是绕过 fake-ip
// 与缓存，二是拿到的是真 IP，同一域名在 UDP/TCP 两条路上给出两套答案。
// 长度前缀是 DNS over TCP 的帧格式（2 字节大端），一条连接可以串多个查询。
func (t *Tun) handleTCPDNS(r *tcp.ForwarderRequest, dst netip.AddrPort) {
	if n := atomic.AddInt64(&t.dnsLive, 1); n > dnsMaxLive {
		atomic.AddInt64(&t.dnsLive, -1)
		atomic.AddInt64(&t.tcpDrop, 1)
		r.Complete(true)
		return
	}
	defer atomic.AddInt64(&t.dnsLive, -1)
	t.noteDst(dst)

	var wq waiter.Queue
	ep, gerr := r.CreateEndpoint(&wq)
	if gerr != nil {
		r.Complete(true)
		return
	}
	r.Complete(false)
	local := gonet.NewTCPConn(&wq, ep)
	defer local.Close()
	t.serveDNSStream(local, dst)
}

// serveDNSStream 是 DNS over TCP 的帧循环：读到 2 字节长度 + 报文 → 应答 → 回写同样格式。
// 单独拆出来是为了能用 net.Pipe 直接测（不依赖 netstack 与管理员）。
func (t *Tun) serveDNSStream(rw net.Conn, dst netip.AddrPort) {
	var hdr [2]byte
	for i := 0; i < dnsTCPMaxQueries; i++ {
		_ = rw.SetReadDeadline(time.Now().Add(dnsTCPIdle))
		if _, err := io.ReadFull(rw, hdr[:]); err != nil {
			return
		}
		n := int(binary.BigEndian.Uint16(hdr[:]))
		if n < 12 || n > dnsTCPMaxMsg {
			return // 长度非法：直接把连接关掉，别在这里分配奇怪大小的缓冲
		}
		q := make([]byte, n)
		if _, err := io.ReadFull(rw, q); err != nil {
			return
		}
		resp := t.answerDNS(q, dst)
		if resp == nil {
			resp = dnsx.ServFail(q)
		}
		if resp == nil || len(resp) > dnsTCPMaxMsg {
			return
		}
		out := make([]byte, 2+len(resp))
		binary.BigEndian.PutUint16(out[:2], uint16(len(resp)))
		copy(out[2:], resp)
		_ = rw.SetWriteDeadline(time.Now().Add(dnsTCPIdle))
		if _, err := rw.Write(out); err != nil {
			return
		}
		atomic.AddInt64(&t.down, int64(len(out)))
	}
}

// DNSStats 返回 DNS 计数：缓存命中 / 隧道成功 / 直连兜底。
func (t *Tun) DNSStats() (hit, proxyOK, directHit int64) {
	return atomic.LoadInt64(&t.dnsHit), atomic.LoadInt64(&t.dnsProxyOK), atomic.LoadInt64(&t.dnsDirectHit)
}
