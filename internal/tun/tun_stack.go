// 设备 → gVisor netstack → Handler 的数据面。
//
// 这份文件不带 build tag：Windows 用 WinTun 适配器、Android 用 VpnService 给的 fd，
// 两边共用同一套建栈、TCP/UDP forwarder、名额与缓冲逻辑。平台差异只剩两处：
//  1. device 的实现（tun_windows.go: wintun；tun_android.go: fd 单包读写）
//  2. 系统层配置（路由、DNS、网卡绑定），Android 由 VpnService 负责，Go 侧不做
package tun

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/HagimeLab/SiphonGe/internal/netx"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

// newTun 建好共享状态（含 fake-ip 池），不碰设备也不建栈 —— 两者留给平台各做各的：
// Windows 要先配地址/路由，Android 只需 startNetstack。
func newTun(cfg Config, h Handler, dev device) *Tun {
	cfg.fill()
	t := &Tun{
		cfg:      cfg,
		dev:      dev,
		h:        h,
		done:     make(chan struct{}),
		dstCount: make(map[string]int64, 256),
	}
	if cfg.FakeIP {
		pfx, err := netip.ParsePrefix(cfg.FakeIPRange)
		if err != nil {
			cfg.Logf("[TUN] fake-ip 网段 %q 非法，回退 198.19.0.0/16", cfg.FakeIPRange)
			pfx = netip.MustParsePrefix("198.19.0.0/16")
		}
		if pfx.Overlaps(netip.PrefixFrom(netip.MustParseAddr(cfg.Addr), cfg.PrefixLen)) {
			cfg.Logf("[TUN] fake-ip 网段 %s 与 TUN 网段重叠，已改用 198.19.0.0/16", pfx)
			pfx = netip.MustParsePrefix("198.19.0.0/16")
		}
		t.fake = newFakePool(pfx)
		cfg.Logf("[TUN] fake-ip 已启用：%s（域名规则在 TUN 路径上生效）", pfx)
	}
	return t
}

// startNetstack 建栈并挂上收发包循环；Verbose 时另起统计协程。
func (t *Tun) startNetstack() error {
	if err := t.startStack(); err != nil {
		return err
	}
	if t.cfg.Verbose {
		t.wg.Add(1)
		go func() {
			defer t.wg.Done()
			tk := time.NewTicker(10 * time.Second)
			defer tk.Stop()
			for {
				select {
				case <-t.done:
					return
				case <-tk.C:
					tl, ul, td, ud := t.Stats()
					t.cfg.Logf("[TUN 统计] tcp=%d udp=%d 丢弃 tcp=%d udp=%d 本地丢弃=%d DNS 命中/隧道/直连=%d/%d/%d 假IP合成=%d self旁路=%d 池=%d RST出=%d 重点目标: %s",
						tl, ul, td, ud, atomic.LoadInt64(&t.localDrop),
						atomic.LoadInt64(&t.dnsHit), atomic.LoadInt64(&t.dnsProxyOK), atomic.LoadInt64(&t.dnsDirectHit),
						atomic.LoadInt64(&t.fakeHit), atomic.LoadInt64(&t.selfBypass), t.fakeLen(), atomic.LoadInt64(&t.rstOut),
						strings.Join(t.topDst(5), " "))
				}
			}
		}()
	}
	return nil
}

func (t *Tun) topDst(n int) []string {
	t.dstMu.Lock()
	type kv struct {
		k string
		v int64
	}
	all := make([]kv, 0, len(t.dstCount))
	for k, v := range t.dstCount {
		all = append(all, kv{k, v})
	}
	t.dstMu.Unlock()
	sort.Slice(all, func(i, j int) bool { return all[i].v > all[j].v })
	out := make([]string, 0, n)
	for i := 0; i < len(all) && i < n; i++ {
		out = append(out, fmt.Sprintf("%s×%d", all[i].k, all[i].v))
	}
	return out
}

// ---------- netstack ----------

func (t *Tun) startStack() error {
	ep := channel.New(1024, uint32(t.cfg.MTU), "")
	t.ep = ep

	st := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{
			ipv4.NewProtocol,
			ipv6.NewProtocol,
		},
		TransportProtocols: []stack.TransportProtocolFactory{
			tcp.NewProtocol,
			udp.NewProtocol,
		},
	})
	t.st = st

	const nicID = tcpip.NICID(1)
	if err := st.CreateNIC(nicID, ep); err != nil {
		return fmt.Errorf("netstack 建网卡失败: %v", err)
	}
	// 允许网卡"假装"拥有任意地址：TUN 收到的包目的地址就是真实目标，不可能逐个 AddProtocolAddress
	st.SetSpoofing(nicID, true)
	st.SetPromiscuousMode(nicID, true)

	addr, err := netip.ParsePrefix(fmt.Sprintf("%s/%d", t.cfg.Addr, t.cfg.PrefixLen))
	if err != nil {
		return fmt.Errorf("网卡地址非法: %w", err)
	}
	t.subnet = addr.Masked()
	protoAddr := tcpip.AddrFromSlice(addr.Masked().Addr().AsSlice())
	if err := st.AddProtocolAddress(nicID, tcpip.ProtocolAddress{
		Protocol: header.IPv4ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{
			Address:   protoAddr,
			PrefixLen: t.cfg.PrefixLen,
		},
	}, stack.AddressProperties{}); err != nil {
		return fmt.Errorf("netstack 配地址失败: %v", err)
	}

	routes := []tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: nicID}}
	if t.cfg.IPv6 {
		routes = append(routes, tcpip.Route{Destination: header.IPv6EmptySubnet, NIC: nicID})
	}
	st.SetRouteTable(routes)

	// TCP：每个进来的 SYN 生成一个 ForwarderRequest，我们把它变成一个 net.Conn。
	// 目的地址先解析一次（非法目标直接 RST，别占名额也别起协程），随请求带下去。
	tcpFwd := tcp.NewForwarder(st, 0, 1024, func(r *tcp.ForwarderRequest) {
		dst := t.dstOf(r.ID())
		if !dst.IsValid() {
			r.Complete(true)
			return
		}
		if !t.acquireTCP() {
			r.Complete(true)
			return
		}
		go t.handleTCP(r, dst)
	})
	st.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpFwd.HandlePacket)

	// UDP：同样按五元组建端点，每个端点当一个"到某目标的私有 socket"。
	// DNS(53) 走自己的缓存/限流通道，不占 UDP 会话名额。
	// 目的地址在这里只解析一次、随协程带下去：组播/广播（mDNS 5353、SSDP 1900、LLMNR 5355）
	// 是持续背景流量，别为它们起空转协程，也别让 localDrop 被计两遍。
	udpFwd := udp.NewForwarder(st, func(r *udp.ForwarderRequest) {
		dst := t.dstOf(r.ID())
		if !dst.IsValid() {
			return
		}
		if dst.Port() != 53 && !t.acquireUDP() {
			return
		}
		go t.handleUDP(r, dst)
	})
	st.SetTransportProtocolHandler(udp.ProtocolNumber, udpFwd.HandlePacket)

	// 把 TUN 设备的包灌进 netstack。
	//
	// 设备缓冲是复用的，而 netstack 会长期持有 payload（TCP 重传队列），
	// 所以每个包必须复制一份。复制用的缓冲走 sync.Pool：gVisor 的
	// PacketBufferOptions.OnRelease 在最后一个引用释放时回调，正好把数组还回去。
	// 池容量按 MTU 固定，读缓冲区也是 MTU 大小，所以 sz 不会超。
	// 收发包循环持有设备句柄的本地副本：Close() 会把 t.dev 置 nil，
	// 循环里再读 t.dev 就是数据竞争 + 空指针（契约测试里复现过一次）。
	dev := t.dev
	pktPool := sync.Pool{New: func() any {
		b := make([]byte, t.cfg.MTU)
		return &b
	}}
	go func() {
		bufs := make([][]byte, 32)
		sizes := make([]int, 32)
		b := make([]byte, 32*t.cfg.MTU)
		for i := range bufs {
			bufs[i] = b[i*t.cfg.MTU : (i+1)*t.cfg.MTU]
		}
		for {
			n, err := dev.Read(bufs, sizes, 0)
			if err != nil {
				select {
				case <-t.done:
				default:
					t.logf("[TUN] 读设备失败，退出收包循环: %v", err)
				}
				return
			}
			for i := 0; i < n; i++ {
				sz := sizes[i]
				if sz == 0 {
					continue
				}
				var proto tcpip.NetworkProtocolNumber
				switch bufs[i][0] >> 4 {
				case 4:
					proto = header.IPv4ProtocolNumber
				case 6:
					proto = header.IPv6ProtocolNumber
				default:
					continue
				}
				bp := pktPool.Get().(*[]byte)
				data := (*bp)[:sz]
				copy(data, bufs[i][:sz])
				pkt := buffer.MakeWithData(data)
				pkb := stack.NewPacketBuffer(stack.PacketBufferOptions{
					Payload: pkt,
					OnRelease: func() {
						*bp = data[:0]
						pktPool.Put(bp)
					},
				})
				ep.InjectInbound(proto, pkb)
				pkb.DecRef()
			}
		}
	}()

	// netstack 的回包写回设备。AsSlices 可能给出多段，拼进一块复用的暂存区
	// （dev.Write 会拷进环形缓冲，只在这一轮有效，所以可以复用）。
	go func() {
		var scratch []byte
		for {
			pkt := ep.ReadContext(context.Background())
			if pkt == nil {
				select {
				case <-t.done:
					return
				default:
					continue
				}
			}
			scratch = scratch[:0]
			for _, s := range pkt.AsSlices() {
				scratch = append(scratch, s...)
			}
			if len(scratch) > 0 {
				countPktFlags(t, scratch)
				if _, err := dev.Write([][]byte{scratch}, 0); err != nil {
					select {
					case <-t.done:
						pkt.DecRef()
						return
					default:
					}
				}
			}
			pkt.DecRef()
		}
	}()
	return nil
}

// countPktFlags 统计发往应用的 TCP RST 数量。
// 用途：排查"规则拒绝了但客户端要等 2 秒才收到 refused"。
// rstOut=0 说明 netstack 根本没发出来；rstOut 涨得很快而客户端还在等，说明包发出去了但被客户端忽略。
func countPktFlags(t *Tun, pkt []byte) {
	if len(pkt) < 20 || pkt[0]>>4 != 4 || pkt[9] != 6 {
		return
	}
	off := int(pkt[0]&0x0f) * 4
	if len(pkt) < off+14 {
		return
	}
	if pkt[off+13]&0x04 != 0 {
		n := atomic.AddInt64(&t.rstOut, 1)
		if dumpPkt && n <= 10 {
			lim := len(pkt)
			if lim > 60 {
				lim = 60
			}
			t.logf("[TUN RST] %x", pkt[:lim])
		}
	}
}

var dumpPkt = os.Getenv("PV_TUN_PKT") != ""

// dstOf 取"应用要访问的目的地"。// 坑：在 tcp/udp Forwarder 里，ID().LocalAddress 才是目的地址（服务端），
// RemoteAddress 是发起方的地址（本机 TUN 上的 198.18.0.1:临时端口）。
// 写反的后果不是报错，而是自己拨自己 → 回环进 TUN → 无限递归 + 应用傻等。
// srcOf 取这条连接的源地址（应用侧），只给连接追踪展示用。
// gVisor 的 ForwarderRequest 里，目的地址在 LocalAddress/LocalPort，源在 RemoteAddress/RemotePort。
func (t *Tun) srcOf(id stack.TransportEndpointID) netip.AddrPort {
	ip, ok := netip.AddrFromSlice(id.RemoteAddress.AsSlice())
	if !ok {
		return netip.AddrPort{}
	}
	return netip.AddrPortFrom(ip.Unmap(), id.RemotePort)
}

func (t *Tun) dstOf(id stack.TransportEndpointID) netip.AddrPort {
	ip, ok := netip.AddrFromSlice(id.LocalAddress.AsSlice())
	if !ok {
		return netip.AddrPort{}
	}
	a := netip.AddrPortFrom(ip.Unmap(), id.LocalPort)
	if badDest(a.Addr()) {
		atomic.AddInt64(&t.localDrop, 1)
		return netip.AddrPort{}
	}
	if t.inSubnet(a.Addr()) {
		// 目的地址落在 TUN 自己的网段里：拒绝，避免自环
		return netip.AddrPort{}
	}
	return a
}

// badDest 判断这个目的地址该不该被代理。
// 实测教训：Windows 的 mDNS(5353) / SSDP(1900) / LLMNR(5355) 是持续组播，
// 每条都会在 TUN 里开一个 UDP 会话且会话数秒级增长，512 的并发上限几秒钟就被吃满，
// 吃满之后连正常的 DNS 都排不进来。组播/广播/链路本地一律不接管。
func badDest(ip netip.Addr) bool {
	if !ip.IsValid() || ip.IsUnspecified() || ip.IsLoopback() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
		return true
	}
	return ip == netip.AddrFrom4([4]byte{255, 255, 255, 255})
}

func (t *Tun) inSubnet(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	return t.subnet.Contains(ip)
}

// hostOf 用假 IP 反查域名；没开 fake-ip 或不是假 IP 就返回空串。
func (t *Tun) hostOf(dst netip.AddrPort) string {
	if t.fake == nil {
		return ""
	}
	h, _ := t.fake.Lookup(dst.Addr())
	return h
}

// fakeLen 池里已分配多少个域名（没开 fake-ip 就是 0）。
func (t *Tun) fakeLen() int {
	if t.fake == nil {
		return 0
	}
	return t.fake.Len()
}

// perDstAcquire 给某个目的 IP 记一个 UDP 会话额度；超过上限就拒绝。
// 实测：国内 App 的 QUIC 在校园网里连不通时，10 秒内对同一个 112.47.x.x:443
// 会开出 2000+ 个 5 元组（每个源端口一个会话），不按目的 IP 限流，
// 单个目标就能把整张 UDP 表吃满，把别的应用的正常 UDP 全挤掉。
func (t *Tun) perDstAcquire(ip netip.Addr) bool {
	max := t.cfg.MaxUDPPer
	if max <= 0 {
		max = 64
	}
	key := ip.String()
	t.perMu.Lock()
	defer t.perMu.Unlock()
	if t.perDst == nil {
		t.perDst = make(map[string]int, 64)
	}
	if t.perDst[key] >= max {
		return false
	}
	t.perDst[key]++
	return true
}

func (t *Tun) perDstRelease(ip netip.Addr) {
	key := ip.String()
	t.perMu.Lock()
	defer t.perMu.Unlock()
	if n := t.perDst[key]; n > 1 {
		t.perDst[key] = n - 1
	} else {
		delete(t.perDst, key)
	}
}

// addrOf 生成给下游用的目标地址：有域名就用域名，否则用 IP:端口。
func (t *Tun) addrOf(dst netip.AddrPort, host string) string {
	if host != "" {
		return net.JoinHostPort(host, uitoa(int(dst.Port())))
	}
	return dst.String()
}

// acquireTCP 在起协程之前占一个并发名额；超限直接返回 false（调用方回 RST）。
func (t *Tun) acquireTCP() bool {
	if n := atomic.AddInt64(&t.tcpLive, 1); n > int64(t.cfg.MaxTCP) {
		atomic.AddInt64(&t.tcpLive, -1)
		atomic.AddInt64(&t.tcpDrop, 1)
		return false
	}
	return true
}

// acquireUDP 同上，作用于非 DNS 的 UDP 会话。
func (t *Tun) acquireUDP() bool {
	if n := atomic.AddInt64(&t.udpLive, 1); n > int64(t.cfg.MaxUDP) {
		atomic.AddInt64(&t.udpLive, -1)
		atomic.AddInt64(&t.udpDrop, 1)
		return false
	}
	return true
}

// handleTCP 的 dst 由 forwarder 回调解析后带入（非法目标在回调里已经 RST 掉）。
func (t *Tun) handleTCP(r *tcp.ForwarderRequest, dst netip.AddrPort) {
	// 名额已由 forwarder 回调在起协程前占好，这里只负责归还。
	defer atomic.AddInt64(&t.tcpLive, -1)
	t.noteDst(dst)
	host := t.hostOf(dst)

	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()

	conn, release, err := t.h.DialTCP(ctx, t.srcOf(r.ID()), dst, host)
	if err != nil {
		// 明确拒绝：直接 RST，别让应用傻等
		t.logf("[TUN] tcp %s 拨号失败: %v", t.addrOf(dst, host), err)
		r.Complete(true)
		return
	}
	var wq waiter.Queue
	ep, gerr := r.CreateEndpoint(&wq)
	if gerr != nil {
		r.Complete(true)
		release()
		conn.Close()
		return
	}
	r.Complete(false)
	local := gonet.NewTCPConn(&wq, ep)
	defer release()

	_ = local.SetDeadline(time.Time{})
	t.logf("[TUN] tcp %s", t.addrOf(dst, host))
	// TCP 侧原先没有空闲超时（cfg.Timeout 只给了 UDP）：客户端不再发数据也不发 FIN 的
	// 连接会一直占着 MaxTCP 配额，僵尸连接把 2048 吃满后新连接直接被丢。
	// 只包 TUN 侧：这里超时后 Bidirectional 返回，两边连接一起关。
	up, down := netx.Bidirectional(netx.WithIdle(local, t.tcpIdle()), conn)
	atomic.AddInt64(&t.up, up)
	atomic.AddInt64(&t.down, down)
}

// tcpIdle 是 TCP 侧的空闲超时。UDP 那个值（默认 5 分钟）对 TCP 偏短，
// 长轮询 / SSH / 远程桌面会被误杀，所以夹在 [2 分钟, 30 分钟] 之间。
func (t *Tun) tcpIdle() time.Duration {
	idle := t.cfg.Timeout
	if idle <= 0 {
		return 10 * time.Minute
	}
	if idle < 2*time.Minute {
		idle = 2 * time.Minute
	}
	if idle > 30*time.Minute {
		idle = 30 * time.Minute
	}
	return idle
}

// handleUDP 的 dst 由 forwarder 回调解析后带入（非法目标在回调里就被拦下，
// 不会走到这里，也不再重复累加 localDrop）。
func (t *Tun) handleUDP(r *udp.ForwarderRequest, dst netip.AddrPort) {
	// DNS 单独走一条路：缓存 + single-flight + 直连兜底，绝不一问一会话
	if dst.Port() == 53 {
		t.handleDNS(r, dst)
		return
	}
	// UDP 数量必须封顶：浏览器 QUIC + 系统 DNS 会在几秒内开出上万个 5 元组，
	// 每个会话一套 gVisor 端点 + 两个 64KB 缓冲，不封顶就是 GB 级内存（实测 1.9GB）。
	// 名额由 forwarder 回调在起协程前占好（DNS 除外），这里只负责归还。
	defer atomic.AddInt64(&t.udpLive, -1)
	if !t.perDstAcquire(dst.Addr()) {
		atomic.AddInt64(&t.udpDrop, 1)
		return
	}
	defer t.perDstRelease(dst.Addr())
	t.noteDst(dst)
	host := t.hostOf(dst)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	sess, release, err := t.h.OpenUDP(ctx, t.srcOf(r.ID()), dst, host)
	if err != nil {
		t.logf("[TUN] udp %s 打开失败: %v", t.addrOf(dst, host), err)
		return
	}
	var wq waiter.Queue
	ep, gerr := r.CreateEndpoint(&wq)
	if gerr != nil {
		release()
		return
	}
	local := gonet.NewUDPConn(&wq, ep)
	defer release()
	defer local.Close()
	defer sess.Close()

	addrStr := t.addrOf(dst, host)

	// UDP 会话空转代价高，空闲超时用比 TCP 更短的独立值
	idle := t.cfg.Timeout
	if idle > time.Minute {
		idle = time.Minute
	}
	// DNS 是高频、每次一个新源端口：空闲超时必须短，否则会话数 ≈ QPS×超时，
	// 实测 119.29.29.29:53 单目标就压出 250 个会话，把并发上限吃满。
	if dst.Port() == 53 {
		idle = 5 * time.Second
	}

	up := t.getBuf()

	// 上行：应用 → 出站
	go func() {
		defer t.putBuf(up) // 让上行缓冲尽早归还（defer 顺序：这里先执行）
		for {
			local.SetReadDeadline(time.Now().Add(idle))
			n, err := local.Read(up)
			if err != nil {
				return
			}
			if err := sess.WriteTo(up[:n], addrStr); err != nil {
				return
			}
			atomic.AddInt64(&t.up, int64(n))
		}
	}()

	// 下行：出站 → 应用
	down := t.getBuf()
	defer t.putBuf(down)
	for {
		if err := sess.SetReadDeadline(time.Now().Add(idle)); err != nil {
			return
		}
		n, _, err := sess.ReadFrom(down)
		if err != nil {
			return
		}
		if _, err := local.Write(down[:n]); err != nil {
			return
		}
		atomic.AddInt64(&t.down, int64(n))
	}
}
