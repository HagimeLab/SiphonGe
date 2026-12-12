// 真 Full-Cone UDP：绕开 gVisor 的 udp.Forwarder，自己做包级 NAT。
//
// 为什么不能靠 netstack：udp.Forwarder 每次收到新五元组就 CreateEndpoint，建出的
// gonet.UDPConn 是与 (src, dst) 绑死的已连接端点。远端从别的地址回包（P2P / WebRTC
// STUN 打洞 / 某些游戏的会话迁移）时，netstack 找不到端点直接丢弃——这就是
// "对称型 NAT"的行为，也是这类应用在 TUN 模式下不好使的根因。
//
// 这里的做法与 mihomo 的 NAT 模式一致：以"应用侧源端口 (srcIP, srcPort)"为键建一张
// NAT 表，一条会话持有一条多目标 UDP 通道（outbound.UDPSession 本来就按包携带目标）。
// 会话建立后，任何远端地址发回来的包都会按源端口交回应用——这就是全锥语义。
//
// 包路径：
//
//	设备 → parseUDPFrame → natSess.WriteTo(出站) → ReadFrom → buildUDPReply → 设备
//
// :53 仍然交给 netstack（TCP/UDP 劫持、fake-ip、缓存、single-flight 都在那条路上），
// 只有非 DNS 的 UDP 走这里。
package tun

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/HagimeLab/SiphonGe/internal/sniff"
)

// ---------- 报文解析 / 构造（纯函数，便于单测） ----------

// udpFrame 是一个从 TUN 读出的 UDP 报文。
type udpFrame struct {
	src     netip.AddrPort
	dst     netip.AddrPort
	payload []byte
	v6      bool
}

const (
	protoUDP = 17
	// udpNatQueue 是单会话上行队列长度：QUIC 突发（握手 + 重传）几十个包，
	// 队列太短会在拨号还没完成时丢包，太长则单个卡住的会话吃掉内存。
	udpNatQueue = 64
)

// udpNoReplyCap 是"一个回包都没收到过的会话"的回收上限，按**距最近活动**算，
// 不是按会话存活时长算。
//
// 为什么要它：QUIC 重试风暴会对一个不可达目标连开几十个源端口，每个只发几包就
// 静默；若按完整 idle（默认 5 分钟）回收，perDst 额度会被死会话占满。但也不能
// 像最早的实现那样"从首包起固定 20s 就杀"——持续上行、从不收敛回包的 UDP
// （语音、单向上传、游戏心跳、打点）会被误杀。
//
// 判据落在"最近活动时间"上就同时成立：还在发包的会话 last 一直在刷新，永远
// 碰不到上限；发完就静默的风暴会话 90s 后自动释放。
//
// 是变量不是常量：测试要把它压到毫秒级。
var udpNoReplyCap = 90 * time.Second

// parseUDPFrame 解 IPv4/IPv6 的 UDP 报文。
//
// 分片包一律返回 false：重组要额外一张表与超时，而且 TUN 里 UDP 分片几乎只出现在
// 极端 MTU 场景；交回 netstack（它能重组）比在这里半吊子实现更安全。
func parseUDPFrame(b []byte) (udpFrame, bool) {
	if len(b) < 28 {
		return udpFrame{}, false
	}
	switch b[0] >> 4 {
	case 4:
		ihl := int(b[0]&0x0f) * 4
		if ihl < 20 || len(b) < ihl+8 {
			return udpFrame{}, false
		}
		if b[9] != protoUDP {
			return udpFrame{}, false
		}
		frag := binary.BigEndian.Uint16(b[6:8])
		if frag&0x3fff != 0 {
			return udpFrame{}, false // MF 或 offset≠0：不接分片
		}
		ul := int(binary.BigEndian.Uint16(b[ihl+4 : ihl+6]))
		if ul < 8 || ihl+ul > len(b) {
			return udpFrame{}, false
		}
		src := netip.AddrFrom4([4]byte(b[12:16]))
		dst := netip.AddrFrom4([4]byte(b[16:20]))
		return udpFrame{
			src:     netip.AddrPortFrom(src, binary.BigEndian.Uint16(b[ihl:ihl+2])),
			dst:     netip.AddrPortFrom(dst, binary.BigEndian.Uint16(b[ihl+2:ihl+4])),
			payload: b[ihl+8 : ihl+ul],
		}, true

	case 6:
		// 只认"紧接 IPv6 基本头"的 UDP；带扩展头的交回 netstack。
		if len(b) < 48 || b[6] != protoUDP {
			return udpFrame{}, false
		}
		ul := int(binary.BigEndian.Uint16(b[44:46]))
		if ul < 8 || 40+ul > len(b) {
			return udpFrame{}, false
		}
		src, ok1 := netip.AddrFromSlice(b[8:24])
		dst, ok2 := netip.AddrFromSlice(b[24:40])
		if !ok1 || !ok2 {
			return udpFrame{}, false
		}
		return udpFrame{
			src:     netip.AddrPortFrom(src.Unmap(), binary.BigEndian.Uint16(b[40:42])),
			dst:     netip.AddrPortFrom(dst.Unmap(), binary.BigEndian.Uint16(b[42:44])),
			payload: b[48 : 40+ul],
			v6:      true,
		}, true
	}
	return udpFrame{}, false
}

// buildUDPReply 按"源 = 真实对端、目的 = 应用侧源地址"造一个回包。
// 两者地址族不一致（远端 v4、应用 v6）时返回 nil——这种组合只能丢。
//
// 这个包装给"一次性调用"（单测、诊断）用；收包热路径必须走 buildUDPReplyInto，
// 复用池化缓冲，否则每个回包 1280B 的分配会在高吞吐下把 GC 打满。
func buildUDPReply(srcIP, dstIP netip.Addr, sport, dport uint16, payload []byte) []byte {
	return buildUDPReplyInto(nil, srcIP, dstIP, sport, dport, payload)
}

// buildUDPReplyInto 是组包的实际实现：buf 容量够就原地复用（0 分配），
// 不够时才新开一块。返回的切片可能指向 buf，调用方只能在这次写设备前使用。
func buildUDPReplyInto(buf []byte, srcIP, dstIP netip.Addr, sport, dport uint16, payload []byte) []byte {
	ul := 8 + len(payload)
	if ul > 0xffff {
		return nil
	}
	srcIP = srcIP.Unmap()
	dstIP = dstIP.Unmap()
	if srcIP.Is4() && dstIP.Is4() {
		need := 20 + ul
		pkt := reuse(buf, need)
		if pkt == nil {
			return nil
		}
		pkt[0] = 0x45
		binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
		pkt[8] = 64 // TTL
		pkt[9] = protoUDP
		s4, d4 := srcIP.As4(), dstIP.As4()
		copy(pkt[12:16], s4[:])
		copy(pkt[16:20], d4[:])
		binary.BigEndian.PutUint16(pkt[10:12], ipChecksum(pkt[:20]))
		binary.BigEndian.PutUint16(pkt[20:22], sport)
		binary.BigEndian.PutUint16(pkt[22:24], dport)
		binary.BigEndian.PutUint16(pkt[24:26], uint16(ul))
		copy(pkt[28:], payload)
		// IPv4 的 UDP 校验和置 0 是合法的（表示不校验），省掉一次全包求和。
		return pkt
	}
	if srcIP.Is6() && dstIP.Is6() {
		need := 40 + ul
		pkt := reuse(buf, need)
		if pkt == nil {
			return nil
		}
		pkt[0] = 0x60
		binary.BigEndian.PutUint16(pkt[4:6], uint16(ul))
		pkt[6] = protoUDP
		pkt[7] = 64 // hop limit
		s16, d16 := srcIP.As16(), dstIP.As16()
		copy(pkt[8:24], s16[:])
		copy(pkt[24:40], d16[:])
		binary.BigEndian.PutUint16(pkt[40:42], sport)
		binary.BigEndian.PutUint16(pkt[42:44], dport)
		binary.BigEndian.PutUint16(pkt[44:46], uint16(ul))
		copy(pkt[48:], payload)
		// IPv6 必须带校验和：伪头部 = src(16) + dst(16) + len(4) + 0(3) + next(1)
		var ph [40]byte
		copy(ph[0:16], s16[:])
		copy(ph[16:32], d16[:])
		binary.BigEndian.PutUint32(ph[32:36], uint32(ul))
		ph[39] = protoUDP
		sum := onesSum(ph[:], pkt[40:])
		cs := ^sum
		if cs == 0 {
			cs = 0xffff
		}
		binary.BigEndian.PutUint16(pkt[46:48], cs)
		return pkt
	}
	return nil
}

// reuse 取长度 need 的可用切片：buf 够大就复用（含清零），否则新开。
// 复用时必须清头部残留：新包比旧包短的部分不会被写，校验和/长度字段就会串味。
func reuse(buf []byte, need int) []byte {
	if cap(buf) >= need {
		pkt := buf[:need]
		clear(pkt)
		return pkt
	}
	return make([]byte, need)
}

func ipChecksum(b []byte) uint16 { return ^onesSum(b) }

// onesSum 是 RFC 1071 的反码和。
func onesSum(parts ...[]byte) uint16 {
	var sum uint32
	for _, b := range parts {
		n := len(b)
		i := 0
		for ; i+1 < n; i += 2 {
			sum += uint32(b[i])<<8 | uint32(b[i+1])
		}
		if i < n {
			sum += uint32(b[i]) << 8
		}
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return uint16(sum)
}

// ---------- NAT 表 ----------

// natTarget 记录一个目标地址的"路由形态"：
//   - fake：目标其实是 fake-ip 时，回包源地址要改回这个假 IP，应用才认；
//   - host/byHost：拨号时用域名还是 IP（与 TCP 侧的 overlay 语义一致）；
//   - realIP：host 解析出来的真实地址。必须记下来——回包来自真实地址
//     （DIRECT / WG / TUIC / Hy2 这类本地解析的出站就是这样），而 targets
//     的键是入站的假 IP，不记这一份就永远对不上。
type natTarget struct {
	fake   netip.Addr
	host   string
	byHost bool
	realIP []netip.Addr
}

type natItem struct {
	dst     netip.AddrPort
	payload []byte
}

type udpNat struct {
	t  *Tun
	mu sync.Mutex
	m  map[netip.AddrPort]*natSess
	n  atomic.Int64 // 当前会话数（便于统计/测试）
}

func newUDPNat(t *Tun) *udpNat {
	return &udpNat{t: t, m: make(map[netip.AddrPort]*natSess, 256)}
}

// send 在读循环里被调用：找到（或建好）源端口对应的会话，把包塞进它的上行队列。
// 必须非阻塞——这里卡住就是整个 TUN 收包卡住。
func (n *udpNat) send(src, dst netip.AddrPort, payload []byte, v6 bool) {
	n.mu.Lock()
	s := n.m[src]
	if s == nil {
		if !n.t.acquireUDP() {
			n.mu.Unlock()
			return
		}
		ctx, cancel := context.WithCancel(context.Background())
		s = &natSess{
			n:       n,
			src:     src,
			v6:      v6,
			ch:      make(chan natItem, udpNatQueue),
			done:    make(chan struct{}),
			exited:  make(chan struct{}),
			ctx:     ctx,
			cancel:  cancel,
			targets: make(map[netip.AddrPort]*natTarget, 4),
		}
		s.touch()
		n.m[src] = s
		n.n.Add(1)
		n.mu.Unlock()
		go s.run()
	} else {
		n.mu.Unlock()
	}

	// payload 指向读循环的复用缓冲，必须拷一份再入队。
	p := append([]byte(nil), payload...)
	select {
	case s.ch <- natItem{dst: dst, payload: p}:
	default:
		atomic.AddInt64(&n.t.udpDrop, 1)
	}
}

func (n *udpNat) remove(src netip.AddrPort, s *natSess) {
	n.mu.Lock()
	if n.m[src] == s {
		delete(n.m, src)
		n.n.Add(-1)
	}
	n.mu.Unlock()
}

// close 关闭全部会话（TUN 关闭时调用）。
//
// 除了 stop，还要等 run 真正退出：TUN 关停/热替换后，残留的会话协程若还在
// 往设备写回包，会踩到已经换掉的 device。等的是"协程退出"，不是"调用返回"。
func (n *udpNat) close() {
	n.mu.Lock()
	list := make([]*natSess, 0, len(n.m))
	for _, s := range n.m {
		list = append(list, s)
	}
	n.mu.Unlock()
	for _, s := range list {
		s.stop()
	}
	deadline := time.Now().Add(3 * time.Second)
	for _, s := range list {
		if s.exited == nil {
			continue
		}
		wait := time.Until(deadline)
		if wait <= 0 {
			break
		}
		select {
		case <-s.exited:
		case <-time.After(wait):
		}
	}
	// 停 TUN / 换网后旧连接的半截 CRYPTO 不能留着，否则下次重建会拼出跨连接的流。
	// 走 quicSniffer() 而不是直接读字段：Once 提供 happens-before，和 run goroutine
	// 里的懒创建不构成竞争（代价只是空表 Close）。
	if n.t != nil {
		n.t.quicSniffer().Close()
	}
}

// getAll 给测试与统计用。
func (n *udpNat) getAll() map[netip.AddrPort]*natSess {
	n.mu.Lock()
	defer n.mu.Unlock()
	out := make(map[netip.AddrPort]*natSess, len(n.m))
	for k, v := range n.m {
		out[k] = v
	}
	return out
}

// ---------- 会话 ----------

type natSess struct {
	n      *udpNat
	src    netip.AddrPort
	v6     bool
	ch     chan natItem
	done   chan struct{}
	exited chan struct{} // run 退出信号：udpNat.close 靠它等协程收尾

	// ctx 只用于"会话还活着时才有意义"的附属工作（fake-ip 域名解析）。
	// stop 时取消，让解析的等待方立刻放手，不必等满 800ms。
	ctx    context.Context
	cancel context.CancelFunc

	stopOnce sync.Once
	last     atomic.Int64 // 最近一次"有效活动"的时间戳：上行写成功或下行读成功
	up       atomic.Int64 // 本会话上行的载荷字节（结算时一次性并入 Tun.up）
	down     atomic.Int64 // 本会话下行的载荷字节（结算时一次性并入 Tun.down）

	mu      sync.Mutex
	targets map[netip.AddrPort]*natTarget
	lastDst netip.AddrPort
}

func (s *natSess) stop() {
	s.stopOnce.Do(func() {
		close(s.done)
		if s.cancel != nil {
			s.cancel()
		}
	})
}

// touch 记录一次有效活动。上行写成功、下行读成功都要调。
func (s *natSess) touch() { s.last.Store(time.Now().UnixNano()) }

// idleFor 返回"这条会话还能再等多久"：以最近活动时间为起点减。
//
// 没收到过任何回包的会话额外套 udpNoReplyCap 上限——那是给 QUIC 重试风暴留的
// 回收通道，不是给单向 UDP 设的死刑：单向流每次发包都会 touch，永远碰不到上限。
func (s *natSess) idleFor(idle time.Duration, gotReply bool) time.Duration {
	last := s.last.Load()
	var since time.Duration
	if last > 0 {
		since = time.Since(time.Unix(0, last))
	}
	limit := idle - since
	if !gotReply {
		if c := udpNoReplyCap - since; c < limit {
			limit = c
		}
	}
	return limit
}

func (s *natSess) alive() bool {
	select {
	case <-s.done:
		return false
	default:
		return true
	}
}

// targetOf 取（必要时创建）某个目标的形态。
//
// 只有第一个目标能做 QUIC 嗅探：NAT 会话按源端口合并，后续目标没有"首包"的机会，
// 它们的域名只能来自 fake-ip 反查（和 TCP 侧 hostOf 的语义一致）。
func (s *natSess) targetOf(dst netip.AddrPort, first bool, payload []byte) *natTarget {
	s.mu.Lock()
	if t, ok := s.targets[dst]; ok {
		s.mu.Unlock()
		// 首包没拼出域名时（QUIC ClientHello 被拆到多个 UDP 包），后续包还要
		// 继续喂重组器——只在目标创建时嗅探一次会让拆包场景永远凑不齐。
		// 拿到域名后就不再嗅探。同一会话的 targetOf 只在 run goroutine 里调用，
		// host 的读写在这一点上是串行的。
		if t.host == "" {
			s.sniffQUIC(dst, t, payload, "")
		}
		return t
	}
	s.mu.Unlock()

	t := s.n.t
	nt := &natTarget{}
	// fake-ip 反查：这是最可靠的域名来源。
	if h := t.hostOf(dst); h != "" {
		nt.fake = dst.Addr()
		nt.host = h
		nt.byHost = true // 假 IP 拨不出去，必须按域名
	}

	fakeHost := nt.host
	// fake-ip 目标：把域名解析一次记下真实地址，回包要靠它认领（见 fakeFor）。
	// 只对假 IP 场景做：嗅探出来的域名本来就从真实 IP 进来，键能对上。
	// 异步解析，不阻塞首包——解析没回来时还有"单目标兜底"顶着。
	if nt.fake.IsValid() && nt.host != "" && t.cfg.Engine != nil {
		go func(host string, nt *natTarget) {
			if addrs := resolveTargetHost(s.ctx, host); len(addrs) > 0 {
				s.setRealIP(nt, addrs)
			}
		}(fakeHost, nt)
	}
	s.sniffQUIC(dst, nt, payload, fakeHost)

	// 先占目标维度额度再入表：额度失败就不建目标，下次再来还会重新判。
	if !t.perDstAcquire(dst.Addr()) {
		atomic.AddInt64(&t.udpDrop, 1)
		return nil
	}

	s.mu.Lock()
	if old, ok := s.targets[dst]; ok { // 并发建了同一个目标，后者让位并退回额度
		s.mu.Unlock()
		t.perDstRelease(dst.Addr())
		return old
	}
	s.targets[dst] = nt
	s.mu.Unlock()
	return nt
}

// sniffQUIC 用一个上行包尝试识别 QUIC 目的域名。
//
// 单包完整就当场命中；被拆包的 ClientHello 由 TUN 级重组器按四元组累积，
// 后续包到达时补上——所以"还没域名"的每个上行包都要调一次，不能只在建目标时调。
// 首字节不是长头就直接返回：绝大多数 UDP 载荷在这一步被挡掉，不进重组器的锁。
func (s *natSess) sniffQUIC(dst netip.AddrPort, nt *natTarget, payload []byte, fakeHost string) {
	if len(payload) == 0 || payload[0]&0x80 == 0 {
		return
	}
	t := s.n.t
	sn := t.sniffer()
	if !sn.wantSniff(fakeHost, s.src, dst, false) {
		return
	}
	r, ok := t.quicSniffer().Sniff(sniff.QUICConnKey{Src: s.src, Dst: dst}, payload)
	if !ok || r.Host == "" || sn.Skipped(r.Host) {
		return
	}
	nt.host = r.Host
	nt.byHost = fakeHost != "" || sn.Override("quic", r.Host)
	if t.cfg.Verbose {
		tag := quicVersionLabel(r.QUICVersion)
		if r.Reassembled {
			tag += "(reasm)"
		}
		t.logf("[TUN] udp 嗅探 quic %s → %s", tag, r.Host)
	}
}

// quicVersionLabel 把 Initial 的版本号写成日志里能一眼看懂的短标签。
// 只用于诊断：命中日志带版本是"确实解了 v2 包"的唯一直接证据。
func quicVersionLabel(v uint32) string {
	switch v {
	case 0x00000001:
		return "v1"
	case 0x6b3343cf:
		return "v2"
	case 0:
		return "v?"
	}
	return fmt.Sprintf("0x%08x", v)
}

func (s *natSess) run() {
	t := s.n.t
	// udpLive 的额度在 send() 里 acquireUDP 时就已经计入，这里不能再 +1：
	// 旧实现两边各加一次、退出只减一次，活跃数永远少减 1，真实上限只有
	// MaxUDP 的一半。本轮补的"关闭后 active 归零"断言把它顶出来了。
	defer close(s.exited)
	defer func() {
		s.n.remove(s.src, s)
		atomic.AddInt64(&t.udpLive, -1)
		// 归还目标维度额度
		s.mu.Lock()
		addrs := make([]netip.Addr, 0, len(s.targets))
		for dst := range s.targets {
			addrs = append(addrs, dst.Addr())
		}
		s.mu.Unlock()
		for _, a := range addrs {
			t.perDstRelease(a)
		}
	}()

	// 等第一个包：可能是排队进来的，也可能是空闲超时（会话空转）。
	idle := t.cfg.Timeout
	if idle <= 0 {
		idle = 5 * time.Minute
	}
	var first natItem
	select {
	case first = <-s.ch:
	case <-time.After(idle):
		return
	case <-s.done:
		return
	}

	nt := s.targetOf(first.dst, true, first.payload)
	if nt == nil {
		return
	}
	s.mu.Lock()
	s.lastDst = first.dst
	s.mu.Unlock()

	addr := t.targetOf(first.dst, nt.host, nt.byHost)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	sess, release, err := t.h.OpenUDP(ctx, s.src, first.dst, nt.host, nt.byHost)
	if err != nil {
		t.logf("[TUN] udp %s 打开失败: %v", addr, err)
		return
	}

	// 一条 defer 收口：关会话 → 等读循环退出 → 退额度 → 结算字节。
	// 顺序不能换：读循环卡在 ReadFrom 上，必须先 Close 才能让它退出；结算必须
	// 等它退出之后做，否则 down 会只算到一半（旧实现正是这里在跟读循环抢）。
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		s.readLoop(sess)
	}()
	defer func() {
		_ = sess.Close()
		wg.Wait()
		release()
		atomic.AddInt64(&t.up, s.up.Load())
		atomic.AddInt64(&t.down, s.down.Load())
	}()

	// 第一次发送在队列里已经拿到，先补上（省一次等待）
	if err := sess.WriteTo(first.payload, addr); err != nil {
		return
	}
	s.up.Add(int64(len(first.payload)))
	s.touch()

	timer := time.NewTimer(idle)
	defer timer.Stop()
	for {
		select {
		case <-s.done:
			return
		case <-timer.C:
			return
		case it := <-s.ch:
			s.mu.Lock()
			s.lastDst = it.dst
			s.mu.Unlock()
			tt := s.targetOf(it.dst, false, it.payload)
			if tt == nil {
				continue
			}
			a := t.targetOf(it.dst, tt.host, tt.byHost)
			if err := sess.WriteTo(it.payload, a); err != nil {
				return
			}
			s.up.Add(int64(len(it.payload)))
			s.touch()
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timer.Reset(idle)
		}
	}
}

// readLoop 把远端回来的包写成 IP 报文塞回设备。
//
// 这里不做"五元组匹配"：只要这条会话还活着，任何远端发来的包都交给应用——
// 这就是全锥 NAT。回包源地址若是 fake-ip 映射过的真实地址，改写回假 IP。
//
// 空闲判定不再只看"有没有回过包"：每次读超时都按最近活动时间重算，上行写成功
// 同样算活动。持续上行的单向 UDP 因此不会因为"对端不回"被杀；真空闲的会话由
// udpNoReplyCap / idle 控制回收。
func (s *natSess) readLoop(sess UDPSession) {
	t := s.n.t
	buf := t.getBuf()
	defer t.putBuf(buf)
	// 组包缓冲独立于收包缓冲：同一个缓冲不能既当读入又当输出。
	pktBuf := t.getPkt()
	defer t.putPkt(pktBuf)

	idle := t.cfg.Timeout
	if idle <= 0 {
		idle = 5 * time.Minute
	}
	gotReply := false

	for {
		limit := s.idleFor(idle, gotReply)
		if limit <= 0 {
			if s.alive() {
				s.stop()
			}
			return
		}
		_ = sess.SetReadDeadline(time.Now().Add(limit))
		n, from, err := sess.ReadFrom(buf)
		if err != nil {
			// 超时只说明"这段时间没包"，不代表会话该关：上行可能一直在发包。
			// 重算一次还有剩余就继续等，真到期才收。
			if ne, ok := err.(net.Error); ok && ne.Timeout() && s.idleFor(idle, gotReply) > 0 {
				continue
			}
			if s.alive() {
				s.stop()
			}
			return
		}
		// 会话已经结束（run 退出 / 空闲回收）：手里这包不再回写，避免"僵尸回包"。
		if !s.alive() {
			return
		}
		if n <= 0 {
			continue
		}
		srcIP, sport, ok := parseUDPSource(from)
		if !ok {
			// 出站没告诉我们来源：回给最近一次发送的目标（退化但可用）
			s.mu.Lock()
			srcIP, sport = s.lastDst.Addr(), s.lastDst.Port()
			s.mu.Unlock()
			if !srcIP.IsValid() {
				continue
			}
		}
		if !s.src.Addr().IsValid() {
			continue
		}
		out := srcIP
		if fake := s.fakeFor(srcIP, sport); fake.IsValid() {
			out = fake
		}
		pkt := buildUDPReplyInto(pktBuf, out, s.src.Addr(), sport, s.src.Port(), buf[:n])
		if pkt == nil {
			continue
		}
		if len(pkt) > t.cfg.MTU {
			atomic.AddInt64(&t.udpTooBig, 1)
			continue
		}
		dev := t.currentDev()
		if dev == nil {
			return
		}
		if _, werr := dev.Write([][]byte{pkt}, 0); werr != nil {
			if !s.alive() {
				return
			}
		}
		s.down.Add(int64(n))
		gotReply = true
		s.touch()
	}
}

// fakeFor 找这个真实地址对应的 fake-ip。
//
// 匹配顺序有讲究：targets 的键是应用发出去的假 IP，而回包来自真实地址，
// 所以先按"入站目标"精确匹配（嗅探路径），再按建表时记下的解析结果匹配
// （fake-ip + 本地解析的出站），最后才用"整条会话只有一个假 IP 目标"兜底。
func (s *natSess) fakeFor(ip netip.Addr, port uint16) netip.Addr {
	s.mu.Lock()
	defer s.mu.Unlock()
	if t, ok := s.targets[netip.AddrPortFrom(ip, port)]; ok && t.fake.IsValid() {
		return t.fake
	}
	// 端口对不上（远端从别的端口回包）时按 IP 找——全锥语义下这是常态。
	for dst, t := range s.targets {
		if dst.Addr() == ip && t.fake.IsValid() {
			return t.fake
		}
	}
	// 假 IP 只在下行方向存在：真实地址是建表时解析出来的那一组。
	for _, t := range s.targets {
		if !t.fake.IsValid() {
			continue
		}
		for _, a := range t.realIP {
			if a == ip {
				return t.fake
			}
		}
	}
	// 兜底：只有一条假 IP 目标时不存在张冠李戴的可能，任何未知源都还原成它。
	// 不还原的后果比还原错严重——应用（QUIC）会因对端地址不匹配直接丢包。
	var only netip.Addr
	fakes := 0
	for _, t := range s.targets {
		if t.fake.IsValid() {
			only = t.fake
			fakes++
		}
	}
	if fakes == 1 {
		return only
	}
	return netip.Addr{}
}

// setRealIP 把解析结果记到目标上，前提是会话还活着。
//
// 解析是异步的（800ms 上限 + 并发闸），回来时会话可能已经被回收：写进一个
// 已经从 NAT 表里摘掉的目标没有意义，反而让"谁在改这个结构"更难追。返回是否写入。
func (s *natSess) setRealIP(nt *natTarget, addrs []netip.Addr) bool {
	if len(addrs) == 0 || !s.alive() {
		return false
	}
	s.mu.Lock()
	nt.realIP = addrs
	s.mu.Unlock()
	return true
}

// fastUDP 在读循环里分流一个包：返回 true 表示已处理（转走或按策略丢弃），
// false 表示交回 netstack（非 UDP / 分片 / DNS 劫持 / NAT 关闭）。
func (t *Tun) fastUDP(b []byte) bool {
	n := t.nat
	if n == nil {
		return false
	}
	f, ok := parseUDPFrame(b)
	if !ok {
		return false
	}
	// :53 必须留给 netstack：DNS 劫持、fake-ip 合成、缓存、single-flight 都在那条路上。
	if t.dnsHijacked(f.dst) {
		return false
	}
	if badDest(f.dst.Addr()) || t.inSubnet(f.dst.Addr()) {
		atomic.AddInt64(&t.localDrop, 1)
		return true
	}
	n.send(f.src, f.dst, f.payload, f.v6)
	return true
}

// parseUDPSource 解出站给的来源地址："1.2.3.4:53" 或 "[::1]:53"。
func parseUDPSource(s string) (netip.Addr, uint16, bool) {
	if s == "" {
		return netip.Addr{}, 0, false
	}
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.Addr().Unmap(), ap.Port(), true
	}
	host, portStr, err := net.SplitHostPort(s)
	if err != nil {
		return netip.Addr{}, 0, false
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, 0, false
	}
	p, err := strconv.Atoi(portStr)
	if err != nil || p < 0 || p > 65535 {
		return netip.Addr{}, 0, false
	}
	return ip.Unmap(), uint16(p), true
}
