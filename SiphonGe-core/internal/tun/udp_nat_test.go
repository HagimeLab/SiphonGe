package tun

import (
	"context"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// ---------- 报文解析 / 构造 ----------

func TestParseUDPFrame(t *testing.T) {
	app := netip.MustParseAddrPort("198.18.0.1:50000")
	dst := netip.MustParseAddrPort("1.2.3.4:443")
	f, ok := parseUDPFrame(buildIPv4UDP(app, dst, []byte("hello")))
	if !ok {
		t.Fatal("IPv4 UDP 应解析成功")
	}
	if f.src != app || f.dst != dst || string(f.payload) != "hello" || f.v6 {
		t.Fatalf("解析结果不对: %+v", f)
	}

	// TCP 包不该被认成 UDP
	if _, ok := parseUDPFrame(buildIPv4TCP(app, dst, 0x02, 1)); ok {
		t.Fatal("TCP 包不该被 parseUDPFrame 认成 UDP")
	}

	// 分片（MF 置位）直接交给 netstack
	frag := buildIPv4UDP(app, dst, []byte("x"))
	frag[6] |= 0x20
	if _, ok := parseUDPFrame(frag); ok {
		t.Fatal("分片包应被拒绝")
	}

	// 截断包
	if _, ok := parseUDPFrame(buildIPv4UDP(app, dst, []byte("hello"))[:24]); ok {
		t.Fatal("截断包应被拒绝")
	}
}

func TestBuildUDPReply(t *testing.T) {
	peer := netip.MustParseAddr("9.9.9.9")
	app := netip.MustParseAddr("198.18.0.1")
	pkt := buildUDPReply(peer, app, 443, 50000, []byte("pong"))
	if pkt == nil {
		t.Fatal("构造回包失败")
	}
	f, ok := parseUDPFrame(pkt)
	if !ok {
		t.Fatal("回包应能重新解析")
	}
	if f.src != netip.MustParseAddrPort("9.9.9.9:443") || f.dst != netip.MustParseAddrPort("198.18.0.1:50000") {
		t.Fatalf("回包地址不对: %+v", f)
	}
	if string(f.payload) != "pong" {
		t.Fatalf("回包载荷不对: %q", f.payload)
	}
	// IP 头校验和应能自校验（反码和再取反为 0）
	if ipChecksum(pkt[:20]) != 0 {
		t.Fatalf("IPv4 头校验和不对: %#x", ipChecksum(pkt[:20]))
	}

	// IPv6：要求 UDP 校验和非 0 且正确
	p6 := buildUDPReply(netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::2"), 443, 50000, []byte("v6"))
	if p6 == nil {
		t.Fatal("IPv6 回包构造失败")
	}
	f6, ok := parseUDPFrame(p6)
	if !ok || !f6.v6 || string(f6.payload) != "v6" {
		t.Fatalf("IPv6 回包解析不对: %+v ok=%v", f6, ok)
	}
	var ph [40]byte
	copy(ph[0:16], p6[8:24])
	copy(ph[16:32], p6[24:40])
	ph[32], ph[33], ph[34], ph[35] = 0, 0, 0, byte(len(p6)-40)
	ph[39] = protoUDP
	if onesSum(ph[:], p6[40:]) != 0xffff {
		t.Fatalf("IPv6 UDP 校验和不正确")
	}

	// 地址族不一致必须放弃
	if buildUDPReply(netip.MustParseAddr("1.2.3.4"), netip.MustParseAddr("2001:db8::2"), 1, 2, nil) != nil {
		t.Fatal("v4 源 + v6 目的不该构造出包")
	}
}

// ---------- NAT 端到端 ----------

type natFakeReply struct {
	from string
	data []byte
}

type natFakeSession struct {
	mu     sync.Mutex
	to     []string
	in     chan natFakeReply
	closed chan struct{}
	once   sync.Once
}

func newNatFakeSession() *natFakeSession {
	return &natFakeSession{in: make(chan natFakeReply, 8), closed: make(chan struct{})}
}

func (s *natFakeSession) WriteTo(p []byte, addr string) error {
	s.mu.Lock()
	s.to = append(s.to, addr)
	s.mu.Unlock()
	return nil
}

func (s *natFakeSession) ReadFrom(p []byte) (int, string, error) {
	select {
	case r := <-s.in:
		return copy(p, r.data), r.from, nil
	case <-s.closed:
		return 0, "", io.EOF
	}
}

func (s *natFakeSession) SetReadDeadline(time.Time) error { return nil }
func (s *natFakeSession) Close() error {
	s.once.Do(func() { close(s.closed) })
	return nil
}

func (s *natFakeSession) sentTo() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.to...)
}

type natFakeHandler struct {
	mu     sync.Mutex
	opens  int32
	host   string
	byHost bool
	sess   *natFakeSession
}

func (h *natFakeHandler) DialTCP(ctx context.Context, src, dst netip.AddrPort, host string, byHost bool) (net.Conn, func(), error) {
	return nil, func() {}, io.EOF
}

func (h *natFakeHandler) OpenUDP(ctx context.Context, src, dst netip.AddrPort, host string, byHost bool) (UDPSession, func(), error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	atomic.AddInt32(&h.opens, 1)
	h.host, h.byHost = host, byHost
	if h.sess == nil {
		h.sess = newNatFakeSession()
	}
	return h.sess, func() {}, nil
}

func waitUntil(t *testing.T, d time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("等待条件超时")
}

// 全锥核心：同一源端口先打 A，远端从完全不同的地址回包仍要送达；再打 B 复用同一会话。
func TestUDPNatFullCone(t *testing.T) {
	h := &natFakeHandler{}
	tn, dev := startFakeTunWith(t, h, Config{})
	if tn.nat == nil {
		t.Fatal("UDPFullCone 默认开启，nat 不该是 nil")
	}

	app := netip.MustParseAddrPort("198.18.0.1:50000")
	dstA := netip.MustParseAddrPort("1.2.3.4:443")
	dstB := netip.MustParseAddrPort("5.6.7.8:443")

	dev.in <- buildIPv4UDP(app, dstA, []byte("hello"))
	waitUntil(t, 2*time.Second, func() bool {
		h.mu.Lock()
		defer h.mu.Unlock()
		return h.sess != nil && len(h.sess.sentTo()) == 1
	})
	h.mu.Lock()
	if got := h.sess.sentTo()[0]; got != dstA.String() {
		h.mu.Unlock()
		t.Fatalf("首个包应发往 %s，实际 %s", dstA, got)
	}
	sess := h.sess
	h.mu.Unlock()

	// 远端从 9.9.9.9:443 回包（与刚才发的目标不同）——全锥 NAT 必须送到应用。
	sess.in <- natFakeReply{from: "9.9.9.9:443", data: []byte("pong")}
	pkt := waitPkt(t, dev, 2*time.Second)
	f, ok := parseUDPFrame(pkt)
	if !ok {
		t.Fatal("回包解析失败")
	}
	if f.src != netip.MustParseAddrPort("9.9.9.9:443") {
		t.Fatalf("回包源应为 9.9.9.9:443，实际 %v", f.src)
	}
	if f.dst != app {
		t.Fatalf("回包目的应为应用源 %v，实际 %v", app, f.dst)
	}
	if string(f.payload) != "pong" {
		t.Fatalf("回包载荷不对: %q", f.payload)
	}

	// 同一源端口换目标：复用同一会话（不新建）
	dev.in <- buildIPv4UDP(app, dstB, []byte("second"))
	waitUntil(t, 2*time.Second, func() bool { return len(sess.sentTo()) == 2 })
	if n := atomic.LoadInt32(&h.opens); n != 1 {
		t.Fatalf("同一源端口应复用会话，OpenUDP 实际调用 %d 次", n)
	}
	if got := sess.sentTo()[1]; got != dstB.String() {
		t.Fatalf("第二个包应发往 %s，实际 %s", dstB, got)
	}
	if got := len(tn.nat.getAll()); got != 1 {
		t.Fatalf("NAT 表应只有 1 条会话，实际 %d", got)
	}

	// 从 B 回包同样送达
	sess.in <- natFakeReply{from: dstB.String(), data: []byte("pong2")}
	pkt2 := waitPkt(t, dev, 2*time.Second)
	f2, _ := parseUDPFrame(pkt2)
	if f2.src != dstB || string(f2.payload) != "pong2" {
		t.Fatalf("B 的回包不对: %+v", f2)
	}
}

// :53 必须留给 netstack（DNS 劫持/fake-ip/缓存都在那条路上），不能进 NAT 表。
func TestUDPNatLeavesDNS(t *testing.T) {
	h := &natFakeHandler{}
	tn, dev := startFakeTunWith(t, h, Config{})
	app := netip.MustParseAddrPort("198.18.0.1:50001")
	dev.in <- buildIPv4UDP(app, netip.MustParseAddrPort("1.1.1.1:53"), dnsQuery(1, "a.example"))
	time.Sleep(150 * time.Millisecond)
	if n := atomic.LoadInt32(&h.opens); n != 0 {
		t.Fatalf("DNS 不该走 NAT，OpenUDP 调用了 %d 次", n)
	}
	if got := len(tn.nat.getAll()); got != 0 {
		t.Fatalf("NAT 表不该有 DNS 会话，实际 %d", got)
	}
}

// 组播/链路本地不进 NAT 表（否则会话数会被 mDNS/SSDP 吃满）。
func TestUDPNatDropsBadDest(t *testing.T) {
	h := &natFakeHandler{}
	tn, dev := startFakeTunWith(t, h, Config{})
	app := netip.MustParseAddrPort("198.18.0.1:50002")
	for _, dst := range []string{"224.0.0.251:5353", "239.255.255.250:1900", "169.254.1.1:5353"} {
		dev.in <- buildIPv4UDP(app, netip.MustParseAddrPort(dst), []byte("x"))
	}
	time.Sleep(150 * time.Millisecond)
	if got := len(tn.nat.getAll()); got != 0 {
		t.Fatalf("组播/链路本地不该进 NAT 表，实际 %d", got)
	}
	if atomic.LoadInt64(&tn.localDrop) == 0 {
		t.Fatal("被丢弃的包应计入 localDrop")
	}
}

// fake-ip：远端真实地址回包时，源地址要还原成应用当初发的假 IP。
func TestUDPNatFakeIPRewrite(t *testing.T) {
	fake := netip.MustParseAddr("198.19.0.7")
	real := netip.MustParseAddrPort("1.2.3.4:443")
	src := netip.MustParseAddrPort("198.18.0.1:50003")

	s := &natSess{
		src:     src,
		targets: map[netip.AddrPort]*natTarget{real: {fake: fake, host: "quic.example.com", byHost: true}},
	}
	if got := s.fakeFor(real.Addr(), real.Port()); got != fake {
		t.Fatalf("应还原成 %v，实际 %v", fake, got)
	}
	// 远端换了端口回包（全锥常态）也要能按 IP 找到
	if got := s.fakeFor(real.Addr(), 5555); got != fake {
		t.Fatalf("换端口回包也应还原，实际 %v", got)
	}
	// 单目标会话：任何未知来源都兜底还原成这个假 IP（宁多还原，不漏还原）
	if got := s.fakeFor(netip.MustParseAddr("8.8.8.8"), 443); got != fake {
		t.Fatalf("单目标会话应兜底还原成 %v，实际 %v", fake, got)
	}
}

// fake-ip + 本地解析出站（DIRECT/WG/TUIC/Hy2）：回包源是解析出来的真实 IP，
// targets 的键却是假 IP，必须靠建表时记下的 realIP 认领。
func TestUDPNatFakeIPByResolvedAddress(t *testing.T) {
	fake := netip.MustParseAddr("198.19.0.9")
	real := netip.MustParseAddr("93.184.216.34")
	src := netip.MustParseAddrPort("198.18.0.1:50004")

	s := &natSess{
		src: src,
		targets: map[netip.AddrPort]*natTarget{
			netip.AddrPortFrom(fake, 443): {fake: fake, host: "quic.example.com", byHost: true, realIP: []netip.Addr{real}},
		},
	}
	if got := s.fakeFor(real, 443); got != fake {
		t.Fatalf("应按 realIP 还原成 %v，实际 %v", fake, got)
	}
	// 远端换端口：realIP 匹配不看端口
	if got := s.fakeFor(real, 8443); got != fake {
		t.Fatalf("换端口仍应按 realIP 还原，实际 %v", got)
	}
	// 按 realIP 没命中，但整条会话只有一个假 IP 目标 → 兜底还原
	if got := s.fakeFor(netip.MustParseAddr("9.9.9.9"), 443); got != fake {
		t.Fatalf("单目标会话应兜底还原成 %v，实际 %v", fake, got)
	}
}

// 多个假 IP 目标时不能兜底——宁可保留真实地址，也不能把 A 的假 IP 张冠李戴到 B 的回包上。
func TestUDPNatFakeIPNoCrossTalk(t *testing.T) {
	f1 := netip.MustParseAddr("198.19.0.11")
	f2 := netip.MustParseAddr("198.19.0.12")
	s := &natSess{
		src: netip.MustParseAddrPort("198.18.0.1:50005"),
		targets: map[netip.AddrPort]*natTarget{
			netip.AddrPortFrom(f1, 443): {fake: f1, host: "a.example.com", byHost: true, realIP: []netip.Addr{netip.MustParseAddr("1.1.1.1")}},
			netip.AddrPortFrom(f2, 443): {fake: f2, host: "b.example.com", byHost: true, realIP: []netip.Addr{netip.MustParseAddr("2.2.2.2")}},
		},
	}
	if got := s.fakeFor(netip.MustParseAddr("2.2.2.2"), 443); got != f2 {
		t.Fatalf("2.2.2.2 应还原成 %v，实际 %v", f2, got)
	}
	if got := s.fakeFor(netip.MustParseAddr("3.3.3.3"), 443); got.IsValid() {
		t.Fatalf("多目标时不该兜底，实际 %v", got)
	}
}

// ---------- 两段式空闲超时 ----------

type deadlineSession struct {
	mu     sync.Mutex
	dl     []time.Duration
	in     chan natFakeReply
	closed chan struct{}
	once   sync.Once
}

func newDeadlineSession() *deadlineSession {
	return &deadlineSession{in: make(chan natFakeReply, 8), closed: make(chan struct{})}
}

func (s *deadlineSession) WriteTo(p []byte, addr string) error { return nil }

func (s *deadlineSession) ReadFrom(p []byte) (int, string, error) {
	select {
	case r := <-s.in:
		return copy(p, r.data), r.from, nil
	case <-s.closed:
		return 0, "", io.EOF
	}
}

func (s *deadlineSession) SetReadDeadline(t time.Time) error {
	s.mu.Lock()
	s.dl = append(s.dl, time.Until(t))
	s.mu.Unlock()
	return nil
}

func (s *deadlineSession) Close() error {
	s.once.Do(func() { close(s.closed) })
	return nil
}

func (s *deadlineSession) deadlines() []time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]time.Duration(nil), s.dl...)
}

// 没收到过回包的会话按 udpNoReplyCap 兜底（默认 90s）；收到回包后按完整 idle（5min）。
// 注意语义已不是"从首包起固定 20s"——那时单向 UDP 会被误杀。
func TestUDPNatNoReplyShortIdle(t *testing.T) {
	tn, _ := startFakeTunWith(t, &natFakeHandler{}, Config{})
	sess := newDeadlineSession()
	dst := netip.MustParseAddrPort("1.2.3.4:443")
	s := &natSess{
		n:       tn.nat,
		src:     netip.MustParseAddrPort("198.18.0.1:50020"),
		ch:      make(chan natItem, 4),
		done:    make(chan struct{}),
		targets: map[netip.AddrPort]*natTarget{},
		lastDst: dst,
	}
	s.touch()
	go s.readLoop(sess)

	waitUntil(t, 2*time.Second, func() bool { return len(sess.deadlines()) >= 1 })
	if d := sess.deadlines()[0]; d < 88*time.Second || d > 91*time.Second {
		t.Fatalf("无回包会话的首个读超时应约 90s（udpNoReplyCap），实际 %v", d)
	}

	sess.in <- natFakeReply{from: dst.String(), data: []byte("pong")}
	waitUntil(t, 2*time.Second, func() bool { return len(sess.deadlines()) >= 2 })
	// 收到回包后不再套 noReplyCap，Config.Timeout 未设 → idle 5min
	if d := sess.deadlines()[1]; d < 298*time.Second || d > 301*time.Second {
		t.Fatalf("收到回包后应升回约 300s，实际 %v", d)
	}
	s.stop()
	if got := s.down.Load(); got != 4 {
		t.Fatalf("下行字节数应为 4，实际 %d", got)
	}
}

// parseUDPSource 要能吃下各种出站给的来源写法。
func TestParseUDPSource(t *testing.T) {
	cases := map[string]string{
		"1.2.3.4:53":      "1.2.3.4:53",
		"[2001:db8::1]:5": "[2001:db8::1]:5",
	}
	for in, want := range cases {
		ip, port, ok := parseUDPSource(in)
		if !ok {
			t.Fatalf("%q 解析失败", in)
		}
		if got := netip.AddrPortFrom(ip, port).String(); got != want {
			t.Fatalf("%q → %s，期望 %s", in, got, want)
		}
	}
	for _, bad := range []string{"", "nope", "1.2.3.4", "[::1]"} {
		if _, _, ok := parseUDPSource(bad); ok {
			t.Fatalf("%q 不该解析成功", bad)
		}
	}
}

// ---------- 活动时间判活 / 生命周期 ----------

// 持续上行、从不收到回包的 UDP（语音、单向上传、游戏心跳）不能因为"对端不回"被回收。
func TestUDPNatUniDirectionalSurvives(t *testing.T) {
	old := udpNoReplyCap
	udpNoReplyCap = 80 * time.Millisecond
	defer func() { udpNoReplyCap = old }()

	h := &natFakeHandler{}
	tn, dev := startFakeTunWith(t, h, Config{Timeout: 400 * time.Millisecond})
	app := netip.MustParseAddrPort("198.18.0.1:50100")
	dst := netip.MustParseAddrPort("1.2.3.4:443")

	// 每 15ms 一包，持续 450ms：跨过 noReplyCap 多次，但每次都在活动窗口内。
	for i := 0; i < 30; i++ {
		dev.in <- buildIPv4UDP(app, dst, []byte("beat"))
		time.Sleep(15 * time.Millisecond)
	}
	if n := len(tn.nat.getAll()); n != 1 {
		t.Fatalf("持续上行的单向会话不该被回收，会话数 %d", n)
	}
	// 停止上行后按 noReplyCap 回收：这条通道是给 QUIC 重试风暴留的，不是给单向流。
	waitUntil(t, 2*time.Second, func() bool { return len(tn.nat.getAll()) == 0 })
}

// 收到过回包的会话不再套 noReplyCap，按完整 idle 回收。
func TestUDPNatIdleAfterReply(t *testing.T) {
	old := udpNoReplyCap
	udpNoReplyCap = 50 * time.Millisecond
	defer func() { udpNoReplyCap = old }()

	h := &natFakeHandler{}
	tn, dev := startFakeTunWith(t, h, Config{Timeout: 300 * time.Millisecond})
	app := netip.MustParseAddrPort("198.18.0.1:50101")
	dst := netip.MustParseAddrPort("1.2.3.4:443")

	dev.in <- buildIPv4UDP(app, dst, []byte("ping"))
	waitUntil(t, 2*time.Second, func() bool {
		h.mu.Lock()
		defer h.mu.Unlock()
		return h.sess != nil && len(h.sess.sentTo()) == 1
	})
	h.mu.Lock()
	sess := h.sess
	h.mu.Unlock()

	sess.in <- natFakeReply{from: dst.String(), data: []byte("pong")}
	if _, ok := parseUDPFrame(waitPkt(t, dev, 2*time.Second)); !ok {
		t.Fatal("回包解析失败")
	}

	// 150ms 时：已过 noReplyCap(50ms)，但没到 idle(300ms)，必须还活着。
	time.Sleep(150 * time.Millisecond)
	if n := len(tn.nat.getAll()); n != 1 {
		t.Fatalf("收到过回包的会话应按 idle 判活，150ms 时不该被回收（会话数 %d）", n)
	}
	waitUntil(t, 2*time.Second, func() bool { return len(tn.nat.getAll()) == 0 })
}

// 上下行统计在会话收尾时一次性并入，关闭多次不重复计。
func TestUDPNatTrafficCountedOnce(t *testing.T) {
	h := &natFakeHandler{}
	tn, dev := startFakeTunWith(t, h, Config{Timeout: 400 * time.Millisecond})
	app := netip.MustParseAddrPort("198.18.0.1:50102")
	dst := netip.MustParseAddrPort("1.2.3.4:443")

	dev.in <- buildIPv4UDP(app, dst, []byte("hello")) // 5B
	waitUntil(t, 2*time.Second, func() bool {
		h.mu.Lock()
		defer h.mu.Unlock()
		return h.sess != nil && len(h.sess.sentTo()) == 1
	})
	h.mu.Lock()
	sess := h.sess
	h.mu.Unlock()

	dev.in <- buildIPv4UDP(app, dst, []byte("world")) // 5B
	waitUntil(t, 2*time.Second, func() bool { return len(sess.sentTo()) == 2 })
	sess.in <- natFakeReply{from: dst.String(), data: []byte("pong")} // 4B
	if _, ok := parseUDPFrame(waitPkt(t, dev, 2*time.Second)); !ok {
		t.Fatal("回包解析失败")
	}

	if err := tn.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if up, down, active := tn.Traffic(); up != 10 || down != 4 || active != 0 {
		t.Fatalf("关闭后统计应 up=10 down=4 active=0，实际 up=%d down=%d active=%d", up, down, active)
	}
	// 幂等：重复关闭不能把同一批字节再计一次
	_ = tn.Close()
	if up, down, _ := tn.Traffic(); up != 10 || down != 4 {
		t.Fatalf("重复关闭后统计被重复计入：up=%d down=%d", up, down)
	}
}

// 多会话并发建立与回收：会话表、活跃计数、perDst 额度都要归零。
func TestUDPNatManySessionsConcurrent(t *testing.T) {
	h := &natFakeHandler{}
	tn, dev := startFakeTunWith(t, h, Config{Timeout: 500 * time.Millisecond})
	const total = 24
	for i := 0; i < total; i++ {
		app := netip.AddrPortFrom(netip.MustParseAddr("198.18.0.1"), uint16(51000+i))
		dev.in <- buildIPv4UDP(app, netip.MustParseAddrPort("1.2.3.4:443"), []byte("x"))
	}
	waitUntil(t, 3*time.Second, func() bool { return len(tn.nat.getAll()) == total })

	tn.nat.close()
	if n := len(tn.nat.getAll()); n != 0 {
		t.Fatalf("close 后会话表应清空，实际 %d 条", n)
	}
	if _, _, active := tn.Traffic(); active != 0 {
		t.Fatalf("close 后活跃会话应为 0，实际 %d", active)
	}
}

// 并发 close（TUN 关闭 / 换网 / 空闲回收可能同时发生）不能死锁、不能重复收尾。
func TestUDPNatConcurrentClose(t *testing.T) {
	h := &natFakeHandler{}
	tn, dev := startFakeTunWith(t, h, Config{Timeout: 500 * time.Millisecond})
	for i := 0; i < 8; i++ {
		app := netip.AddrPortFrom(netip.MustParseAddr("198.18.0.1"), uint16(52000+i))
		dev.in <- buildIPv4UDP(app, netip.MustParseAddrPort("1.2.3.4:443"), []byte("x"))
	}
	waitUntil(t, 3*time.Second, func() bool { return len(tn.nat.getAll()) == 8 })

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tn.nat.close()
		}()
	}
	wg.Wait()
	if n := len(tn.nat.getAll()); n != 0 {
		t.Fatalf("并发 close 后会话表应清空，实际 %d 条", n)
	}
}

// 首字节碰巧带 QUIC 长头位的非 QUIC UDP：嗅探失败必须原样转发、不建状态、不改目标。
// 重组器只对能解开 Initial 的包留上下文，普通载荷（游戏/私有协议）不能占额度。
func TestUDPNatBogusLongHeaderForwarded(t *testing.T) {
	h := &natFakeHandler{}
	tn, dev := startFakeTunWith(t, h, Config{})
	defer tn.nat.close()
	app := netip.MustParseAddrPort("198.18.0.1:53001")
	dst := netip.MustParseAddrPort("1.2.3.4:443")

	payload := make([]byte, 1200)
	payload[0] = 0xc0 // 长头固定位，但 version 为 0、后面不是合法 Initial
	dev.in <- buildIPv4UDP(app, dst, payload)
	waitUntil(t, 2*time.Second, func() bool {
		h.mu.Lock()
		defer h.mu.Unlock()
		return h.sess != nil && len(h.sess.sentTo()) == 1
	})
	// 第二包走"目标已存在"分支：仍要转发（且不能因此新建会话）
	dev.in <- buildIPv4UDP(app, dst, payload)
	waitUntil(t, 2*time.Second, func() bool {
		h.mu.Lock()
		defer h.mu.Unlock()
		return len(h.sess.sentTo()) == 2
	})
	if n := atomic.LoadInt32(&h.opens); n != 1 {
		t.Fatalf("同源端口同目标应复用会话，OpenUDP 实际调用 %d 次", n)
	}
	if n := tn.quicSniffer().Len(); n != 0 {
		t.Fatalf("解不开的包不该留重组状态，实际 %d 条", n)
	}
}
