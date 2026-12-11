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
	if got := s.fakeFor(netip.MustParseAddr("8.8.8.8"), 443); got.IsValid() {
		t.Fatalf("无关地址不该有 fake 映射，实际 %v", got)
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
