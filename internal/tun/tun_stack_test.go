// 数据面契约测试：不起系统网卡、不碰真实网络，用一个假 device 把 IP 包喂进
// gVisor netstack，验证"进来能握手、出去是正确包"这条链路在两个平台上都一样。
//
// 这也是 tun_android.go 在没有 VpnService 壳时的验证手段（Gemini 建议的那条）：
// Android 上先编译 + 这个测试跑通，等壳把 fd 接进来再谈真机。
package tun

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
)

// fakeDevice 是一个用通道驱动的 device：Read 从 in 取包，Write 把包丢进 out。
type fakeDevice struct {
	in   chan []byte
	out  chan []byte
	done chan struct{}
	once sync.Once
}

func newFakeDevice() *fakeDevice {
	return &fakeDevice{
		in:   make(chan []byte, 16),
		out:  make(chan []byte, 16),
		done: make(chan struct{}),
	}
}

func (d *fakeDevice) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	select {
	case pkt := <-d.in:
		if len(pkt) > len(bufs[0]) {
			return 0, io.ErrShortBuffer
		}
		n := copy(bufs[0][offset:], pkt)
		sizes[0] = n
		return 1, nil
	case <-d.done:
		return 0, net.ErrClosed
	}
}

func (d *fakeDevice) Write(bufs [][]byte, offset int) (int, error) {
	for _, b := range bufs {
		cp := make([]byte, len(b)-offset)
		copy(cp, b[offset:])
		select {
		case d.out <- cp:
		case <-d.done:
			return 0, net.ErrClosed
		}
	}
	return len(bufs), nil
}

func (d *fakeDevice) Close() error {
	d.once.Do(func() { close(d.done) })
	return nil
}

// fakeHandler 记录选路调用，并按需给出 net.Pipe / 假 UDP 会话。
type fakeHandler struct {
	dialed   atomic.Int32
	opened   atomic.Int32
	lastDst  atomic.Value  // netip.AddrPort
	lastHost atomic.Value  // string：嗅探出来的域名
	peer     chan net.Conn // 非 nil 时把下游那一端交出去，给端到端用例读写
}

func (h *fakeHandler) DialTCP(ctx context.Context, src, dst netip.AddrPort, host string) (net.Conn, func(), error) {
	h.dialed.Add(1)
	h.lastDst.Store(dst)
	h.lastHost.Store(host)
	c, pc := net.Pipe()
	if h.peer != nil {
		h.peer <- pc
	} else {
		pc.Close() // 另一端不读不写：握手由 netstack 自己做，数据面这里不关心
	}
	return c, func() {}, nil
}

func (h *fakeHandler) OpenUDP(ctx context.Context, src, dst netip.AddrPort, host string) (UDPSession, func(), error) {
	h.opened.Add(1)
	h.lastDst.Store(dst)
	return &fakeUDPSession{}, func() {}, nil
}

type fakeUDPSession struct {
	mu sync.Mutex
	up [][]byte
}

func (s *fakeUDPSession) WriteTo(p []byte, addr string) error {
	s.mu.Lock()
	cp := append([]byte(nil), p...)
	s.up = append(s.up, cp)
	s.mu.Unlock()
	return nil
}

func (s *fakeUDPSession) ReadFrom(p []byte) (int, string, error) {
	time.Sleep(5 * time.Millisecond)
	return 0, "", io.EOF
}

func (s *fakeUDPSession) SetReadDeadline(time.Time) error { return nil }
func (s *fakeUDPSession) Close() error                    { return nil }

// ---------- 造包 ----------

func buildIPv4TCP(src, dst netip.AddrPort, flags header.TCPFlags, seq uint32) []byte {
	b := make([]byte, header.IPv4MinimumSize+header.TCPMinimumSize)
	ip := header.IPv4(b)
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(len(b)),
		TTL:         64,
		Protocol:    uint8(header.TCPProtocolNumber),
		SrcAddr:     tcpip.AddrFrom4(src.Addr().As4()),
		DstAddr:     tcpip.AddrFrom4(dst.Addr().As4()),
	})
	ip.SetChecksum(^ip.CalculateChecksum())

	tcpH := header.TCP(ip.Payload())
	tcpH.Encode(&header.TCPFields{
		SrcPort:    src.Port(),
		DstPort:    dst.Port(),
		SeqNum:     seq,
		DataOffset: header.TCPMinimumSize,
		Flags:      flags,
		WindowSize: 65535,
	})
	xsum := header.PseudoHeaderChecksum(header.TCPProtocolNumber, ip.SourceAddress(), ip.DestinationAddress(), uint16(len(tcpH)))
	tcpH.SetChecksum(0)
	tcpH.SetChecksum(^tcpH.CalculateChecksum(xsum))
	return b
}

// buildIPv4TCPAck 造第三个握手包（纯 ACK）：CreateEndpoint 要等到它才返回。
func buildIPv4TCPAck(src, dst netip.AddrPort, seq, ack uint32) []byte {
	b := make([]byte, header.IPv4MinimumSize+header.TCPMinimumSize)
	ip := header.IPv4(b)
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(len(b)),
		TTL:         64,
		Protocol:    uint8(header.TCPProtocolNumber),
		SrcAddr:     tcpip.AddrFrom4(src.Addr().As4()),
		DstAddr:     tcpip.AddrFrom4(dst.Addr().As4()),
	})
	ip.SetChecksum(^ip.CalculateChecksum())
	tcpH := header.TCP(ip.Payload())
	tcpH.Encode(&header.TCPFields{
		SrcPort:    src.Port(),
		DstPort:    dst.Port(),
		SeqNum:     seq,
		AckNum:     ack,
		DataOffset: header.TCPMinimumSize,
		Flags:      header.TCPFlagAck,
		WindowSize: 65535,
	})
	xsum := header.PseudoHeaderChecksum(header.TCPProtocolNumber, ip.SourceAddress(), ip.DestinationAddress(), uint16(len(tcpH)))
	tcpH.SetChecksum(0)
	tcpH.SetChecksum(^tcpH.CalculateChecksum(xsum))
	return b
}

func buildIPv4UDP(src, dst netip.AddrPort, payload []byte) []byte {
	b := make([]byte, header.IPv4MinimumSize+header.UDPMinimumSize+len(payload))
	ip := header.IPv4(b)
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(len(b)),
		TTL:         64,
		Protocol:    uint8(header.UDPProtocolNumber),
		SrcAddr:     tcpip.AddrFrom4(src.Addr().As4()),
		DstAddr:     tcpip.AddrFrom4(dst.Addr().As4()),
	})
	ip.SetChecksum(^ip.CalculateChecksum())

	u := header.UDP(ip.Payload())
	u.Encode(&header.UDPFields{
		SrcPort: src.Port(),
		DstPort: dst.Port(),
		Length:  uint16(len(u) + len(payload)),
	})
	copy(u.Payload(), payload)
	xsum := header.PseudoHeaderChecksum(header.UDPProtocolNumber, ip.SourceAddress(), ip.DestinationAddress(), uint16(len(u)+len(payload)))
	u.SetChecksum(^u.CalculateChecksum(xsum))
	return b
}

// ---------- 用例 ----------

func startFakeTun(t *testing.T, h Handler) (*Tun, *fakeDevice) {
	return startFakeTunWith(t, h, Config{})
}

func startFakeTunWith(t *testing.T, h Handler, base Config) (*Tun, *fakeDevice) {
	t.Helper()
	dev := newFakeDevice()
	cfg := Config{
		Name:      "fake",
		MTU:       1500,
		Addr:      "198.18.0.1",
		PrefixLen: 16,
		Sniff:     base.Sniff,
		Verbose:   base.Verbose,
		Logf:      base.Logf,
		// 需要验 :53 开关的用例靠这个字段
		DNSHijackOff: base.DNSHijackOff,
	}
	tun := newTun(cfg, h, dev)
	if err := tun.startNetstack(); err != nil {
		t.Fatalf("startNetstack: %v", err)
	}
	t.Cleanup(func() { _ = tun.Close() })
	return tun, dev
}

func waitPkt(t *testing.T, dev *fakeDevice, d time.Duration) []byte {
	t.Helper()
	select {
	case p := <-dev.out:
		return p
	case <-time.After(d):
		t.Fatal("等不到回包")
		return nil
	}
}

// SYN 进 → SYN-ACK 出，且 ACK 号 = 客户端 seq+1（说明握手确实由 netstack 完成）。
func TestStackTCPHandshakeFromDevice(t *testing.T) {
	h := &fakeHandler{}
	_, dev := startFakeTunWith(t, h, Config{Verbose: true, Logf: t.Logf})

	app := netip.MustParseAddrPort("198.18.0.1:41000")
	dst := netip.MustParseAddrPort("93.184.216.34:80")
	const seq = 0x1234_5678
	dev.in <- buildIPv4TCP(app, dst, header.TCPFlagSyn, seq)

	pkt := waitPkt(t, dev, 2*time.Second)
	ip := header.IPv4(pkt)
	if !ip.IsValid(len(pkt)) {
		t.Fatalf("回包不是合法 IPv4，长度 %d", len(pkt))
	}
	if got, want := ip.Protocol(), uint8(header.TCPProtocolNumber); got != want {
		t.Fatalf("协议 = %d，想要 TCP", got)
	}
	tcpH := header.TCP(ip.Payload())
	if got, want := tcpH.SourcePort(), dst.Port(); got != want {
		t.Fatalf("回包源端口 = %d，想要 %d（源/目的写反会自己拨自己）", got, want)
	}
	if got, want := tcpH.DestinationPort(), app.Port(); got != want {
		t.Fatalf("回包目的端口 = %d，想要 %d", got, want)
	}
	if tcpH.Flags()&header.TCPFlagSyn == 0 || tcpH.Flags()&header.TCPFlagAck == 0 {
		t.Fatalf("回包 flags = %b，想要 SYN|ACK", tcpH.Flags())
	}
	if got, want := tcpH.AckNumber(), uint32(seq)+1; got != want {
		t.Fatalf("ACK = %#x，想要 %#x", got, want)
	}

	// 关键顺序：CreateEndpoint 自己完成三次握手（发 SYN-ACK 并等 ACK），
	// 所以 DialTCP 现在发生在第三个包之后 —— 客户端补一个 ACK 才会拨号。
	dev.in <- buildIPv4TCPAck(app, dst, seq+1, tcpH.SequenceNumber()+1)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && h.dialed.Load() == 0 {
		time.Sleep(5 * time.Millisecond)
	}
	if h.dialed.Load() == 0 {
		t.Fatal("Handler.DialTCP 没被调用：forwarder 没接上")
	}
	if got := h.lastDst.Load().(netip.AddrPort); got != dst {
		t.Fatalf("选路用的目的地址 = %v，想要 %v", got, dst)
	}
}

// UDP 非 53 端口：进包 → 交给 Handler.OpenUDP，且目的地址解析正确。
func TestStackUDPGoesToHandler(t *testing.T) {
	h := &fakeHandler{}
	_, dev := startFakeTun(t, h)

	app := netip.MustParseAddrPort("198.18.0.1:42000")
	dst := netip.MustParseAddrPort("1.1.1.1:443")
	dev.in <- buildIPv4UDP(app, dst, []byte("hello-quic"))

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if h.opened.Load() > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if h.opened.Load() == 0 {
		t.Fatal("Handler.OpenUDP 没被调用")
	}
	if got := h.lastDst.Load().(netip.AddrPort); got != dst {
		t.Fatalf("UDP 目的地址 = %v，想要 %v", got, dst)
	}
}

// 组播/链路本地/本网段地址一律不接管：不该产生任何拨号。
func TestStackDropsBadDest(t *testing.T) {
	h := &fakeHandler{}
	_, dev := startFakeTun(t, h)

	app := netip.MustParseAddrPort("198.18.0.1:43000")
	for _, dst := range []netip.AddrPort{
		netip.MustParseAddrPort("224.0.0.251:5353"), // mDNS 组播
		netip.MustParseAddrPort("198.18.0.9:8080"),  // TUN 自己网段（自环）
		netip.MustParseAddrPort("169.254.1.1:80"),   // 链路本地
	} {
		dev.in <- buildIPv4UDP(app, dst, []byte("x"))
		dev.in <- buildIPv4TCP(app, dst, header.TCPFlagSyn, 1)
	}
	time.Sleep(300 * time.Millisecond)
	if n := h.dialed.Load() + h.opened.Load(); n != 0 {
		t.Fatalf("坏目的地址产生了 %d 次选路，应当全部丢弃", n)
	}
}

// fd 型设备：一次 Read 只取一个包、Write 逐包下发、Close 关掉底层文件。
//
// 这里用 os.Pipe 模拟 fd，但管道是字节流，两次写会被合成一次读（实测 14 字节），
// 所以读侧必须"写一个、读一个"地串行验证；真正的单包边界来自 TUN fd 自己的
// datagram 语义，管道只是用来验证我们每次只 read/write 一次。
func TestFDDeviceSinglePacketSemantics(t *testing.T) {
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	dev, err := newFDDevice(int(pr.Fd()))
	if err != nil {
		t.Fatal(err)
	}

	bufs := [][]byte{make([]byte, 1500), make([]byte, 1500)}
	sizes := make([]int, 2)
	for _, want := range []string{"pkt-one", "pkt-two"} {
		if _, err := pw.Write([]byte(want)); err != nil {
			t.Fatal(err)
		}
		n, err := dev.Read(bufs, sizes, 0)
		if err != nil || n != 1 || string(bufs[0][:sizes[0]]) != want {
			t.Fatalf("读 %q: n=%d size=%d err=%v，想要一次一个包", want, n, sizes[0], err)
		}
	}

	// 写：一个切片一个包，两包都要落到底层（管道另一端只读，所以用 pw 包一个写设备）。
	devW, err := newFDDevice(int(pw.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	cnt, err := devW.Write([][]byte{[]byte("out-a"), []byte("out-b")}, 0)
	if err != nil || cnt != 2 {
		t.Fatalf("写: cnt=%d err=%v", cnt, err)
	}
	got := make([]byte, 32)
	nr, _ := io.ReadAtLeast(pr, got, 10)
	if string(got[:nr]) != "out-aout-b" {
		t.Fatalf("底层收到 %q", string(got[:nr]))
	}

	// Close 必须关掉底层 fd。
	if err := dev.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	_ = devW.Close()
}

// sniffClientHello 造一个带 SNI 的最小 TLS ClientHello（只用于验证嗅探解析）。
func sniffClientHello(sni string) []byte {
	name := []byte(sni)
	sn := binary.BigEndian.AppendUint16([]byte{0x00}, uint16(len(name)))
	sn = append(sn, name...)
	list := binary.BigEndian.AppendUint16(nil, uint16(len(sn)))
	list = append(list, sn...)
	ext := binary.BigEndian.AppendUint16(nil, 0x0000)
	ext = binary.BigEndian.AppendUint16(ext, uint16(len(list)))
	ext = append(ext, list...)

	hs := binary.BigEndian.AppendUint16(nil, 0x0303)
	hs = append(hs, make([]byte, 32)...)
	hs = append(hs, 0x00)
	hs = binary.BigEndian.AppendUint16(hs, 2)
	hs = binary.BigEndian.AppendUint16(hs, 0x1301)
	hs = append(hs, 0x01, 0x00)
	hs = binary.BigEndian.AppendUint16(hs, uint16(len(ext)))
	hs = append(hs, ext...)

	body := []byte{0x01, byte(len(hs) >> 16), byte(len(hs) >> 8), byte(len(hs))}
	body = append(body, hs...)
	rec := []byte{0x16, 0x03, 0x01}
	rec = binary.BigEndian.AppendUint16(rec, uint16(len(body)))
	return append(rec, body...)
}

// 嗅探本体：读到首包 → 认出 SNI，同时把已读字节原样交出来；
// prefixConn 必须先把这批字节吐出去，再去读底层连接（少一个字节 TLS 握手就废）。
func TestSniffHostReadsSNIAndKeepsBytes(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	tn := &Tun{cfg: Config{Sniff: true, Verbose: true, Logf: t.Logf}}

	hello := sniffClientHello("sniff.example.com")
	go func() {
		_, _ = server.Write(hello)
		time.Sleep(200 * time.Millisecond)
		server.Close()
	}()

	host, prefix := tn.sniffHost(client)
	if host != "sniff.example.com" {
		t.Fatalf("嗅探出的域名 = %q，想要 sniff.example.com", host)
	}
	if !bytes.Equal(prefix, hello) {
		t.Fatalf("回放缓冲与首包不一致：%d vs %d 字节", len(prefix), len(hello))
	}
	pc := &prefixConn{Conn: client, prefix: prefix}
	buf := make([]byte, len(hello))
	if _, err := io.ReadFull(pc, buf); err != nil {
		t.Fatalf("回放读取失败: %v", err)
	}
	if !bytes.Equal(buf, hello) {
		t.Fatal("回放内容与原首包不一致")
	}
}

// 客户端一直不发数据时不能把连接卡住：超时后照常返回空域名、不丢连接。
func TestSniffHostTimesOutQuietly(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	tn := &Tun{cfg: Config{Sniff: true, Logf: t.Logf}}

	start := time.Now()
	host, prefix := tn.sniffHost(client)
	if host != "" || prefix != nil {
		t.Fatalf("没数据时不该有结果：host=%q prefix=%d", host, len(prefix))
	}
	if d := time.Since(start); d < 100*time.Millisecond || d > time.Second {
		t.Fatalf("超时耗时 %v，期望 ~200ms", d)
	}
}

func TestSniffPort(t *testing.T) {
	for port, want := range map[uint16]bool{80: true, 443: true, 8080: true, 8443: true, 22: false, 25: false, 993: false} {
		if got := sniffPort(port); got != want {
			t.Fatalf("sniffPort(%d) = %v，想要 %v", port, got, want)
		}
	}
}

// fakeCloseWriter 记录 CloseWrite 是否被透传到底层连接。
type fakeCloseWriter struct {
	net.Conn
	closed atomic.Bool
}

func (f *fakeCloseWriter) CloseWrite() error {
	f.closed.Store(true)
	return nil
}

// 嗅探命中后连接会被 prefixConn 包一层：半关闭必须透传，
// 否则 netx.Bidirectional 只能等 15s Grace 强拆（Gemini 指出的那处）。
func TestPrefixConnForwardsCloseWrite(t *testing.T) {
	under := &fakeCloseWriter{Conn: nil}
	pc := &prefixConn{Conn: under, prefix: []byte("x")}
	if err := pc.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite: %v", err)
	}
	if !under.closed.Load() {
		t.Fatal("CloseWrite 没透传到底层连接")
	}
	// 底层不支持半关闭时不能 panic
	plain := &prefixConn{Conn: nil}
	if err := plain.CloseWrite(); err != nil {
		t.Fatalf("底层不支持时 CloseWrite 应返回 nil，得到 %v", err)
	}
}
