// 数据面契约测试：不起系统网卡、不碰真实网络，用一个假 device 把 IP 包喂进
// gVisor netstack，验证"进来能握手、出去是正确包"这条链路在两个平台上都一样。
//
// 这也是 tun_android.go 在没有 VpnService 壳时的验证手段（Gemini 建议的那条）：
// Android 上先编译 + 这个测试跑通，等壳把 fd 接进来再谈真机。
package tun

import (
	"context"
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
	dialed  atomic.Int32
	opened  atomic.Int32
	lastDst atomic.Value // netip.AddrPort
}

func (h *fakeHandler) DialTCP(ctx context.Context, src, dst netip.AddrPort, host string) (net.Conn, func(), error) {
	h.dialed.Add(1)
	h.lastDst.Store(dst)
	c, _ := net.Pipe() // 另一端不读不写：握手由 netstack 自己做，数据面这里不关心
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
	t.Helper()
	dev := newFakeDevice()
	cfg := Config{
		Name:      "fake",
		MTU:       1500,
		Addr:      "198.18.0.1",
		PrefixLen: 16,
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
	_, dev := startFakeTun(t, h)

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
