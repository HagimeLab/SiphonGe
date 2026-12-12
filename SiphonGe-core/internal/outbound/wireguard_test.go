package outbound

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/HagimeLab/SiphonGe/internal/config"
	"golang.org/x/crypto/curve25519"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
)

// wgKeypair 造一对 curve25519 密钥（wireguard 的私钥需要 clamp）。
// seed 只用来区分不同实体，不用随机数是为了失败可复现。
func wgKeypair(t *testing.T, seed byte) (privB64, pubB64 string) {
	t.Helper()
	priv := make([]byte, 32)
	for i := range priv {
		priv[i] = seed + byte(i)*7
	}
	priv[0] &= 248
	priv[31] &= 127
	priv[31] |= 64
	pub, err := curve25519.X25519(priv, curve25519.Basepoint)
	if err != nil {
		t.Fatalf("派生公钥失败: %v", err)
	}
	return base64.StdEncoding.EncodeToString(priv), base64.StdEncoding.EncodeToString(pub)
}

func hexOf(t *testing.T, b64 string) string {
	t.Helper()
	b, err := config.DecodeWGKey(b64)
	if err != nil {
		t.Fatalf("解码密钥失败: %v", err)
	}
	return hex.EncodeToString(b)
}

// fakeSession 是一条可编程的 UDP 会话，用来验证 wgBind 的报文处理而不真发包。
type fakeSession struct {
	mu      sync.Mutex
	writes  []fakeWrite
	toRead  []fakePkt
	readErr error
	closed  bool
}

type fakeWrite struct {
	data []byte
	addr string
}

type fakePkt struct {
	data []byte
	addr string
}

func (f *fakeSession) WriteTo(p []byte, addr string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return net.ErrClosed
	}
	f.writes = append(f.writes, fakeWrite{data: append([]byte(nil), p...), addr: addr})
	return nil
}

func (f *fakeSession) ReadFrom(p []byte) (int, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return 0, "", net.ErrClosed
	}
	if f.readErr != nil {
		return 0, "", f.readErr
	}
	if len(f.toRead) == 0 {
		return 0, "", fmt.Errorf("没有更多假包")
	}
	pkt := f.toRead[0]
	f.toRead = f.toRead[1:]
	return copy(p, pkt.data), pkt.addr, nil
}

func (f *fakeSession) SetReadDeadline(time.Time) error { return nil }

func (f *fakeSession) Close() error {
	f.mu.Lock()
	f.closed = true
	f.mu.Unlock()
	return nil
}

func TestWireGuardUAPIGolden(t *testing.T) {
	priv, pub := wgKeypair(t, 1)
	psk, _ := wgKeypair(t, 2)
	w := &WireGuard{
		name: "wg-golden",
		opts: &config.WireGuardOpts{
			PrivateKey:   priv,
			PublicKey:    pub,
			PresharedKey: psk,
			AllowedIPs: []netip.Prefix{
				netip.MustParsePrefix("0.0.0.0/0"),
				netip.MustParsePrefix("::/0"),
			},
			MTU: 1408,
			UDP: true,
		},
		endpoint: netip.MustParseAddrPort("162.159.192.1:2408"),
	}
	got, err := w.uapi()
	if err != nil {
		t.Fatalf("生成 UAPI 失败: %v", err)
	}
	want := strings.Join([]string{
		"private_key=" + hexOf(t, priv),
		"public_key=" + hexOf(t, pub),
		"preshared_key=" + hexOf(t, psk),
		"endpoint=162.159.192.1:2408",
		"persistent_keepalive_interval=25",
		"allowed_ip=0.0.0.0/0",
		"allowed_ip=::/0",
		"",
	}, "\n")
	if got != want {
		t.Errorf("UAPI 不一致\n实际:\n%s\n期望:\n%s", got, want)
	}
}

// reserved 是 WARP 的 client id：协议头是 [Type 1B][Reserved 3B]，
// 必须原地覆写 pkt[1:4]，绝不能在前面插 3 字节（那样 Type 就错位了）。
func TestWgBindReservedRewritesHeader(t *testing.T) {
	sess := &fakeSession{}
	b := &wgBind{
		reserved: []byte{0x0a, 0x1b, 0x2c},
		open:     func() (UDPSession, error) { return sess, nil },
	}
	if _, _, err := b.Open(0); err != nil {
		t.Fatalf("Open 失败: %v", err)
	}
	ep, err := b.ParseEndpoint("162.159.192.1:2408")
	if err != nil {
		t.Fatalf("ParseEndpoint 失败: %v", err)
	}
	pkt := []byte{0x01, 0, 0, 0, 0xde, 0xad} // 握手 initiation：type 1 + 3 字节保留位
	if err := b.Send([][]byte{pkt}, ep); err != nil {
		t.Fatalf("Send 失败: %v", err)
	}
	if !bytes.Equal(pkt[1:4], []byte{0x0a, 0x1b, 0x2c}) {
		t.Errorf("reserved 没写进 pkt[1:4]: % x", pkt)
	}
	// 长度不能变：还是 6 字节，不会被前置拼成 9 字节。
	if len(sess.writes) != 1 || len(sess.writes[0].data) != 6 {
		t.Fatalf("写出的报文数/长度不对: %+v", sess.writes)
	}
	if sess.writes[0].addr != "162.159.192.1:2408" {
		t.Errorf("目标地址不对: %s", sess.writes[0].addr)
	}
}

// 入站报文里的 reserved 必须归零再交给 wireguard-go，否则 MAC 校验对不上。
func TestWgBindReceiveZeroesReservedAndKeepsOrder(t *testing.T) {
	sess := &fakeSession{
		toRead: []fakePkt{
			{data: []byte{0x02, 0xaa, 0xbb, 0xcc, 1, 2, 3}, addr: "不是地址"},          // 该被丢弃
			{data: []byte{0x02, 0xaa, 0xbb, 0xcc, 4, 5, 6}, addr: "1.2.3.4:51820"}, // 有效
			{data: []byte{0x02, 0x11, 0x22, 0x33, 7, 8, 9}, addr: "5.6.7.8:51820"}, // 有效
		},
	}
	b := &wgBind{open: func() (UDPSession, error) { return sess, nil }}
	if _, _, err := b.Open(0); err != nil {
		t.Fatalf("Open 失败: %v", err)
	}
	packets := [][]byte{make([]byte, 128), make([]byte, 128)}
	sizes := make([]int, len(packets))
	eps := make([]conn.Endpoint, len(packets))
	n, err := b.receive(packets, sizes, eps)
	if err != nil {
		t.Fatalf("receive 失败: %v", err)
	}
	// 坏地址被跳过，剩下的必须紧挨着放（sizes[0:n] 要连续，不能留空洞）。
	if n != 2 {
		t.Fatalf("应收到 2 个包，实际 %d", n)
	}
	if sizes[0] != 7 || eps[0].DstToString() != "1.2.3.4:51820" {
		t.Errorf("第 1 个包错位: size=%d ep=%s", sizes[0], eps[0].DstToString())
	}
	if sizes[1] != 7 || eps[1].DstToString() != "5.6.7.8:51820" {
		t.Errorf("第 2 个包错位: size=%d ep=%s", sizes[1], eps[1].DstToString())
	}
	for i := 0; i < n; i++ {
		if !bytes.Equal(packets[i][1:4], []byte{0, 0, 0}) {
			t.Errorf("第 %d 个包 reserved 没归零: % x", i, packets[i][:7])
		}
		if packets[i][0] != 0x02 {
			t.Errorf("第 %d 个包 type 被改了: % x", i, packets[i][:7])
		}
	}
}

func TestWireGuardCloseIdempotentAndBlocksDial(t *testing.T) {
	priv, pub := wgKeypair(t, 3)
	w := &WireGuard{
		name: "wg-close",
		opts: &config.WireGuardOpts{
			PrivateKey: priv, PublicKey: pub,
			IPs:        []netip.Prefix{netip.MustParsePrefix("10.66.0.1/32")},
			AllowedIPs: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
			MTU:        1408, UDP: true,
		},
		host: "127.0.0.1", port: 1,
	}
	if err := w.Close(); err != nil {
		t.Fatalf("首次 Close 报错: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("重复 Close 应幂等: %v", err)
	}
	if _, err := w.Dial(context.Background(), "tcp", "10.66.0.2:80"); err == nil {
		t.Error("关闭后 Dial 应报错")
	}
	// 没开 udp 的节点收到 UDP 请求必须明确拒绝，而不是静默丢弃。
	w2 := &WireGuard{name: "wg-noudp", opts: &config.WireGuardOpts{UDP: false}}
	if _, err := w2.OpenUDP(context.Background()); err == nil {
		t.Error("未开 udp 时 OpenUDP 应报错")
	}
}

func freeUDPPort(t *testing.T) int {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("探测空闲端口失败: %v", err)
	}
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).Port
}

// startWGServer 在本机起一个真实的 wireguard 服务端（netstack 版），
// 用于验证客户端出站的握手、TCP、UDP 三条路径。
func startWGServer(t *testing.T, sPriv, cPub string, port int) *netstack.Net {
	t.Helper()
	tunDev, n, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.66.0.2")}, nil, 1420)
	if err != nil {
		t.Fatalf("建服务端 netstack 失败: %v", err)
	}
	dev := device.NewDevice(tunDev, conn.NewDefaultBind(), &device.Logger{
		Verbosef: func(string, ...any) {},
		Errorf:   func(string, ...any) {},
	})
	uapi := fmt.Sprintf("private_key=%s\nlisten_port=%d\npublic_key=%s\nallowed_ip=10.66.0.1/32\n",
		hexOf(t, sPriv), port, hexOf(t, cPub))
	if err := dev.IpcSet(uapi); err != nil {
		dev.Close()
		t.Fatalf("服务端 IpcSet 失败: %v", err)
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		t.Fatalf("服务端 Up 失败: %v", err)
	}
	t.Cleanup(dev.Close)
	return n
}

func newTestWireGuard(t *testing.T, cPriv, sPub string, port int) *WireGuard {
	t.Helper()
	w := &WireGuard{
		name: "wg-e2e",
		opts: &config.WireGuardOpts{
			PrivateKey: cPriv, PublicKey: sPub,
			IPs:        []netip.Prefix{netip.MustParsePrefix("10.66.0.1/32")},
			AllowedIPs: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
			MTU:        1408, UDP: true,
		},
		host: "127.0.0.1",
		port: port,
		logf: t.Logf,
	}
	t.Cleanup(func() { w.Close() })
	return w
}

func TestWireGuardLoopbackTCP(t *testing.T) {
	cPriv, cPub := wgKeypair(t, 11)
	sPriv, sPub := wgKeypair(t, 23)
	port := freeUDPPort(t)
	sNet := startWGServer(t, sPriv, cPub, port)

	ln, err := sNet.ListenTCPAddrPort(netip.MustParseAddrPort("10.66.0.2:18080"))
	if err != nil {
		t.Fatalf("服务端监听失败: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()

	w := newTestWireGuard(t, cPriv, sPub, port)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	c, err := w.Dial(ctx, "tcp", "10.66.0.2:18080")
	if err != nil {
		t.Fatalf("经隧道 TCP 拨号失败: %v", err)
	}
	defer c.Close()

	msg := []byte("siphonge-wg-echo")
	if _, err := c.Write(msg); err != nil {
		t.Fatalf("写失败: %v", err)
	}
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(c, buf); err != nil {
		t.Fatalf("读回显失败: %v", err)
	}
	if !bytes.Equal(buf, msg) {
		t.Errorf("回显内容不一致: %q", buf)
	}
}

func TestWireGuardLoopbackUDP(t *testing.T) {
	cPriv, cPub := wgKeypair(t, 31)
	sPriv, sPub := wgKeypair(t, 43)
	port := freeUDPPort(t)
	sNet := startWGServer(t, sPriv, cPub, port)

	uc, err := sNet.ListenUDPAddrPort(netip.MustParseAddrPort("10.66.0.2:18081"))
	if err != nil {
		t.Fatalf("服务端 UDP 监听失败: %v", err)
	}
	defer uc.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := uc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = uc.WriteTo(buf[:n], addr)
		}
	}()

	w := newTestWireGuard(t, cPriv, sPub, port)
	sess, err := w.OpenUDP(context.Background())
	if err != nil {
		t.Fatalf("OpenUDP 失败: %v", err)
	}
	defer sess.Close()

	msg := []byte("udp-echo")
	if err := sess.WriteTo(msg, "10.66.0.2:18081"); err != nil {
		t.Fatalf("写失败: %v", err)
	}
	_ = sess.SetReadDeadline(time.Now().Add(10 * time.Second))
	buf := make([]byte, 2048)
	n, from, err := sess.ReadFrom(buf)
	if err != nil {
		t.Fatalf("读回显失败: %v", err)
	}
	if !bytes.Equal(buf[:n], msg) {
		t.Errorf("回显内容不一致: %q", buf[:n])
	}
	if from != "10.66.0.2:18081" {
		t.Errorf("回包来源不对: %s", from)
	}
}

// 单 socket 的关键性质：多个目标共用一条 gonet.UDPConn，
// 回包还能正确区分来源；协程数不随目标数增长（早先是每目标一条 readLoop）。
func TestWireGuardUDPSessionSingleSocketMultiTarget(t *testing.T) {
	cPriv, cPub := wgKeypair(t, 37)
	sPriv, sPub := wgKeypair(t, 47)
	port := freeUDPPort(t)
	sNet := startWGServer(t, sPriv, cPub, port)

	// 服务端两个端口各自回显带前缀的内容，用来区分回包来源
	targets := []string{"10.66.0.2:18091", "10.66.0.2:18092"}
	for i, addr := range targets {
		ap := netip.MustParseAddrPort(addr)
		uc, err := sNet.ListenUDPAddrPort(ap)
		if err != nil {
			t.Fatalf("服务端 UDP %s 监听失败: %v", addr, err)
		}
		defer uc.Close()
		tag := []byte{'A' + byte(i)}
		go func(uc *gonet.UDPConn, tag []byte) {
			buf := make([]byte, 2048)
			for {
				n, from, err := uc.ReadFrom(buf)
				if err != nil {
					return
				}
				out := append(append([]byte{}, tag...), buf[:n]...)
				_, _ = uc.WriteTo(out, from)
			}
		}(uc, tag)
	}

	w := newTestWireGuard(t, cPriv, sPub, port)
	raw, err := w.OpenUDP(context.Background())
	if err != nil {
		t.Fatalf("OpenUDP 失败: %v", err)
	}
	defer raw.Close()
	sess, ok := raw.(*wgUDPSession)
	if !ok {
		t.Fatalf("OpenUDP 应返回 *wgUDPSession，实际 %T", raw)
	}

	before := runtime.NumGoroutine()
	for round := 0; round < 3; round++ {
		for i, addr := range targets {
			if err := sess.WriteTo([]byte("ping"), addr); err != nil {
				t.Fatalf("写 %s 失败: %v", addr, err)
			}
			_ = sess.SetReadDeadline(time.Now().Add(10 * time.Second))
			buf := make([]byte, 2048)
			n, from, err := sess.ReadFrom(buf)
			if err != nil {
				t.Fatalf("读 %s 回显失败: %v", addr, err)
			}
			if from != addr {
				t.Fatalf("回包来源 %s，期望 %s（单 socket 必须能区分来源）", from, addr)
			}
			if len(buf[:n]) != 5 || buf[0] != byte('A'+i) {
				t.Fatalf("%s 回包内容不对: %q", addr, buf[:n])
			}
		}
	}
	// 只允许握手指纹/运行时抖动；每多一个目标多一条协程的实现会明显超标
	if after := runtime.NumGoroutine(); after > before+8 {
		t.Fatalf("协程数随目标增长：before=%d after=%d", before, after)
	}
	if got := len(sess.cache); got != len(targets) {
		t.Fatalf("目标缓存应有 %d 条，实际 %d", len(targets), got)
	}
}
