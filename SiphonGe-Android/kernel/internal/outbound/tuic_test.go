package outbound

import (
	"context"
	"encoding/binary"
	"fmt"
	"github.com/metacubex/tls"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/HagimeLab/SiphonGe/internal/config"
	"github.com/metacubex/quic-go"
)

// ---- 测试用的最小 TUIC v5 服务端 ----
// 只实现被测客户端会用到的东西：认证校验、Connect 隧道、UDP 回弹（两种通道都支持），
// 并且回包时会故意分片，用来验证客户端的重组逻辑。

type testTuicServer struct {
	ln       *quic.Listener
	uuid     [16]byte
	password string

	mu    sync.Mutex
	frags map[tuicFragKey]*tuicFragBag
	pktID atomic.Uint32
}

// selfSignedTLSQuic 给 QUIC 测试服务端用：fork 的 quic 只认 github.com/metacubex/tls 的
// Config，与 trojan 测试里那份标准库配置类型不同，这里把证书搬过去。
func selfSignedTLSQuic(t *testing.T) *tls.Config {
	t.Helper()
	std := selfSignedTLS(t)
	out := &tls.Config{Certificates: make([]tls.Certificate, len(std.Certificates))}
	for i, c := range std.Certificates {
		out.Certificates[i] = tls.Certificate{Certificate: c.Certificate, PrivateKey: c.PrivateKey}
	}
	return out
}

func newTestTuicServer(t *testing.T, uuidStr, password string) *testTuicServer {
	t.Helper()
	uuid, err := parseTUICUUID(uuidStr)
	if err != nil {
		t.Fatal(err)
	}
	tlsCfg := selfSignedTLSQuic(t)
	tlsCfg.NextProtos = []string{"h3"}
	tlsCfg.MinVersion = tls.VersionTLS13
	qcfg := &quic.Config{
		EnableDatagrams:       true,
		MaxIncomingStreams:    1024,
		MaxIncomingUniStreams: 1024,
		MaxIdleTimeout:        30 * time.Second,
	}
	ln, err := quic.ListenAddr("127.0.0.1:0", tlsCfg, qcfg)
	if err != nil {
		t.Fatal(err)
	}
	s := &testTuicServer{ln: ln, uuid: uuid, password: password, frags: make(map[tuicFragKey]*tuicFragBag)}
	go s.acceptLoop()
	t.Cleanup(func() { _ = ln.Close() })
	return s
}

func (s *testTuicServer) port(t *testing.T) int {
	t.Helper()
	_, p, _ := net.SplitHostPort(s.ln.Addr().String())
	n, _ := strconv.Atoi(p)
	return n
}

func (s *testTuicServer) acceptLoop() {
	for {
		conn, err := s.ln.Accept(context.Background())
		if err != nil {
			return
		}
		go s.handleConn(conn)
	}
}

func (s *testTuicServer) handleConn(conn *quic.Conn) {
	go s.acceptUni(conn)
	go s.recvDatagram(conn)
	for {
		st, err := conn.AcceptStream(context.Background())
		if err != nil {
			return
		}
		go s.handleStream(conn, st)
	}
}

func (s *testTuicServer) acceptUni(conn *quic.Conn) {
	for {
		st, err := conn.AcceptUniStream(context.Background())
		if err != nil {
			return
		}
		go func(st *quic.ReceiveStream) {
			b, err := io.ReadAll(st)
			if err != nil && len(b) == 0 {
				return
			}
			if len(b) < 2 || b[0] != tuicVer {
				return
			}
			switch b[1] {
			case tuicCmdAuth:
				s.checkAuth(conn, b[2:])
			case tuicCmdPacket:
				s.handlePacket(conn, b[2:], true)
			}
		}(st)
	}
}

func (s *testTuicServer) recvDatagram(conn *quic.Conn) {
	for {
		msg, err := conn.ReceiveDatagram(context.Background())
		if err != nil {
			return
		}
		if len(msg) < 2 || msg[0] != tuicVer {
			continue
		}
		switch msg[1] {
		case tuicCmdPacket:
			s.handlePacket(conn, msg[2:], false)
		case tuicCmdHeartbeat:
		}
	}
}

func (s *testTuicServer) checkAuth(conn *quic.Conn, body []byte) {
	if len(body) != 16+tuicTokenLen {
		_ = conn.CloseWithError(1, "bad auth length")
		return
	}
	if string(body[:16]) != string(s.uuid[:]) {
		_ = conn.CloseWithError(1, "bad uuid")
		return
	}
	state := conn.ConnectionState()
	want, err := state.TLS.ExportKeyingMaterial(string(s.uuid[:]), []byte(s.password), tuicTokenLen)
	if err != nil || string(want) != string(body[16:]) {
		_ = conn.CloseWithError(1, "bad token")
	}
}

// handlePacket 解析（必要时重组）客户端的包，然后把载荷原样回弹。
func (s *testTuicServer) handlePacket(conn *quic.Conn, b []byte, viaUni bool) {
	if len(b) < 8 {
		return
	}
	assoc := binary.BigEndian.Uint16(b[0:2])
	pkt := binary.BigEndian.Uint16(b[2:4])
	fragTotal := b[4]
	fragID := b[5]
	size := int(binary.BigEndian.Uint16(b[6:8]))
	addr, rest, ok := tuicReadAddr(b[8:])
	if !ok || len(rest) < size {
		return
	}
	data := rest[:size]

	s.mu.Lock()
	defer s.mu.Unlock()
	if fragTotal > 1 {
		key := tuicFragKey{assoc: assoc, pkt: pkt}
		bag, ok := s.frags[key]
		if !ok || len(bag.parts) != int(fragTotal) {
			bag = &tuicFragBag{parts: make([][]byte, int(fragTotal)), addr: addr, seen: time.Now()}
			s.frags[key] = bag
		}
		if bag.parts[fragID] != nil {
			return
		}
		cp := make([]byte, len(data))
		copy(cp, data)
		bag.parts[fragID] = cp
		bag.got++
		if fragID == 0 && addr != "" {
			bag.addr = addr
		}
		if bag.got != len(bag.parts) {
			return
		}
		var whole []byte
		for _, p := range bag.parts {
			whole = append(whole, p...)
		}
		delete(s.frags, key)
		data, addr = whole, bag.addr
	}
	// 回包：地址用收到的目标，载荷原样；故意分片成两片，验证客户端能重组
	s.sendEcho(conn, assoc, addr, data, viaUni)
}

func (s *testTuicServer) sendEcho(conn *quic.Conn, assoc uint16, addr string, data []byte, viaUni bool) {
	ab, err := tuicAddrBytes(addr)
	if err != nil {
		return
	}
	// 按 1000 字节切片：故意让回包变成多片，验证客户端的重组逻辑
	const chunk = 1000
	var parts [][]byte
	for off := 0; off < len(data); off += chunk {
		hi := off + chunk
		if hi > len(data) {
			hi = len(data)
		}
		parts = append(parts, data[off:hi])
	}
	if len(parts) == 0 {
		parts = [][]byte{data}
	}
	pktID := s.pktID.Add(1)
	none := []byte{tuicAtypNone}
	for i, p := range parts {
		a := ab
		if i > 0 {
			a = none
		}
		buf := tuicBuildPacket(assoc, uint16(pktID), byte(len(parts)), byte(i), a, p)
		if viaUni {
			st, err := conn.OpenUniStreamSync(context.Background())
			if err != nil {
				return
			}
			_, _ = st.Write(buf)
			_ = st.Close()
		} else {
			_ = conn.SendDatagram(buf)
		}
	}
}

func (s *testTuicServer) handleStream(conn *quic.Conn, st *quic.Stream) {
	defer st.Close()
	var head [2]byte
	if _, err := io.ReadFull(st, head[:]); err != nil {
		return
	}
	if head[0] != tuicVer || head[1] != tuicCmdConnect {
		return
	}
	// 读地址：逐字节读，正好够解析
	addr, err := readTuicAddrFromStream(st)
	if err != nil {
		return
	}
	up, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		return
	}
	defer up.Close()
	go func() { _, _ = io.Copy(up, st); _ = up.(*net.TCPConn).CloseWrite() }()
	_, _ = io.Copy(st, up)
}

func readTuicAddrFromStream(r io.Reader) (string, error) {
	var typ [1]byte
	if _, err := io.ReadFull(r, typ[:]); err != nil {
		return "", err
	}
	var host string
	switch typ[0] {
	case tuicAtypIPv4:
		var b [4]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return "", err
		}
		host = net.IP(b[:]).String()
	case tuicAtypIPv6:
		var b [16]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return "", err
		}
		host = net.IP(b[:]).String()
	case tuicAtypDomain:
		var l [1]byte
		if _, err := io.ReadFull(r, l[:]); err != nil {
			return "", err
		}
		b := make([]byte, l[0])
		if _, err := io.ReadFull(r, b); err != nil {
			return "", err
		}
		host = string(b)
	default:
		return "", fmt.Errorf("bad atyp 0x%02x", typ[0])
	}
	var p [2]byte
	if _, err := io.ReadFull(r, p[:]); err != nil {
		return "", err
	}
	return net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(p[:])))), nil
}

// ---- 用例 ----

const (
	testTuicUUID = "3adfe03d-ad2e-4da8-9323-1224f80b3a63"
	testTuicPass = "pv-tuic-password"
)

func tuicProxy(t *testing.T, srv *testTuicServer, mode string) config.Proxy {
	t.Helper()
	return config.Proxy{
		Name: "tuic-test", Type: "tuic", Server: "127.0.0.1", Port: srv.port(t),
		UUID: testTuicUUID, Password: testTuicPass,
		SNI: "localhost", SkipCertVerify: true,
		TUIC: &config.TUICOpts{UDPRelayMode: mode},
	}
}

func TestTuicTCPConnect(t *testing.T) {
	srv := newTestTuicServer(t, testTuicUUID, testTuicPass)
	echo := startHelloEcho(t)

	ob, err := NewTUIC(tuicProxy(t, srv, ""))
	if err != nil {
		t.Fatal(err)
	}
	defer ob.Close()

	conn, err := ob.Dial(context.Background(), "tcp", echo)
	if err != nil {
		t.Fatalf("Dial 失败: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	buf := make([]byte, 16)
	n, err := conn.Read(buf)
	if err != nil || string(buf[:n]) != "HELLO\n" {
		t.Fatalf("隧道首批数据不对: %q %v", buf[:n], err)
	}
	if _, err := conn.Write([]byte("PING\n")); err != nil {
		t.Fatal(err)
	}
	n, err = conn.Read(buf)
	if err != nil || string(buf[:n]) != "PING\n" {
		t.Fatalf("回显不对: %q %v", buf[:n], err)
	}
}

// reduce-rtt / zero-rtt-handshake：走 DialEarly，认证仍然必须在握手完成后发（token 靠 EKM）。
func TestTuicZeroRTT(t *testing.T) {
	srv := newTestTuicServer(t, testTuicUUID, testTuicPass)
	echo := startHelloEcho(t)

	for _, key := range []string{"reduce-rtt", "zero-rtt-handshake"} {
		p := tuicProxy(t, srv, "")
		p.TUIC.ReduceRTT = key == "reduce-rtt"
		p.TUIC.ZeroRTTHandshake = key == "zero-rtt-handshake"

		ob, err := NewTUIC(p)
		if err != nil {
			t.Fatal(err)
		}
		if !ob.early {
			t.Fatalf("%s 没打开 0-RTT 拨号", key)
		}
		conn, err := ob.Dial(context.Background(), "tcp", echo)
		if err != nil {
			ob.Close()
			t.Fatalf("%s: Dial 失败: %v", key, err)
		}
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		buf := make([]byte, 16)
		n, err := conn.Read(buf)
		if err != nil || string(buf[:n]) != "HELLO\n" {
			t.Fatalf("%s: 隧道首批数据不对: %q %v", key, buf[:n], err)
		}
		if _, err := conn.Write([]byte("PING\n")); err != nil {
			t.Fatal(err)
		}
		n, err = conn.Read(buf)
		if err != nil || string(buf[:n]) != "PING\n" {
			t.Fatalf("%s: 回显不对: %q %v", key, buf[:n], err)
		}
		_ = conn.Close()
		_ = ob.Close()
	}
}

// 0-RTT 靠会话票据：第二次拨号必须能复用上一次的 TLS 会话（否则 early data 永远不会发）。
func TestTuicSessionCacheShared(t *testing.T) {
	srv := newTestTuicServer(t, testTuicUUID, testTuicPass)
	echo := startHelloEcho(t)

	p := tuicProxy(t, srv, "")
	p.TUIC.ReduceRTT = true
	ob, err := NewTUIC(p)
	if err != nil {
		t.Fatal(err)
	}
	defer ob.Close()
	if ob.sessionCache == nil {
		t.Fatal("0-RTT 必须配会话缓存")
	}
	for i := 0; i < 2; i++ {
		conn, err := ob.Dial(context.Background(), "tcp", echo)
		if err != nil {
			t.Fatalf("第 %d 次 Dial 失败: %v", i, err)
		}
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		buf := make([]byte, 16)
		n, err := conn.Read(buf)
		if err != nil || string(buf[:n]) != "HELLO\n" {
			t.Fatalf("第 %d 次隧道数据不对: %q %v", i, buf[:n], err)
		}
		_ = conn.Close()
		ob.dropSession(ob.sess) // 强制下一条连接重新握手，验证票据确实被复用
	}
}

func TestTuicUDPNative(t *testing.T) {
	srv := newTestTuicServer(t, testTuicUUID, testTuicPass)
	ob, err := NewTUIC(tuicProxy(t, srv, "native"))
	if err != nil {
		t.Fatal(err)
	}
	defer ob.Close()

	sess, err := ob.OpenUDP(context.Background())
	if err != nil {
		t.Fatalf("OpenUDP 失败: %v", err)
	}
	defer sess.Close()

	target := "8.8.8.8:53"
	if err := sess.WriteTo([]byte("tuic-native"), target); err != nil {
		t.Fatalf("WriteTo 失败: %v", err)
	}
	_ = sess.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 512)
	n, from, err := sess.ReadFrom(buf)
	if err != nil {
		t.Fatalf("ReadFrom 失败: %v", err)
	}
	if string(buf[:n]) != "tuic-native" || from != target {
		t.Fatalf("回包不对: %q from %s", buf[:n], from)
	}
}

func TestTuicUDPQuicMode(t *testing.T) {
	srv := newTestTuicServer(t, testTuicUUID, testTuicPass)
	ob, err := NewTUIC(tuicProxy(t, srv, "quic"))
	if err != nil {
		t.Fatal(err)
	}
	defer ob.Close()

	sess, err := ob.OpenUDP(context.Background())
	if err != nil {
		t.Fatalf("OpenUDP 失败: %v", err)
	}
	defer sess.Close()

	target := "1.1.1.1:53"
	if err := sess.WriteTo([]byte("tuic-quic-mode"), target); err != nil {
		t.Fatalf("WriteTo 失败: %v", err)
	}
	_ = sess.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 512)
	n, from, err := sess.ReadFrom(buf)
	if err != nil {
		t.Fatalf("ReadFrom 失败: %v", err)
	}
	if string(buf[:n]) != "tuic-quic-mode" || from != target {
		t.Fatalf("回包不对: %q from %s", buf[:n], from)
	}
}

// 大包走 native 模式：客户端要分片，服务端重组后回弹（回弹也分片，客户端要重组）。
func TestTuicUDPFragmentation(t *testing.T) {
	srv := newTestTuicServer(t, testTuicUUID, testTuicPass)
	ob, err := NewTUIC(tuicProxy(t, srv, "native"))
	if err != nil {
		t.Fatal(err)
	}
	defer ob.Close()

	sess, err := ob.OpenUDP(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()

	big := make([]byte, 3000)
	for i := range big {
		big[i] = byte(i % 251)
	}
	if err := sess.WriteTo(big, "9.9.9.9:53"); err != nil {
		t.Fatalf("WriteTo 失败: %v", err)
	}
	_ = sess.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 65535)
	n, from, err := sess.ReadFrom(buf)
	if err != nil {
		t.Fatalf("ReadFrom 失败: %v", err)
	}
	if n != len(big) || from != "9.9.9.9:53" {
		t.Fatalf("重组结果不对: n=%d from=%s", n, from)
	}
	for i := range big {
		if buf[i] != big[i] {
			t.Fatalf("第 %d 字节不一致", i)
		}
	}
}

// 密码错 → 服务端关连接，客户端必须报错而不是静默黑洞。
func TestTuicWrongPassword(t *testing.T) {
	srv := newTestTuicServer(t, testTuicUUID, testTuicPass)
	echo := startHelloEcho(t)

	p := tuicProxy(t, srv, "")
	p.Password = "wrong-password"
	ob, err := NewTUIC(p)
	if err != nil {
		t.Fatal(err)
	}
	defer ob.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := ob.Dial(ctx, "tcp", echo)
	if err != nil {
		return // 拨号阶段就发现被拒，正确
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 16)
	if _, err := conn.Read(buf); err == nil {
		t.Fatal("密码错误时必须读不到数据")
	}
}

func TestTuicUUIDParse(t *testing.T) {
	if _, err := parseTUICUUID("3adfe03d-ad2e-4da8-9323-1224f80b3a63"); err != nil {
		t.Fatalf("标准 UUID 应该能解析: %v", err)
	}
	if _, err := parseTUICUUID("3adfe03dad2e4da893231224f80b3a63"); err != nil {
		t.Fatalf("无横线 UUID 应该能解析: %v", err)
	}
	if _, err := parseTUICUUID("not-a-uuid"); err == nil {
		t.Fatal("非法 UUID 必须报错")
	}
}
