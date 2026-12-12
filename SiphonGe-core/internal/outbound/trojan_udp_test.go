package outbound

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"io"
	"math/big"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/HagimeLab/SiphonGe/internal/config"
)

// 自签证书：trojan 天生跑在 TLS 上，测试服务端必须提供 TLS。
func selfSignedTLS(t *testing.T) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "localhost"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1)},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	return &tls.Config{Certificates: []tls.Certificate{cert}}
}

// 最小 trojan UDP 服务端：校验密码哈希 + 命令字 3，然后把包原样回弹
// （把目标地址改成回包地址，模拟"服务端真的收到了并发回"）。
type testTrojanUDPServer struct {
	ln   net.Listener
	pass string
}

func newTestTrojanUDPServer(t *testing.T, pass string) *testTrojanUDPServer {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", selfSignedTLS(t))
	if err != nil {
		t.Fatal(err)
	}
	s := &testTrojanUDPServer{ln: ln, pass: pass}
	go s.loop()
	t.Cleanup(func() { ln.Close() })
	return s
}

func (s *testTrojanUDPServer) port(t *testing.T) int {
	t.Helper()
	_, p, _ := net.SplitHostPort(s.ln.Addr().String())
	n, _ := strconv.Atoi(p)
	return n
}

func (s *testTrojanUDPServer) loop() {
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		go s.handle(c)
	}
}

func (s *testTrojanUDPServer) handle(c net.Conn) {
	defer c.Close()
	want := sha256.Sum224([]byte(s.pass))
	wantHex := hex.EncodeToString(want[:])

	var hash [56]byte
	if _, err := io.ReadFull(c, hash[:]); err != nil {
		return
	}
	if string(hash[:]) != wantHex {
		return // 密码不对，服务端直接断
	}
	var crlf [2]byte
	if _, err := io.ReadFull(c, crlf[:]); err != nil {
		return
	}
	if crlf[0] != '\r' || crlf[1] != '\n' {
		return
	}
	var cmd [1]byte
	if _, err := io.ReadFull(c, cmd[:]); err != nil {
		return
	}
	if cmd[0] != trojanCmdUDP {
		return // 只处理 UDP
	}
	// 头里的地址：读掉即可（我们只看后续每个包自带的地址）
	if _, _, err := readTrojanAddr(c); err != nil {
		return
	}
	if _, err := io.ReadFull(c, crlf[:]); err != nil {
		return
	}

	var wmu sync.Mutex
	for {
		host, port, err := readTrojanAddr(c)
		if err != nil {
			return
		}
		var head [2]byte
		if _, err := io.ReadFull(c, head[:]); err != nil {
			return
		}
		n := int(binary.BigEndian.Uint16(head[:]))
		if _, err := io.ReadFull(c, head[:]); err != nil { // CRLF
			return
		}
		payload := make([]byte, n)
		if _, err := io.ReadFull(c, payload); err != nil {
			return
		}
		// 回包：地址换成收到的目标，载荷原样回
		out := appendAddrPort(nil, net.JoinHostPort(host, strconv.Itoa(port)))
		out = binary.BigEndian.AppendUint16(out, uint16(n))
		out = append(out, '\r', '\n')
		out = append(out, payload...)
		wmu.Lock()
		_, err = c.Write(out)
		wmu.Unlock()
		if err != nil {
			return
		}
	}
}

func TestTrojanUDPAssociate(t *testing.T) {
	srv := newTestTrojanUDPServer(t, "pvtest123")
	ob, err := NewTrojan(config.Proxy{
		Name: "t", Server: "127.0.0.1", Port: srv.port(t),
		Password: "pvtest123", TLS: true, SNI: "localhost", SkipCertVerify: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	sess, err := ob.OpenUDP(context.Background())
	if err != nil {
		t.Fatalf("OpenUDP 失败: %v", err)
	}
	defer sess.Close()

	target := "8.8.8.8:53"
	if err := sess.WriteTo([]byte("hello-udp"), target); err != nil {
		t.Fatalf("WriteTo 失败: %v", err)
	}
	sess.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 512)
	n, from, err := sess.ReadFrom(buf)
	if err != nil {
		t.Fatalf("ReadFrom 失败: %v", err)
	}
	if string(buf[:n]) != "hello-udp" {
		t.Fatalf("载荷不对: %q", buf[:n])
	}
	if from != target {
		t.Fatalf("回包地址不对: %s", from)
	}
}

// 大包必须按 8192 切片（服务端读到更大的会直接断流）。
func TestTrojanUDPChunksLargePayload(t *testing.T) {
	srv := newTestTrojanUDPServer(t, "pw")
	ob, _ := NewTrojan(config.Proxy{
		Name: "t", Server: "127.0.0.1", Port: srv.port(t),
		Password: "pw", TLS: true, SNI: "localhost", SkipCertVerify: true,
	})
	sess, err := ob.OpenUDP(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()

	big := make([]byte, trojanMaxPacket*2+100)
	for i := range big {
		big[i] = byte(i % 251)
	}
	if err := sess.WriteTo(big, "1.1.1.1:53"); err != nil {
		t.Fatalf("WriteTo 失败: %v", err)
	}
	// 服务端按 8192 切片回弹，客户端应收到 3 个包
	sess.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 65535)
	total := 0
	for i := 0; i < 3; i++ {
		n, _, err := sess.ReadFrom(buf)
		if err != nil {
			t.Fatalf("第 %d 片读取失败: %v", i, err)
		}
		if n > trojanMaxPacket {
			t.Fatalf("第 %d 片超过上限: %d", i, n)
		}
		total += n
	}
	if total != len(big) {
		t.Fatalf("切片总长 %d ≠ %d", total, len(big))
	}
}

// 密码不对时服务端直接断连，WriteTo 或 ReadFrom 必须报错而不是静默成功。
func TestTrojanUDPWrongPassword(t *testing.T) {
	srv := newTestTrojanUDPServer(t, "right")
	ob, _ := NewTrojan(config.Proxy{
		Name: "t", Server: "127.0.0.1", Port: srv.port(t),
		Password: "wrong", TLS: true, SNI: "localhost", SkipCertVerify: true,
	})
	sess, err := ob.OpenUDP(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()

	if err := sess.WriteTo([]byte("x"), "1.1.1.1:53"); err != nil {
		return // 写入时就发现断连，也算正确
	}
	sess.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 64)
	if _, _, err := sess.ReadFrom(buf); err == nil {
		t.Fatal("密码错误时 ReadFrom 必须失败")
	}
}
