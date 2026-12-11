package dnsx

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

// testCert 造一张自签证书（同时当根），只给本包测试用。
func testCert(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("生成私钥失败: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "dns.test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              []string{"dns.test"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("签证书失败: %v", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("解析证书失败: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, pool
}

// startTCPUpstream 起一个假的 tcp:// 上游（2 字节长度前缀帧），返回地址与"建了几条连接"。
func startTCPUpstream(t *testing.T, conns *int32) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("起假 TCP 上游失败: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	serveDNSFrames(t, ln, conns)
	return ln.Addr().String()
}

// serveDNSFrames 在任意 listener 上按长度前缀帧收发（tcp:// 与 tls:// 共用）。
func serveDNSFrames(t *testing.T, ln net.Listener, conns *int32) {
	t.Helper()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			if conns != nil {
				atomic.AddInt32(conns, 1)
			}
			go func(c net.Conn) {
				defer c.Close()
				for {
					var hdr [2]byte
					if _, err := io.ReadFull(c, hdr[:]); err != nil {
						return
					}
					n := int(binary.BigEndian.Uint16(hdr[:]))
					if n == 0 || n > 4096 {
						return
					}
					q := make([]byte, n)
					if _, err := io.ReadFull(c, q); err != nil {
						return
					}
					resp := answerWith("4.4.4.4", 60)(q)
					out := make([]byte, 2+len(resp))
					binary.BigEndian.PutUint16(out[:2], uint16(len(resp)))
					copy(out[2:], resp)
					if _, err := c.Write(out); err != nil {
						return
					}
				}
			}(c)
		}
	}()
}

func TestTCPUpstream(t *testing.T) {
	var conns int32
	addr := startTCPUpstream(t, &conns)
	e := New(Config{Nameservers: []string{"tcp://" + addr}}, Deps{})
	resp, src := resolveA(t, e, "tcp.example")
	if src != SourceUpstream {
		t.Fatalf("来源应为 upstream，得到 %v", src)
	}
	if got := answersIPs(resp); len(got) != 1 || got[0] != "4.4.4.4" {
		t.Fatalf("TCP 上游应答不对: %v", got)
	}
}

// tls://：走 DoT（853 默认端口，这里显式指定），首次查询要能握手成功。
func TestTLSUpstream(t *testing.T) {
	cert, pool := testCert(t)
	old := testRootCAs
	testRootCAs = pool
	t.Cleanup(func() { testRootCAs = old })

	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatalf("起假 DoT 上游失败: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var conns int32
	serveDNSFrames(t, ln, &conns)

	e := New(Config{Nameservers: []string{"tls://" + ln.Addr().String()}}, Deps{})
	resp, src := resolveA(t, e, "dot.example")
	if src != SourceUpstream {
		t.Fatalf("来源应为 upstream，得到 %v", src)
	}
	if got := answersIPs(resp); len(got) != 1 || got[0] != "4.4.4.4" {
		t.Fatalf("DoT 上游应答不对: %v", got)
	}
}

// DoT 连接池：连续两条查询应复用同一条连接（不做单连接多路复用的前提下，
// 靠"借还"把握手成本摊掉）。
func TestTLSUpstreamReusesConn(t *testing.T) {
	cert, pool := testCert(t)
	old := testRootCAs
	testRootCAs = pool
	t.Cleanup(func() { testRootCAs = old })

	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatalf("起假 DoT 上游失败: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var conns int32
	serveDNSFrames(t, ln, &conns)

	e := New(Config{Nameservers: []string{"tls://" + ln.Addr().String()}}, Deps{})
	resolveA(t, e, "one.example")
	resolveA(t, e, "two.example")
	if got := atomic.LoadInt32(&conns); got != 1 {
		t.Fatalf("两条查询应复用 1 条连接，实际建了 %d 条", got)
	}
}

// https://：DoH POST application/dns-message，URL 主机名要用 127.0.0.1 直连。
func TestHTTPSUpstream(t *testing.T) {
	cert, pool := testCert(t)
	old := testRootCAs
	testRootCAs = pool
	t.Cleanup(func() { testRootCAs = old })

	var hits int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/dns-message" {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		atomic.AddInt32(&hits, 1)
		q, _ := io.ReadAll(io.LimitReader(r.Body, 4096))
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(answerWith("6.6.6.6", 60)(q))
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	// httptest 的地址是 127.0.0.1:port，spec 里用 IP，ready() 直接当字面量用
	raw := "https://" + srv.Listener.Addr().String() + "/dns-query"
	e := New(Config{Nameservers: []string{raw}}, Deps{})
	resp, src := resolveA(t, e, "doh.example")
	if src != SourceUpstream {
		t.Fatalf("来源应为 upstream，得到 %v", src)
	}
	if got := answersIPs(resp); len(got) != 1 || got[0] != "6.6.6.6" {
		t.Fatalf("DoH 上游应答不对: %v", got)
	}
	if atomic.LoadInt32(&hits) != 1 {
		t.Fatalf("DoH 应被打 1 次，实际 %d", hits)
	}
}

func TestParseSpec(t *testing.T) {
	cases := []struct {
		raw    string
		scheme string
		host   string
		port   int
		path   string
	}{
		{"1.1.1.1", "udp", "1.1.1.1", 53, ""},
		{"1.1.1.1:5353", "udp", "1.1.1.1", 5353, ""},
		{"tcp://1.1.1.1", "tcp", "1.1.1.1", 53, ""},
		{"tls://dns.google", "tls", "dns.google", 853, ""},
		{"https://doh.pub/dns-query", "https", "doh.pub", 443, "/dns-query"},
		{"https://doh.pub", "https", "doh.pub", 443, "/dns-query"},
		{"tunnel://", "tunnel", "", 53, ""},
		{"tunnel://8.8.8.8:53", "tunnel", "8.8.8.8", 53, ""},
		{"[::1]:53", "udp", "::1", 53, ""},
	}
	for _, c := range cases {
		s, err := ParseSpec(c.raw)
		if err != nil {
			t.Fatalf("%s 解析失败: %v", c.raw, err)
		}
		if s.Scheme != c.scheme || s.Host != c.host || s.Port != c.port || s.Path != c.path {
			t.Fatalf("%s 解析成 %+v", c.raw, s)
		}
	}
	for _, bad := range []string{"", "quic://1.1.1.1", "https://"} {
		if _, err := ParseSpec(bad); err == nil {
			t.Fatalf("%q 应该报错", bad)
		}
	}
}

// 预算：开了直连兜底就要覆盖"隧道 + 直连"，否则等待者先超时、leader 白干。
func TestBudget(t *testing.T) {
	e := New(Config{Nameservers: []string{"tunnel://"}, DirectFallback: true}, Deps{})
	if b := e.budget(); b < e.cfg.TunnelTimeout+e.cfg.DirectTimeout {
		t.Fatalf("预算 %v 没覆盖隧道+直连", b)
	}
	e2 := New(Config{Nameservers: []string{"1.1.1.1"}}, Deps{})
	if b := e2.budget(); b != 2*upstreamTimeout+time.Second {
		t.Fatalf("无兜底时预算应为 2×上游超时+1s，得到 %v", b)
	}
}

var _ = netip.AddrPort{}
