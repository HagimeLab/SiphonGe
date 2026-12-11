package inbound

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/HagimeLab/SiphonGe/internal/outbound"
	"github.com/HagimeLab/SiphonGe/internal/rule"
	"github.com/HagimeLab/SiphonGe/internal/track"
)

func startProxy(t *testing.T, pick func(*rule.Ctx) string) (*Mixed, string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	direct := outbound.NewDirect("DIRECT")
	m := NewMixed(ln, func(c *rule.Ctx) (*outbound.Lease, *track.Decision) {
		if pick != nil {
			_ = pick(c)
		}
		return outbound.NewLease(direct, nil), &track.Decision{Target: "DIRECT", Chains: []string{"DIRECT"}}
	})
	go func() { _ = m.Serve() }()
	t.Cleanup(func() { _ = m.Close() })
	return m, ln.Addr().String()
}

func TestHTTPPlainProxy(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		_, _ = io.WriteString(w, "hello-from-target")
	}))
	defer target.Close()

	_, proxyAddr := startProxy(t, nil)
	pu, _ := url.Parse("http://" + proxyAddr)

	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(pu)},
		Timeout:   5 * time.Second,
	}
	resp, err := client.Get(target.URL)
	if err != nil {
		t.Fatalf("经代理请求失败: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "hello-from-target" {
		t.Fatalf("响应体错误: %q", body)
	}
}

func TestHTTPConnect(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "via-connect")
	}))
	defer target.Close()

	_, proxyAddr := startProxy(t, nil)
	addr := strings.TrimPrefix(target.URL, "http://")

	c, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))

	fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", addr, addr)
	br := bufio.NewReader(c)
	status, err := br.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(status, "200") {
		t.Fatalf("CONNECT 未返回 200: %q", status)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if strings.TrimSpace(line) == "" {
			break
		}
	}

	fmt.Fprintf(c, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", addr)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "via-connect" {
		t.Fatalf("隧道内响应错误: %q", body)
	}
}

func TestSOCKS5(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "via-socks5")
	}))
	defer target.Close()

	var seen *rule.Ctx
	_, proxyAddr := startProxy(t, func(c *rule.Ctx) string {
		seen = c
		return ""
	})

	addr := strings.TrimPrefix(target.URL, "http://")
	host, portStr, _ := net.SplitHostPort(addr)
	port := 0
	fmt.Sscanf(portStr, "%d", &port)
	ip := net.ParseIP(host).To4()
	if ip == nil {
		t.Fatal("测试目标应为 IPv4")
	}

	c, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))

	if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatal(err)
	}
	greet := make([]byte, 2)
	if _, err := io.ReadFull(c, greet); err != nil {
		t.Fatal(err)
	}
	if greet[0] != 0x05 || greet[1] != 0x00 {
		t.Fatalf("握手应答异常: %v", greet)
	}

	req := []byte{0x05, 0x01, 0x00, 0x01}
	req = append(req, ip...)
	var pb [2]byte
	binary.BigEndian.PutUint16(pb[:], uint16(port))
	req = append(req, pb[:]...)
	if _, err := c.Write(req); err != nil {
		t.Fatal(err)
	}

	rep := make([]byte, 10)
	if _, err := io.ReadFull(c, rep); err != nil {
		t.Fatal(err)
	}
	if rep[1] != 0x00 {
		t.Fatalf("CONNECT 应答失败: %v", rep)
	}

	fmt.Fprintf(c, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", addr)
	resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "via-socks5" {
		t.Fatalf("响应错误: %q", body)
	}

	if seen == nil || seen.DstPort != uint16(port) {
		t.Fatalf("路由上下文未正确填充: %+v", seen)
	}
	if len(seen.DstIP) != 4 {
		t.Fatalf("DstIP 应为 4 字节，实际 %v", seen.DstIP)
	}
}
