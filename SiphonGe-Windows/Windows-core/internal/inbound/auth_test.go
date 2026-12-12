package inbound

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// 入站鉴权与"端口专供一种协议"的回归。

func withAuth(t *testing.T, proto Proto, creds []string) (*Mixed, string) {
	t.Helper()
	m, addr := startProxy(t, nil)
	m.SetProto(proto)
	if err := m.SetAuth(creds); err != nil {
		t.Fatalf("SetAuth 失败: %v", err)
	}
	return m, addr
}

// socks5Auth 走完方法选择（0x02）+ RFC 1929 子协商，返回是否通过。
func socks5Auth(t *testing.T, addr, user, pass string) bool {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))

	if _, err := c.Write([]byte{0x05, 0x01, 0x02}); err != nil {
		t.Fatal(err)
	}
	sel := make([]byte, 2)
	if _, err := io.ReadFull(c, sel); err != nil {
		t.Fatalf("读方法选择失败: %v", err)
	}
	if sel[0] != 0x05 || sel[1] != 0x02 {
		t.Fatalf("服务端应选用户名/密码鉴权，实际 %v", sel)
	}

	req := []byte{0x01, byte(len(user))}
	req = append(req, user...)
	req = append(req, byte(len(pass)))
	req = append(req, pass...)
	if _, err := c.Write(req); err != nil {
		t.Fatal(err)
	}
	res := make([]byte, 2)
	if _, err := io.ReadFull(c, res); err != nil {
		t.Fatalf("读鉴权结果失败: %v", err)
	}
	return res[1] == 0x00
}

func TestSOCKS5AuthAcceptsAndRejects(t *testing.T) {
	_, addr := withAuth(t, ProtoMixed, []string{"fan:secret"})

	if !socks5Auth(t, addr, "fan", "secret") {
		t.Fatal("正确凭据应通过")
	}
	if socks5Auth(t, addr, "fan", "wrong") {
		t.Fatal("错误密码必须被拒")
	}
	if socks5Auth(t, addr, "nobody", "secret") {
		t.Fatal("不存在的用户必须被拒")
	}
}

// 开了鉴权后，客户端只提供 0x00（无鉴权）必须被拒，不能静默降级成开放代理。
func TestSOCKS5AuthRefusesNoAuthMethod(t *testing.T) {
	_, addr := withAuth(t, ProtoMixed, []string{"fan:secret"})
	c, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatal(err)
	}
	sel := make([]byte, 2)
	if _, err := io.ReadFull(c, sel); err != nil {
		t.Fatalf("应收到方法选择响应: %v", err)
	}
	if sel[1] != 0xff {
		t.Fatalf("应回 0xff（无可接受方法），实际 %#x", sel[1])
	}
}

func TestHTTPAuthChallengeAndPass(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "auth-ok")
	}))
	defer target.Close()

	_, addr := withAuth(t, ProtoMixed, []string{"fan:secret"})
	pu, _ := url.Parse("http://" + addr)

	// 不带凭据：必须 407，而不是把请求发出去。
	noAuth := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu)}, Timeout: 5 * time.Second}
	resp, err := noAuth.Get(target.URL)
	if err != nil {
		t.Fatalf("请求失败: %v", err)
	}
	if resp.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("无凭据应 407，实际 %d", resp.StatusCode)
	}
	resp.Body.Close()

	// 带正确凭据：必须放行。
	withCred := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(&url.URL{
			Scheme: "http",
			User:   url.UserPassword("fan", "secret"),
			Host:   addr,
		})},
		Timeout: 5 * time.Second,
	}
	resp2, err := withCred.Get(target.URL)
	if err != nil {
		t.Fatalf("带凭据请求失败: %v", err)
	}
	defer resp2.Body.Close()
	body, _ := io.ReadAll(resp2.Body)
	if resp2.StatusCode != 200 || string(body) != "auth-ok" {
		t.Fatalf("带凭据应放行，实际 %d %q", resp2.StatusCode, body)
	}
}

// port: 是 HTTP 专用端口：SOCKS5 首字节进来必须直接断开，不回任何握手。
func TestProtoHTTPRejectsSOCKS5(t *testing.T) {
	_, addr := withAuth(t, ProtoHTTP, nil)
	c, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2)
	n, err := c.Read(buf)
	if err == nil && n > 0 {
		t.Fatalf("HTTP 专用端口不该回应 SOCKS5 握手，实际收到 %v", buf[:n])
	}
}

// socks-port: 是 SOCKS5 专用端口：HTTP 明文请求进来直接断开。
func TestProtoSOCKS5RejectsHTTP(t *testing.T) {
	_, addr := withAuth(t, ProtoSOCKS5, nil)
	c, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Write([]byte("GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(c)
	if line, err := br.ReadString('\n'); err == nil && strings.Contains(line, "HTTP/1.1") {
		t.Fatalf("SOCKS5 专用端口不该回应 HTTP，实际 %q", line)
	}
}

func TestParseAuthErrors(t *testing.T) {
	if _, err := ParseAuth([]string{"nocolon"}); err == nil {
		t.Fatal("缺冒号必须报错")
	}
	if _, err := ParseAuth([]string{":onlypass"}); err == nil {
		t.Fatal("空用户名必须报错")
	}
	users, err := ParseAuth([]string{"a:b", "c:"})
	if err != nil {
		t.Fatal(err)
	}
	if users["a"] != "b" || users["c"] != "" {
		t.Fatalf("解析结果不对: %v", users)
	}
}
