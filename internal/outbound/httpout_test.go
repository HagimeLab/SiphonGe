package outbound

import (
	"bufio"
	"context"
	"encoding/base64"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/HagimeLab/SiphonGe/internal/config"
)

// 最小 HTTP CONNECT 代理。故意把"200 响应头"和隧道的首批数据**一次写出**，
// 用来验证客户端没有把头后面的字节丢掉（bufio 预读是最常见的坑）。
type testHTTPProxy struct {
	ln         net.Listener
	user, pass string
}

func newTestHTTPProxy(t *testing.T, user, pass string) *testHTTPProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &testHTTPProxy{ln: ln, user: user, pass: pass}
	go p.acceptLoop()
	t.Cleanup(func() { ln.Close() })
	return p
}

func (p *testHTTPProxy) addr() string { return p.ln.Addr().String() }

func (p *testHTTPProxy) acceptLoop() {
	for {
		c, err := p.ln.Accept()
		if err != nil {
			return
		}
		go p.handle(c)
	}
}

func (p *testHTTPProxy) handle(c net.Conn) {
	defer c.Close()
	br := bufio.NewReader(c)
	line, err := br.ReadString('\n')
	if err != nil {
		return
	}
	fields := strings.Fields(line)
	if len(fields) < 2 || fields[0] != "CONNECT" {
		c.Write([]byte("HTTP/1.1 405 Method Not Allowed\r\n\r\n"))
		return
	}
	authOK := p.user == ""
	for {
		h, herr := br.ReadString('\n')
		if herr != nil {
			return
		}
		if h == "\r\n" || h == "\n" {
			break
		}
		if strings.HasPrefix(strings.ToLower(h), "proxy-authorization:") {
			val := strings.TrimSpace(h[strings.Index(h, ":")+1:])
			if want := "Basic " + base64.StdEncoding.EncodeToString([]byte(p.user+":"+p.pass)); val == want {
				authOK = true
			}
		}
	}
	if !authOK {
		c.Write([]byte("HTTP/1.1 407 Proxy Authentication Required\r\n\r\n"))
		return
	}

	up, derr := net.DialTimeout("tcp", fields[1], 5*time.Second)
	if derr != nil {
		c.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
		return
	}
	defer up.Close()

	// 先把目标的首批数据读到手，再和响应头一起写出：制造"头后面紧跟数据"的现场
	up.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	first := make([]byte, 64)
	n, _ := up.Read(first)
	up.SetReadDeadline(time.Time{})

	head := []byte("HTTP/1.1 200 Connection established\r\n\r\n")
	c.Write(append(head, first[:n]...))

	go func() { io.Copy(up, br); up.(*net.TCPConn).CloseWrite() }()
	io.Copy(c, up)
}

func TestHTTPConnectTunnel(t *testing.T) {
	proxy := newTestHTTPProxy(t, "", "")
	echo := startHelloEcho(t)

	ob, err := NewHTTP(config.Proxy{Name: "h", Server: "127.0.0.1", Port: portOf(t, proxy.addr())})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := ob.Dial(context.Background(), "tcp", echo)
	if err != nil {
		t.Fatalf("CONNECT 失败: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))

	// 服务端把 HELLO 和响应头一起发出：如果这里读不到，就是 bufio 预读把字节吃了
	br := bufio.NewReader(conn)
	line, err := br.ReadString('\n')
	if err != nil || line != "HELLO\n" {
		t.Fatalf("隧道首批数据丢了: %q %v", line, err)
	}
	conn.Write([]byte("PING\n"))
	line, err = br.ReadString('\n')
	if err != nil || line != "PING\n" {
		t.Fatalf("回显不对: %q %v", line, err)
	}
}

func TestHTTPConnectAuth(t *testing.T) {
	proxy := newTestHTTPProxy(t, "u", "p")
	echo := startHelloEcho(t)

	ok, err := NewHTTP(config.Proxy{Name: "h", Server: "127.0.0.1", Port: portOf(t, proxy.addr()), Username: "u", Password: "p"})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := ok.Dial(context.Background(), "tcp", echo)
	if err != nil {
		t.Fatalf("带认证的 CONNECT 失败: %v", err)
	}
	conn.Close()

	bad, _ := NewHTTP(config.Proxy{Name: "h", Server: "127.0.0.1", Port: portOf(t, proxy.addr()), Username: "u", Password: "x"})
	_, err = bad.Dial(context.Background(), "tcp", echo)
	if err == nil || !strings.Contains(err.Error(), "407") {
		t.Fatalf("错误凭据应返回 407，实际 %v", err)
	}
}

func TestHTTPRejectsUDP(t *testing.T) {
	proxy := newTestHTTPProxy(t, "", "")
	ob, _ := NewHTTP(config.Proxy{Name: "h", Server: "127.0.0.1", Port: portOf(t, proxy.addr())})
	if _, err := ob.Dial(context.Background(), "udp", "1.1.1.1:53"); err == nil {
		t.Fatal("http Dial 必须拒绝 udp network")
	}
}
