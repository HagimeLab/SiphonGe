package outbound

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

// serveSSConn 在一条（可能已被插件层包过的）连接上跑最小 SS 服务端：读地址头、连目标、双向转发。
func serveSSConn(c net.Conn, cipherName, password string) {
	spec, err := ssSpecOf(cipherName)
	if err != nil {
		return
	}
	sc := newSSConn(c, spec, evpBytesToKey(password, spec.keyLen))
	target, err := readAddr(sc)
	if err != nil {
		return
	}
	rc, err := net.DialTimeout("tcp", target, 3*time.Second)
	if err != nil {
		return
	}
	defer rc.Close()
	go func() { _, _ = io.Copy(rc, sc) }()
	_, _ = io.Copy(sc, rc)
}

// startPluginServer 起一个"插件层 + SS 服务端"的测试服务端。
func startPluginServer(t *testing.T, wrap func(net.Conn) net.Conn, cipherName, password string) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				serveSSConn(wrap(c), cipherName, password)
			}(c)
		}
	}()
	return ln
}

// roundTrip 走一遍"拨号 → 写 → 读回显"，插件层任何一边不对都会在这里挂掉。
func roundTrip(t *testing.T, ob Outbound, echo net.Listener, payload string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	conn, err := ob.Dial(ctx, "tcp", echo.Addr().String())
	if err != nil {
		t.Fatalf("拨号失败: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	if _, err := conn.Write([]byte(payload)); err != nil {
		t.Fatalf("写失败: %v", err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("读失败: %v", err)
	}
	if string(got) != payload {
		t.Fatalf("回显不一致（前 32 字节 %q != %q）", head(got), head([]byte(payload)))
	}
}

func head(b []byte) []byte {
	if len(b) > 32 {
		return b[:32]
	}
	return b
}

// ---- simple-obfs http 模式的服务端对端实现（测试专用，布局照 simple-obfs） ----

type testHTTPObfsServer struct {
	net.Conn
	br         *bufio.Reader
	firstRead  bool
	firstWrite bool
	pending    []byte
}

func (s *testHTTPObfsServer) Read(b []byte) (int, error) {
	if len(s.pending) > 0 {
		n := copy(b, s.pending)
		s.pending = s.pending[n:]
		return n, nil
	}
	if s.br == nil {
		s.br = bufio.NewReader(s.Conn)
	}
	if s.firstRead {
		s.firstRead = false
		req, err := http.ReadRequest(s.br)
		if err != nil {
			return 0, err
		}
		if req.Method != http.MethodGet || !strings.EqualFold(req.Header.Get("Connection"), "Upgrade") {
			return 0, fmt.Errorf("obfs 服务端：不是预期的 websocket 升级请求（%s / Connection=%q）",
				req.Method, req.Header.Get("Connection"))
		}
		body, err := io.ReadAll(req.Body)
		_ = req.Body.Close()
		if err != nil {
			return 0, err
		}
		n := copy(b, body)
		if n < len(body) {
			s.pending = body[n:]
		}
		return n, nil
	}
	return s.br.Read(b)
}

func (s *testHTTPObfsServer) Write(b []byte) (int, error) {
	if s.firstWrite {
		s.firstWrite = false
		resp := "HTTP/1.1 101 Switching Protocols\r\nServer: nginx/1.10.1\r\n" +
			"Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: test\r\n\r\n"
		if _, err := s.Conn.Write([]byte(resp)); err != nil {
			return 0, err
		}
	}
	return s.Conn.Write(b)
}

// 回归：ss 的 plugin 以前整条被忽略，obfs 节点会按裸 ss 去连，必然失败。
func TestObfsHTTPPluginRoundTrip(t *testing.T) {
	echo := startEcho(t)
	defer echo.Close()
	srv := startPluginServer(t, func(c net.Conn) net.Conn {
		return &testHTTPObfsServer{Conn: c, firstRead: true, firstWrite: true}
	}, "aes-256-gcm", "pw")

	ob, err := NewSSPlugin("t", srv.Addr().String(), "aes-256-gcm", "pw", "obfs",
		map[string]string{"obfs": "http", "obfs-host": "www.bing.com"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	roundTrip(t, ob, echo, "hello obfs-http 你好")
}

// ---- simple-obfs tls 模式的服务端对端实现（测试专用，布局照 simple-obfs） ----

type testTLSObfsServer struct {
	net.Conn
	firstRead  bool
	firstWrite bool
	pending    []byte
}

// readFullRecord 丢掉 discard 字节头，再读 2 字节长度 + 整段载荷。
func (s *testTLSObfsServer) readFullRecord(discard int) ([]byte, error) {
	if err := discardFull(s.Conn, discard); err != nil {
		return nil, err
	}
	var lenBuf [2]byte
	if _, err := io.ReadFull(s.Conn, lenBuf[:]); err != nil {
		return nil, err
	}
	buf := make([]byte, int(binary.BigEndian.Uint16(lenBuf[:])))
	if _, err := io.ReadFull(s.Conn, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func (s *testTLSObfsServer) Read(b []byte) (int, error) {
	if len(s.pending) > 0 {
		n := copy(b, s.pending)
		s.pending = s.pending[n:]
		return n, nil
	}
	for {
		var payload []byte
		var err error
		if s.firstRead {
			s.firstRead = false
			// 握手头 140 字节之后就是 session ticket 里的首段载荷
			if payload, err = s.readFullRecord(9*16 - 4); err != nil {
				return 0, err
			}
			// 再跳过 SNI 扩展（7 字节头 + 名字）与其余扩展（4*16+2 字节）：
			// 客户端的字节布局只要和这里对不上，后面的记录就会错位。
			if _, err = s.readFullRecord(7); err != nil {
				return 0, err
			}
			if err = discardFull(s.Conn, 4*16+2); err != nil {
				return 0, err
			}
		} else {
			// 之后每条记录：丢 3 字节类型/版本，再读 2 字节长度
			if payload, err = s.readFullRecord(3); err != nil {
				return 0, err
			}
		}
		if len(payload) == 0 {
			continue
		}
		n := copy(b, payload)
		if n < len(payload) {
			s.pending = payload[n:]
		}
		return n, nil
	}
}

func (s *testTLSObfsServer) Write(b []byte) (int, error) {
	if s.firstWrite {
		s.firstWrite = false
		// 假 ServerHello(96) + ChangeCipherSpec(6) + 下一条记录的类型/版本(3) = 105 字节
		prefix := make([]byte, 105)
		prefix[0], prefix[1], prefix[2] = 0x16, 0x03, 0x01
		prefix[3], prefix[4] = 0x00, 91
		prefix[96] = 0x14
		prefix[102], prefix[103], prefix[104] = 0x16, 0x03, 0x03
		out := append(prefix, byte(len(b)>>8), byte(len(b)))
		out = append(out, b...)
		if _, err := s.Conn.Write(out); err != nil {
			return 0, err
		}
		return len(b), nil
	}
	for i := 0; i < len(b); i += tlsObfsChunk {
		end := i + tlsObfsChunk
		if end > len(b) {
			end = len(b)
		}
		chunk := b[i:end]
		rec := make([]byte, 5+len(chunk))
		rec[0], rec[1], rec[2] = 0x17, 0x03, 0x03
		rec[3], rec[4] = byte(len(chunk)>>8), byte(len(chunk))
		copy(rec[5:], chunk)
		if _, err := s.Conn.Write(rec); err != nil {
			return 0, err
		}
	}
	return len(b), nil
}

func TestObfsTLSPluginRoundTrip(t *testing.T) {
	echo := startEcho(t)
	defer echo.Close()
	srv := startPluginServer(t, func(c net.Conn) net.Conn {
		return &testTLSObfsServer{Conn: c, firstRead: true, firstWrite: true}
	}, "aes-256-gcm", "pw")

	ob, err := NewSSPlugin("t", srv.Addr().String(), "aes-256-gcm", "pw", "obfs-local",
		map[string]string{"obfs": "tls", "obfs-host": "www.bing.com"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	roundTrip(t, ob, echo, "hello obfs-tls 你好")
}

// 大载荷必须跨多条 TLS 记录，不能只测小包。
func TestObfsTLSPluginLargePayload(t *testing.T) {
	echo := startEcho(t)
	defer echo.Close()
	srv := startPluginServer(t, func(c net.Conn) net.Conn {
		return &testTLSObfsServer{Conn: c, firstRead: true, firstWrite: true}
	}, "aes-256-gcm", "pw")

	ob, err := NewSSPlugin("t", srv.Addr().String(), "aes-256-gcm", "pw", "obfs",
		map[string]string{"mode": "tls"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	payload := make([]byte, 200*1024)
	for i := range payload {
		payload[i] = byte(i % 251)
	}
	roundTrip(t, ob, echo, string(payload))
}

// ---- v2ray-plugin（websocket）----

func TestV2rayPluginRoundTrip(t *testing.T) {
	echo := startEcho(t)
	defer echo.Close()

	type got struct {
		path  string
		host  string
		extra string
	}
	gotCh := make(chan got, 4)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	up := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case gotCh <- got{path: r.URL.Path, host: r.Host, extra: r.Header.Get("X-Pv-Test")}:
		default:
		}
		ws, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		ws.SetReadLimit(0)
		// gorilla 没有 NetConn，复用 ws.go 里的 wsConn 适配（与 v2ray-plugin 客户端侧同一套）
		serveSSConn(&wsConn{ws: ws}, "aes-256-gcm", "pw")
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	ob, err := NewSSPlugin("t", ln.Addr().String(), "aes-256-gcm", "pw", "v2ray-plugin",
		map[string]string{"mode": "websocket", "path": "/pvws", "host": "example.com"},
		// Connection 是 gorilla 明确拒绝的头：必须被过滤掉，而不是让握手直接失败
		map[string]string{"X-Pv-Test": "pv", "Connection": "Upgrade", "Host": "cdn.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	roundTrip(t, ob, echo, "hello v2ray-plugin 你好")

	select {
	case g := <-gotCh:
		if g.path != "/pvws" {
			t.Fatalf("WS 路径应为 /pvws，实际 %q", g.path)
		}
		if g.extra != "pv" {
			t.Fatalf("plugin-opts.headers 没带上：X-Pv-Test=%q", g.extra)
		}
		if g.host != "cdn.example.com" {
			t.Fatalf("headers 里的 Host 应覆盖 WS Host 头，实际 %q", g.host)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("服务端没有收到 WS 升级")
	}
}

// ---- 插件参数校验：认不出来的必须报错，不能按裸 ss 静默拨号 ----

func TestSSPluginOptions(t *testing.T) {
	cases := []struct {
		name   string
		plugin string
		opts   map[string]string
		want   string // 期望的错误片段；空表示应当成功
	}{
		{"空插件", "", nil, ""},
		{"obfs 默认 http", "obfs", nil, ""},
		{"obfs-local 别名", "obfs-local", map[string]string{"obfs": "http"}, ""},
		{"mihomo 写法", "obfs", map[string]string{"mode": "tls", "host": "a.com"}, ""},
		{"v2ray-plugin 默认", "v2ray-plugin", nil, ""},
		{"shadow-tls", "shadow-tls", nil, "未实现"},
		{"restls", "restls", nil, "未实现"},
		{"未知插件", "whatever", nil, "未实现"},
		{"obfs 未知模式", "obfs", map[string]string{"obfs": "bogus"}, "未实现"},
		{"v2ray-plugin quic", "v2ray-plugin", map[string]string{"mode": "quic"}, "未实现"},
		{"v2ray-plugin mux", "v2ray-plugin", map[string]string{"mux": "true"}, "未实现"},
	}
	for _, c := range cases {
		pl, err := newSSPlugin(c.plugin, c.opts, "1.2.3.4", "8388", nil)
		if c.want == "" {
			if err != nil {
				t.Errorf("%s: 不该报错: %v", c.name, err)
			} else if pl == nil && c.plugin != "" {
				t.Errorf("%s: 应构造出插件层", c.name)
			} else if pl != nil && c.plugin == "" {
				t.Errorf("%s: 空插件应返回 nil（裸 ss），实际 %T", c.name, pl)
			}
			continue
		}
		if err == nil {
			t.Errorf("%s: 应报错（%s），实际构造出 %T", c.name, c.want, pl)
			continue
		}
		if !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: 错误应含 %q，实际 %v", c.name, c.want, err)
		}
	}
}

// 插件参数报错必须冒到出站构造阶段：配置能加载，但这个节点明确不可用。
func TestSSPluginUnsupportedSurfaces(t *testing.T) {
	if _, err := NewSSPlugin("t", "127.0.0.1:1", "aes-256-gcm", "pw", "shadow-tls", nil, nil); err == nil {
		t.Fatal("shadow-tls 未实现时应当报错而不是静默按裸 ss 拨号")
	}
	// 裸 ss 不能受影响
	if _, err := NewSS("t", "127.0.0.1:1", "aes-256-gcm", "pw"); err != nil {
		t.Fatalf("裸 ss 不该受影响: %v", err)
	}
}
