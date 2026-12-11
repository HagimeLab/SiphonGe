package outbound

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// ssPlugin 是 SIP003 插件层：拿到到服务端的 TCP 连接后，在其上套一层混淆或传输。
//
// 实现范围（与 mihomo 对齐的常见组合）：
//   - obfs / obfs-local / simple-obfs：http 与 tls 两种模式
//   - v2ray-plugin：websocket（可选 tls）
//
// shadow-tls / restls 需要完整的 TLS 握手加 HMAC 认证，v2ray-plugin 的 mux 需要
// 会话分帧，都不在本轮范围内，构造时明确报错 —— 按裸 ss 拨号必然连不上，
// 而且从错误里看不出原因，比直接报错更难排查。
type ssPlugin interface {
	wrap(ctx context.Context, raw net.Conn) (net.Conn, error)
}

// newSSPlugin 按 plugin 名与 plugin-opts 构造插件层；name 为空表示裸 ss（返回 nil）。
// headers 是 plugin-opts.headers（mihomo 扩展），只有 v2ray-plugin 用得上。
func newSSPlugin(name string, opts map[string]string, server, port string, headers map[string]string) (ssPlugin, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "", "none":
		return nil, nil
	case "obfs", "obfs-local", "simple-obfs":
		return newObfsPlugin(opts, server, port)
	case "v2ray-plugin", "v2ray_plugin":
		return newV2rayPlugin(opts, server, headers)
	default:
		return nil, fmt.Errorf("ss 插件 %q 未实现（支持 obfs / v2ray-plugin）", name)
	}
}

// optOf 大小写不敏感地取 plugin-opts 里的第一个非空值。
// SIP003 的 obfs-local 用 obfs / obfs-host，mihomo 的 YAML 用 mode / host，两套都认。
func optOf(opts map[string]string, keys ...string) string {
	for _, k := range keys {
		for ok, v := range opts {
			if strings.EqualFold(ok, k) && v != "" {
				return v
			}
		}
	}
	return ""
}

func optBool(opts map[string]string, keys ...string) bool {
	v := strings.ToLower(strings.TrimSpace(optOf(opts, keys...)))
	return v == "1" || v == "true" || v == "yes" || v == "on"
}

// ---- obfs（simple-obfs）----

type obfsPlugin struct {
	mode string // http | tls
	host string
	port string
}

func newObfsPlugin(opts map[string]string, server, port string) (ssPlugin, error) {
	mode := strings.ToLower(optOf(opts, "obfs", "mode"))
	switch mode {
	case "", "http":
		mode = "http"
	case "tls":
	default:
		return nil, fmt.Errorf("obfs 模式 %q 未实现（支持 http / tls）", mode)
	}
	host := optOf(opts, "obfs-host", "host")
	if host == "" {
		host = server
	}
	return &obfsPlugin{mode: mode, host: host, port: port}, nil
}

func (p *obfsPlugin) wrap(_ context.Context, raw net.Conn) (net.Conn, error) {
	switch p.mode {
	case "http":
		return &httpObfsConn{Conn: raw, host: p.host, port: p.port, firstWrite: true, firstRead: true}, nil
	case "tls":
		return &tlsObfsConn{Conn: raw, server: p.host, firstWrite: true, firstRead: true}, nil
	}
	return nil, fmt.Errorf("obfs 模式 %q 未实现", p.mode)
}

// httpObfsConn 是 simple-obfs 的 http 模式。
//
// 第一次写：把载荷当作一个伪造 HTTP GET 请求的 body 发出去（服务端用 ReadRequest
// 读出 body 当载荷），请求头带 Upgrade/Connection/Sec-WebSocket-Key 装成 websocket。
// 第一次读：把服务端的 101 响应头整段剥掉，剩下的才是隧道数据。
type httpObfsConn struct {
	net.Conn
	host string
	port string

	firstWrite bool
	firstRead  bool
	br         *bufio.Reader
}

func (c *httpObfsConn) Write(b []byte) (int, error) {
	if !c.firstWrite {
		return c.Conn.Write(b)
	}
	c.firstWrite = false

	var rnd [16]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return 0, err
	}
	req, err := http.NewRequest(http.MethodGet, "http://"+c.host+"/", bytes.NewReader(b))
	if err != nil {
		return 0, err
	}
	req.Host = c.host
	if c.port != "" && c.port != "80" {
		req.Host = c.host + ":" + c.port
	}
	req.Header.Set("User-Agent", "curl/7."+strconv.Itoa(60+int(rnd[0])%40)+".0")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Sec-WebSocket-Key", base64.URLEncoding.EncodeToString(rnd[:]))
	req.ContentLength = int64(len(b))
	if err := req.Write(c.Conn); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (c *httpObfsConn) Read(b []byte) (int, error) {
	if c.firstRead {
		if c.br == nil {
			c.br = bufio.NewReader(c.Conn)
		}
		for {
			line, err := c.br.ReadString('\n')
			if err != nil {
				return 0, err
			}
			if line == "\r\n" || line == "\n" {
				break
			}
		}
		c.firstRead = false
	}
	if c.br != nil {
		// 之后的读取必须继续走同一个 bufio：响应头后面紧跟的字节就是隧道首批数据
		return c.br.Read(b)
	}
	return c.Conn.Read(b)
}

// tlsObfsConn 是 simple-obfs 的 tls 模式。
//
// 第一次写：把载荷塞进伪造 ClientHello 的 session ticket 扩展（服务端按固定偏移
// 丢掉握手头后读出这段数据）。之后每次写都包一条 TLS application data 记录。
// 读方向：第一条记录前丢掉 105 字节（假 ServerHello + ChangeCipherSpec + 下一条记录头），
// 之后每条记录丢 3 字节类型/版本再读 2 字节长度。
type tlsObfsConn struct {
	net.Conn
	server string

	firstWrite bool
	firstRead  bool
	remain     int
}

const tlsObfsChunk = 1 << 14

func (c *tlsObfsConn) Write(b []byte) (int, error) {
	if c.firstWrite {
		c.firstWrite = false
		if _, err := c.Conn.Write(makeObfsClientHello(b, c.server)); err != nil {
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
		if _, err := c.Conn.Write(rec); err != nil {
			return 0, err
		}
	}
	return len(b), nil
}

func (c *tlsObfsConn) Read(b []byte) (int, error) {
	for {
		if c.remain > 0 {
			n := c.remain
			if n > len(b) {
				n = len(b)
			}
			got, err := io.ReadFull(c.Conn, b[:n])
			c.remain -= got
			return got, err
		}

		discard := 3
		if c.firstRead {
			c.firstRead = false
			discard = 105
		}
		if err := discardFull(c.Conn, discard); err != nil {
			return 0, err
		}
		var lenBuf [2]byte
		if _, err := io.ReadFull(c.Conn, lenBuf[:]); err != nil {
			return 0, err
		}
		length := int(binary.BigEndian.Uint16(lenBuf[:]))
		if length == 0 {
			continue // 空记录：读下一条，避免返回 (0, nil) 让调用方死循环
		}
		if length > len(b) {
			got, err := c.Conn.Read(b)
			if err != nil {
				return got, err
			}
			c.remain = length - got
			return got, nil
		}
		return io.ReadFull(c.Conn, b[:length])
	}
}

func discardFull(r io.Reader, n int) error {
	buf := make([]byte, n)
	_, err := io.ReadFull(r, buf)
	return err
}

// makeObfsClientHello 生成 simple-obfs 的伪造 ClientHello，载荷放在 session ticket 扩展里。
// 字节布局必须与服务端解析器一致：服务端先丢 140 字节，再读 2 字节长度 + 载荷，
// 然后跳过 SNI 与其余扩展。
func makeObfsClientHello(data []byte, server string) []byte {
	random := make([]byte, 28)
	sessionID := make([]byte, 32)
	_, _ = rand.Read(random)
	_, _ = rand.Read(sessionID)

	buf := &bytes.Buffer{}

	// 记录头：handshake、TLS 1.0、长度
	buf.WriteByte(22)
	buf.Write([]byte{0x03, 0x01})
	length := uint16(212 + len(data) + len(server))
	buf.WriteByte(byte(length >> 8))
	buf.WriteByte(byte(length & 0xff))

	// clientHello、长度、TLS 1.2 版本
	buf.WriteByte(1)
	buf.WriteByte(0)
	_ = binary.Write(buf, binary.BigEndian, uint16(208+len(data)+len(server)))
	buf.Write([]byte{0x03, 0x03})

	// random（带时间戳）、sessionId 长度、sessionId
	_ = binary.Write(buf, binary.BigEndian, uint32(time.Now().Unix()))
	buf.Write(random)
	buf.WriteByte(32)
	buf.Write(sessionID)

	// cipher suites
	buf.Write([]byte{0x00, 0x38})
	buf.Write([]byte{
		0xc0, 0x2c, 0xc0, 0x30, 0x00, 0x9f, 0xcc, 0xa9, 0xcc, 0xa8, 0xcc, 0xaa, 0xc0, 0x2b, 0xc0, 0x2f,
		0x00, 0x9e, 0xc0, 0x24, 0xc0, 0x28, 0x00, 0x6b, 0xc0, 0x23, 0xc0, 0x27, 0x00, 0x67, 0xc0, 0x0a,
		0xc0, 0x14, 0x00, 0x39, 0xc0, 0x09, 0xc0, 0x13, 0x00, 0x33, 0x00, 0x9d, 0x00, 0x9c, 0x00, 0x3d,
		0x00, 0x3c, 0x00, 0x35, 0x00, 0x2f, 0x00, 0xff,
	})

	// compression
	buf.Write([]byte{0x01, 0x00})

	// 扩展总长度
	_ = binary.Write(buf, binary.BigEndian, uint16(79+len(data)+len(server)))

	// session ticket：载荷就藏在这里
	buf.Write([]byte{0x00, 0x23})
	_ = binary.Write(buf, binary.BigEndian, uint16(len(data)))
	buf.Write(data)

	// server name
	buf.Write([]byte{0x00, 0x00})
	_ = binary.Write(buf, binary.BigEndian, uint16(len(server)+5))
	_ = binary.Write(buf, binary.BigEndian, uint16(len(server)+3))
	buf.WriteByte(0)
	_ = binary.Write(buf, binary.BigEndian, uint16(len(server)))
	buf.Write([]byte(server))

	// ec_point
	buf.Write([]byte{0x00, 0x0b, 0x00, 0x04, 0x03, 0x01, 0x00, 0x02})

	// groups
	buf.Write([]byte{0x00, 0x0a, 0x00, 0x0a, 0x00, 0x08, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x19, 0x00, 0x18})

	// signature algorithms
	buf.Write([]byte{
		0x00, 0x0d, 0x00, 0x20, 0x00, 0x1e, 0x06, 0x01, 0x06, 0x02, 0x06, 0x03, 0x05,
		0x01, 0x05, 0x02, 0x05, 0x03, 0x04, 0x01, 0x04, 0x02, 0x04, 0x03, 0x03, 0x01,
		0x03, 0x02, 0x03, 0x03, 0x02, 0x01, 0x02, 0x02, 0x02, 0x03,
	})

	// encrypt then mac
	buf.Write([]byte{0x00, 0x16, 0x00, 0x00})

	// extended master secret
	buf.Write([]byte{0x00, 0x17, 0x00, 0x00})

	return buf.Bytes()
}

// ---- v2ray-plugin ----

type v2rayPlugin struct {
	host       string
	path       string
	tls        bool
	skipVerify bool
	fp         string
	headers    map[string]string
}

func newV2rayPlugin(opts map[string]string, server string, headers map[string]string) (ssPlugin, error) {
	switch strings.ToLower(optOf(opts, "mode")) {
	case "", "websocket", "ws":
	default:
		return nil, fmt.Errorf("v2ray-plugin 模式 %q 未实现（只支持 websocket）", optOf(opts, "mode"))
	}
	if optBool(opts, "mux") {
		return nil, fmt.Errorf("v2ray-plugin 的 mux 未实现（需要会话分帧）")
	}
	host := optOf(opts, "host")
	if host == "" {
		host = server
	}
	return &v2rayPlugin{
		host:       host,
		path:       optOf(opts, "path"),
		tls:        optBool(opts, "tls"),
		skipVerify: optBool(opts, "skip-cert-verify", "skipcertverify"),
		fp:         optOf(opts, "client-fingerprint", "fingerprint"),
		headers:    headers,
	}, nil
}

func (p *v2rayPlugin) wrap(ctx context.Context, raw net.Conn) (net.Conn, error) {
	hostHeader, sni := p.host, p.host
	// headers 里的 Host 同时覆盖 WS 的 Host 头与 TLS SNI（与 mihomo 一致）
	if h := headerValue(p.headers, "Host"); h != "" {
		hostHeader, sni = h, h
	}
	stream := raw
	if p.tls {
		var err error
		// v2ray-plugin 的 TLS 走 http/1.1：它上面再套的是 WebSocket，不是 HTTP/2
		stream, err = handshakeTLSALPN(ctx, raw, sni, p.fp, p.skipVerify, []string{"http/1.1"})
		if err != nil {
			return nil, err
		}
	}
	return dialWSOverHeaders(ctx, stream, hostHeader, sni, p.path, wsExtraHeaders(p.headers))
}

// headerValue 大小写不敏感地取一个头。
func headerValue(h map[string]string, key string) string {
	for k, v := range h {
		if strings.EqualFold(k, key) {
			return v
		}
	}
	return ""
}

// wsExtraHeaders 把 plugin-opts.headers 转成 WS 升级请求要带的头。
//
// Host 单独走 hostHeader：gorilla 用 req.Host 写 Host 行，Header 里的 Host 会被丢掉；
// Upgrade / Connection / Sec-Websocket-* 是 gorilla 明确拒绝的（"duplicate header not allowed"），
// 带上会直接握手失败，所以跳过而不是让节点连不上。
func wsExtraHeaders(h map[string]string) http.Header {
	if len(h) == 0 {
		return nil
	}
	out := http.Header{}
	for k, v := range h {
		switch {
		case strings.EqualFold(k, "Host"),
			strings.EqualFold(k, "Upgrade"),
			strings.EqualFold(k, "Connection"),
			strings.HasPrefix(strings.ToLower(k), "sec-websocket-"):
			continue
		}
		out.Set(k, v)
	}
	return out
}
