package outbound

// HTTP/2 之上的两种传输：h2（VMess/VLESS 的 HTTP/2 伪装）与 gRPC（gun）。
//
// 关键取舍：**TLS 我们自己握，HTTP/2 交给标准库**。
// 做法是先用 uTLS 把连接握好（ALPN 必须协商成 h2），再把这条"已经加密好的 conn"
// 交给 http.Transport，并打开 UnencryptedHTTP2（h2c prior-knowledge）。
// 这样 HTTP/2 层完全不知道底下是 TLS，既保住了 uTLS 指纹，又不用自己实现 HPACK。
//
// 流必须是**懒启动**的：服务端（xray 的 grpc/h2 inbound）在收到我们的第一块数据之前
// 不会回响应头，如果拨号时阻塞等响应头，客户端和服务端会互相等到超时。
// 所以 Dial 立刻返回，真正的 RoundTrip 在后台跑，读方向等到响应头到了再开始读。

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

func newH2Transport(conn net.Conn) *http.Transport {
	p := new(http.Protocols)
	p.SetUnencryptedHTTP2(true)
	used := false
	return &http.Transport{
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			// 一条底层连接只服务这一条流；标准库若想重拨（重试/重定向）必须直接失败，
			// 否则会把已经用过的连接再塞回去，行为完全不可预期。
			if used {
				return nil, fmt.Errorf("h2: 底层连接已被占用")
			}
			used = true
			return conn, nil
		},
		Protocols: p,
		// 代理隧道是二进制流，压缩只会白费 CPU，还可能把服务端搞崩
		DisableCompression: true,
	}
}

// h2Conn 把一条 HTTP/2 流适配成 net.Conn。
type h2Conn struct {
	raw net.Conn
	tr  *http.Transport
	pw  *io.PipeWriter

	ready chan struct{}
	once  sync.Once
	resp  *http.Response
	err   error

	grpc bool

	rmu sync.Mutex
	buf []byte // gRPC：已解帧但还没被读走的载荷

	dmu   sync.Mutex
	timer *time.Timer
	dlErr error
}

// dialH2Stream 在已握手的连接上发一个流式请求，返回可读写的 net.Conn。
func dialH2Stream(ctx context.Context, conn net.Conn, method, host, path string, header http.Header) (net.Conn, error) {
	if host == "" {
		return nil, fmt.Errorf("h2: 缺少 host")
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	pr, pw := io.Pipe()
	if header == nil {
		header = http.Header{}
	}
	req := &http.Request{
		Method: method,
		URL:    &url.URL{Scheme: "http", Host: host, Path: path},
		Host:   host,
		Header: header,
		Body:   pr,
		// 流式请求体：长度未知，禁止标准库自作主张加 Content-Length
		ContentLength: -1,
	}
	c := &h2Conn{raw: conn, tr: newH2Transport(conn), pw: pw, ready: make(chan struct{})}
	go c.roundTrip(req)
	return c, nil
}

// dialGRPCStream 发一个 gRPC 双向流。帧格式与 mihomo transport/gun 一致：
//
//	[0x00 压缩标志][uint32 大端 消息长度][0x0A field1][uvarint 载荷长度][载荷]
//
// 路径规则：serviceName 以 "/" 开头时原样使用，否则 "/{serviceName}/Tun"。
func dialGRPCStream(ctx context.Context, conn net.Conn, host, serviceName, userAgent string) (net.Conn, error) {
	if serviceName == "" {
		serviceName = "GunService"
	}
	path := serviceName
	if !strings.HasPrefix(serviceName, "/") {
		path = "/" + serviceName + "/Tun"
	}
	if userAgent == "" {
		userAgent = "grpc-go/1.36.0"
	}
	pr, pw := io.Pipe()
	req := &http.Request{
		Method: http.MethodPost,
		URL:    &url.URL{Scheme: "http", Host: host, Path: path},
		Host:   host,
		Header: http.Header{
			"Content-Type": []string{"application/grpc"},
			"User-Agent":   []string{userAgent},
			"TE":           []string{"trailers"},
		},
		Body:          pr,
		ContentLength: -1,
	}
	c := &h2Conn{raw: conn, tr: newH2Transport(conn), pw: pw, ready: make(chan struct{}), grpc: true}
	go c.roundTrip(req)
	return c, nil
}

func (c *h2Conn) roundTrip(req *http.Request) {
	resp, err := c.tr.RoundTrip(req)
	if err != nil {
		c.fail(fmt.Errorf("h2: 请求失败: %w", err))
		return
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		c.fail(fmt.Errorf("h2: 服务端返回 %d", resp.StatusCode))
		return
	}
	// gRPC 的错误是通过头/尾里的 grpc-status 报的，不看 HTTP 状态码
	if c.grpc {
		if st := resp.Header.Get("Grpc-Status"); st != "" && st != "0" {
			_ = resp.Body.Close()
			c.fail(fmt.Errorf("grpc: 服务端拒绝（grpc-status=%s %s）", st, resp.Header.Get("Grpc-Message")))
			return
		}
	}
	c.resp = resp
	c.once.Do(func() { close(c.ready) })
}

func (c *h2Conn) fail(err error) {
	c.err = err
	// 让正在写的调用方立刻拿到错误，而不是挂在管道上
	_ = c.pw.CloseWithError(err)
	c.once.Do(func() { close(c.ready) })
}

func (c *h2Conn) wait() error {
	<-c.ready
	return c.err
}

func (c *h2Conn) Read(p []byte) (int, error) {
	if err := c.wait(); err != nil {
		return 0, err
	}
	if !c.grpc {
		return c.resp.Body.Read(p)
	}
	c.rmu.Lock()
	defer c.rmu.Unlock()
	for len(c.buf) == 0 {
		msg, err := c.readGRPCMessage()
		if err != nil {
			return 0, err
		}
		c.buf = msg
	}
	n := copy(p, c.buf)
	c.buf = c.buf[n:]
	return n, nil
}

// readGRPCMessage 读一条完整的 gRPC 消息，返回其中 Hunk.data 的内容。
func (c *h2Conn) readGRPCMessage() ([]byte, error) {
	var head [5]byte
	if _, err := io.ReadFull(c.resp.Body, head[:]); err != nil {
		return nil, err
	}
	msgLen := binary.BigEndian.Uint32(head[1:5])
	if msgLen == 0 {
		return nil, nil
	}
	if msgLen > 1<<20 {
		return nil, fmt.Errorf("grpc: 消息过大（%d 字节）", msgLen)
	}
	msg := make([]byte, msgLen)
	if _, err := io.ReadFull(c.resp.Body, msg); err != nil {
		return nil, err
	}
	// Hunk 只有 field 1（bytes）：0x0A + uvarint 长度 + 内容
	if msg[0] != 0x0A {
		return nil, fmt.Errorf("grpc: 意外的 protobuf 字段 0x%02x", msg[0])
	}
	l, n := binary.Uvarint(msg[1:])
	if n <= 0 || uint64(len(msg)-1-n) < l {
		return nil, fmt.Errorf("grpc: Hunk 长度非法")
	}
	return msg[1+n : 1+n+int(l)], nil
}

func (c *h2Conn) Write(p []byte) (int, error) {
	// **绝不能在这里等响应头**：服务端（xray 的 grpc/h2 inbound）在收到第一块数据之前
	// 不会回响应头，等了就是双向死锁（表现为握手成功后静默超时）。
	// 这里只做一次非阻塞探测：请求已经明确失败时立刻报错，否则直接往管道里写。
	select {
	case <-c.ready:
		if c.err != nil {
			return 0, c.err
		}
	default:
	}
	if !c.grpc {
		return c.pw.Write(p)
	}
	varLen := uvarintLen(uint64(len(p)))
	buf := make([]byte, 5+1+varLen+len(p))
	buf[0] = 0x00 // 未压缩
	binary.BigEndian.PutUint32(buf[1:5], uint32(1+varLen+len(p)))
	buf[5] = 0x0A
	binary.PutUvarint(buf[6:], uint64(len(p)))
	copy(buf[6+varLen:], p)
	if _, err := c.pw.Write(buf); err != nil {
		return 0, err
	}
	return len(p), nil
}

func uvarintLen(v uint64) int {
	n := 1
	for v >= 0x80 {
		v >>= 7
		n++
	}
	return n
}

func (c *h2Conn) Close() error {
	_ = c.pw.Close()
	if c.resp != nil && c.resp.Body != nil {
		_ = c.resp.Body.Close()
	}
	c.tr.CloseIdleConnections()
	return c.raw.Close()
}

func (c *h2Conn) LocalAddr() net.Addr  { return c.raw.LocalAddr() }
func (c *h2Conn) RemoteAddr() net.Addr { return c.raw.RemoteAddr() }

// 管道与响应体都不支持 deadline；按 mihomo 的做法，到点直接把底层连接掐掉。
func (c *h2Conn) SetDeadline(t time.Time) error {
	c.dmu.Lock()
	defer c.dmu.Unlock()
	if c.timer != nil {
		c.timer.Stop()
		c.timer = nil
	}
	if t.IsZero() {
		return nil
	}
	d := time.Until(t)
	if d <= 0 {
		c.dlErr = errDeadline
		_ = c.raw.Close()
		return nil
	}
	c.timer = time.AfterFunc(d, func() {
		c.dmu.Lock()
		c.dlErr = errDeadline
		c.dmu.Unlock()
		_ = c.raw.Close()
	})
	return nil
}

func (c *h2Conn) SetReadDeadline(t time.Time) error  { return c.SetDeadline(t) }
func (c *h2Conn) SetWriteDeadline(t time.Time) error { return c.SetDeadline(t) }
