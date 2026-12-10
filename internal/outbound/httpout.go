package outbound

// HTTP 出站（HTTP CONNECT 隧道）。
//
// 用途主要也是链式代理：上游给的是 http/socks 型的中转（公司网关、机场的"前置跳板"）。
// 只做 CONNECT——我们的入站已经是"任意 TCP 隧道"，不需要再做 HTTP 正向代理那套改写。
//
// 两个关键点：
//   1. 用 bufio 读响应头，但**剩下的字节必须继续从同一个 bufio 读**：
//      响应头之后的字节就是隧道的首批数据，直接返回裸 conn 会把这几个字节丢掉
//      （实测表现为"CONNECT 成功但第一个请求永远等不到响应"）。
//   2. 只支持 TCP。HTTP 代理没有标准的 UDP 通道，UDP 请求会明确报错。

import (
	"bufio"
	"context"
	"encoding/base64"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/HagimeLab/SiphonGe/internal/config"
	"github.com/HagimeLab/SiphonGe/internal/netx"
)

type HTTP struct {
	tag         string
	addr        string
	user, pass  string
	tls         bool
	serverName  string
	fingerprint string
	skipVerify  bool

	d net.Dialer
	dialOverride
}

func NewHTTP(p config.Proxy) (*HTTP, error) {
	if p.Server == "" || p.Port == 0 {
		return nil, fmt.Errorf("%s: http 出站缺少 server/port", p.Name)
	}
	sn := p.SNI
	if sn == "" {
		sn = p.Server
	}
	return &HTTP{
		tag:         p.Name,
		addr:        net.JoinHostPort(p.Server, strconv.Itoa(p.Port)),
		user:        p.Username,
		pass:        p.Password,
		tls:         p.TLS,
		serverName:  sn,
		fingerprint: p.Fingerprint,
		skipVerify:  p.SkipCertVerify,
		d:           netx.Dialer(10 * time.Second),
	}, nil
}

func (h *HTTP) Tag() string  { return h.tag }
func (h *HTTP) Kind() string { return "http" }
func (h *HTTP) Close() error { return nil }

func (h *HTTP) Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	if network != "tcp" && network != "tcp4" && network != "tcp6" {
		return nil, fmt.Errorf("http 出站只支持 TCP，收到 %s", network)
	}
	raw, err := h.dial(ctx, &h.d, "tcp", h.addr)
	if err != nil {
		return nil, fmt.Errorf("连接 http 代理失败: %w", err)
	}
	if h.tls {
		raw, err = handshakeTLS(ctx, raw, h.serverName, h.fingerprint, h.skipVerify)
		if err != nil {
			raw.Close()
			return nil, err
		}
	}
	_ = raw.SetDeadline(time.Now().Add(15 * time.Second))

	var sb strings.Builder
	fmt.Fprintf(&sb, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: pv-kernel\r\nProxy-Connection: Keep-Alive\r\n", addr, addr)
	if h.user != "" || h.pass != "" {
		cred := base64.StdEncoding.EncodeToString([]byte(h.user + ":" + h.pass))
		fmt.Fprintf(&sb, "Proxy-Authorization: Basic %s\r\n", cred)
	}
	sb.WriteString("\r\n")
	if _, err := raw.Write([]byte(sb.String())); err != nil {
		raw.Close()
		return nil, fmt.Errorf("发送 CONNECT 失败: %w", err)
	}

	// 用 bufio 读头；之后所有读取都走这个 bufio，头后面的字节不会丢
	br := bufio.NewReaderSize(raw, 4096)
	status, err := br.ReadString('\n')
	if err != nil {
		raw.Close()
		return nil, fmt.Errorf("读取 CONNECT 响应失败: %w", err)
	}
	fields := strings.Fields(strings.TrimSpace(status))
	if len(fields) < 2 || !strings.HasPrefix(fields[0], "HTTP/1.") {
		raw.Close()
		return nil, fmt.Errorf("CONNECT 响应非法: %q", strings.TrimSpace(status))
	}
	code, cerr := strconv.Atoi(fields[1])
	if cerr != nil {
		raw.Close()
		return nil, fmt.Errorf("CONNECT 状态码非法: %q", fields[1])
	}
	// 把剩余响应头读完（含可能的 Proxy-Agent 等）
	for {
		line, lerr := br.ReadString('\n')
		if lerr != nil {
			raw.Close()
			return nil, fmt.Errorf("读取 CONNECT 响应头失败: %w", lerr)
		}
		if line == "\r\n" || line == "\n" {
			break
		}
	}
	_ = raw.SetDeadline(time.Time{})

	if code != 200 {
		raw.Close()
		if code == 407 {
			return nil, fmt.Errorf("http 代理要求认证（407），检查 username/password")
		}
		return nil, fmt.Errorf("http 代理拒绝 CONNECT: %d %s", code, strings.TrimSpace(strings.TrimPrefix(status, fields[0]+" "+fields[1])))
	}
	return &bufConn{Conn: raw, br: br}, nil
}

// bufConn 让后续读取继续吃 bufio 的缓冲，避免丢掉"响应头之后紧跟的首批数据"。
type bufConn struct {
	net.Conn
	br *bufio.Reader
}

func (c *bufConn) Read(b []byte) (int, error) { return c.br.Read(b) }
