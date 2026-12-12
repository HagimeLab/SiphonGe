package outbound

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gorilla/websocket"

	"github.com/HagimeLab/SiphonGe/internal/config"
	"github.com/HagimeLab/SiphonGe/internal/netx"
)

// Trojan 出站。协议本身极简：
//
//	TLS( 56 字节 hex(sha224(password)) + CRLF + 命令 + 地址 + CRLF + 载荷 )
//
// 应答方向没有握手确认：服务端成功就直接把目标的数据透传回来，失败就断连。
// 所以 Dial 只能在第一次 Read 时才知道对方是否接受（惰性判断，见 Read）。
type Trojan struct {
	tag        string
	server     string
	passHash   string
	network    string
	tls        bool
	sni        string
	fp         string
	skipVerify bool
	wsPath     string
	wsHost     string
	alpn       []string
	dialer     net.Dialer
	dialOverride
}

func NewTrojan(p config.Proxy) (*Trojan, error) {
	if p.Server == "" || p.Port == 0 {
		return nil, fmt.Errorf("%s: 缺少 server/port", p.Name)
	}
	if p.Password == "" {
		return nil, fmt.Errorf("%s: trojan 缺少 password", p.Name)
	}
	t := &Trojan{
		tag:        p.Name,
		server:     net.JoinHostPort(p.Server, strconv.Itoa(p.Port)),
		passHash:   sha224Hex(p.Password),
		network:    strings.ToLower(p.Network),
		tls:        true, // trojan 天生跑在 TLS 上
		sni:        p.SNI,
		fp:         p.Fingerprint,
		skipVerify: p.SkipCertVerify,
		alpn:       p.ALPN,
		dialer:     netx.Dialer(10 * time.Second),
	}
	if t.network == "" {
		t.network = "tcp"
	}
	if t.network != "tcp" && t.network != "ws" {
		return nil, fmt.Errorf("%s: trojan 传输 %q 未实现（当前支持 tcp / ws）", p.Name, p.Network)
	}
	if t.sni == "" {
		t.sni = p.Server
	}
	if p.WS != nil {
		t.wsPath = p.WS.Path
		if h, ok := p.WS.Headers["Host"]; ok {
			t.wsHost = h
		}
	}
	return t, nil
}

// sha224Hex 算 Trojan 的密码摘要：SHA-224 的 56 位小写十六进制。
// 注意不能拿 SHA-256 截断，SHA-224 是另一组初值的完整算法（crypto/sha256.New224）。
func sha224Hex(s string) string {
	h := sha256.New224()
	h.Write([]byte(s))
	return hex.EncodeToString(h.Sum(nil))
}

func (t *Trojan) Tag() string  { return t.tag }
func (t *Trojan) Kind() string { return "trojan" }
func (t *Trojan) Close() error { return nil }

func (t *Trojan) Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	if network != "tcp" {
		return nil, fmt.Errorf("%s: trojan 只支持 TCP（UDP 走 OpenUDP）", t.tag)
	}
	stream, raw, err := t.dialStream(ctx)
	if err != nil {
		return nil, err
	}
	// 请求头：密码哈希 + CRLF + 命令(1=CONNECT) + 地址 + 端口 + CRLF
	if err := t.writeHeader(stream, trojanCmdTCP, addr); err != nil {
		raw.Close()
		return nil, fmt.Errorf("%s: 写 trojan 请求失败: %w", t.tag, err)
	}
	return &trojanConn{Conn: stream, raw: raw, tag: t.tag}, nil
}

// dialStream 建立到服务端的传输流（TCP → TLS → 可选 WS），TCP 与 UDP 共用。
func (t *Trojan) dialStream(ctx context.Context) (stream net.Conn, raw net.Conn, err error) {
	raw, err = t.dial(ctx, &t.dialer, "tcp", t.server)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: 连接 %s 失败: %w", t.tag, t.server, err)
	}
	stream, err = handshakeTLSALPN(ctx, raw, t.sni, t.fp, t.skipVerify, alpnOr(t.alpn, []string{"http/1.1"}))
	if err != nil {
		raw.Close()
		return nil, nil, fmt.Errorf("%s: TLS 握手失败: %w", t.tag, err)
	}
	if t.network == "ws" {
		stream, err = dialWSOver(ctx, stream, t.wsHost, t.sni, t.wsPath)
		if err != nil {
			raw.Close()
			return nil, nil, fmt.Errorf("%s: %w", t.tag, err)
		}
	}
	return stream, raw, nil
}

const (
	trojanCmdTCP = 1
	trojanCmdUDP = 3
)

// writeHeader 写 trojan 请求头：密码哈希 + CRLF + 命令 + 地址 + 端口 + CRLF。
func (t *Trojan) writeHeader(w io.Writer, cmd byte, addr string) error {
	hdr := make([]byte, 0, 64+len(addr)+8)
	hdr = append(hdr, t.passHash...)
	hdr = append(hdr, '\r', '\n')
	hdr = append(hdr, cmd)
	hdr = appendAddrPort(hdr, addr)
	hdr = append(hdr, '\r', '\n')
	_, err := w.Write(hdr)
	return err
}

// trojanConn 只是把底层连接包一层，留个地方放"首包确认"的钩子。
type trojanConn struct {
	net.Conn
	raw net.Conn
	tag string
}

func (c *trojanConn) Close() error { return c.Conn.Close() }

// appendAddrPort 按 SOCKS5 风格写地址：1=ipv4 3=域名 4=ipv6。
func appendAddrPort(b []byte, addr string) []byte {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		host, portStr = addr, "0"
	}
	port, _ := strconv.Atoi(portStr)
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			b = append(b, 0x01)
			b = append(b, v4...)
		} else {
			b = append(b, 0x04)
			b = append(b, ip.To16()...)
		}
	} else {
		if len(host) > 255 {
			host = host[:255]
		}
		b = append(b, 0x03, byte(len(host)))
		b = append(b, host...)
	}
	return append(b, byte(port>>8), byte(port))
}

// dialWSOver 在既有的 TLS 流上做 WebSocket Upgrade，trojan/vmess 共用。
func dialWSOver(ctx context.Context, conn net.Conn, hostHeader, sni, path string) (net.Conn, error) {
	return dialWSOverHeaders(ctx, conn, hostHeader, sni, path, nil)
}

// dialWSOverHeaders 同 dialWSOver，额外带上自定义请求头
// （v2ray-plugin 的 plugin-opts.headers；Host 不走这里，见 wsExtraHeaders）。
func dialWSOverHeaders(ctx context.Context, conn net.Conn, hostHeader, sni, path string, extra http.Header) (net.Conn, error) {
	host := hostHeader
	if host == "" {
		host = sni
	}
	if path == "" {
		path = "/"
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	u := "ws://" + host + path
	d := websocket.Dialer{
		HandshakeTimeout: 10 * time.Second,
		NetDialContext: func(context.Context, string, string) (net.Conn, error) {
			return conn, nil
		},
	}
	hdr := http.Header{
		"User-Agent": []string{"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"},
	}
	for k, vs := range extra {
		for _, v := range vs {
			hdr.Set(k, v)
		}
	}
	ws, _, err := d.DialContext(ctx, u, hdr)
	if err != nil {
		return nil, fmt.Errorf("ws 握手失败: %w", err)
	}
	ws.SetReadLimit(0)
	return &wsConn{ws: ws}, nil
}

var _ io.Reader = (*trojanConn)(nil)
