package outbound

// SOCKS5 出站（链式代理 / 跳板场景）。
//
// 只做"客户端"这一侧，严格按 RFC 1928 / RFC 1929 实现：
//   TCP：CONNECT，支持无认证与用户名密码认证，可选 TLS 包裹（socks5 over TLS）
//   UDP：UDP ASSOCIATE（QUIC/NTP 要靠它，否则链式节点一切 UDP 全废）
//
// 两个实测容易踩的点：
//   1. 服务器回的 BND.ADDR 可能是 0.0.0.0（很多实现懒得填），UDP 中继必须退回代理服务器 IP，
//      否则往 0.0.0.0 发包直接失败。
//   2. UDP ASSOCIATE 的控制 TCP 连接不能关，一关服务端立刻释放中继端口。

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/HagimeLab/SiphonGe/internal/config"
	"github.com/HagimeLab/SiphonGe/internal/netx"
)

const (
	socksVer       = 0x05
	socksNoAuth    = 0x00
	socksUserPass  = 0x02
	socksNoMethods = 0xFF

	socksCmdConnect = 0x01
	socksCmdUDP     = 0x03

	atypIPv4   = 0x01
	atypDomain = 0x03
	atypIPv6   = 0x04
)

type SOCKS5 struct {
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

func NewSOCKS5(p config.Proxy) (*SOCKS5, error) {
	if p.Server == "" || p.Port == 0 {
		return nil, fmt.Errorf("%s: socks5 缺少 server/port", p.Name)
	}
	sn := p.SNI
	if sn == "" {
		sn = p.Server
	}
	return &SOCKS5{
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

func (s *SOCKS5) Tag() string  { return s.tag }
func (s *SOCKS5) Kind() string { return "socks5" }
func (s *SOCKS5) Close() error { return nil }

func (s *SOCKS5) Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	if network != "tcp" && network != "tcp4" && network != "tcp6" {
		return nil, fmt.Errorf("socks5 出站只支持 TCP，收到 %s", network)
	}
	c, err := s.connect(ctx)
	if err != nil {
		return nil, err
	}
	if _, err := socksRequest(c, socksCmdConnect, addr); err != nil {
		c.Close()
		return nil, fmt.Errorf("%s: %w", s.tag, err)
	}
	return c, nil
}

// connect 建立到代理服务器的连接（必要时套 TLS），并完成认证。
func (s *SOCKS5) connect(ctx context.Context) (net.Conn, error) {
	raw, err := s.dial(ctx, &s.d, "tcp", s.addr)
	if err != nil {
		return nil, fmt.Errorf("连接 socks5 服务器失败: %w", err)
	}
	if s.tls {
		raw, err = handshakeTLS(ctx, raw, s.serverName, s.fingerprint, s.skipVerify)
		if err != nil {
			raw.Close()
			return nil, err
		}
	}
	_ = raw.SetDeadline(time.Now().Add(10 * time.Second))
	if err := socksAuth(raw, s.user, s.pass); err != nil {
		raw.Close()
		return nil, err
	}
	_ = raw.SetDeadline(time.Time{})
	return raw, nil
}

func socksAuth(c net.Conn, user, pass string) error {
	methods := []byte{socksNoAuth}
	if user != "" {
		methods = []byte{socksNoAuth, socksUserPass}
	}
	buf := make([]byte, 0, 4+len(methods))
	buf = append(buf, socksVer, byte(len(methods)))
	buf = append(buf, methods...)
	if _, err := c.Write(buf); err != nil {
		return fmt.Errorf("socks5 握手写入失败: %w", err)
	}
	var resp [2]byte
	if _, err := io.ReadFull(c, resp[:]); err != nil {
		return fmt.Errorf("socks5 握手读取失败: %w", err)
	}
	if resp[0] != socksVer {
		return fmt.Errorf("socks5 服务器版本非法: 0x%02x", resp[0])
	}
	switch resp[1] {
	case socksNoAuth:
		return nil
	case socksUserPass:
		return socksUserPassAuth(c, user, pass)
	case socksNoMethods:
		return fmt.Errorf("socks5 服务器不接受我们的认证方式（可能要求不支持的认证）")
	default:
		return fmt.Errorf("socks5 服务器选择了未实现的认证方式: 0x%02x", resp[1])
	}
}

func socksUserPassAuth(c net.Conn, user, pass string) error {
	if len(user) > 255 || len(pass) > 255 {
		return fmt.Errorf("socks5 用户名/密码过长")
	}
	b := make([]byte, 0, 3+len(user)+len(pass))
	b = append(b, 0x01, byte(len(user)))
	b = append(b, user...)
	b = append(b, byte(len(pass)))
	b = append(b, pass...)
	if _, err := c.Write(b); err != nil {
		return fmt.Errorf("socks5 认证写入失败: %w", err)
	}
	var resp [2]byte
	if _, err := io.ReadFull(c, resp[:]); err != nil {
		return fmt.Errorf("socks5 认证读取失败: %w", err)
	}
	if resp[1] != 0x00 {
		return fmt.Errorf("socks5 用户名密码认证被拒绝")
	}
	return nil
}

// socksAddr 把 "host:port" 编码成 SOCKS5 的 ATYP + ADDR + PORT。
func socksAddr(addr string) ([]byte, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("地址 %q 非法: %w", addr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return nil, fmt.Errorf("端口 %q 非法", portStr)
	}
	out := make([]byte, 0, 1+16+2)
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			out = append(out, atypIPv4)
			out = append(out, ip4...)
		} else {
			out = append(out, atypIPv6)
			out = append(out, ip.To16()...)
		}
	} else {
		if len(host) > 255 {
			return nil, fmt.Errorf("域名过长: %s", host)
		}
		out = append(out, atypDomain, byte(len(host)))
		out = append(out, host...)
	}
	out = binary.BigEndian.AppendUint16(out, uint16(port))
	return out, nil
}

// socksRequest 发一条请求并读回 BND.ADDR:PORT。
func socksRequest(c net.Conn, cmd byte, addr string) (string, error) {
	body, err := socksAddr(addr)
	if err != nil {
		return "", err
	}
	req := append([]byte{socksVer, cmd, 0x00}, body...)
	if _, err := c.Write(req); err != nil {
		return "", fmt.Errorf("socks5 请求写入失败: %w", err)
	}
	var head [4]byte
	if _, err := io.ReadFull(c, head[:]); err != nil {
		return "", fmt.Errorf("socks5 请求读取失败: %w", err)
	}
	if head[0] != socksVer {
		return "", fmt.Errorf("socks5 应答版本非法: 0x%02x", head[0])
	}
	if head[1] != 0x00 {
		return "", fmt.Errorf("socks5 请求被拒绝: %s", socksReplyMsg(head[1]))
	}
	bnd, err := readSocksAddr(c, head[3])
	if err != nil {
		return "", err
	}
	return bnd, nil
}

// readSocksAddr 读 ATYP + ADDR + PORT，返回 "host:port"。
func readSocksAddr(c net.Conn, atyp byte) (string, error) {
	var host string
	switch atyp {
	case atypIPv4:
		var b [4]byte
		if _, err := io.ReadFull(c, b[:]); err != nil {
			return "", err
		}
		host = net.IP(b[:]).String()
	case atypIPv6:
		var b [16]byte
		if _, err := io.ReadFull(c, b[:]); err != nil {
			return "", err
		}
		host = net.IP(b[:]).String()
	case atypDomain:
		var l [1]byte
		if _, err := io.ReadFull(c, l[:]); err != nil {
			return "", err
		}
		b := make([]byte, l[0])
		if _, err := io.ReadFull(c, b); err != nil {
			return "", err
		}
		host = string(b)
	default:
		return "", fmt.Errorf("socks5 地址类型未知: 0x%02x", atyp)
	}
	var p [2]byte
	if _, err := io.ReadFull(c, p[:]); err != nil {
		return "", err
	}
	return net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(p[:])))), nil
}

func socksReplyMsg(code byte) string {
	switch code {
	case 0x01:
		return "通用失败"
	case 0x02:
		return "规则不允许"
	case 0x03:
		return "网络不可达"
	case 0x04:
		return "主机不可达"
	case 0x05:
		return "连接被拒绝"
	case 0x06:
		return "TTL 过期"
	case 0x07:
		return "不支持的命令"
	case 0x08:
		return "不支持的地址类型"
	default:
		return fmt.Sprintf("未知错误码 0x%02x", code)
	}
}

// ---- UDP ASSOCIATE ----

type socksUDP struct {
	c     *net.UDPConn
	relay *net.UDPAddr
	tcp   net.Conn // 控制连接，必须保持打开
	once  sync.Once
}

func (s *SOCKS5) OpenUDP(ctx context.Context) (UDPSession, error) {
	c, err := s.connect(ctx)
	if err != nil {
		return nil, err
	}
	// 用 0.0.0.0:0 申请：让服务器自己决定中继地址，我们只关心它回什么
	bnd, err := socksRequest(c, socksCmdUDP, "0.0.0.0:0")
	if err != nil {
		c.Close()
		return nil, fmt.Errorf("%s: UDP ASSOCIATE 失败: %w", s.tag, err)
	}
	relay, err := net.ResolveUDPAddr("udp", bnd)
	if err != nil {
		c.Close()
		return nil, fmt.Errorf("中继地址 %q 非法: %w", bnd, err)
	}
	// 0.0.0.0 / :: 是"请你用自己的地址连我"的意思（很多实现这么回），换回代理服务器地址
	if relay.IP.IsUnspecified() {
		host, _, _ := net.SplitHostPort(s.addr)
		if ip := net.ParseIP(host); ip != nil {
			relay.IP = ip
		} else if addrs, rerr := netx.Resolve(ctx, host); rerr == nil && len(addrs) > 0 {
			relay.IP = net.IP(addrs[0].AsSlice())
		}
	}
	local, err := netx.ListenUDP()
	if err != nil {
		c.Close()
		return nil, err
	}
	return &socksUDP{c: local, relay: relay, tcp: c}, nil
}

func (u *socksUDP) WriteTo(p []byte, addr string) error {
	body, err := socksAddr(addr)
	if err != nil {
		return err
	}
	// RSV(2) + FRAG(1) + ATYP/ADDR/PORT + DATA
	buf := make([]byte, 0, 3+len(body)+len(p))
	buf = append(buf, 0x00, 0x00, 0x00)
	buf = append(buf, body...)
	buf = append(buf, p...)
	_, err = u.c.WriteToUDP(buf, u.relay)
	return err
}

func (u *socksUDP) ReadFrom(p []byte) (int, string, error) {
	buf := make([]byte, 65535)
	for {
		n, from, err := u.c.ReadFromUDP(buf)
		if err != nil {
			return 0, "", err
		}
		// 只接受中继发来的包（同 IP 即可，端口可能因 NAT 变化）
		if !from.IP.Equal(u.relay.IP) {
			continue
		}
		if n < 4 {
			continue
		}
		// FRAG 非 0 表示分片，本实现不支持
		if buf[2] != 0 {
			continue
		}
		atyp := buf[3]
		hl, addr, err := parseSocksUDPAddr(buf[4:n], atyp)
		if err != nil {
			continue
		}
		payload := buf[4+hl : n]
		copy(p, payload)
		return len(payload), addr, nil
	}
}

func (u *socksUDP) SetReadDeadline(t time.Time) error { return u.c.SetReadDeadline(t) }

func (u *socksUDP) Close() error {
	var err error
	u.once.Do(func() {
		err = u.c.Close()
		u.tcp.Close()
	})
	return err
}

// parseSocksUDPAddr 从 UDP 报文里解出地址，返回"地址头长度"与 "host:port"。
func parseSocksUDPAddr(b []byte, atyp byte) (int, string, error) {
	switch atyp {
	case atypIPv4:
		if len(b) < 6 {
			return 0, "", errors.New("短包")
		}
		return 6, net.JoinHostPort(net.IP(b[:4]).String(), strconv.Itoa(int(binary.BigEndian.Uint16(b[4:6])))), nil
	case atypIPv6:
		if len(b) < 18 {
			return 0, "", errors.New("短包")
		}
		return 18, net.JoinHostPort(net.IP(b[:16]).String(), strconv.Itoa(int(binary.BigEndian.Uint16(b[16:18])))), nil
	case atypDomain:
		if len(b) < 1 {
			return 0, "", errors.New("短包")
		}
		l := int(b[0])
		if len(b) < 1+l+2 {
			return 0, "", errors.New("短包")
		}
		return 1 + l + 2, net.JoinHostPort(string(b[1:1+l]), strconv.Itoa(int(binary.BigEndian.Uint16(b[1+l:3+l])))), nil
	default:
		return 0, "", fmt.Errorf("地址类型未知 0x%02x", atyp)
	}
}
