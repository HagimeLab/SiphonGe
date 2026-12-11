package dnsx

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/HagimeLab/SiphonGe/internal/netx"
)

// 上游传输。
//
// 四种明文/加密上游共用一套约束：
//  1. 所有 socket 必须走 netx 的 Dialer / ListenUDP —— 它们带物理网卡绑定（Windows）
//     或 VpnService.protect（Android）。用裸 net.Dial 会在 TUN/VPN 下自环死锁：
//     解析请求又进隧道 → 隧道又要解析节点域名 → 递归。
//  2. DoH/DoT 的主机名只用 default-nameserver（纯 IP）bootstrap，并登记成
//     netx.NoteSelfHost，让 fake-ip 永远绕开它。
//  3. 单条查询都有硬超时，且在 ctx 取消时立刻返回：DNS 卡住比 DNS 失败更糟，
//     失败能让应用换端口重试，卡住只会一路等到 12 秒超时。
const (
	defaultUDPPort   = 53
	defaultTLSPort   = 853
	defaultHTTPSPort = 443
	upstreamTimeout  = 3 * time.Second
	// DoT 连接池：不做单连接多路复用（并发读写会串包），改成"借还"。
	poolPerUpstream = 4
)

// testRootCAs 仅供测试注入自签根证书，生产恒为 nil（走系统根证书）。
var testRootCAs *x509.CertPool

// defaultTunnelDNS 是裸 tunnel:// 在没有目的地址时的落点（直连出站的 LookupIP、
// 面板 /dns/query 都属于这种场景）。
var defaultTunnelDNS = netip.MustParseAddrPort("1.1.1.1:53")

// Spec 是一条上游的解析结果。
type Spec struct {
	Raw    string
	Scheme string // udp | tcp | tls | https | tunnel
	Host   string // 可能是域名（tls/https）
	Port   int
	Path   string // https 的路径
	// HasHost 区分 tunnel://1.1.1.1:53（指定目标）与裸 tunnel://（沿用查询原本的目的地址）
	HasHost bool
}

// ParseSpec 归一化上游写法。不带 scheme 的一律按 udp 处理（mihomo 的习惯）。
func ParseSpec(raw string) (Spec, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return Spec{}, fmt.Errorf("空上游")
	}
	if !strings.Contains(s, "://") {
		s = "udp://" + s
	}
	u, err := url.Parse(s)
	if err != nil {
		return Spec{}, fmt.Errorf("上游 %q 解析失败: %w", raw, err)
	}
	spec := Spec{Raw: raw, Scheme: strings.ToLower(u.Scheme), Path: u.Path}
	switch spec.Scheme {
	case "udp", "tcp", "tls", "tunnel":
		host := u.Host
		port := 0
		switch spec.Scheme {
		case "tls":
			port = defaultTLSPort
		default:
			port = defaultUDPPort
		}
		if h, p, err := net.SplitHostPort(host); err == nil {
			host = h
			if v, err := strconv.Atoi(p); err == nil {
				port = v
			}
		}
		host = strings.Trim(host, "[]")
		spec.Host, spec.Port = host, port
		spec.HasHost = host != ""
		if spec.HasHost && port <= 0 {
			return Spec{}, fmt.Errorf("上游 %q 端口非法", raw)
		}
	case "https":
		host := u.Hostname()
		if host == "" {
			return Spec{}, fmt.Errorf("上游 %q 缺主机名", raw)
		}
		port := defaultHTTPSPort
		if p := u.Port(); p != "" {
			if v, err := strconv.Atoi(p); err == nil {
				port = v
			}
		}
		if spec.Path == "" {
			spec.Path = "/dns-query"
		}
		spec.Host, spec.Port = host, port
		spec.HasHost = true
	default:
		return Spec{}, fmt.Errorf("上游 %q 的协议 %s 不支持（可用 udp/tcp/tls/https/tunnel）", raw, spec.Scheme)
	}
	return spec, nil
}

// upstream 是一条可用上游的运行时状态：解析出的地址、连接池、DoH 客户端。
type upstream struct {
	spec  Spec
	addrs []netip.Addr
	mu    sync.Mutex
	rr    int
	pool  chan net.Conn
	http  *http.Client
	// bootstrap 只在第一次真正发查询时用：DoH/DoT 的主机名要先解析成 IP。
	bootstrapped bool
}

// exchange 发一条查询、收一条应答。返回 nil 表示这次不可用（调用方换下一条）。
func (u *upstream) exchange(ctx context.Context, q []byte, dst netip.AddrPort, d *Deps) []byte {
	switch u.spec.Scheme {
	case "udp":
		return u.exchangeUDP(ctx, q)
	case "tcp":
		return u.exchangeStream(ctx, q, false, d)
	case "tls":
		return u.exchangeStream(ctx, q, true, d)
	case "https":
		return u.exchangeHTTPS(ctx, q)
	case "tunnel":
		return u.exchangeTunnel(ctx, q, dst, d)
	}
	return nil
}

// cancelOnDone 让阻塞在 conn 上的读写能响应 ctx 的"取消"，而不只是 Deadline：
// ctx 结束时把 deadline 拨到现在。返回 stop，查询结束后调用（幂等）。
//
// 为什么需要：exchangeUDP / exchangeStream 的 deadline 只取 ctx.Deadline()，
// 纯 cancel 的 ctx 不会缩短它——查询会一直等到 upstreamTimeout，调用方取消
// 传不下来。
func cancelOnDone(ctx context.Context, conn interface{ SetDeadline(time.Time) error }) func() {
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.SetDeadline(time.Now())
		case <-done:
		}
	}()
	var once sync.Once
	return func() { once.Do(func() { close(done) }) }
}

// dialUpstream 是"到 DNS 服务器"的 TCP 拨号。
//
// respect-rules 打开时（d.RuleDial 非空）交给路由按 rules 拨：DNS 服务器域名能命中
// DOMAIN 规则走代理，避免本地 DNS 直连被投毒。否则绑物理网卡直连——这条路径绝不
// 能走系统解析器/SOCKS 入站，否则"解析要解析"直接成环。
func dialUpstream(ctx context.Context, d *Deps, network, addr string) (net.Conn, error) {
	if d != nil && d.RuleDial != nil {
		return d.RuleDial(ctx, network, addr)
	}
	nd := netx.Dialer(upstreamTimeout)
	return nd.DialContext(ctx, network, addr)
}

func (u *upstream) exchangeUDP(ctx context.Context, q []byte) []byte {
	c, err := netx.ListenUDP()
	if err != nil {
		return nil
	}
	defer c.Close()
	deadline := time.Now().Add(upstreamTimeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = c.SetDeadline(deadline)
	// deadline 只管"到点"，管不了"调用方撤了"：ctx 是纯 cancel（没有 Deadline）
	// 时，下面的 ReadFromUDP 会一直等到 3s 超时。挂一个取消观察者，ctx 一结束
	// 就把 deadline 拨到现在，让读立刻返回。
	stop := cancelOnDone(ctx, c)
	defer stop()
	ua := &net.UDPAddr{IP: net.IP(u.addrs[0].AsSlice()), Port: u.spec.Port}
	if _, err := c.WriteToUDP(q, ua); err != nil {
		return nil
	}
	buf := make([]byte, 4096)
	n, _, err := c.ReadFromUDP(buf)
	if err != nil || n < 12 {
		return nil
	}
	return append([]byte(nil), buf[:n]...)
}

// exchangeStream 处理 tcp:// 与 tls://：同一套 2 字节长度前缀帧。
// 连接从池里借，成功归还、失败丢弃。不做单连接多路复用——那需要自己做 TxID 队列，
// 一旦某条查询慢，整条连接上的其它查询都会被拖住。
func (u *upstream) exchangeStream(ctx context.Context, q []byte, withTLS bool, d *Deps) []byte {
	conn := u.borrow()
	if conn == nil {
		c, err := u.dialStream(ctx, withTLS, d)
		if err != nil {
			return nil
		}
		conn = c
	}
	ok := false
	defer func() {
		if ok {
			u.release(conn)
		} else {
			_ = conn.Close()
		}
	}()

	deadline := time.Now().Add(upstreamTimeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetDeadline(deadline)
	stop := cancelOnDone(ctx, conn)
	defer stop()
	frame := make([]byte, 2+len(q))
	binary.BigEndian.PutUint16(frame[:2], uint16(len(q)))
	copy(frame[2:], q)
	if _, err := conn.Write(frame); err != nil {
		return nil
	}
	var hdr [2]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return nil
	}
	n := int(binary.BigEndian.Uint16(hdr[:]))
	if n < 12 || n > 4096 {
		return nil
	}
	resp := make([]byte, n)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return nil
	}
	ok = true
	return resp
}

func (u *upstream) dialStream(ctx context.Context, withTLS bool, d *Deps) (net.Conn, error) {
	target := netip.AddrPortFrom(u.addrs[0], uint16(u.spec.Port)).String()
	// respect-rules：目标用域名交给 rules 匹配、由落地机解析；
	// 直连时用 bootstrap 出来的 IP，避免再走一次系统解析。
	if d != nil && d.RuleDial != nil && u.spec.Host != "" {
		target = net.JoinHostPort(u.spec.Host, strconv.Itoa(u.spec.Port))
	}
	c, err := dialUpstream(ctx, d, "tcp", target)
	if err != nil {
		return nil, err
	}
	if !withTLS {
		return c, nil
	}
	// ServerName 必须始终非空（Go 直接拒绝空的 ServerName）：IP 字面量原样传进去即可，
	// crypto/tls 会按 IP SAN 校验证书。清空它并不是"跳过名校验"，而是握手直接失败。
	cfg := &tls.Config{ServerName: u.spec.Host, MinVersion: tls.VersionTLS12, RootCAs: testRootCAs}
	tc := tls.Client(c, cfg)
	_ = tc.SetDeadline(time.Now().Add(upstreamTimeout))
	if err := tc.HandshakeContext(ctx); err != nil {
		_ = c.Close()
		return nil, err
	}
	return tc, nil
}

func (u *upstream) borrow() net.Conn {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.pool == nil {
		return nil
	}
	select {
	case c := <-u.pool:
		return c
	default:
		return nil
	}
}

func (u *upstream) release(c net.Conn) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.pool == nil {
		u.pool = make(chan net.Conn, poolPerUpstream)
	}
	select {
	case u.pool <- c:
	default:
		_ = c.Close()
	}
}

// exchangeHTTPS 走 DoH（RFC 8484，POST application/dns-message）。
//
// DialContext 拨的是 bootstrap 出来的 IP，但 URL 里仍是主机名：这样 TLS SNI 与
// Host 头都是域名，证书校验正常，同时完全避开了"解析 DoH 域名要再查一次 DNS"的自环。
func (u *upstream) exchangeHTTPS(ctx context.Context, q []byte) []byte {
	u.mu.Lock()
	client := u.http
	u.mu.Unlock()
	if client == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, upstreamTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.urlString(), bytes.NewReader(q))
	if err != nil {
		return nil
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, resp.Body)
		return nil
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil || len(body) < 12 {
		return nil
	}
	return body
}

func (u *upstream) urlString() string {
	host := u.spec.Host
	if p := u.spec.Port; p != defaultHTTPSPort {
		host = net.JoinHostPort(host, strconv.Itoa(p))
	}
	return "https://" + host + u.spec.Path
}

// exchangeTunnel 走当前代理节点直问 :53。
//
// 存在意义：国内环境下直连海外 DoH 经常握手就超时，而节点是通的；
// 让用户能在 nameserver/fallback/policy 里写 tunnel:// 复用同一条隧道，
// 比 DoH-over-Proxy 少一次 TLS 握手与 HTTP 封装。
func (u *upstream) exchangeTunnel(ctx context.Context, q []byte, dst netip.AddrPort, d *Deps) []byte {
	if d == nil || d.Tunnel == nil {
		return nil
	}
	target := dst
	if u.spec.HasHost {
		ip, err := netip.ParseAddr(u.spec.Host)
		if err != nil {
			return nil // 隧道上游只接受 IP 目标，域名会引出"解析要解析"的递归
		}
		target = netip.AddrPortFrom(ip, uint16(u.spec.Port))
	}
	if !target.IsValid() {
		// 调用方没给目的（直连出站的 LookupIP / 面板查域名），裸 tunnel:// 落一个
		// 公共 DNS：此时"沿用查询原本的目的地址"没有意义。
		target = defaultTunnelDNS
	}
	sess, release, err := d.Tunnel(ctx, target)
	if err != nil {
		return nil
	}
	defer release()
	deadline := time.Now().Add(upstreamTimeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	if err := sess.SetReadDeadline(deadline); err != nil {
		return nil
	}
	if err := sess.WriteTo(q, target.String()); err != nil {
		return nil
	}
	buf := make([]byte, 4096)
	n, _, err := sess.ReadFrom(buf)
	if err != nil || n < 12 {
		return nil
	}
	return append([]byte(nil), buf[:n]...)
}

// Session 是"目标地址随包携带"的 UDP 通道，与 tun.UDPSession / outbound.UDPSession 同形。
type Session interface {
	SetReadDeadline(t time.Time) error
	WriteTo(p []byte, addr string) error
	ReadFrom(p []byte) (int, string, error)
}

// ready 保证 DoH/DoT 的主机名已解析成 IP（只做一次）。
func (u *upstream) ready(ctx context.Context, d *Deps) bool {
	// tunnel:// 的目标来自查询本身（裸 tunnel://）或是一个 IP 字面量，
	// 不需要也不允许走 bootstrap：那会变成"解析要解析"。
	if u.spec.Scheme == "tunnel" {
		if !u.spec.HasHost {
			return true
		}
		ip, err := netip.ParseAddr(u.spec.Host)
		if err != nil {
			return false
		}
		u.addrs = []netip.Addr{ip}
		return true
	}
	if len(u.addrs) > 0 {
		return true
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if len(u.addrs) > 0 {
		return true
	}
	if ip, err := netip.ParseAddr(u.spec.Host); err == nil {
		u.addrs = []netip.Addr{ip}
		if u.spec.Scheme == "https" {
			u.http = u.newHTTPClient(d)
		}
		return true
	}
	// 域名：登记为"内核自己的域名"，让 fake-ip 永远绕开它；再用纯 IP 的
	// default-nameserver 解析，绝不能回头问我们自己的 :53。
	netx.NoteSelfHost(u.spec.Host)
	var addrs []netip.Addr
	if d != nil && d.Bootstrap != nil {
		addrs, _ = d.Bootstrap(ctx, u.spec.Host)
	}
	if len(addrs) == 0 {
		if got, err := netx.Resolve(ctx, u.spec.Host); err == nil {
			addrs = got
		}
	}
	if len(addrs) == 0 {
		return false
	}
	u.addrs = addrs
	if u.spec.Scheme == "https" {
		u.http = u.newHTTPClient(d)
	}
	return true
}

func (u *upstream) newHTTPClient(d *Deps) *http.Client {
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			u.mu.Lock()
			addr := u.addrs[u.rr%len(u.addrs)]
			u.rr++
			u.mu.Unlock()
			// respect-rules 时 URL 的域名直接交给 rules（落地机解析）；
			// 否则拨 bootstrap 出来的 IP，TLS SNI / Host 头仍是域名。
			target := netip.AddrPortFrom(addr, uint16(u.spec.Port)).String()
			if d != nil && d.RuleDial != nil {
				target = net.JoinHostPort(u.spec.Host, strconv.Itoa(u.spec.Port))
			}
			return dialUpstream(ctx, d, "tcp", target)
		},
		TLSHandshakeTimeout:   5 * time.Second,
		TLSClientConfig:       &tls.Config{RootCAs: testRootCAs},
		IdleConnTimeout:       55 * time.Second, // 切网后 keep-alive 会变半开黑洞，宁可短一点
		MaxIdleConnsPerHost:   poolPerUpstream,
		ForceAttemptHTTP2:     true,
		ExpectContinueTimeout: time.Second,
	}
	return &http.Client{Transport: tr, Timeout: upstreamTimeout}
}
