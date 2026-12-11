// Package inbound 实现本地入站：同一端口同时接受 SOCKS5 与 HTTP 代理。
package inbound

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/HagimeLab/SiphonGe/internal/netx"
	"github.com/HagimeLab/SiphonGe/internal/outbound"
	"github.com/HagimeLab/SiphonGe/internal/procinfo"
	"github.com/HagimeLab/SiphonGe/internal/rule"
	"github.com/HagimeLab/SiphonGe/internal/track"
)

// RouteFunc 根据匹配上下文选出一个出站，并返回带引用计数的租约与这次选路的决策。
// 调用方必须在连接收尾时 Release，否则热重载时旧配置快照无法回收。
// 决策只用于连接追踪展示，可以为 nil。
type RouteFunc func(c *rule.Ctx) (*outbound.Lease, *track.Decision)

// Mixed 是混合入站服务器。
//
// 监听器可以在运行期换（PATCH /configs 改端口/allow-lan）：换的时候只替换 listener
// 并关掉旧的，**在途连接不受影响**——它们各自持有自己的 conn，跟 listener 没关系。
type Mixed struct {
	mu   sync.Mutex
	ln   net.Listener
	gen  uint64 // 每次 Rebind 自增，Accept 循环据此判断"是我被换掉了"还是"真出错了"
	dead bool

	route   RouteFunc
	timeout time.Duration

	// proto 限制这个端口只接某一种协议（mihomo 的 port: / socks-port: 分离监听）。
	// 默认 ProtoMixed：首字节 0x05 走 SOCKS5，其余走 HTTP。
	proto Proto

	// users 非空时开启入站鉴权：SOCKS5 走 RFC 1929，HTTP 走 Proxy-Authorization。
	users map[string]string

	// sem 是并发连接名额：在起协程之前扣，满了就不 Accept（backlog 顶住爆发）。
	// 没有它的话，混合端口被打满时协程和 FD 会一路吃到底，最后连面板/出站都开不出来。
	sem chan struct{}

	// idle 是隧道建立后的空闲回收时长。TUN 侧一直有 netx.WithIdle，显式代理侧之前没有，
	// 对端不回 FIN 的死隧道会一直占着出站连接和租约。
	idle time.Duration

	// acceptErrs 记 Accept 失败次数，仅在调试口径里暴露，便于判断是不是被 FD 上限打过。
	acceptErrs atomic.Int64

	active atomic.Int64
	total  atomic.Int64
	up     atomic.Int64
	down   atomic.Int64
}

// defaultMaxConns 是混合入站的并发连接上限，与 TUN 的 MaxTCP 默认值对齐。
const defaultMaxConns = 2048

func NewMixed(ln net.Listener, route RouteFunc) *Mixed {
	return &Mixed{
		ln:      ln,
		route:   route,
		timeout: 10 * time.Second,
		sem:     make(chan struct{}, defaultMaxConns),
		idle:    10 * time.Minute,
	}
}

func (m *Mixed) Addr() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.ln == nil {
		return ""
	}
	return m.ln.Addr().String()
}

// Rebind 换监听地址：先在新地址监听成功，再替换并关掉旧的。
// 新地址起不来（端口被占用/权限不足）时返回错误，**旧监听器继续服务**。
func (m *Mixed) Rebind(addr string) error {
	nl, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	m.mu.Lock()
	old := m.ln
	m.ln = nl
	m.gen++
	m.mu.Unlock()
	if old != nil {
		_ = old.Close() // Accept 循环会看到错误并比对 gen，然后转去 accept 新监听器
	}
	return nil
}

func (m *Mixed) Stats() (active, total, up, down int64) {
	return m.active.Load(), m.total.Load(), m.up.Load(), m.down.Load()
}

// Snapshot 满足 api.Traffic 接口。
func (m *Mixed) Snapshot() (up, down, active int64) {
	return m.up.Load(), m.down.Load(), m.active.Load()
}

func (m *Mixed) Close() error {
	m.mu.Lock()
	m.dead = true
	ln := m.ln
	m.mu.Unlock()
	if ln != nil {
		return ln.Close()
	}
	return nil
}

// Serve 阻塞地接受连接。
func (m *Mixed) Serve() error {
	var backoff time.Duration
	for {
		m.mu.Lock()
		ln, gen, dead := m.ln, m.gen, m.dead
		m.mu.Unlock()
		if ln == nil {
			return fmt.Errorf("入站监听器未初始化")
		}
		c, err := ln.Accept()
		if err != nil {
			if dead {
				return err
			}
			// 换过端口：旧 listener 是主动关的，换新的继续，不要退出
			m.mu.Lock()
			swapped := m.gen != gen
			m.mu.Unlock()
			if swapped {
				continue
			}
			if errors.Is(err, net.ErrClosed) {
				return err
			}
			// FD 打满时 Accept 会持续返回 EMFILE/ENFILE，连接被内核丢弃时是 ECONNABORTED。
			// 这些都不是"监听器坏了"：直接 return 等于代理端口永久不再接连接，只能重启进程。
			// 退避后继续接，日志按次数记，不刷屏。
			backoff = nextAcceptBackoff(backoff)
			if n := m.acceptErrs.Add(1); n == 1 || n%100 == 0 {
				log.Printf("入站 Accept 失败 %d 次（最近: %v），%v 后重试", n, err, backoff)
			}
			time.Sleep(backoff)
			continue
		}
		backoff = 0
		m.sem <- struct{}{}
		m.total.Add(1)
		m.active.Add(1)
		go func() {
			defer func() { <-m.sem }()
			defer m.active.Add(-1)
			m.handle(c)
		}()
	}
}

// nextAcceptBackoff 让 Accept 连续失败时按 10ms 起步翻倍，封顶 1s，避免空转打满 CPU。
func nextAcceptBackoff(cur time.Duration) time.Duration {
	if cur <= 0 {
		return 10 * time.Millisecond
	}
	if cur *= 2; cur > time.Second {
		return time.Second
	}
	return cur
}

func (m *Mixed) handle(c net.Conn) {
	defer c.Close()
	// 握手阶段是绝对 deadline：从连上到"把请求读完 / 目标拨通"必须在这个窗口内完成。
	// 隧道建立后才在 tunnel 里清掉，改由空闲超时兜底。
	_ = c.SetDeadline(time.Now().Add(m.timeout))
	br := bufio.NewReaderSize(c, 4096)

	head, err := br.Peek(1)
	if err != nil {
		return
	}

	var up, down int64
	isSOCKS := head[0] == 0x05
	switch m.proto {
	case ProtoHTTP:
		if isSOCKS {
			// port: 是 HTTP 专用端口：收到 SOCKS5 首字节直接断开，不浪费一次握手往返。
			return
		}
	case ProtoSOCKS5:
		if !isSOCKS {
			return
		}
	}
	if isSOCKS {
		up, down, _ = m.serveSOCKS5(c, br)
	} else {
		up, down, _ = m.serveHTTP(c, br)
	}
	m.up.Add(up)
	m.down.Add(down)
}

// bufferedConn 让隧道优先消费 bufio 中已预读的字节，避免握手后首批数据丢失。
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) { return b.r.Read(p) }

// leasedConn 把一次 Dial 的租约绑定到连接生命周期上。
type leasedConn struct {
	net.Conn
	ls *outbound.Lease
	tc *track.Conn
}

func (c *leasedConn) Close() error {
	err := c.Conn.Close()
	c.ls.Release()
	if c.tc != nil {
		c.tc.Done()
	}
	return err
}

// metaFromCtx 把匹配上下文 + 决策转成连接追踪用的静态信息。
func metaFromCtx(ctx *rule.Ctx, typ string, d *track.Decision) track.Meta {
	m := track.Meta{
		Network: ctx.Network,
		Type:    typ,
		SrcPort: ctx.SrcPort,
		DstPort: ctx.DstPort,
		Host:    ctx.Host,
	}
	if len(ctx.SrcIP) > 0 {
		m.SrcIP = net.IP(ctx.SrcIP).String()
	}
	if len(ctx.DstIP) > 0 {
		m.DstIP = net.IP(ctx.DstIP).String()
	}
	if d != nil {
		m.Decision = *d
	}
	return m
}

func (m *Mixed) serveSOCKS5(c net.Conn, br *bufio.Reader) (int64, int64, error) {
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(br, hdr); err != nil {
		return 0, 0, err
	}
	if hdr[0] != 0x05 {
		return 0, 0, fmt.Errorf("socks5: 版本非法 %d", hdr[0])
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(br, methods); err != nil {
		return 0, 0, err
	}
	// 开鉴权时只接受"用户名/密码"（0x02），不允许客户端退化成无鉴权（0x00）。
	if len(m.users) > 0 {
		if !hasMethod(methods, 0x02) {
			_, _ = c.Write([]byte{0x05, 0xff}) // 0xff = 没有可接受的方法
			return 0, 0, fmt.Errorf("socks5 客户端未提供用户名/密码鉴权方法")
		}
		if _, err := c.Write([]byte{0x05, 0x02}); err != nil {
			return 0, 0, err
		}
		if err := m.checkSOCKS5User(br, c); err != nil {
			return 0, 0, err
		}
	} else {
		if _, err := c.Write([]byte{0x05, 0x00}); err != nil {
			return 0, 0, err
		}
	}

	req := make([]byte, 4)
	if _, err := io.ReadFull(br, req); err != nil {
		return 0, 0, err
	}
	if req[0] != 0x05 {
		return 0, 0, fmt.Errorf("socks5: 请求版本非法")
	}
	cmd := req[1]

	var host string
	var ip []byte
	switch req[3] {
	case 0x01:
		b := make([]byte, 4)
		if _, err := io.ReadFull(br, b); err != nil {
			return 0, 0, err
		}
		ip = b
		host = net.IP(b).String()
	case 0x03:
		l := make([]byte, 1)
		if _, err := io.ReadFull(br, l); err != nil {
			return 0, 0, err
		}
		b := make([]byte, int(l[0]))
		if _, err := io.ReadFull(br, b); err != nil {
			return 0, 0, err
		}
		host = string(b)
	case 0x04:
		b := make([]byte, 16)
		if _, err := io.ReadFull(br, b); err != nil {
			return 0, 0, err
		}
		ip = b
		host = net.IP(b).String()
	default:
		return 0, 0, fmt.Errorf("socks5: 未知地址类型 %d", req[3])
	}
	pb := make([]byte, 2)
	if _, err := io.ReadFull(br, pb); err != nil {
		return 0, 0, err
	}
	port := binary.BigEndian.Uint16(pb)

	if cmd == 0x03 {
		// UDP ASSOCIATE。请求里的地址是客户端"预期"发 UDP 的来源，多数实现填 0.0.0.0:0，
		// 我们不依赖它，改为锁定第一个真正发来 UDP 的源地址。
		return m.serveUDPAssociate(c)
	}
	if cmd != 0x01 {
		_, _ = c.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return 0, 0, fmt.Errorf("socks5: 不支持的命令 %d", cmd)
	}

	ctx := &rule.Ctx{Network: "tcp", DstPort: port, Inbound: "SOCKS5"}
	if ip != nil {
		ctx.DstIP = ip
	}
	if req[3] == 0x03 {
		ctx.Host = host
	}
	m.fillSource(ctx, c.RemoteAddr())

	ob, d := m.route(ctx)
	if ob == nil {
		return 0, 0, fmt.Errorf("没有可用出站")
	}
	defer ob.Release()
	up, down, err := m.tunnel(c, br, ob.OB, net.JoinHostPort(host, strconv.Itoa(int(port))), true, metaFromCtx(ctx, "Socks5", d))
	return up, down, err
}

func (m *Mixed) serveHTTP(c net.Conn, br *bufio.Reader) (int64, int64, error) {
	req, err := http.ReadRequest(br)
	if err != nil {
		return 0, 0, err
	}
	if len(m.users) > 0 && !m.checkHTTPAuth(req) {
		// 407 让客户端带 Proxy-Authorization 重试；不带 body 太大，只给小提示。
		body := "proxy authentication required\n"
		head := "HTTP/1.1 407 Proxy Authentication Required\r\n" +
			"Proxy-Authenticate: Basic realm=\"SiphonGe\"\r\n" +
			"Content-Length: " + strconv.Itoa(len(body)) + "\r\n" +
			"Connection: close\r\n\r\n"
		_, _ = c.Write([]byte(head + body))
		return 0, 0, fmt.Errorf("http 鉴权失败")
	}

	if req.Method == http.MethodConnect {
		host, portStr, err := net.SplitHostPort(req.Host)
		if err != nil {
			host, portStr = req.Host, "443"
		}
		port, _ := strconv.Atoi(portStr)

		ctx := &rule.Ctx{Network: "tcp", DstPort: uint16(port), Inbound: "HTTP"}
		if ip := net.ParseIP(host); ip != nil {
			if v4 := ip.To4(); v4 != nil {
				ctx.DstIP = v4
			} else {
				ctx.DstIP = ip.To16()
			}
		} else {
			ctx.Host = host
		}
		m.fillSource(ctx, c.RemoteAddr())

		ob, d := m.route(ctx)
		if ob == nil {
			return 0, 0, fmt.Errorf("没有可用出站")
		}
		defer ob.Release()
		up, down, err := m.tunnel(c, br, ob.OB, net.JoinHostPort(host, portStr), false, metaFromCtx(ctx, "HTTP", d))
		return up, down, err
	}

	if req.URL == nil {
		return 0, 0, fmt.Errorf("http: 非法请求")
	}
	if req.URL.Scheme == "" {
		req.URL.Scheme = "http"
	}
	if req.URL.Host == "" {
		req.URL.Host = req.Host
	}
	req.RequestURI = ""
	removeHopByHop(req.Header)

	// 请求头已经读完：握手期的绝对 deadline 到此为止，改按"单次读写间隔"续期。
	// 不能留 10s 绝对值——明文 HTTP 可能是几百兆的下载，那会中途砍断；
	// 也不能完全不设——慢速发请求体的客户端会把协程一直占住。
	_ = c.SetDeadline(time.Time{})

	tr := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			// 请求 ctx 本身没有 deadline（客户端连接不设总超时），拨号这一段自己兜住：
			// 直连/各出站的 TCP 握手本来就有 10s，但链式代理（dialer-proxy）只认 ctx。
			dctx, cancel := context.WithTimeout(ctx, m.timeout)
			defer cancel()
			host, portStr, _ := net.SplitHostPort(addr)
			port, _ := strconv.Atoi(portStr)
			rc := &rule.Ctx{Network: "tcp", DstPort: uint16(port), Inbound: "HTTP"}
			if ip := net.ParseIP(host); ip != nil {
				if v4 := ip.To4(); v4 != nil {
					rc.DstIP = v4
				} else {
					rc.DstIP = ip.To16()
				}
			} else {
				rc.Host = host
			}
			m.fillSource(rc, c.RemoteAddr())
			ob, d := m.route(rc)
			if ob == nil {
				return nil, fmt.Errorf("没有可用出站")
			}
			conn, err := ob.OB.Dial(dctx, network, addr)
			if err != nil {
				ob.Release()
				return nil, err
			}
			// 明文 HTTP 一条请求一个连接（DisableKeepAlives），所以每个请求一条追踪条目。
			tc := track.Default().Add(metaFromCtx(rc, "HTTP", d), func() error { return conn.Close() })
			// 远端侧：写 = 上行，读 = 下行。
			// 连接到关闭才归还租约：普通 HTTP 请求会在 RoundTrip 结束后关连接。
			return &leasedConn{Conn: track.WrapRemote(conn, tc), ls: ob, tc: tc}, nil
		},
	}
	defer tr.CloseIdleConnections()

	// 明文 HTTP 也要计入上下行：请求体走上行、响应体走下行。
	// 两个方向各自按"单次 io 间隔"续 deadline（httpIdle），大文件传输不受总时长限制。
	var body *countReadCloser
	if req.Body != nil {
		body = &countReadCloser{ReadCloser: req.Body, c: c, idle: httpIdle}
		req.Body = body
	}

	resp, err := tr.RoundTrip(req)
	if err != nil {
		_, _ = io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
		return 0, 0, err
	}
	defer resp.Body.Close()

	cw := &countWriter{w: c, c: c, idle: httpIdle}
	werr := resp.Write(cw)
	var up int64
	if body != nil {
		up = body.n
	}
	return up, cw.n, werr
}

// httpIdle 是明文 HTTP 每方向的空闲期限：一次读/写卡住超过它就放弃这条请求。
const httpIdle = 60 * time.Second

// countWriter / countReadCloser 只为统计明文 HTTP 的字节数，顺带按 io 续 deadline。
type countWriter struct {
	w    io.Writer
	n    int64
	c    net.Conn
	idle time.Duration
}

func (c *countWriter) Write(p []byte) (int, error) {
	if c.c != nil {
		_ = c.c.SetWriteDeadline(time.Now().Add(c.idle))
	}
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

type countReadCloser struct {
	io.ReadCloser
	n    int64
	c    net.Conn
	idle time.Duration
}

func (c *countReadCloser) Read(p []byte) (int, error) {
	if c.c != nil {
		_ = c.c.SetReadDeadline(time.Now().Add(c.idle))
	}
	n, err := c.ReadCloser.Read(p)
	c.n += int64(n)
	return n, err
}

// tunnel 建立出站连接并把客户端与目标对接。socks 为 true 时回 SOCKS5 应答，否则回 HTTP 200。
// 返回上下行字节数：两个方向都要计数，早先只返回上行，API /traffic 的 down 恒为 0。
// meta 只用于连接追踪：隧道建好之后才登记条目，拨号失败的连接不会留在面板上。
func (m *Mixed) tunnel(c net.Conn, br *bufio.Reader, ob outbound.Outbound, target string, socks bool, meta track.Meta) (int64, int64, error) {
	ctx, cancel := context.WithTimeout(context.Background(), m.timeout)
	defer cancel()

	remote, err := ob.Dial(ctx, "tcp", target)
	if err != nil {
		if socks {
			_, _ = c.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		} else {
			_, _ = io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
		}
		return 0, 0, err
	}
	defer remote.Close()

	if socks {
		if _, err := c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
			return 0, 0, err
		}
	} else {
		if _, err := io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
			return 0, 0, err
		}
	}

	// 隧道已经通了：握手期的绝对 deadline 到这里才失效，之后由空闲超时接管。
	// 客户端侧包 netx.WithIdle，和 TUN 侧一致；出站侧不包（各协议 SetDeadline 语义不一）。
	_ = c.SetDeadline(time.Time{})

	// 面板上的"关闭这条连接"要立刻断流，所以两边都关：只关远端的话，
	// 上行方向会一直挂着等客户端自己收尾。
	tc := track.Default().Add(meta, func() error {
		err := remote.Close()
		_ = c.Close()
		return err
	})
	defer tc.Done()

	// 客户端侧：读 = 上行，写 = 下行。
	client := netx.WithIdle(&bufferedConn{Conn: c, r: br}, m.idle)
	up, down := netx.Bidirectional(track.WrapClient(client, tc), remote)
	return up, down, nil
}

func (m *Mixed) fillSource(ctx *rule.Ctx, addr net.Addr) {
	if ta, ok := addr.(*net.TCPAddr); ok {
		ctx.SrcPort = uint16(ta.Port)
		if v4 := ta.IP.To4(); v4 != nil {
			ctx.SrcIP = v4
		} else {
			ctx.SrcIP = ta.IP.To16()
		}
		// 补齐来源进程，让 PROCESS-NAME / PROCESS-PATH 在显式代理路径上也能用。
		// 反查是整表匹配，procinfo 内部有 500ms 快照 + 100ms 重建限流。
		if a, ok := netip.AddrFromSlice(ta.IP); ok {
			if p, ok := procinfo.LookupTCP(netip.AddrPortFrom(a.Unmap(), uint16(ta.Port))); ok {
				ctx.Process = p
			}
		}
	}
}

func removeHopByHop(h http.Header) {
	for _, k := range []string{
		"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate",
		"Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade",
	} {
		h.Del(k)
	}
}
