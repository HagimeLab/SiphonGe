package outbound

import (
	"context"
	"encoding/hex"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/HagimeLab/SiphonGe/internal/config"
	"github.com/HagimeLab/SiphonGe/internal/netx"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
)

// WireGuard 是纯 Go 的 wireguard 出站：wg 的 UDP 由自建 conn.Bind 承载，
// 隧道内的 TCP/UDP 走 netstack，规则与 Mixed 入站共用同一套。
//
// 生命周期是懒启动：订阅里几十个 wg 节点全部 Up() 会白拉 goroutine 和握手包，
// 所以第一次 Dial / OpenUDP 才开始建 device，且并发只启动一次。
type WireGuard struct {
	name string
	opts *config.WireGuardOpts
	host string
	port int
	logf func(string, ...any)

	mu       sync.Mutex
	dev      *device.Device
	net      *netstack.Net
	bind     *wgBind
	endpoint netip.AddrPort
	started  bool
	closed   bool
	startErr error

	// udpDial 是 dialer-proxy 注入的 UDP 通道（wg 连服务端本身也是 UDP）。
	udpDial UDPDialFunc
}

func NewWireGuard(p config.Proxy) (*WireGuard, error) {
	if p.WG == nil {
		return nil, fmt.Errorf("%s: 缺少 wireguard 参数", p.Name)
	}
	w := &WireGuard{
		name: p.Name,
		opts: p.WG,
		host: p.Server,
		port: p.Port,
		logf: log.Printf,
	}
	if w.opts.MTU == 0 {
		w.opts.MTU = 1408
	}
	return w, nil
}

func (w *WireGuard) Tag() string  { return w.name }
func (w *WireGuard) Kind() string { return "WireGuard" }

// SetUDPDialer 让握手/数据 UDP 走 dialer-proxy 的下一跳。
func (w *WireGuard) SetUDPDialer(f UDPDialFunc) { w.udpDial = f }

func (w *WireGuard) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return nil
	}
	w.closed = true
	if w.dev != nil {
		w.dev.Close() // 内部会 Close bind
		w.dev = nil
	}
	if w.bind != nil {
		_ = w.bind.shutdown()
		w.bind = nil
	}
	w.net = nil
	return nil
}

func (w *WireGuard) ensure() (*netstack.Net, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return nil, fmt.Errorf("wireguard 节点 %s 已关闭", w.name)
	}
	if w.net != nil {
		return w.net, nil
	}
	if w.startErr != nil {
		return nil, w.startErr
	}
	n, err := w.startLocked()
	if err != nil {
		w.startErr = err
		return nil, err
	}
	return n, nil
}

func (w *WireGuard) startLocked() (*netstack.Net, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	epIP, err := w.resolveEndpoint(ctx)
	if err != nil {
		return nil, err
	}
	w.endpoint = netip.AddrPortFrom(epIP, uint16(w.port))

	local := make([]netip.Addr, 0, len(w.opts.IPs))
	for _, p := range w.opts.IPs {
		local = append(local, p.Addr())
	}
	dnsAddrs := w.dnsAddrs()

	tunDev, n, err := netstack.CreateNetTUN(local, dnsAddrs, w.opts.MTU)
	if err != nil {
		return nil, fmt.Errorf("wireguard netstack: %w", err)
	}

	b := &wgBind{
		reserved: w.opts.Reserved,
		endpoint: w.endpoint,
		open:     w.openSocket,
		logf:     w.logf,
	}
	dev := device.NewDevice(tunDev, b, &device.Logger{
		Verbosef: func(string, ...any) {},
		Errorf: func(format string, a ...any) {
			w.logf("[WireGuard %s] "+format, append([]any{w.name}, a...)...)
		},
	})

	uapi, err := w.uapi()
	if err != nil {
		dev.Close()
		return nil, err
	}
	if err := dev.IpcSet(uapi); err != nil {
		dev.Close()
		return nil, fmt.Errorf("wireguard IpcSet: %w", err)
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, fmt.Errorf("wireguard Up: %w", err)
	}

	w.dev, w.net, w.bind, w.started = dev, n, b, true
	w.logf("[WireGuard] %s 已启动：endpoint %s，本端 %v，mtu %d，allowed-ips %d 条%s",
		w.name, w.endpoint, local, w.opts.MTU, len(w.opts.AllowedIPs), w.chainNote())
	return n, nil
}

func (w *WireGuard) chainNote() string {
	if w.udpDial != nil {
		return "（经 dialer-proxy）"
	}
	return ""
}

// resolveEndpoint 把节点域名解析成真实 IP，并登记成"内核自己的域名"（fake-ip 必须绕开）。
func (w *WireGuard) resolveEndpoint(ctx context.Context) (netip.Addr, error) {
	if ip, err := netip.ParseAddr(strings.Trim(w.host, "[]")); err == nil {
		return ip, nil
	}
	netx.NoteSelfHost(w.host)
	addrs, err := netx.Lookup(ctx, w.host)
	if err != nil || len(addrs) == 0 {
		return netip.Addr{}, fmt.Errorf("解析 wireguard 服务端 %q 失败: %v", w.host, err)
	}
	// 本端只有 v4 地址时优先用 v4 endpoint：netstack 里没有 v6 源地址，v6 握手发不出去。
	if w.opts.IPs[0].Addr().Is4() {
		if ip, ok := netx.PreferIPv4(addrs, "udp"); ok {
			return ip, nil
		}
	}
	return addrs[0], nil
}

func (w *WireGuard) dnsAddrs() []netip.Addr {
	var out []netip.Addr
	for _, s := range w.opts.DNS {
		if ip, err := netip.ParseAddr(strings.TrimSpace(s)); err == nil {
			out = append(out, ip)
		}
	}
	return out
}

// openSocket 建承载 wg 报文的 UDP 通道：优先进 dialer-proxy 的下一跳，否则物理网卡直连。
func (w *WireGuard) openSocket() (UDPSession, error) {
	if w.udpDial != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return w.udpDial(ctx, w.endpoint.String())
	}
	var (
		c   *net.UDPConn
		err error
	)
	if w.endpoint.Addr().Is6() {
		c, err = netx.ListenUDP6()
	} else {
		c, err = netx.ListenUDP()
	}
	if err != nil {
		return nil, fmt.Errorf("wireguard 建 UDP socket: %w", err)
	}
	return &udpConnSender{c: c, cache: make(map[string]*net.UDPAddr)}, nil
}

// uapi 生成 wireguard-go 的 UAPI 配置文本（密钥一律 hex）。
func (w *WireGuard) uapi() (string, error) {
	priv, err := wgKeyHex(w.opts.PrivateKey)
	if err != nil {
		return "", fmt.Errorf("private-key: %w", err)
	}
	pub, err := wgKeyHex(w.opts.PublicKey)
	if err != nil {
		return "", fmt.Errorf("public-key: %w", err)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "private_key=%s\n", priv)
	fmt.Fprintf(&b, "public_key=%s\n", pub)
	if w.opts.PresharedKey != "" {
		psk, err := wgKeyHex(w.opts.PresharedKey)
		if err != nil {
			return "", fmt.Errorf("pre-shared-key: %w", err)
		}
		fmt.Fprintf(&b, "preshared_key=%s\n", psk)
	}
	fmt.Fprintf(&b, "endpoint=%s\n", w.endpoint.String())
	// 与 mihomo 一致：默认 25s 保活，NAT 后面不至于静默断连。
	fmt.Fprintf(&b, "persistent_keepalive_interval=25\n")
	for _, p := range w.opts.AllowedIPs {
		fmt.Fprintf(&b, "allowed_ip=%s\n", p.String())
	}
	return b.String(), nil
}

func wgKeyHex(b64 string) (string, error) {
	b, err := config.DecodeWGKey(b64)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// Dial 实现 Outbound：域名先解析（remote-dns-resolve 时经隧道），再由 netstack 建 TCP。
func (w *WireGuard) Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	switch network {
	case "tcp", "tcp4", "tcp6":
	default:
		return nil, fmt.Errorf("wireguard 只承载 TCP/UDP，不支持 %s", network)
	}
	n, err := w.ensure()
	if err != nil {
		return nil, err
	}
	ap, err := w.resolveTarget(ctx, n, addr)
	if err != nil {
		return nil, err
	}
	c, err := n.DialContextTCPAddrPort(ctx, ap)
	if err != nil {
		return nil, fmt.Errorf("wireguard 拨 %s: %w", ap, err)
	}
	return c, nil
}

// OpenUDP 实现 UDPOutbound：一条 session 内按目标地址复用 netstack 的 UDP 连接。
func (w *WireGuard) OpenUDP(ctx context.Context) (UDPSession, error) {
	if !w.opts.UDP {
		return nil, fmt.Errorf("节点 %s 未开启 udp", w.name)
	}
	n, err := w.ensure()
	if err != nil {
		return nil, err
	}
	return newWGUDPSession(ctx, w, n), nil
}

// resolveTarget 把 "host:port" 变成 netip.AddrPort。
func (w *WireGuard) resolveTarget(ctx context.Context, n *netstack.Net, addr string) (netip.AddrPort, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("目标地址 %q 非法: %w", addr, err)
	}
	var port int
	if _, err := fmt.Sscanf(portStr, "%d", &port); err != nil || port <= 0 || port > 65535 {
		return netip.AddrPort{}, fmt.Errorf("目标端口 %q 非法", portStr)
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return netip.AddrPortFrom(ip, uint16(port)), nil
	}
	ip, err := w.lookup(ctx, n, host)
	if err != nil {
		return netip.AddrPort{}, err
	}
	return netip.AddrPortFrom(ip, uint16(port)), nil
}

func (w *WireGuard) lookup(ctx context.Context, n *netstack.Net, host string) (netip.Addr, error) {
	if w.opts.RemoteDNSResolve {
		ips, err := w.remoteLookup(ctx, n, host)
		if err != nil {
			return netip.Addr{}, fmt.Errorf("经隧道解析 %q 失败: %w", host, err)
		}
		if len(ips) == 0 {
			return netip.Addr{}, fmt.Errorf("经隧道解析 %q 无结果", host)
		}
		return ips[0], nil
	}
	addrs, err := netx.Lookup(ctx, host)
	if err != nil || len(addrs) == 0 {
		return netip.Addr{}, fmt.Errorf("解析 %q 失败: %v", host, err)
	}
	if ip, ok := netx.PreferIPv4(addrs, "tcp"); ok {
		return ip, nil
	}
	return addrs[0], nil
}

// remoteLookup 用隧道内的 netstack 向节点 dns 发查询：域名在落地侧解析，
// 本地运营商 DNS 完全看不到（mihomo 的 remote-dns-resolve 语义）。
func (w *WireGuard) remoteLookup(ctx context.Context, n *netstack.Net, host string) ([]netip.Addr, error) {
	dns := w.dnsAddrs()
	if len(dns) == 0 {
		return nil, fmt.Errorf("未配置 dns")
	}
	server := netip.AddrPortFrom(dns[0], 53)
	r := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			if strings.HasSuffix(network, "6") && !server.Addr().Is6() {
				network = "udp4"
			}
			return n.DialUDPAddrPort(netip.AddrPort{}, server)
		},
	}
	return r.LookupNetIP(ctx, "ip", host)
}

// ---- 承载 wg 报文的 UDP 通道 ----

// udpConnSender 把一条绑物理网卡的 *net.UDPConn 适配成"目标随包携带"的会话。
type udpConnSender struct {
	c     *net.UDPConn
	mu    sync.Mutex
	cache map[string]*net.UDPAddr
}

func (u *udpConnSender) addr(s string) (*net.UDPAddr, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if a, ok := u.cache[s]; ok {
		return a, nil
	}
	a, err := net.ResolveUDPAddr("udp", s)
	if err != nil {
		return nil, err
	}
	if len(u.cache) > 32 {
		u.cache = make(map[string]*net.UDPAddr, 8)
	}
	u.cache[s] = a
	return a, nil
}

func (u *udpConnSender) WriteTo(p []byte, addr string) error {
	a, err := u.addr(addr)
	if err != nil {
		return err
	}
	_, err = u.c.WriteToUDP(p, a)
	return err
}

func (u *udpConnSender) ReadFrom(p []byte) (int, string, error) {
	n, a, err := u.c.ReadFromUDP(p)
	if err != nil {
		return 0, "", err
	}
	return n, a.String(), nil
}

func (u *udpConnSender) SetReadDeadline(t time.Time) error { return u.c.SetReadDeadline(t) }
func (u *udpConnSender) Close() error                      { return u.c.Close() }

// wgBind 是自建的 conn.Bind：
//   - 底层用 netx.ListenUDP / ListenUDP6（绑物理网卡，TUN 下不自咬；Android 上带 protect）
//   - reserved 按协议头原地覆写 pkt[1:4]（[Type 1B][Reserved 3B]），入站归零
type wgBind struct {
	reserved []byte
	endpoint netip.AddrPort
	open     func() (UDPSession, error)
	logf     func(string, ...any)

	mu     sync.Mutex
	pc     UDPSession
	closed bool
	eps    map[string]conn.Endpoint
}

func (b *wgBind) Open(uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return nil, 0, net.ErrClosed
	}
	if b.pc == nil {
		pc, err := b.open()
		if err != nil {
			return nil, 0, err
		}
		b.pc = pc
	}
	return []conn.ReceiveFunc{b.receive}, 0, nil
}

func (b *wgBind) receive(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
	b.mu.Lock()
	pc, closed := b.pc, b.closed
	b.mu.Unlock()
	if closed || pc == nil {
		return 0, net.ErrClosed
	}
	n := 0
	for n < len(packets) {
		sz, addr, err := pc.ReadFrom(packets[n])
		if err != nil {
			if n > 0 {
				return n, nil // 有包先交上去，下一轮再报错
			}
			return 0, err
		}
		ep, err := b.ParseEndpoint(addr)
		if err != nil {
			if b.logf != nil {
				b.logf("[WireGuard] 入站地址 %q 非法: %v", addr, err)
			}
			continue
		}
		// 入站：标准 wireguard 要求 reserved 三字节为 0，非零会让握手/解密失败。
		if sz >= 4 {
			packets[n][1], packets[n][2], packets[n][3] = 0, 0, 0
		}
		sizes[n] = sz
		eps[n] = ep
		n++
	}
	return n, nil
}

func (b *wgBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	b.mu.Lock()
	pc, closed := b.pc, b.closed
	b.mu.Unlock()
	if closed || pc == nil {
		return net.ErrClosed
	}
	addr := ep.DstToString()
	var firstErr error
	for _, buf := range bufs {
		if len(b.reserved) == 3 && len(buf) >= 4 {
			copy(buf[1:4], b.reserved)
		}
		if err := pc.WriteTo(buf, addr); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (b *wgBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	b.mu.Lock()
	if b.eps == nil {
		b.eps = make(map[string]conn.Endpoint, 4)
	}
	if ep, ok := b.eps[s]; ok {
		b.mu.Unlock()
		return ep, nil
	}
	b.mu.Unlock()
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		return nil, err
	}
	ep := &wgEndpoint{ap: ap}
	b.mu.Lock()
	b.eps[s] = ep
	b.mu.Unlock()
	return ep, nil
}

func (b *wgBind) BatchSize() int { return 1 }

func (b *wgBind) SetMark(uint32) error { return nil }

func (b *wgBind) Close() error {
	b.mu.Lock()
	pc := b.pc
	b.pc = nil
	b.mu.Unlock()
	if pc != nil {
		return pc.Close()
	}
	return nil
}

// shutdown 是"真的不再用了"：wireguard-go 每次 Up/改端口都会 BindUpdate（Close 后立刻 Open），
// 所以 Close 只关 socket 不能置死，否则第二次 Open 就 net.ErrClosed。
func (b *wgBind) shutdown() error {
	b.mu.Lock()
	b.closed = true
	b.mu.Unlock()
	return b.Close()
}

// wgEndpoint 是 conn.Endpoint 的最小实现（我们只会用到目标地址）。
type wgEndpoint struct{ ap netip.AddrPort }

func (e *wgEndpoint) ClearSrc()           {}
func (e *wgEndpoint) SrcToString() string { return "" }
func (e *wgEndpoint) DstToString() string { return e.ap.String() }
func (e *wgEndpoint) DstToBytes() []byte {
	b, _ := e.ap.MarshalBinary()
	return b
}
func (e *wgEndpoint) DstIP() netip.Addr { return e.ap.Addr() }
func (e *wgEndpoint) SrcIP() netip.Addr { return netip.Addr{} }

// ---- 隧道内 UDP 会话 ----

type wgPacket struct {
	data []byte
	addr string
}

type wgTarget struct {
	c *gonet.UDPConn
}

type wgUDPSession struct {
	w *WireGuard
	n *netstack.Net

	mu       sync.Mutex
	targets  map[string]*wgTarget
	deadline time.Time
	closed   bool
	pkts     chan wgPacket
	done     chan struct{}
	once     sync.Once
}

func newWGUDPSession(ctx context.Context, w *WireGuard, n *netstack.Net) *wgUDPSession {
	_ = ctx
	return &wgUDPSession{
		w:       w,
		n:       n,
		targets: make(map[string]*wgTarget),
		pkts:    make(chan wgPacket, 64),
		done:    make(chan struct{}),
	}
}

func (s *wgUDPSession) target(ctx context.Context, addr string) (*wgTarget, error) {
	s.mu.Lock()
	if t, ok := s.targets[addr]; ok {
		s.mu.Unlock()
		return t, nil
	}
	closed := s.closed
	s.mu.Unlock()
	if closed {
		return nil, net.ErrClosed
	}

	ap, err := s.w.resolveTarget(ctx, s.n, addr)
	if err != nil {
		return nil, err
	}
	c, err := s.n.DialUDPAddrPort(netip.AddrPort{}, ap)
	if err != nil {
		return nil, fmt.Errorf("wireguard UDP %s: %w", ap, err)
	}
	t := &wgTarget{c: c}

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		_ = c.Close()
		return nil, net.ErrClosed
	}
	s.targets[addr] = t
	s.mu.Unlock()

	go s.readLoop(t, addr)
	return t, nil
}

// readLoop 把每个目标的回包汇到同一个 channel，ReadFrom 统一出口。
func (s *wgUDPSession) readLoop(t *wgTarget, addr string) {
	buf := make([]byte, 65535)
	for {
		n, err := t.c.Read(buf)
		if err != nil {
			return
		}
		if n <= 0 {
			continue
		}
		pkt := wgPacket{data: append([]byte(nil), buf[:n]...), addr: addr}
		select {
		case s.pkts <- pkt:
		case <-s.done:
			return
		default:
			// 上层来不及读就丢：UDP 本来允许丢包，绝不阻塞握手的读循环。
		}
	}
}

func (s *wgUDPSession) WriteTo(p []byte, addr string) error {
	// 首包要解析目标域名（remote-dns-resolve 时还在隧道里问 DNS）。
	// 这里必须给超时：隧道内 DNS 不可达时无超时的 Background 会让 WriteTo 永久卡住。
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	t, err := s.target(ctx, addr)
	if err != nil {
		return err
	}
	_, err = t.c.Write(p)
	return err
}

func (s *wgUDPSession) ReadFrom(p []byte) (int, string, error) {
	s.mu.Lock()
	dl := s.deadline
	s.mu.Unlock()

	if dl.IsZero() {
		select {
		case pkt := <-s.pkts:
			return copy(p, pkt.data), pkt.addr, nil
		case <-s.done:
			return 0, "", net.ErrClosed
		}
	}
	d := time.Until(dl)
	if d <= 0 {
		return 0, "", os.ErrDeadlineExceeded
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case pkt := <-s.pkts:
		return copy(p, pkt.data), pkt.addr, nil
	case <-s.done:
		return 0, "", net.ErrClosed
	case <-t.C:
		return 0, "", os.ErrDeadlineExceeded
	}
}

func (s *wgUDPSession) SetReadDeadline(t time.Time) error {
	s.mu.Lock()
	s.deadline = t
	s.mu.Unlock()
	return nil
}

func (s *wgUDPSession) Close() error {
	s.once.Do(func() {
		s.mu.Lock()
		s.closed = true
		targets := s.targets
		s.targets = map[string]*wgTarget{}
		s.mu.Unlock()
		close(s.done)
		for _, t := range targets {
			_ = t.c.Close()
		}
	})
	return nil
}
