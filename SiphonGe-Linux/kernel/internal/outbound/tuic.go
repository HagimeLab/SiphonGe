package outbound

// TUIC v5 出站。线格式严格对照 mihomo transport/tuic/v5（它与官方 tuic v5 实现互通）：
//
//	所有命令都以 2 字节头开头：[0x05][命令字]
//	  0x00 认证    —— 开一条**单向流**写 [uuid 16B][token 32B] 后关闭
//	  0x01 连接    —— 开一条**双向流**写 [地址]，之后这条流就是 TCP 隧道
//	  0x02 数据包  —— [ASSOC_ID 2][PKT_ID 2][FRAG_TOTAL 1][FRAG_ID 1][SIZE 2][地址][载荷]
//	  0x03 解除关联 —— [ASSOC_ID 2]
//	  0x04 心跳    —— 只走数据报，服务端会主动发，客户端必须一直读数据报，否则连接会被判定为死连接
//
//	token 不是密码本身，而是 TLS 的 ExportKeyingMaterial(uuid, password, 32)。
//	所以认证一定发生在 TLS 握手完成之后；握手没完成就写认证流，服务端会直接关连接。
//
//	UDP 两条通道：
//	  quic 模式   —— 每个包开一条新的单向流写完即关（服务端回包也走单向流）
//	  native 模式 —— 走 QUIC 数据报，超过 maxPacket 要自己分片，且**只有第一片带地址**，
//	                后续片的地址类型写成 0xFF（AtypNone）。服务端按 PKT_ID 重组。
//
//	地址编码与 SOCKS5 不同：0x00=域名(先 1 字节长度) 0x01=IPv4 0x02=IPv6 0xFF=无，
//	端口 2 字节大端；AtypNone 后面**没有**端口字段。

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/metacubex/tls"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/HagimeLab/SiphonGe/internal/config"
	"github.com/HagimeLab/SiphonGe/internal/netx"
	"github.com/metacubex/quic-go"
)

const (
	tuicVer           = 0x05
	tuicCmdAuth       = 0x00
	tuicCmdConnect    = 0x01
	tuicCmdPacket     = 0x02
	tuicCmdDissociate = 0x03
	tuicCmdHeartbeat  = 0x04

	tuicAtypDomain = 0x00
	tuicAtypIPv4   = 0x01
	tuicAtypIPv6   = 0x02
	tuicAtypNone   = 0xff

	tuicTokenLen = 32
	// 1200(QUIC 最小 MTU) - 27(包头 + IPv6 地址) - 3(数据报帧开销)
	tuicPacketOverhead = 27 // 头 2 + ASSOC 2 + PKT 2 + FRAG 2 + SIZE 2 + IPv6 地址 1+16+2
	tuicMaxFrag        = 1200 - tuicPacketOverhead - 3

	tuicRelayNative = 0 // 数据报
	tuicRelayQUIC   = 1 // 单向流
)

type TUIC struct {
	tag      string
	server   string
	port     int
	uuid     [16]byte
	password string
	sni      string
	alpn     []string
	skipVer  bool
	noSNI    bool

	relayMode byte
	heartbeat time.Duration
	maxPacket int

	// early：reduce-rtt / zero-rtt-handshake，用 Transport.DialEarly 拨号。
	// 0-RTT 真正生效还需要 TLS 会话票据，所以整个出站共用一个 session cache。
	early        bool
	sessionCache tls.ClientSessionCache

	// cc：congestion-controller（bbr / bbr_meta_v1 / bbr_meta_v2 / cubic / new_reno），建连后交给 applyCongestion。
	// cwnd / profile：BBR 的初始拥塞窗口（包）与档位，与 mihomo 的 cwnd / bbr-profile 同义。
	cc      string
	cwnd    int
	profile string

	mu   sync.Mutex
	sess *tuicSession
	// pending 是进行中的拨号（singleflight）。握手在锁外跑，
	// 否则一个弱网节点的 QUIC 握手会把所有并发连接堵在 mu 上。
	pending *tuicDial
	// epoch 每次 Close 自增：拨号期间被关掉的会话不能留下来。
	epoch uint64
}

// tuicDial 是一次进行中的拨号，多个调用方共享结果。
type tuicDial struct {
	done chan struct{}
	sess *tuicSession
	err  error
	// ctxErr 是 leader 拨号失败时它自己 ctx 的状态：非 nil 表示是第一个发起者
	// 的超时/取消，等待方应自己接手重试，而不是跟着失败。
	ctxErr error
}

type tuicSession struct {
	conn *quic.Conn
	tr   *quic.Transport
	udp  net.PacketConn

	mu     sync.Mutex
	assocs map[uint16]*tuicUDP
	next   atomic.Uint32

	dmu   sync.Mutex
	frags map[tuicFragKey]*tuicFragBag
}

type tuicFragKey struct {
	assoc uint16
	pkt   uint16
}

type tuicFragBag struct {
	parts [][]byte
	got   int
	addr  string
	seen  time.Time
}

// NewTUIC 按配置构建出站。
func NewTUIC(p config.Proxy) (*TUIC, error) {
	if p.Password == "" {
		return nil, fmt.Errorf("%s: tuic 缺少 password", p.Name)
	}
	uuid, err := parseTUICUUID(p.UUID)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", p.Name, err)
	}
	t := &TUIC{
		tag:      p.Name,
		server:   p.Server,
		port:     p.Port,
		uuid:     uuid,
		password: p.Password,
		sni:      p.SNI,
		skipVer:  p.SkipCertVerify,
		alpn:     []string{"h3"},
		// mihomo 的默认值就是 native；只有显式写 udp-relay-mode: quic 才走单向流
		relayMode: tuicRelayNative,
		heartbeat: 10 * time.Second,
		maxPacket: tuicMaxFrag,
		// 0-RTT 靠 TLS 会话恢复：没有票据时 DialEarly 只是"允许提前开流"，不会更快，
		// 所以这个 cache 必须跨拨号复用，否则第二条连接也拿不到 early data。
		sessionCache: tls.NewLRUClientSessionCache(32),
	}
	if t.sni == "" {
		t.sni = p.Server
	}
	if p.TUIC != nil {
		if p.TUIC.DisableSNI {
			t.noSNI = true
		}
		if len(p.TUIC.ALPN) > 0 {
			t.alpn = p.TUIC.ALPN
		}
		switch strings.ToLower(p.TUIC.UDPRelayMode) {
		case "quic":
			t.relayMode = tuicRelayQUIC
		case "", "native":
			t.relayMode = tuicRelayNative
		default:
			return nil, fmt.Errorf("%s: 未知的 udp-relay-mode %q", p.Name, p.TUIC.UDPRelayMode)
		}
		if p.TUIC.HeartbeatInterval > 0 {
			t.heartbeat = time.Duration(p.TUIC.HeartbeatInterval) * time.Millisecond
		}
		if p.TUIC.MaxUDPRelayPacketSize > 0 && p.TUIC.MaxUDPRelayPacketSize < tuicMaxFrag {
			t.maxPacket = p.TUIC.MaxUDPRelayPacketSize
		}
		t.early = p.TUIC.ReduceRTT || p.TUIC.ZeroRTTHandshake
		t.cc = strings.ToLower(strings.TrimSpace(p.TUIC.CongestionController))
		t.cwnd = p.TUIC.CWND
		t.profile = p.TUIC.BBRProfile
	}
	return t, nil
}

func parseTUICUUID(s string) ([16]byte, error) {
	var out [16]byte
	clean := strings.ReplaceAll(strings.TrimSpace(s), "-", "")
	if len(clean) != 32 {
		return out, fmt.Errorf("uuid 长度非法（需要 32 位十六进制）: %q", s)
	}
	b, err := hex.DecodeString(clean)
	if err != nil {
		return out, fmt.Errorf("uuid 不是合法十六进制: %w", err)
	}
	copy(out[:], b)
	return out, nil
}

func (t *TUIC) Tag() string  { return t.tag }
func (t *TUIC) Kind() string { return "tuic" }

func (t *TUIC) Close() error {
	t.mu.Lock()
	t.epoch++
	s := t.sess
	t.sess = nil
	t.mu.Unlock()
	if s != nil {
		s.close()
	}
	return nil
}

// Dial 开一条双向流做 TCP 隧道。
func (t *TUIC) Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	if network != "tcp" {
		return nil, fmt.Errorf("%s: tuic 的 TCP 走 Dial，UDP 走 OpenUDP", t.tag)
	}
	s, err := t.getSession(ctx)
	if err != nil {
		return nil, err
	}
	st, err := s.conn.OpenStreamSync(ctx)
	if err != nil {
		t.dropSession(s)
		return nil, fmt.Errorf("%s: 打开 QUIC 流失败: %w", t.tag, err)
	}
	ab, err := tuicAddrBytes(addr)
	if err != nil {
		_ = st.Close()
		return nil, err
	}
	buf := append([]byte{tuicVer, tuicCmdConnect}, ab...)
	if _, err := st.Write(buf); err != nil {
		_ = st.Close()
		t.dropSession(s)
		return nil, fmt.Errorf("%s: 写 Connect 失败: %w", t.tag, err)
	}
	return &tuicConn{Stream: st, local: s.conn.LocalAddr(), remote: s.conn.RemoteAddr()}, nil
}

func (t *TUIC) dropSession(s *tuicSession) {
	t.mu.Lock()
	if t.sess == s {
		t.sess = nil
	}
	t.mu.Unlock()
	s.close()
}

func (t *TUIC) getSession(ctx context.Context) (*tuicSession, error) {
	for {
		t.mu.Lock()
		if t.sess != nil {
			select {
			case <-t.sess.conn.Context().Done():
				s := t.sess
				t.sess = nil
				t.mu.Unlock()
				s.close()
				continue
			default:
				s := t.sess
				t.mu.Unlock()
				return s, nil
			}
		}
		if p := t.pending; p != nil {
			t.mu.Unlock()
			select {
			case <-p.done:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			if p.err != nil {
				if err := ctx.Err(); err != nil {
					return nil, err
				}
				if p.ctxErr != nil {
					continue // 别人的 ctx 到期，自己接手重拨
				}
				return nil, p.err
			}
			continue
		}
		p := &tuicDial{done: make(chan struct{})}
		t.pending = p
		epoch := t.epoch
		t.mu.Unlock()

		s, err := t.dialAndAuth(ctx)

		t.mu.Lock()
		t.pending = nil
		if err == nil && t.epoch != epoch {
			err = fmt.Errorf("%s: 会话在拨号期间被关闭", t.tag)
			t.mu.Unlock()
			s.close()
			p.err = err
			close(p.done)
			return nil, err
		}
		if err == nil {
			t.sess = s
		}
		p.sess, p.err = s, err
		if err != nil {
			p.ctxErr = ctx.Err()
		}
		t.mu.Unlock()
		close(p.done)
		if err != nil {
			return nil, err
		}
		return s, nil
	}
}

func (t *TUIC) dialAndAuth(ctx context.Context) (*tuicSession, error) {
	raddr := &net.UDPAddr{IP: net.ParseIP(t.server), Port: t.port}
	if raddr.IP == nil {
		// 必须用 netx.Resolve：TUN 下系统解析器会把 DNS 送进 TUN，直接成环
		ips, err := netx.Resolve(ctx, t.server)
		if err != nil || len(ips) == 0 {
			return nil, fmt.Errorf("%s: 解析 %s 失败: %v", t.tag, t.server, err)
		}
		raddr = &net.UDPAddr{IP: net.IP(ips[0].AsSlice()), Port: t.port}
	}

	udp, err := netx.ListenUDP()
	if err != nil {
		return nil, fmt.Errorf("%s: 创建 UDP socket 失败: %w", t.tag, err)
	}
	tr := &quic.Transport{Conn: udp}
	tlsCfg := &tls.Config{
		ServerName:         t.sni,
		NextProtos:         t.alpn,
		InsecureSkipVerify: t.skipVer,
		MinVersion:         tls.VersionTLS13, // TUIC v5 要求 TLS 1.3
		ClientSessionCache: t.sessionCache,   // 0-RTT 的前提：有会话票据
	}
	if t.noSNI {
		tlsCfg.ServerName = ""
	}
	qcfg := &quic.Config{
		MaxIdleTimeout:                 30 * time.Second,
		KeepAlivePeriod:                t.heartbeat,
		EnableDatagrams:                true,
		MaxIncomingStreams:             1024,
		MaxIncomingUniStreams:          1024,
		InitialStreamReceiveWindow:     1 << 20,
		MaxStreamReceiveWindow:         8 << 20,
		InitialConnectionReceiveWindow: 2 << 20,
		MaxConnectionReceiveWindow:     32 << 20,
	}
	var conn *quic.Conn
	if t.early {
		// reduce-rtt / zero-rtt-handshake：允许在握手完成前就开流（0-RTT 数据）。
		conn, err = tr.DialEarly(ctx, raddr, tlsCfg, qcfg)
	} else {
		conn, err = tr.Dial(ctx, raddr, tlsCfg, qcfg)
	}
	if err != nil {
		_ = tr.Close()
		_ = udp.Close()
		return nil, fmt.Errorf("%s: QUIC 握手失败（%s:%d）: %w", t.tag, t.server, t.port, err)
	}
	if t.early {
		// 认证 token 来自 ExportKeyingMaterial，握手没完成就取不到，所以这里必须等一下；
		// 省下的那一趟是"开流"，不是"认证"。
		select {
		case <-conn.HandshakeComplete():
		case <-ctx.Done():
			_ = conn.CloseWithError(0, "")
			_ = tr.Close()
			_ = udp.Close()
			return nil, fmt.Errorf("%s: 等待 0-RTT 握手完成超时: %w", t.tag, ctx.Err())
		}
	}

	applyCongestion(conn, t.tag, t.cc, t.cwnd, t.profile)

	s := &tuicSession{
		conn:   conn,
		tr:     tr,
		udp:    udp,
		assocs: make(map[uint16]*tuicUDP),
		frags:  make(map[tuicFragKey]*tuicFragBag),
	}
	if err := t.authenticate(conn); err != nil {
		s.close()
		return nil, err
	}
	go s.acceptUniStreams()
	go s.receiveDatagrams()
	return s, nil
}

// authenticate 在一条单向流上写 [0x05][0x00][uuid][token]，写完关闭。
func (t *TUIC) authenticate(conn *quic.Conn) error {
	state := conn.ConnectionState()
	token, err := state.TLS.ExportKeyingMaterial(
		string(t.uuid[:]), []byte(t.password), tuicTokenLen)
	if err != nil {
		return fmt.Errorf("%s: 派生认证 token 失败（TLS 握手未完成？）: %w", t.tag, err)
	}
	st, err := conn.OpenUniStreamSync(context.Background())
	if err != nil {
		return fmt.Errorf("%s: 打开认证流失败: %w", t.tag, err)
	}
	buf := make([]byte, 0, 2+16+tuicTokenLen)
	buf = append(buf, tuicVer, tuicCmdAuth)
	buf = append(buf, t.uuid[:]...)
	buf = append(buf, token...)
	if _, err := st.Write(buf); err != nil {
		return fmt.Errorf("%s: 写认证失败: %w", t.tag, err)
	}
	if err := st.Close(); err != nil {
		return fmt.Errorf("%s: 关闭认证流失败: %w", t.tag, err)
	}
	return nil
}

func (s *tuicSession) close() {
	if s.conn != nil {
		_ = s.conn.CloseWithError(0, "")
	}
	if s.tr != nil {
		_ = s.tr.Close()
	}
	if s.udp != nil {
		_ = s.udp.Close()
	}
}

// ---- 收包通道 ----

// acceptUniStreams 处理 quic 模式下的回包：服务端每包一条单向流。
func (s *tuicSession) acceptUniStreams() {
	for {
		st, err := s.conn.AcceptUniStream(context.Background())
		if err != nil {
			return
		}
		go func(st *quic.ReceiveStream) {
			_ = st.SetReadDeadline(time.Now().Add(15 * time.Second))
			b, err := io.ReadAll(st)
			_ = st.SetReadDeadline(time.Time{})
			if err != nil && len(b) == 0 {
				return
			}
			s.handleMessage(b)
		}(st)
	}
}

// receiveDatagrams 必须一直跑：native 模式的回包走这里，**心跳也走这里**。
// 不读数据报的话服务端会认为连接已死，直接把整条连接关掉。
func (s *tuicSession) receiveDatagrams() {
	for {
		msg, err := s.conn.ReceiveDatagram(context.Background())
		if err != nil {
			return
		}
		s.handleMessage(msg)
	}
}

func (s *tuicSession) handleMessage(b []byte) {
	if len(b) < 2 || b[0] != tuicVer {
		return
	}
	switch b[1] {
	case tuicCmdHeartbeat:
		// 心跳不用回，服务端只是探活
	case tuicCmdPacket:
		s.handlePacket(b[2:])
	default:
		// 未知命令直接忽略，别让一条脏报文把整个会话打挂
	}
}

func (s *tuicSession) handlePacket(b []byte) {
	if len(b) < 2+2+1+1+2 {
		return
	}
	assoc := binary.BigEndian.Uint16(b[0:2])
	pkt := binary.BigEndian.Uint16(b[2:4])
	fragTotal := b[4]
	fragID := b[5]
	size := int(binary.BigEndian.Uint16(b[6:8]))
	rest := b[8:]

	addr, rest, ok := tuicReadAddr(rest)
	if !ok || len(rest) < size {
		return
	}
	data := rest[:size]

	if fragTotal <= 1 {
		s.deliver(assoc, addr, data)
		return
	}
	if int(fragID) >= int(fragTotal) {
		return
	}
	key := tuicFragKey{assoc: assoc, pkt: pkt}
	s.dmu.Lock()
	bag, ok := s.frags[key]
	if !ok || len(bag.parts) != int(fragTotal) {
		bag = &tuicFragBag{parts: make([][]byte, int(fragTotal)), addr: addr, seen: time.Now()}
		s.frags[key] = bag
	}
	if bag.parts[fragID] == nil {
		cp := make([]byte, len(data))
		copy(cp, data)
		bag.parts[fragID] = cp
		bag.got++
		if fragID == 0 && addr != "" {
			bag.addr = addr
		}
	}
	complete := bag.got == len(bag.parts)
	var whole []byte
	finalAddr := bag.addr
	if complete {
		for _, p := range bag.parts {
			whole = append(whole, p...)
		}
		delete(s.frags, key)
	}
	// 顺手清掉 10 秒没凑齐的残片，避免慢速丢包把内存拖爆
	if len(s.frags) > 64 {
		for k, v := range s.frags {
			if time.Since(v.seen) > 10*time.Second {
				delete(s.frags, k)
			}
		}
	}
	s.dmu.Unlock()

	if complete {
		s.deliver(assoc, finalAddr, whole)
	}
}

func (s *tuicSession) deliver(assoc uint16, addr string, data []byte) {
	s.mu.Lock()
	u := s.assocs[assoc]
	s.mu.Unlock()
	if u == nil {
		return
	}
	cp := make([]byte, len(data))
	copy(cp, data)
	select {
	case u.ch <- hy2UDPPacket{data: cp, addr: addr}:
	default: // 消费端跟不上就丢，UDP 本来就不保证
	}
}

// ---- UDP 会话 ----

func (t *TUIC) OpenUDP(ctx context.Context) (UDPSession, error) {
	s, err := t.getSession(ctx)
	if err != nil {
		return nil, err
	}
	u := &tuicUDP{
		sess:    s,
		relay:   t.relayMode,
		maxPkt:  t.maxPacket,
		tag:     t.tag,
		ch:      make(chan hy2UDPPacket, 256),
		quit:    make(chan struct{}),
		assocID: uint16(s.next.Add(1)),
	}
	s.mu.Lock()
	s.assocs[u.assocID] = u
	s.mu.Unlock()
	return u, nil
}

type tuicUDP struct {
	sess    *tuicSession
	assocID uint16
	relay   byte
	maxPkt  int
	tag     string

	pktID atomic.Uint32

	ch   chan hy2UDPPacket
	quit chan struct{}
	once sync.Once

	dmu      sync.Mutex
	deadline time.Time
}

func (u *tuicUDP) WriteTo(p []byte, addr string) error {
	ab, err := tuicAddrBytes(addr)
	if err != nil {
		return err
	}
	if len(p) == 0 {
		return nil
	}
	pktID := uint16(u.pktID.Add(1))

	if u.relay == tuicRelayQUIC {
		// 每个包一条新的单向流，写完即关
		buf := tuicBuildPacket(u.assocID, pktID, 1, 0, ab, p)
		st, err := u.sess.conn.OpenUniStreamSync(context.Background())
		if err != nil {
			return fmt.Errorf("%s: 打开 UDP 单向流失败: %w", u.tag, err)
		}
		if _, err := st.Write(buf); err != nil {
			_ = st.Close()
			return fmt.Errorf("%s: 写 UDP 包失败: %w", u.tag, err)
		}
		return st.Close()
	}

	// native：走数据报，超过上限就分片，只有第一片带地址
	err = u.sendNative(u.assocID, pktID, ab, p, u.maxPkt)
	if err == nil {
		return nil
	}
	// 路径 MTU 比预估小：按服务端实际能收的上限重切一次（mihomo 也是这么兜的）
	var tooLarge *quic.DatagramTooLargeError
	if !errors.As(err, &tooLarge) || tooLarge.MaxDatagramPayloadSize == 0 {
		return err
	}
	return u.sendNative(u.assocID, pktID, ab, p, int(tooLarge.MaxDatagramPayloadSize)-tuicPacketOverhead)
}

// sendNative 按 maxPkt 分片发数据报；只有第一片带地址，后续片写 AtypNone。
func (u *tuicUDP) sendNative(assoc, pktID uint16, addr, p []byte, maxPkt int) error {
	if maxPkt <= 0 {
		return fmt.Errorf("%s: 数据报上限异常（%d）", u.tag, maxPkt)
	}
	if len(p) <= maxPkt {
		if err := u.sess.conn.SendDatagram(tuicBuildPacket(assoc, pktID, 1, 0, addr, p)); err != nil {
			return fmt.Errorf("%s: 发送 UDP 数据报失败: %w", u.tag, err)
		}
		return nil
	}
	total := (len(p) + maxPkt - 1) / maxPkt
	if total > 255 {
		return fmt.Errorf("%s: UDP 包过大（%d 字节），超过分片上限", u.tag, len(p))
	}
	none := []byte{tuicAtypNone}
	for i := 0; i < total; i++ {
		lo := i * maxPkt
		hi := lo + maxPkt
		if hi > len(p) {
			hi = len(p)
		}
		a := addr
		if i > 0 {
			a = none // 非首片不带地址，服务端按 PKT_ID 重组
		}
		if err := u.sess.conn.SendDatagram(tuicBuildPacket(assoc, pktID, byte(total), byte(i), a, p[lo:hi])); err != nil {
			return fmt.Errorf("%s: 发送 UDP 分片 %d/%d 失败: %w", u.tag, i+1, total, err)
		}
	}
	return nil
}

func (u *tuicUDP) ReadFrom(p []byte) (int, string, error) {
	u.dmu.Lock()
	dl := u.deadline
	u.dmu.Unlock()

	var timeout <-chan time.Time
	if !dl.IsZero() {
		t := time.NewTimer(time.Until(dl))
		defer t.Stop()
		timeout = t.C
	}
	select {
	case pkt := <-u.ch:
		return copy(p, pkt.data), pkt.addr, nil
	case <-timeout:
		return 0, "", errDeadline
	case <-u.quit:
		return 0, "", net.ErrClosed
	}
}

func (u *tuicUDP) SetReadDeadline(t time.Time) error {
	u.dmu.Lock()
	u.deadline = t
	u.dmu.Unlock()
	return nil
}

func (u *tuicUDP) Close() error {
	u.once.Do(func() {
		close(u.quit)
		u.sess.mu.Lock()
		delete(u.sess.assocs, u.assocID)
		u.sess.mu.Unlock()
		// 通知服务端回收这个关联的中继端口
		if st, err := u.sess.conn.OpenUniStream(); err == nil {
			buf := make([]byte, 0, 4)
			buf = append(buf, tuicVer, tuicCmdDissociate)
			buf = binary.BigEndian.AppendUint16(buf, u.assocID)
			_, _ = st.Write(buf)
			_ = st.Close()
		}
	})
	return nil
}

// ---- 编解码 ----

func tuicBuildPacket(assoc, pkt uint16, fragTotal, fragID byte, addr, data []byte) []byte {
	buf := make([]byte, 0, 2+2+2+1+1+2+len(addr)+len(data))
	buf = append(buf, tuicVer, tuicCmdPacket)
	buf = binary.BigEndian.AppendUint16(buf, assoc)
	buf = binary.BigEndian.AppendUint16(buf, pkt)
	buf = append(buf, fragTotal, fragID)
	buf = binary.BigEndian.AppendUint16(buf, uint16(len(data)))
	buf = append(buf, addr...)
	buf = append(buf, data...)
	return buf
}

func tuicAddrBytes(addr string) ([]byte, error) {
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
			out = append(out, tuicAtypIPv4)
			out = append(out, ip4...)
		} else {
			out = append(out, tuicAtypIPv6)
			out = append(out, ip.To16()...)
		}
	} else {
		if len(host) > 255 {
			return nil, fmt.Errorf("域名过长: %s", host)
		}
		out = append(out, tuicAtypDomain, byte(len(host)))
		out = append(out, host...)
	}
	return binary.BigEndian.AppendUint16(out, uint16(port)), nil
}

// tuicReadAddr 解析地址，返回 "host:port" 与剩余字节。AtypNone 返回空地址（分片重组时用）。
func tuicReadAddr(b []byte) (string, []byte, bool) {
	if len(b) < 1 {
		return "", nil, false
	}
	typ := b[0]
	b = b[1:]
	var host string
	switch typ {
	case tuicAtypNone:
		return "", b, true
	case tuicAtypIPv4:
		if len(b) < 4+2 {
			return "", nil, false
		}
		host = net.IP(b[:4]).String()
		b = b[4:]
	case tuicAtypIPv6:
		if len(b) < 16+2 {
			return "", nil, false
		}
		host = net.IP(b[:16]).String()
		b = b[16:]
	case tuicAtypDomain:
		if len(b) < 1 {
			return "", nil, false
		}
		l := int(b[0])
		b = b[1:]
		if len(b) < l+2 {
			return "", nil, false
		}
		host = string(b[:l])
		b = b[l:]
	default:
		return "", nil, false
	}
	if len(b) < 2 {
		return "", nil, false
	}
	port := int(binary.BigEndian.Uint16(b[:2]))
	return net.JoinHostPort(host, strconv.Itoa(port)), b[2:], true
}

// tuicConn 把 QUIC 双向流包装成 net.Conn。
type tuicConn struct {
	*quic.Stream
	local  net.Addr
	remote net.Addr
}

func (c *tuicConn) LocalAddr() net.Addr  { return c.local }
func (c *tuicConn) RemoteAddr() net.Addr { return c.remote }
func (c *tuicConn) Close() error {
	_ = c.Stream.Close()
	c.Stream.CancelRead(0)
	return nil
}
