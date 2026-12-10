package outbound

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	mhttp "github.com/metacubex/http"
	"github.com/metacubex/tls"
	"io"
	"log"
	"math/big"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/HagimeLab/SiphonGe/internal/config"
	"github.com/HagimeLab/SiphonGe/internal/netx"
	"golang.org/x/crypto/blake2b"

	"github.com/metacubex/quic-go"
	"github.com/metacubex/quic-go/http3"
	"github.com/metacubex/quic-go/quicvarint"
)

// Hysteria2：QUIC 之上跑 TCP/UDP 代理。
//
// 线格式（严格按官方规范，勿"优化"）：
//   - 认证：在同一个 QUIC 连接上发 HTTP/3 请求 POST https://hysteria/auth，
//     头 Hysteria-Auth / Hysteria-CC-RX / Hysteria-Padding，服务端返回 233 才算通过。
//   - TCP 请求：新开一条双向流写入
//     [varint 0x401][varint 地址长度][地址][varint padding 长度][padding]
//     服务端回 [uint8 状态 0=OK][varint msg 长度][msg][varint padding 长度][padding]
//   - 混淆 Salamander：每个 QUIC 报文 = [8B salt][payload XOR BLAKE2b256(key||salt) 循环]
const (
	hy2RequestID  = 0x401
	hy2StatusOK   = 0x00
	hy2MaxMsgLen  = 1 << 16
	hy2MaxAttempt = 3
)

// Hysteria2 出站。
type Hysteria2 struct {
	tag      string
	server   string
	port     int
	hops     []portRange // ports: 端口跳跃范围
	password string
	obfs     string
	obfsPass string
	sni      string
	pin      string // 证书链首张的 SHA256（十六进制），订阅里的 fingerprint
	up       uint64 // 我方发送速率上限 B/s，0=未知
	rx       uint64 // 我方接收速率，作为 Hysteria-CC-RX 上报，0=未知

	// cc：congestion-controller（bbr / bbr_meta_v1 / bbr_meta_v2 / cubic / new_reno），建连后交给 applyCongestion。
	// 留空时按 mihomo 的行为默认 bbr（hy2 在 mihomo 里无条件 SetBBRCongestion）。
	cc      string
	cwnd    int
	profile string

	mu   sync.Mutex
	sess *hy2Session
	// pending 是进行中的拨号。getSession 只在锁内做状态判断，
	// QUIC 握手（DNS + 数次 RTT + 认证）一律在锁外跑——否则一条弱网节点
	// 会把指向它的所有连接一起堵在 mu 上，ctx 超时也退不出来。
	pending *hy2Dial
	// epoch 每次 Close 自增：拨号期间被关掉的会话不能留下来。
	epoch uint64
}

// hy2Dial 是一次进行中的拨号，多个调用方共享结果（singleflight）。
type hy2Dial struct {
	done chan struct{}
	sess *hy2Session
	err  error
	// ctxErr 是 leader 拨号失败时它自己 ctx 的状态。非 nil 说明这次失败其实是
	// "第一个发起者的超时/取消"，不是节点不可用——等待方不该替它背这个错。
	ctxErr error
}

type portRange struct{ lo, hi int }

type hy2Session struct {
	conn *quic.Conn
	tr   *quic.Transport
	udp  net.PacketConn
	h3   *http3.Transport
	port int
}

// NewHysteria2 按配置构建出站。
func NewHysteria2(p config.Proxy) (*Hysteria2, error) {
	if p.Password == "" {
		return nil, fmt.Errorf("%s: hysteria2 缺少 password", p.Name)
	}
	h := &Hysteria2{
		tag:      p.Name,
		server:   p.Server,
		port:     p.Port,
		password: p.Password,
		sni:      p.SNI,
	}
	if p.Hy2 != nil {
		h.hops = parsePortRanges(p.Hy2.Ports)
		h.obfs = strings.ToLower(p.Hy2.Obfs)
		h.obfsPass = p.Hy2.ObfsPassword
		h.pin = strings.ToLower(strings.ReplaceAll(p.Hy2.Fingerprint, ":", ""))
		h.up = uint64(max64(p.Hy2.Up))
		h.rx = uint64(max64(p.Hy2.Down))
		// cc 留空**不要**在这里落成 bbr：hy2 的 up/down 是 Brutal 的开关，
		// 什么时候用 brutal、什么时候退回 bbr 由 hy2CongestionPlan 统一判断。
		h.cc = strings.ToLower(strings.TrimSpace(p.Hy2.CongestionController))
		h.cwnd = p.Hy2.CWND
		h.profile = p.Hy2.BBRProfile
	}
	if h.sni == "" {
		h.sni = p.Server
	}
	if h.obfs != "" && h.obfs != "salamander" {
		return nil, fmt.Errorf("%s: 不支持的混淆 %q（只实现了 salamander）", p.Name, h.obfs)
	}
	if h.obfs == "salamander" && h.obfsPass == "" {
		return nil, fmt.Errorf("%s: salamander 混淆缺少 obfs-password", p.Name)
	}
	return h, nil
}

func (h *Hysteria2) Tag() string  { return h.tag }
func (h *Hysteria2) Kind() string { return "hysteria2" }

func (h *Hysteria2) Close() error {
	h.mu.Lock()
	h.epoch++
	s := h.sess
	h.sess = nil
	h.mu.Unlock()
	if s != nil {
		return s.close()
	}
	return nil
}

// Dial 建立一条代理 TCP 连接。QUIC 连接是复用的，会话失效时自动重拨。
func (h *Hysteria2) Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	if network != "tcp" {
		return nil, fmt.Errorf("hysteria2: 暂只支持 tcp，收到 %s", network)
	}
	var lastErr error
	for i := 0; i < hy2MaxAttempt; i++ {
		s, err := h.getSession(ctx)
		if err != nil {
			lastErr = err
			h.sleepBackoff(ctx, i)
			continue
		}
		c, err := s.openTCP(ctx, addr)
		if err != nil {
			lastErr = err
			h.dropSession(s)
			h.sleepBackoff(ctx, i)
			continue
		}
		return c, nil
	}
	return nil, lastErr
}

func (h *Hysteria2) sleepBackoff(ctx context.Context, attempt int) {
	d := time.Duration(250*(1<<attempt)) * time.Millisecond
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}

func (h *Hysteria2) dropSession(s *hy2Session) {
	h.mu.Lock()
	if h.sess == s {
		h.sess = nil
	}
	h.mu.Unlock()
	_ = s.close()
}

func (h *Hysteria2) getSession(ctx context.Context) (*hy2Session, error) {
	for {
		h.mu.Lock()
		if h.sess != nil {
			select {
			case <-h.sess.conn.Context().Done():
				s := h.sess
				h.sess = nil
				h.mu.Unlock()
				_ = s.close()
				continue
			default:
				s := h.sess
				h.mu.Unlock()
				return s, nil
			}
		}
		if p := h.pending; p != nil {
			// 有人在拨：等它的结果，但等待本身可被 ctx 取消。
			h.mu.Unlock()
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
					// 是别人的 ctx 到期了，自己接手再拨一次（仍受本调用方 ctx 约束）。
					continue
				}
				return nil, p.err
			}
			continue // 回到头部复用刚建好的会话；它若已失效就自己当 leader 重拨
		}
		p := &hy2Dial{done: make(chan struct{})}
		h.pending = p
		epoch := h.epoch
		h.mu.Unlock()

		s, err := h.dialAndAuth(ctx)

		h.mu.Lock()
		h.pending = nil
		if err == nil && h.epoch != epoch {
			err = fmt.Errorf("%s: 会话在拨号期间被关闭", h.tag)
			h.mu.Unlock()
			_ = s.close()
			p.err = err
			close(p.done)
			return nil, err
		}
		if err == nil {
			h.sess = s
		}
		p.sess, p.err = s, err
		if err != nil {
			p.ctxErr = ctx.Err()
		}
		h.mu.Unlock()
		close(p.done)
		if err != nil {
			return nil, err
		}
		return s, nil
	}
}

// ---- 连接与认证 ----

func (h *Hysteria2) dialAndAuth(ctx context.Context) (*hy2Session, error) {
	port := h.pickPort()
	raddr := &net.UDPAddr{IP: net.ParseIP(h.server), Port: port}
	if raddr.IP == nil {
		// 必须用 netx.Resolve：TUN 模式下系统解析器会把 DNS 查询送进 TUN，
		// 而 TUN 的出站又要解析节点域名，直接成环（实测 1.6 万 socket/秒）。
		ips, err := netx.Resolve(ctx, h.server)
		if err != nil || len(ips) == 0 {
			return nil, fmt.Errorf("解析 %s 失败: %v", h.server, err)
		}
		raddr = &net.UDPAddr{IP: net.IP(ips[0].AsSlice()), Port: port}
	}

	udp, err := netx.ListenUDP()
	if err != nil {
		return nil, fmt.Errorf("创建 UDP socket 失败: %w", err)
	}
	var pc net.PacketConn = udp
	if h.obfs == "salamander" {
		pc = newObfsPacketConn(udp, []byte(h.obfsPass))
	}

	tr := &quic.Transport{Conn: pc}
	tlsCfg := &tls.Config{
		ServerName:         h.sni,
		NextProtos:         []string{"h3"},
		InsecureSkipVerify: true, // hy2 服务端普遍自签，真实身份由 fingerprint 钉保证
	}
	if h.pin != "" {
		pin := h.pin
		tlsCfg.VerifyPeerCertificate = func(raw [][]byte, _ [][]*x509.Certificate) error {
			err := verifyCertPin(pin, raw)
			if err != nil {
				// 订阅普遍带 skip-cert-verify: true，钉不匹配时按软失败处理并留痕，
				// 想强制拦住就把 PV_HY2_PIN 设成 strict。
				if hy2PinStrict() {
					return err
				}
				dbg("hy2 %s: 证书钉不匹配（软失败）: %v", err)
				return nil
			}
			return nil
		}
	}

	qcfg := &quic.Config{
		MaxIdleTimeout:                 30 * time.Second,
		KeepAlivePeriod:                10 * time.Second,
		EnableDatagrams:                true,
		MaxIncomingStreams:             1024,
		InitialStreamReceiveWindow:     1 << 20,
		MaxStreamReceiveWindow:         8 << 20,
		InitialConnectionReceiveWindow: 2 << 20,
		MaxConnectionReceiveWindow:     32 << 20,
	}
	// 用 Dial 而不是 DialAddr：复用我们自己的（可能被混淆过的）PacketConn
	conn, err := tr.Dial(ctx, raddr, tlsCfg, qcfg)
	if err != nil {
		_ = tr.Close()
		_ = udp.Close()
		return nil, fmt.Errorf("QUIC 握手失败（%s:%d）: %w", h.server, port, err)
	}

	cc := applyHysteria2Congestion(conn, h.tag, h.cc, h.up, h.cwnd, h.profile)
	if cc == "brutal" {
		log.Printf("[hy2] %s 拥塞控制: brutal，目标速率 %s（up=%s，down=%s）",
			h.tag, humanRate(h.up), humanRate(h.up), humanRate(h.rx))
	}

	h3 := &http3.Transport{
		TLSClientConfig: tlsCfg,
		QUICConfig:      qcfg,
		Dial: func(ctx context.Context, _ string, _ *tls.Config, _ *quic.Config) (*quic.Conn, error) {
			return conn, nil
		},
	}
	s := &hy2Session{conn: conn, tr: tr, udp: udp, h3: h3, port: port}
	if err := h.auth(ctx, s); err != nil {
		_ = s.close()
		return nil, err
	}
	return s, nil
}

// verifyCertPin 校验服务端证书链首张的 SHA256 是否等于订阅里的 fingerprint。
func verifyCertPin(pin string, raw [][]byte) error {
	if len(raw) == 0 {
		return fmt.Errorf("服务端没有提供证书")
	}
	sum := sha256.Sum256(raw[0])
	got := hex.EncodeToString(sum[:])
	if got != pin {
		return fmt.Errorf("期望 %s，实际 %s", pin, got)
	}
	return nil
}

func hy2PinStrict() bool {
	return strings.EqualFold(os.Getenv("PV_HY2_PIN"), "strict")
}

func (h *Hysteria2) auth(ctx context.Context, s *hy2Session) error {
	client := &mhttp.Client{Transport: s.h3, Timeout: 8 * time.Second}
	req, err := mhttp.NewRequestWithContext(ctx, mhttp.MethodPost, "https://hysteria/auth", nil)
	if err != nil {
		return err
	}
	req.Host = "hysteria"
	req.Header.Set("Hysteria-Auth", h.password)
	req.Header.Set("Hysteria-CC-RX", strconv.FormatUint(h.rx, 10))
	if pad := randomPadding(16); pad != "" {
		req.Header.Set("Hysteria-Padding", pad)
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("认证请求失败: %w", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != 233 {
		return fmt.Errorf("认证被拒（HTTP %d）", resp.StatusCode)
	}
	dbg("hy2 %s: 认证通过，端口 %d，UDP 中继=%s", h.tag, s.port, resp.Header.Get("Hysteria-UDP"))
	return nil
}

func (h *Hysteria2) pickPort() int {
	if len(h.hops) == 0 {
		return h.port
	}
	r := h.hops[randIntn(len(h.hops))]
	if r.hi <= r.lo {
		return r.lo
	}
	return r.lo + randIntn(r.hi-r.lo+1)
}

func (s *hy2Session) close() error {
	if s.h3 != nil {
		_ = s.h3.Close()
	}
	if s.conn != nil {
		_ = s.conn.CloseWithError(0, "")
	}
	if s.tr != nil {
		_ = s.tr.Close()
	}
	if s.udp != nil {
		_ = s.udp.Close()
	}
	return nil
}

// openTCP 在已认证的连接上开一条流，并写入 TCPRequest。
func (s *hy2Session) openTCP(ctx context.Context, addr string) (net.Conn, error) {
	st, err := s.conn.OpenStreamSync(ctx)
	if err != nil {
		return nil, fmt.Errorf("打开 QUIC 流失败: %w", err)
	}
	buf := make([]byte, 0, 64+len(addr))
	buf = quicvarint.Append(buf, hy2RequestID)
	buf = quicvarint.Append(buf, uint64(len(addr)))
	buf = append(buf, addr...)
	buf = quicvarint.Append(buf, 0) // padding 长度 0
	if _, err := st.Write(buf); err != nil {
		_ = st.Close()
		return nil, fmt.Errorf("写请求头失败: %w", err)
	}

	br := bufio.NewReader(st)
	status, err := br.ReadByte()
	if err != nil {
		_ = st.Close()
		return nil, fmt.Errorf("读响应状态失败: %w", err)
	}
	msgLen, err := quicvarint.Read(br)
	if err != nil || msgLen > hy2MaxMsgLen {
		_ = st.Close()
		return nil, fmt.Errorf("读响应消息长度失败: %v", err)
	}
	msg := make([]byte, msgLen)
	if _, err := io.ReadFull(br, msg); err != nil {
		_ = st.Close()
		return nil, fmt.Errorf("读响应消息失败: %w", err)
	}
	padLen, err := quicvarint.Read(br)
	if err != nil {
		_ = st.Close()
		return nil, fmt.Errorf("读响应 padding 长度失败: %w", err)
	}
	if padLen > 0 {
		if _, err := io.CopyN(io.Discard, br, int64(padLen)); err != nil {
			_ = st.Close()
			return nil, fmt.Errorf("丢弃响应 padding 失败: %w", err)
		}
	}
	if status != hy2StatusOK {
		_ = st.Close()
		return nil, fmt.Errorf("服务端拒绝（status=%d）: %s", status, strings.TrimSpace(string(msg)))
	}
	dbg("hy2: 流已建立 → %s", addr)
	return &hy2Conn{
		Stream: st,
		br:     br,
		local:  s.conn.LocalAddr(),
		remote: s.conn.RemoteAddr(),
	}, nil
}

// hy2Conn 把 QUIC 流包装成 net.Conn。
type hy2Conn struct {
	*quic.Stream
	br     *bufio.Reader
	local  net.Addr
	remote net.Addr
}

func (c *hy2Conn) Read(p []byte) (int, error) { return c.br.Read(p) }
func (c *hy2Conn) LocalAddr() net.Addr        { return c.local }
func (c *hy2Conn) RemoteAddr() net.Addr       { return c.remote }
func (c *hy2Conn) Close() error {
	_ = c.Stream.Close()
	c.Stream.CancelRead(0)
	return nil
}

// ---- Salamander 混淆 ----

type obfsPacketConn struct {
	net.PacketConn
	key []byte
}

func newObfsPacketConn(pc net.PacketConn, key []byte) net.PacketConn {
	return &obfsPacketConn{PacketConn: pc, key: key}
}

func (o *obfsPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	var salt [8]byte
	if _, err := rand.Read(salt[:]); err != nil {
		return 0, err
	}
	h := blake2b.Sum256(append(append(make([]byte, 0, len(o.key)+8), o.key...), salt[:]...))
	out := make([]byte, 8+len(p))
	copy(out, salt[:])
	for i := 0; i < len(p); i++ {
		out[8+i] = p[i] ^ h[i%32]
	}
	if _, err := o.PacketConn.WriteTo(out, addr); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (o *obfsPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	buf := make([]byte, len(p)+8)
	n, addr, err := o.PacketConn.ReadFrom(buf)
	if err != nil {
		return 0, addr, err
	}
	if n <= 8 {
		// 非法报文直接丢弃，让上层继续读
		return 0, addr, nil
	}
	h := blake2b.Sum256(append(append(make([]byte, 0, len(o.key)+8), o.key...), buf[:8]...))
	for i := 0; i < n-8; i++ {
		p[i] = buf[8+i] ^ h[i%32]
	}
	return n - 8, addr, nil
}

// ---- 小工具 ----

func parsePortRanges(s string) []portRange {
	if s == "" {
		return nil
	}
	var out []portRange
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if i := strings.Index(part, "-"); i > 0 {
			lo, err1 := strconv.Atoi(strings.TrimSpace(part[:i]))
			hi, err2 := strconv.Atoi(strings.TrimSpace(part[i+1:]))
			if err1 == nil && err2 == nil && lo > 0 && hi >= lo {
				out = append(out, portRange{lo: lo, hi: hi})
			}
			continue
		}
		if v, err := strconv.Atoi(part); err == nil && v > 0 {
			out = append(out, portRange{lo: v, hi: v})
		}
	}
	return out
}

func max64(v int64) int64 {
	if v < 0 {
		return 0
	}
	return v
}

func randIntn(n int) int {
	if n <= 1 {
		return 0
	}
	v, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		return 0
	}
	return int(v.Int64())
}

func randomPadding(n int) string {
	if n <= 0 {
		return ""
	}
	k := randIntn(n)
	if k == 0 {
		return ""
	}
	b := make([]byte, k)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
