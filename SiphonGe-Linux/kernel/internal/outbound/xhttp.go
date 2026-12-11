package outbound

// XHTTP（Xray 的 splithttp 升级版）传输层。
//
// 线格式对照 mihomo v1.19.34 的 transport/xhttp 与 Xray 的 splithttp 实现：
//
//   - 三种模式：stream-one（单条 POST，上行下行同一条流）、stream-up（下行 GET + 上行流式 POST）、
//     packet-up（下行 GET + 上行按 seq 逐片 POST）。mode=auto 时 REALITY 走 stream-one，否则 packet-up。
//   - 会话号与序号默认放在 **路径** 里（session-placement / seq-placement 默认 path），
//     也可以放 header（X-Session / X-Seq）、query（x_session / x_seq）、cookie。
//   - 上行数据默认放 body（uplink-data-placement=body）；header / cookie 放置暂不支持，构造时报错。
//   - 填充默认写在 Referer 里：Referer: <原 URL>?x_padding=<随机串>，长度取 x-padding-bytes（默认 100-1000）。
//   - 流式请求（stream-one / stream-up 的上行）默认带 Content-Type: application/grpc，可用 no-grpc-header 关掉。
//
// 与 grpc/h2 一样，TLS 自己握（ALPN 期望 h2），HTTP 层交给标准库跑在这条已加密的连接上。

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"github.com/metacubex/tls"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/metacubex/quic-go"
	"github.com/metacubex/quic-go/http3"
	"golang.org/x/net/http2/hpack"

	"github.com/HagimeLab/SiphonGe/internal/config"
	"github.com/HagimeLab/SiphonGe/internal/netx"
)

const defaultXHTTPUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

// xhttpSecureDials 统计这个进程里 XHTTP 传输层真实拨了多少条 TLS 连接，
// 用来验证 XMUX 到底有没有省连接（Debug 打开时也会逐条打日志）。
var xhttpSecureDials atomic.Int64

const xhttpIdleTimeout = 300 * time.Second

// XHTTP 是传输层描述，不直接实现 Outbound 接口：VLESS / VMess 在拨号时调用 Dial 拿到隧道流。
type XHTTP struct {
	tag        string
	server     string
	sni        string
	fp         string
	tls        bool
	skipVerify bool
	reality    *realityOpts
	dialer     net.Dialer
	dialOverride

	host         string
	path         string
	mode         string
	headers      map[string]string
	noGRPCHeader bool
	padMin       int
	padMax       int

	padObfs      bool
	padKey       string
	padHeader    string
	padPlacement string // header | queryInHeader | cookie | query
	padMethod    string // "" | repeat-x | tokenish

	dataPlacement string // body | header | cookie
	dataKey       string
	chunkMin      int
	chunkMax      int

	sessionPlacement string
	seqPlacement     string
	sessionKey       string
	seqKey           string

	maxEachPost  int
	minInterval  time.Duration
	uplinkMethod string
	wantH2       bool

	// h3：alpn 只写 ["h3"] 时整个 XHTTP 跑在 QUIC/HTTP3 上（mihomo 的判定方式一致）。
	h3 bool

	// ALPN 只探一次：REALITY 的 ALPN 由指纹决定，同一个出站的每条连接结果都一样。
	h2mu    sync.Mutex
	h2Known bool
	h2      bool

	// XMUX（reuse-settings / xmux）。nil 表示不启用：每条流自己一条连接。
	pool *xhttpPool
}

// newXHTTP 从节点配置构造传输层。reality / dialer 由调用方（VLESS / VMess）传进来，避免重复解析。
func newXHTTP(p config.Proxy, sni, fp string, reality *realityOpts, dialer net.Dialer) (*XHTTP, error) {
	o := p.XHTTP
	if o == nil {
		o = &config.XHTTPOpts{}
	}
	x := &XHTTP{
		tag:              p.Name,
		server:           net.JoinHostPort(p.Server, strconv.Itoa(p.Port)),
		sni:              sni,
		fp:               fp,
		tls:              p.TLS,
		skipVerify:       p.SkipCertVerify,
		reality:          reality,
		dialer:           dialer,
		host:             o.Host,
		path:             o.Path,
		mode:             strings.ToLower(o.Mode),
		headers:          o.Headers,
		noGRPCHeader:     o.NoGRPCHeader,
		sessionPlacement: strings.ToLower(o.SessionPlacement),
		seqPlacement:     strings.ToLower(o.SeqPlacement),
		sessionKey:       o.SessionKey,
		seqKey:           o.SeqKey,
		uplinkMethod:     strings.ToUpper(o.UplinkHTTPMethod),
		wantH2:           true,
	}
	if x.host == "" {
		x.host = sni
	}
	if x.mode == "" || x.mode == "auto" {
		if reality != nil {
			x.mode = "stream-one"
		} else {
			x.mode = "packet-up"
		}
	}
	switch x.mode {
	case "stream-one", "stream-up", "packet-up":
	default:
		return nil, fmt.Errorf("%s: xhttp mode %q 未实现（支持 auto / stream-one / stream-up / packet-up）", p.Name, o.Mode)
	}
	if x.uplinkMethod == "" {
		x.uplinkMethod = http.MethodPost
	}
	// 上行数据放置：body（默认）/ header / cookie。header 与 cookie 都是把 payload
	// base64(RawURL) 后按 uplink-chunk-size 切片，键名分别是 {key}-{i} 与 {key}_{i}。
	x.dataPlacement = strings.ToLower(o.UplinkDataPlacement)
	switch x.dataPlacement {
	case "", "body", "auto":
		x.dataPlacement = "body"
	case "header", "cookie":
		if x.dataKey = o.UplinkDataKey; x.dataKey == "" {
			return nil, fmt.Errorf("%s: xhttp uplink-data-placement=%s 必须同时配置 uplink-data-key", p.Name, x.dataPlacement)
		}
		if x.mode != "packet-up" {
			return nil, fmt.Errorf("%s: xhttp uplink-data-placement=%s 只对 packet-up 有意义（当前 mode=%s）", p.Name, x.dataPlacement, x.mode)
		}
	default:
		return nil, fmt.Errorf("%s: xhttp uplink-data-placement=%s 未实现（支持 body / header / cookie）", p.Name, o.UplinkDataPlacement)
	}
	// 填充混淆模式：服务端按自己的配置去 cookie / header / query 里找填充，
	// 键名与位置必须和服务端一致，否则 IsPaddingValid 不过直接 400。
	x.padObfs = o.XPaddingObfsMode
	x.padKey = o.XPaddingKey
	x.padHeader = o.XPaddingHeader
	x.padPlacement = strings.ToLower(o.XPaddingPlacement)
	x.padMethod = strings.ToLower(o.XPaddingMethod)
	if x.padObfs {
		if x.padKey == "" || x.padHeader == "" || x.padPlacement == "" {
			return nil, fmt.Errorf("%s: xhttp x-padding-obfs-mode 需要同时配置 x-padding-key / x-padding-header / x-padding-placement", p.Name)
		}
		switch x.padPlacement {
		case "header", "queryinheader", "cookie", "query":
		default:
			return nil, fmt.Errorf("%s: xhttp x-padding-placement=%s 未实现（支持 header / queryInHeader / cookie / query）", p.Name, o.XPaddingPlacement)
		}
		switch x.padMethod {
		case "", "repeat-x", "tokenish":
		default:
			return nil, fmt.Errorf("%s: xhttp x-padding-method=%s 未实现（支持 repeat-x / tokenish）", p.Name, o.XPaddingMethod)
		}
	}
	// xhttp 的 ALPN 决定 HTTP 版本甚至是否走 QUIC：优先 xhttp-opts.alpn，
	// 没写就兜底到节点级 alpn（有的配置把 xhttp 的 alpn 写在顶层）。
	alpn := o.ALPN
	if len(alpn) == 0 {
		alpn = p.ALPN
	}
	for _, a := range alpn {
		switch strings.ToLower(a) {
		case "h3":
			x.h3 = true
		case "http/1.1":
			x.wantH2 = false
		}
	}
	if x.h3 {
		if len(alpn) != 1 {
			return nil, fmt.Errorf("%s: xhttp 的 h3 必须单独配置（alpn 只写 h3），当前 %v", p.Name, alpn)
		}
		if reality != nil {
			return nil, fmt.Errorf("%s: xhttp 的 h3（QUIC）不支持 REALITY", p.Name)
		}
		if !p.TLS {
			return nil, fmt.Errorf("%s: xhttp 的 h3（QUIC）必须开 tls", p.Name)
		}
	}
	if x.sessionPlacement == "" {
		x.sessionPlacement = "path"
	}
	if x.seqPlacement == "" {
		x.seqPlacement = "path"
	}
	if x.sessionKey == "" {
		switch x.sessionPlacement {
		case "header":
			x.sessionKey = "X-Session"
		case "query", "cookie":
			x.sessionKey = "x_session"
		}
	}
	if x.seqKey == "" {
		switch x.seqPlacement {
		case "header":
			x.seqKey = "X-Seq"
		case "query", "cookie":
			x.seqKey = "x_seq"
		}
	}
	x.path = normalizeXHTTPPath(x.path, x.sessionPlacement == "path" || x.seqPlacement == "path")

	var err error
	if x.padMin, x.padMax, err = parseXHTTPRange(o.XPaddingBytes, 100, 1000); err != nil {
		return nil, fmt.Errorf("%s: x-padding-bytes %w", p.Name, err)
	}
	if x.maxEachPost, _, err = parseXHTTPRange(o.ScMaxEachPostBytes, 1000000, 1000000); err != nil {
		return nil, fmt.Errorf("%s: sc-max-each-post-bytes %w", p.Name, err)
	}
	minMs, _, err := parseXHTTPRange(o.ScMinPostsIntervalMs, 30, 30)
	if err != nil {
		return nil, fmt.Errorf("%s: sc-min-posts-interval-ms %w", p.Name, err)
	}
	x.minInterval = time.Duration(minMs) * time.Millisecond

	// 上行数据切片大小：header 默认 3000-4000，cookie 默认 2048-3072（与 xray 一致）
	defLo, defHi := 1000000, 1000000
	switch x.dataPlacement {
	case "header":
		defLo, defHi = 3000, 4000
	case "cookie":
		defLo, defHi = 2048, 3072
	}
	if x.chunkMin, x.chunkMax, err = parseXHTTPRange(o.UplinkChunkSize, defLo, defHi); err != nil {
		return nil, fmt.Errorf("%s: uplink-chunk-size %w", p.Name, err)
	}
	if x.chunkMin < 64 {
		x.chunkMin = 64
		if x.chunkMax < 64 {
			x.chunkMax = 64
		}
	}

	// XMUX：任何一项非空就启用（留空表示不限制）
	if m := o.XMux; m != nil {
		pool := &xhttpPool{x: x}
		var e error
		var lo, hi int
		if lo, hi, e = parseXHTTPRange(m.MaxConcurrency, 0, 0); e != nil {
			return nil, fmt.Errorf("%s: xmux max-concurrency %w", p.Name, e)
		}
		pool.maxConcurrency = randRange([2]int{lo, hi})
		if lo, hi, e = parseXHTTPRange(m.MaxConnections, 0, 0); e != nil {
			return nil, fmt.Errorf("%s: xmux max-connections %w", p.Name, e)
		}
		pool.maxConnections = randRange([2]int{lo, hi})
		if pool.cMaxReuseTimes[0], pool.cMaxReuseTimes[1], e = parseXHTTPRange(m.CMaxReuseTimes, 0, 0); e != nil {
			return nil, fmt.Errorf("%s: xmux c-max-reuse-times %w", p.Name, e)
		}
		if pool.hMaxRequestTimes[0], pool.hMaxRequestTimes[1], e = parseXHTTPRange(m.HMaxRequestTimes, 0, 0); e != nil {
			return nil, fmt.Errorf("%s: xmux h-max-request-times %w", p.Name, e)
		}
		if pool.hMaxReusableSecs[0], pool.hMaxReusableSecs[1], e = parseXHTTPRange(m.HMaxReusableSecs, 0, 0); e != nil {
			return nil, fmt.Errorf("%s: xmux h-max-reusable-secs %w", p.Name, e)
		}
		x.pool = pool
	}
	return x, nil
}

// normalizeXHTTPPath 与 mihomo 的 NormalizedPath 一致：空则 "/"，补前导斜杠；
// 会话号/序号放路径时必须以 "/" 结尾，否则拼接会粘在一起。
func normalizeXHTTPPath(path string, needTrailingSlash bool) string {
	if path == "" {
		path = "/"
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	if needTrailingSlash && !strings.HasSuffix(path, "/") {
		path += "/"
	}
	return path
}

// parseXHTTPRange 解析 "100-1000" / "1000000" 这类范围串，返回 [min,max]。
func parseXHTTPRange(s string, defMin, defMax int) (int, int, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return defMin, defMax, nil
	}
	if i := strings.IndexByte(s, '-'); i >= 0 {
		lo, err1 := strconv.Atoi(strings.TrimSpace(s[:i]))
		hi, err2 := strconv.Atoi(strings.TrimSpace(s[i+1:]))
		if err1 != nil || err2 != nil || lo < 0 || hi < lo {
			return 0, 0, fmt.Errorf("%q 非法", s)
		}
		return lo, hi, nil
	}
	v, err := strconv.Atoi(s)
	if err != nil || v < 0 {
		return 0, 0, fmt.Errorf("%q 非法", s)
	}
	return v, v, nil
}

func (x *XHTTP) baseHeaders() http.Header {
	h := http.Header{}
	for k, v := range x.headers {
		h.Set(k, v)
	}
	if h.Get("User-Agent") == "" {
		h.Set("User-Agent", defaultXHTTPUA)
	}
	if h.Get("Accept") == "" {
		h.Set("Accept", "*/*")
	}
	return h
}

// applyPadding 写填充。两种模式（服务端 ExtractXPaddingFromRequest 的两个分支）：
//
//   - 默认：Referer: <原 URL>?x_padding=<填充>（服务端只看长度是否落在 x-padding-bytes 内）
//   - obfs：按 x-padding-placement 放进 header / queryInHeader / cookie / query，键名用 x-padding-key
//
// 填充方法（服务端 IsPaddingValid 按方法校验）：
//   - 空 / repeat-x：按**字符数**校验，repeat-x 直接用 'X' 重复（HPACK 里 X 是 8 bit，线上长度不变）
//   - tokenish：按 **HPACK Huffman 编码后的字节数**校验（±2 容差），所以必须自己调长度
func (x *XHTTP) applyPadding(req *http.Request, rawURL string) {
	n := x.padMin
	if x.padMax > x.padMin {
		n += randIntn(x.padMax - x.padMin + 1)
	}
	value := x.generatePadding(n)
	if value == "" {
		return
	}
	if !x.padObfs {
		u, err := url.Parse(rawURL)
		if err != nil {
			return
		}
		u.RawQuery = "x_padding=" + value
		req.Header.Set("Referer", u.String())
		return
	}
	switch x.padPlacement {
	case "header":
		req.Header.Set(x.padHeader, value)
	case "queryinheader":
		u, err := url.Parse(rawURL)
		if err != nil {
			return
		}
		u.RawQuery = x.padKey + "=" + value
		req.Header.Set(x.padHeader, u.String())
	case "cookie":
		req.AddCookie(&http.Cookie{Name: x.padKey, Value: value, Path: "/"})
	case "query":
		q := req.URL.Query()
		q.Set(x.padKey, value)
		req.URL.RawQuery = q.Encode()
	}
}

// generatePadding 按 x-padding-method 生成填充串。
func (x *XHTTP) generatePadding(length int) string {
	if length <= 0 {
		return ""
	}
	switch x.padMethod {
	case "repeat-x":
		return strings.Repeat("X", length)
	case "tokenish":
		return tokenishPadding(length)
	default:
		return randomXHTTPPadding(length)
	}
}

// tokenishPadding 生成 base62 串，使其 **HPACK Huffman 编码后的长度** 贴近 target（±2）。
// 服务端对 tokenish 就是按 Huffman 长度校验的，随便塞随机串会被判无效直接 400。
func tokenishPadding(target int) string {
	const avgHuffmanBytesPerCharBase62 = 0.8
	n := int(math.Ceil(float64(target) / avgHuffmanBytesPerCharBase62))
	if n < 1 {
		n = 1
	}
	s := randomXHTTPPadding(n)
	adjust := byte('X')
	for i := 0; i < 150; i++ {
		cur := int(hpack.HuffmanEncodeLength(s))
		diff := cur - target
		if diff >= -2 && diff <= 2 {
			return s
		}
		if diff < 0 {
			s += string(adjust)
			if adjust == 'X' {
				adjust = 'Z'
			} else {
				adjust = 'X'
			}
		} else {
			if len(s) <= 1 {
				return s
			}
			s = s[:len(s)-1]
		}
	}
	return s
}

const xhttpPadCharset = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

func randomXHTTPPadding(n int) string {
	if n <= 0 {
		return ""
	}
	b := make([]byte, n)
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		for i := range b {
			b[i] = xhttpPadCharset[i%len(xhttpPadCharset)]
		}
		return string(b)
	}
	for i, c := range buf {
		b[i] = xhttpPadCharset[int(c)%len(xhttpPadCharset)]
	}
	return string(b)
}

// fillUplinkData 按 uplink-data-placement 把 payload 写进 header 或 cookie。
// 编码是 base64 RawURL，切片键名：header 是 {key}-{i}，cookie 是 {key}_{i}，从 0 连续编号，
// 服务端按序号读到空为止。
func (x *XHTTP) fillUplinkData(req *http.Request, payload []byte) {
	enc := base64.RawURLEncoding.EncodeToString(payload)
	for i := 0; len(enc) > 0; i++ {
		size := x.chunkMin
		if x.chunkMax > x.chunkMin {
			size += randIntn(x.chunkMax - x.chunkMin + 1)
		}
		if size > len(enc) {
			size = len(enc)
		}
		chunk := enc[:size]
		enc = enc[size:]
		if x.dataPlacement == "cookie" {
			req.AddCookie(&http.Cookie{Name: fmt.Sprintf("%s_%d", x.dataKey, i), Value: chunk, Path: "/"})
		} else {
			req.Header.Set(fmt.Sprintf("%s-%d", x.dataKey, i), chunk)
		}
	}
}

func appendXHTTPPath(path, value string) string {
	if strings.HasSuffix(path, "/") {
		return path + value
	}
	return path + "/" + value
}

// applyMeta 把会话号 / 序号按 placement 写进请求。
func (x *XHTTP) applyMeta(req *http.Request, session, seq string) {
	if session != "" {
		switch x.sessionPlacement {
		case "path":
			req.URL.Path = appendXHTTPPath(req.URL.Path, session)
		case "query":
			q := req.URL.Query()
			q.Set(x.sessionKey, session)
			req.URL.RawQuery = q.Encode()
		case "header":
			req.Header.Set(x.sessionKey, session)
		case "cookie":
			req.AddCookie(&http.Cookie{Name: x.sessionKey, Value: session})
		}
	}
	if seq != "" {
		switch x.seqPlacement {
		case "path":
			req.URL.Path = appendXHTTPPath(req.URL.Path, seq)
		case "query":
			q := req.URL.Query()
			q.Set(x.seqKey, seq)
			req.URL.RawQuery = q.Encode()
		case "header":
			req.Header.Set(x.seqKey, seq)
		case "cookie":
			req.AddCookie(&http.Cookie{Name: x.seqKey, Value: seq})
		}
	}
}

func newXHTTPSessionID() string {
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		return strconv.FormatInt(time.Now().UnixNano(), 36)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// dialSecure 建一条到服务端、已经完成 TLS / REALITY 握手的连接。
func (x *XHTTP) dialSecure(ctx context.Context) (net.Conn, error) {
	raw, err := x.dial(ctx, &x.dialer, "tcp", x.server)
	if err != nil {
		return nil, fmt.Errorf("%s: 连接服务端 %s 失败: %w", x.tag, x.server, err)
	}
	if x.reality != nil {
		c, rerr := handshakeReality(ctx, raw, *x.reality)
		if rerr != nil {
			raw.Close()
			return nil, rerr
		}
		return c, nil
	}
	if !x.tls {
		return raw, nil
	}
	alpn := []string{"h2"}
	if !x.wantH2 {
		alpn = []string{"http/1.1"}
	}
	c, terr := handshakeTLSALPN(ctx, raw, x.sni, x.fp, x.skipVerify, alpn)
	if terr != nil {
		raw.Close()
		return nil, dbgErr("TLS 握手", terr)
	}
	return c, nil
}

// xhttpEntry 是一条（或一组）可复用的传输层：标准库的 http.Transport 自己会池化连接，
// h2 下同一条连接还能并发跑多条流。XMUX 就是在这层做"什么时候复用、什么时候换新"。
type xhttpEntry struct {
	tr http.RoundTripper

	mu    sync.Mutex
	conns []net.Conn

	// h3 走 QUIC：连接与 socket 要自己收口（http3.Transport 只管请求，不管 socket 生命周期）
	qconns []*quic.Conn
	qtrs   []*quic.Transport
	qudps  []net.PacketConn

	openUsage     int
	leftRequests  int
	reuseCount    int
	maxReuseTimes int
	unreusableAt  time.Time
	closed        bool
}

func (e *xhttpEntry) track(c net.Conn) {
	e.mu.Lock()
	e.conns = append(e.conns, c)
	e.mu.Unlock()
}

func (e *xhttpEntry) trackQUIC(c *quic.Conn, tr *quic.Transport, pc net.PacketConn) {
	e.mu.Lock()
	e.qconns = append(e.qconns, c)
	e.qtrs = append(e.qtrs, tr)
	e.qudps = append(e.qudps, pc)
	e.mu.Unlock()
}

func (e *xhttpEntry) firstConn() net.Conn {
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.conns) > 0 {
		return e.conns[0]
	}
	return nil
}

// closeAll 关掉传输层与它建过的所有连接。
func (e *xhttpEntry) closeAll() {
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return
	}
	e.closed = true
	conns := e.conns
	qconns := e.qconns
	qtrs := e.qtrs
	qudps := e.qudps
	e.conns, e.qconns, e.qtrs, e.qudps = nil, nil, nil, nil
	e.mu.Unlock()

	if c, ok := e.tr.(interface{ CloseIdleConnections() }); ok {
		c.CloseIdleConnections()
	}
	if c, ok := e.tr.(io.Closer); ok {
		_ = c.Close()
	}
	for _, c := range conns {
		_ = c.Close()
	}
	for _, c := range qconns {
		_ = c.CloseWithError(0, "")
	}
	for _, tr := range qtrs {
		_ = tr.Close()
	}
	for _, pc := range qudps {
		_ = pc.Close()
	}
}

// xhttpPool 实现 XMUX：并发上限、连接数上限、每条连接的复用次数 / 请求数 / 寿命。
// 语义照 mihomo transport/xhttp/reuse.go：留空（0）表示不限制。
type xhttpPool struct {
	x  *XHTTP
	h2 bool

	maxConcurrency   int
	maxConnections   int
	cMaxReuseTimes   [2]int
	hMaxRequestTimes [2]int
	hMaxReusableSecs [2]int

	mu      sync.Mutex
	entries []*xhttpEntry
}

func (p *xhttpPool) newEntryLocked(now time.Time) *xhttpEntry {
	e := &xhttpEntry{}
	e.tr = p.newTransport(e)
	if p.hMaxRequestTimes[1] > 0 {
		e.leftRequests = randRange(p.hMaxRequestTimes)
	} else {
		e.leftRequests = 1<<30 - 1
	}
	if p.hMaxReusableSecs[1] > 0 {
		e.unreusableAt = now.Add(time.Duration(randRange(p.hMaxReusableSecs)) * time.Second)
	}
	if p.cMaxReuseTimes[1] > 0 {
		e.maxReuseTimes = randRange(p.cMaxReuseTimes)
	}
	p.entries = append(p.entries, e)
	return e
}

func (p *xhttpPool) newTransport(e *xhttpEntry) http.RoundTripper {
	if p.x.h3 {
		return &h3Transport{t: &http3.Transport{
			QUICConfig: &quic.Config{
				MaxIdleTimeout:     30 * time.Second,
				KeepAlivePeriod:    10 * time.Second,
				MaxIncomingStreams: -1, // 服务端不许开双向流（RFC 9114 §6.1）
			},
			Dial: func(ctx context.Context, _ string, _ *tls.Config, cfg *quic.Config) (*quic.Conn, error) {
				return p.x.dialQUIC(ctx, e, cfg)
			},
			DisableCompression: true,
		}}
	}
	protos := new(http.Protocols)
	if p.h2 {
		protos.SetUnencryptedHTTP2(true)
	}
	return &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			c, err := p.x.dialSecure(ctx)
			if err != nil {
				return nil, err
			}
			n := xhttpSecureDials.Add(1)
			dbg("xhttp 传输层新建连接 #%d (h2=%v)", n, p.h2)
			e.track(c)
			return c, nil
		},
		Protocols:          protos,
		DisableCompression: true,
		IdleConnTimeout:    xhttpIdleTimeout,
	}
}

// dialQUIC 给 h3 承载拨号：自己解析、自建 UDP socket 与 quic.Transport，并登记到条目上，
// 这样 XMUX 回收条目时能把 QUIC 连接和 socket 一起收掉。
func (x *XHTTP) dialQUIC(ctx context.Context, e *xhttpEntry, cfg *quic.Config) (*quic.Conn, error) {
	if x.fn != nil {
		// dialer-proxy 只能接管 TCP 拨号；QUIC 走 UDP，套不进去，必须报错而不是静默直连
		return nil, fmt.Errorf("%s: dialer-proxy 不支持 xhttp 的 h3（QUIC 建在 UDP 上）", x.tag)
	}
	host, portStr, err := net.SplitHostPort(x.server)
	if err != nil {
		return nil, fmt.Errorf("%s: 服务端地址 %q 非法: %w", x.tag, x.server, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return nil, fmt.Errorf("%s: 服务端端口 %q 非法: %w", x.tag, portStr, err)
	}
	ip := net.ParseIP(host)
	if ip == nil {
		// 必须用 netx.Resolve：TUN 下系统解析器会把 DNS 送进 TUN，直接成环
		ips, rerr := netx.Resolve(ctx, host)
		if rerr != nil || len(ips) == 0 {
			return nil, fmt.Errorf("%s: 解析 %s 失败: %v", x.tag, host, rerr)
		}
		ip = net.IP(ips[0].AsSlice())
	}

	udp, err := netx.ListenUDP()
	if err != nil {
		return nil, fmt.Errorf("%s: 创建 UDP socket 失败: %w", x.tag, err)
	}
	tr := &quic.Transport{Conn: udp}
	tlsCfg := &tls.Config{
		ServerName:         x.sni,
		NextProtos:         []string{"h3"},
		InsecureSkipVerify: x.skipVerify,
		MinVersion:         tls.VersionTLS13,
	}
	conn, err := tr.Dial(ctx, &net.UDPAddr{IP: ip, Port: port}, tlsCfg, cfg)
	if err != nil {
		_ = tr.Close()
		_ = udp.Close()
		return nil, fmt.Errorf("%s: QUIC 握手失败（%s）: %w", x.tag, x.server, err)
	}
	n := xhttpSecureDials.Add(1)
	dbg("xhttp 传输层新建 QUIC 连接 #%d (h3)", n)
	e.trackQUIC(conn, tr, udp)
	return conn, nil
}

func (p *xhttpPool) cleanupLocked(now time.Time) {
	kept := p.entries[:0]
	for _, e := range p.entries {
		if e.closed {
			continue
		}
		if e.leftRequests <= 0 && e.openUsage == 0 {
			e.closeAll()
			continue
		}
		if !e.unreusableAt.IsZero() && now.After(e.unreusableAt) && e.openUsage == 0 {
			e.closeAll()
			continue
		}
		kept = append(kept, e)
	}
	p.entries = kept
}

func (p *xhttpPool) pickLocked() *xhttpEntry {
	var best *xhttpEntry
	for _, e := range p.entries {
		if e.closed || e.leftRequests <= 0 {
			continue
		}
		if e.maxReuseTimes > 0 && e.reuseCount >= e.maxReuseTimes {
			continue
		}
		if p.maxConcurrency > 0 && e.openUsage >= p.maxConcurrency {
			continue
		}
		if best == nil || e.openUsage < best.openUsage {
			best = e
		}
	}
	return best
}

// get 取一条可用的传输层：有富余就复用，没有就新建（受 max-connections 限制）。
func (p *xhttpPool) get() *xhttpEntry {
	now := time.Now()
	p.mu.Lock()
	defer p.mu.Unlock()
	p.cleanupLocked(now)

	var e *xhttpEntry
	if len(p.entries) > 0 && (p.maxConnections <= 0 || len(p.entries) >= p.maxConnections) {
		e = p.pickLocked()
	}
	reused := e != nil
	if e == nil {
		e = p.newEntryLocked(now)
	}
	if reused {
		e.reuseCount++
	}
	e.openUsage++
	if e.leftRequests > 0 {
		e.leftRequests--
	}
	dbg("xhttp XMUX %s 条目: entries=%d open=%d reuse=%d left=%d",
		map[bool]string{true: "复用", false: "新建"}[reused], len(p.entries), e.openUsage, e.reuseCount, e.leftRequests)
	return e
}

// release 归还一次占用；占用归零且这条连接已经"不该再用"时就关掉。
func (p *xhttpPool) release(e *xhttpEntry) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if e.openUsage > 0 {
		e.openUsage--
	}
	if e.openUsage > 0 {
		return
	}
	now := time.Now()
	if e.leftRequests <= 0 ||
		(e.maxReuseTimes > 0 && e.reuseCount >= e.maxReuseTimes) ||
		(!e.unreusableAt.IsZero() && now.After(e.unreusableAt)) {
		e.closeAll()
	}
}

func randRange(r [2]int) int {
	if r[1] <= r[0] {
		return r[0]
	}
	return r[0] + randIntn(r[1]-r[0]+1)
}

// waitReader 等响应体就绪后再放行 Read：服务端 / CDN 可能把响应头缓冲到有数据才发，
// 拨号不能阻塞在这里，否则客户端和服务端互相等到超时。
type waitReader struct {
	once sync.Once
	ch   chan struct{}
	body io.ReadCloser
	err  error
}

func newWaitReader() *waitReader { return &waitReader{ch: make(chan struct{})} }

func (w *waitReader) set(body io.ReadCloser) {
	w.body = body
	w.once.Do(func() { close(w.ch) })
}

func (w *waitReader) fail(err error) {
	if w.err == nil {
		w.err = err
	}
	w.once.Do(func() { close(w.ch) })
}

func (w *waitReader) Read(p []byte) (int, error) {
	<-w.ch
	if w.err != nil {
		return 0, w.err
	}
	return w.body.Read(p)
}

func (w *waitReader) Close() error {
	<-w.ch
	if w.body != nil {
		return w.body.Close()
	}
	return nil
}

// xhttpConn 把"下行响应体 + 上行写入器"适配成 net.Conn。
type xhttpConn struct {
	rd     *waitReader
	wr     io.Writer
	closeF func() error

	cancel context.CancelFunc
	entry  *xhttpEntry
	pool   *xhttpPool // nil = 独占一条连接，Close 时连连接一起关

	mu    sync.Mutex
	timer *time.Timer
}

func (c *xhttpConn) Read(p []byte) (int, error)  { return c.rd.Read(p) }
func (c *xhttpConn) Write(p []byte) (int, error) { return c.wr.Write(p) }

func (c *xhttpConn) Close() error {
	c.mu.Lock()
	if c.timer != nil {
		c.timer.Stop()
		c.timer = nil
	}
	c.mu.Unlock()
	if c.cancel != nil {
		c.cancel() // 掐掉在飞的请求；管道与响应体随 ctx 一起结束
	}
	var err error
	if c.closeF != nil {
		err = c.closeF()
	}
	if c.pool != nil {
		c.pool.release(c.entry)
	} else if c.entry != nil {
		c.entry.closeAll()
	}
	return err
}

func (c *xhttpConn) LocalAddr() net.Addr {
	if c.entry != nil {
		if cn := c.entry.firstConn(); cn != nil {
			return cn.LocalAddr()
		}
	}
	return nil
}

func (c *xhttpConn) RemoteAddr() net.Addr {
	if c.entry != nil {
		if cn := c.entry.firstConn(); cn != nil {
			return cn.RemoteAddr()
		}
	}
	return nil
}

// 管道与响应体都不支持 deadline：到点直接 cancel 请求（XMUX 下不能去关共享连接）。
func (c *xhttpConn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.timer != nil {
		c.timer.Stop()
		c.timer = nil
	}
	if t.IsZero() {
		return nil
	}
	d := time.Until(t)
	if d <= 0 {
		if c.cancel != nil {
			c.cancel()
		}
		return nil
	}
	c.timer = time.AfterFunc(d, func() {
		if c.cancel != nil {
			c.cancel()
		}
	})
	return nil
}

func (c *xhttpConn) SetReadDeadline(t time.Time) error  { return c.SetDeadline(t) }
func (c *xhttpConn) SetWriteDeadline(t time.Time) error { return c.SetDeadline(t) }

// decideH2 探一次 ALPN 并记住结果：REALITY 的 ALPN 由指纹决定，握手完才知道是 h2 还是
// http/1.1，传输层必须按实际协商结果建，否则 h2c prior-knowledge 打过去一个字节都收不到。
func (x *XHTTP) decideH2(ctx context.Context) (bool, error) {
	if x.h3 {
		return false, nil // h3 没有 h2/h1 之分，也不需要探连接
	}
	x.h2mu.Lock()
	if x.h2Known {
		h2 := x.h2
		x.h2mu.Unlock()
		return h2, nil
	}
	x.h2mu.Unlock()

	probe, err := x.dialSecure(ctx)
	if err != nil {
		return false, err
	}
	h2 := x.wantH2
	if x.reality != nil || x.tls {
		if a := negotiatedALPN(probe); a != "" {
			h2 = a == "h2"
		}
	}
	_ = probe.Close()

	x.h2mu.Lock()
	x.h2 = h2
	x.h2Known = true
	x.h2mu.Unlock()
	return h2, nil
}

// Dial 建立一条 XHTTP 隧道流。返回的 conn 立刻可用，读方向等响应头到了再放行。
// Close 关掉池里所有条目：TCP 连接、QUIC 连接 / transport / UDP socket 一起收。
// 快照退休（热重载）或进程退出时必须调用，否则每轮重载都会漏一批连接和 socket。
func (p *xhttpPool) Close() {
	p.mu.Lock()
	entries := p.entries
	p.entries = nil
	p.mu.Unlock()
	for _, e := range entries {
		e.closeAll()
	}
}

// Close 释放 XHTTP 持有的池化资源。VLESS / VMess 的 Close 会转调这里。
func (x *XHTTP) Close() error {
	if x.pool != nil {
		x.pool.Close()
	}
	return nil
}

func (x *XHTTP) Dial(ctx context.Context) (net.Conn, error) {
	h2, err := x.decideH2(ctx)
	if err != nil {
		return nil, err
	}

	var entry *xhttpEntry
	if x.pool != nil {
		x.pool.h2 = h2
		entry = x.pool.get()
	} else {
		// 不启用 XMUX：每条流独占一条传输层，Close 时连连接一起关
		p := &xhttpPool{x: x, h2: h2}
		entry = p.newEntryLocked(time.Now())
		entry.openUsage = 1
	}

	sctx, cancel := context.WithCancel(context.Background())
	conn := &xhttpConn{cancel: cancel, entry: entry, pool: x.pool}

	switch x.mode {
	case "stream-one":
		return x.dialStreamOne(sctx, conn, entry.tr)
	case "stream-up":
		return x.dialStreamUp(sctx, conn, entry.tr)
	default:
		return x.dialPacketUp(sctx, conn, entry.tr)
	}
}

func (x *XHTTP) newRequest(ctx context.Context, method, session, seq string, body io.Reader) *http.Request {
	scheme := "http"
	if x.h3 {
		scheme = "https" // http3.Transport 只接受 https
	}
	u := url.URL{Scheme: scheme, Host: x.host, Path: x.path}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), body)
	if err != nil {
		return nil
	}
	req.Host = x.host
	req.Header = x.baseHeaders()
	x.applyPadding(req, u.String())
	x.applyMeta(req, session, seq)
	return req
}

func (x *XHTTP) dialStreamOne(ctx context.Context, conn *xhttpConn, tr http.RoundTripper) (net.Conn, error) {
	pr, pw := io.Pipe()
	req := x.newRequest(ctx, x.uplinkMethod, "", "", pr)
	if req == nil {
		_ = pr.Close()
		_ = pw.Close()
		conn.Close()
		return nil, fmt.Errorf("%s: xhttp 构造请求失败", x.tag)
	}
	req.ContentLength = -1
	if !x.noGRPCHeader {
		req.Header.Set("Content-Type", "application/grpc")
	}
	rd := newWaitReader()
	go func() {
		resp, err := tr.RoundTrip(req)
		if err != nil {
			rd.fail(fmt.Errorf("xhttp stream-one: %w", err))
			_ = pw.CloseWithError(err)
			return
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			_ = resp.Body.Close()
			e := fmt.Errorf("xhttp stream-one: 服务端返回 %s", resp.Status)
			rd.fail(e)
			_ = pw.CloseWithError(e)
			return
		}
		rd.set(resp.Body)
	}()
	conn.rd = rd
	conn.wr = pw
	conn.closeF = func() error {
		_ = pr.Close()
		_ = pw.Close()
		return nil
	}
	return conn, nil
}

func (x *XHTTP) dialStreamUp(ctx context.Context, conn *xhttpConn, tr http.RoundTripper) (net.Conn, error) {
	session := newXHTTPSessionID()

	// 下行：GET，带会话号
	dlReq := x.newRequest(ctx, http.MethodGet, session, "", nil)
	if dlReq == nil {
		conn.Close()
		return nil, fmt.Errorf("%s: xhttp 构造下载请求失败", x.tag)
	}
	rd := newWaitReader()
	go func() {
		resp, err := tr.RoundTrip(dlReq)
		if err != nil {
			rd.fail(fmt.Errorf("xhttp stream-up 下载: %w", err))
			return
		}
		if resp.StatusCode != http.StatusOK {
			_ = resp.Body.Close()
			rd.fail(fmt.Errorf("xhttp stream-up 下载: 服务端返回 %s", resp.Status))
			return
		}
		rd.set(resp.Body)
	}()

	// 上行：流式 body
	pr, pw := io.Pipe()
	upReq := x.newRequest(ctx, x.uplinkMethod, session, "", pr)
	if upReq == nil {
		_ = pr.Close()
		_ = pw.Close()
		conn.Close()
		return nil, fmt.Errorf("%s: xhttp 构造上传请求失败", x.tag)
	}
	upReq.ContentLength = -1
	if !x.noGRPCHeader {
		upReq.Header.Set("Content-Type", "application/grpc")
	}
	go func() {
		resp, err := tr.RoundTrip(upReq)
		if err != nil {
			_ = pw.CloseWithError(err)
			return
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, resp.Body)
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			_ = pw.CloseWithError(fmt.Errorf("xhttp stream-up 上传: 服务端返回 %s", resp.Status))
		}
	}()

	conn.rd = rd
	conn.wr = pw
	conn.closeF = func() error {
		_ = pr.Close()
		_ = pw.Close()
		return nil
	}
	return conn, nil
}

func (x *XHTTP) dialPacketUp(ctx context.Context, conn *xhttpConn, tr http.RoundTripper) (net.Conn, error) {
	session := newXHTTPSessionID()

	dlReq := x.newRequest(ctx, http.MethodGet, session, "", nil)
	if dlReq == nil {
		conn.Close()
		return nil, fmt.Errorf("%s: xhttp 构造下载请求失败", x.tag)
	}
	rd := newWaitReader()
	go func() {
		resp, err := tr.RoundTrip(dlReq)
		if err != nil {
			rd.fail(fmt.Errorf("xhttp packet-up 下载: %w", err))
			return
		}
		if resp.StatusCode != http.StatusOK {
			_ = resp.Body.Close()
			rd.fail(fmt.Errorf("xhttp packet-up 下载: 服务端返回 %s", resp.Status))
			return
		}
		rd.set(resp.Body)
	}()

	w := &packetUpWriter{
		ctx:      ctx,
		x:        x,
		tr:       tr,
		session:  session,
		maxEach:  x.maxEachPost,
		interval: x.minInterval,
	}
	conn.rd = rd
	conn.wr = w
	conn.closeF = func() error {
		w.Close()
		return nil
	}
	return conn, nil
}

// packetUpWriter 把上行数据按 sc-max-each-post-bytes 切片、逐片 POST，序号从 0 递增。
// 小数据用定时器合并（sc-min-posts-interval-ms），避免每个 Write 都发一个请求。
type packetUpWriter struct {
	ctx      context.Context
	x        *XHTTP
	tr       http.RoundTripper
	session  string
	maxEach  int
	interval time.Duration

	mu       sync.Mutex
	cond     *sync.Cond
	seq      uint64
	buf      []byte
	timer    *time.Timer
	flushErr error
	closed   bool
}

func (w *packetUpWriter) Write(b []byte) (int, error) {
	total := len(b)
	if w.cond == nil {
		w.cond = sync.NewCond(&w.mu)
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	for len(b) > 0 {
		if w.flushErr != nil {
			return 0, w.flushErr
		}
		space := w.maxEach - len(w.buf)
		if space <= 0 {
			if err := w.flushLocked(); err != nil {
				return 0, err
			}
			continue
		}
		n := space
		if n > len(b) {
			n = len(b)
		}
		w.buf = append(w.buf, b[:n]...)
		b = b[n:]
		if len(w.buf) >= w.maxEach {
			if err := w.flushLocked(); err != nil {
				return 0, err
			}
		} else if w.timer == nil {
			w.timer = time.AfterFunc(w.interval, w.flush)
		}
	}
	return total, nil
}

func (w *packetUpWriter) flush() {
	if w.cond == nil {
		w.cond = sync.NewCond(&w.mu)
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.timer != nil {
		w.timer.Stop()
		w.timer = nil
	}
	if w.flushErr != nil || len(w.buf) == 0 {
		return
	}
	if err := w.postLocked(w.buf); err != nil {
		w.flushErr = err
	}
	w.buf = w.buf[:0]
	if w.cond != nil {
		w.cond.Broadcast()
	}
}

func (w *packetUpWriter) flushLocked() error {
	if w.timer != nil {
		w.timer.Stop()
		w.timer = nil
	}
	if len(w.buf) == 0 {
		return nil
	}
	err := w.postLocked(w.buf)
	w.buf = w.buf[:0]
	if err != nil {
		w.flushErr = err
	}
	return err
}

func (w *packetUpWriter) postLocked(data []byte) error {
	seq := strconv.FormatUint(w.seq, 10)
	w.seq++
	var body io.Reader = bytes.NewReader(data)
	if w.x.dataPlacement != "body" {
		body = nil // header / cookie 放置时请求体必须是空的
	}
	req := w.x.newRequest(w.ctx, w.x.uplinkMethod, w.session, seq, body)
	if req == nil {
		return fmt.Errorf("xhttp packet-up: 构造请求失败")
	}
	if w.x.dataPlacement == "body" {
		req.ContentLength = int64(len(data))
	} else {
		req.ContentLength = 0
		w.x.fillUplinkData(req, data)
	}
	resp, err := w.tr.RoundTrip(req)
	if err != nil {
		return fmt.Errorf("xhttp packet-up: %w", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("xhttp packet-up: 服务端返回 %s", resp.Status)
	}
	return nil
}

func (w *packetUpWriter) Close() {
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return
	}
	w.closed = true
	w.mu.Unlock()
	done := make(chan struct{})
	go func() {
		defer close(done)
		w.flush()
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
	}
}
