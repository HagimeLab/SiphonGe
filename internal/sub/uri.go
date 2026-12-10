package sub

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/HagimeLab/SiphonGe/internal/config"
)

// 解析分享链接（vless / vmess / trojan / ss / hysteria2）。
// 目标是"够用且不瞎猜"：字段缺失就留空，让上层按默认值处理，绝不因为一个节点罢工。

// ParseURIList 解析一堆分享链接，容忍空行/注释/解析失败的个别行。
func ParseURIList(text string) ([]config.Proxy, []string, error) {
	var out []config.Proxy
	var warns []string
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
			continue
		}
		p, err := ParseURI(line)
		if err != nil {
			if len(warns) < 20 {
				warns = append(warns, err.Error())
			}
			continue
		}
		if p.Name == "" {
			p.Name = fmt.Sprintf("%s-%s:%d", strings.ToUpper(p.Type), p.Server, p.Port)
		}
		out = append(out, p)
	}
	if len(out) == 0 {
		return nil, warns, fmt.Errorf("没有解析出任何节点")
	}
	return out, warns, nil
}

// ParseURI 解析单条分享链接。
func ParseURI(s string) (config.Proxy, error) {
	switch {
	case strings.HasPrefix(s, "vless://"):
		return parseVLESS(s)
	case strings.HasPrefix(s, "vmess://"):
		return parseVMess(s)
	case strings.HasPrefix(s, "trojan://"):
		return parseTrojan(s)
	case strings.HasPrefix(s, "ss://"):
		return parseSS(s)
	case strings.HasPrefix(s, "hysteria2://"), strings.HasPrefix(s, "hy2://"):
		return parseHy2(s)
	default:
		return config.Proxy{}, fmt.Errorf("不认识的链接: %.40s", s)
	}
}

// splitHostPort 从 authority 里拆 host/port，容忍 IPv6 方括号。
func splitHostPort(s string) (string, int, error) {
	i := strings.LastIndex(s, ":")
	if i < 0 {
		return "", 0, fmt.Errorf("缺少端口: %s", s)
	}
	host := strings.Trim(s[:i], "[]")
	port, err := strconv.Atoi(s[i+1:])
	if err != nil || port <= 0 || port > 65535 {
		return "", 0, fmt.Errorf("端口非法: %s", s)
	}
	return host, port, nil
}

func qGet(q url.Values, keys ...string) string {
	for _, k := range keys {
		if v := q.Get(k); v != "" {
			return v
		}
	}
	return ""
}

func qBool(q url.Values, keys ...string) bool {
	v := strings.ToLower(qGet(q, keys...))
	return v == "1" || v == "true" || v == "yes"
}

// queryOf 解析查询串。Go 1.17 起 url.ParseQuery 会把含裸分号的键值对整对丢掉，
// 而 SIP003 的 plugin 值、个别机场的 path 里就有分号，所以先转义再解析。
func queryOf(raw string) url.Values {
	q, _ := url.ParseQuery(strings.ReplaceAll(raw, ";", "%3B"))
	return q
}

// splitList 把 "h2,http/1.1" 这类逗号分隔的查询参数拆成切片。
func splitList(s string) []string {
	var out []string
	for _, it := range strings.Split(s, ",") {
		if it = strings.TrimSpace(it); it != "" {
			out = append(out, it)
		}
	}
	return out
}

// fillTransport 把 type/host/path/sni/alpn 这类公共传输参数塞进 Proxy。
// extra 不是合法 JSON 时返回错误：静默忽略会让节点带着默认填充参数去连，
// 服务端 IsPaddingValid 不过直接 400，表现成"Clash 能连、SiphonGe 连不上"。
func fillTransport(p *config.Proxy, q url.Values) error {
	network := strings.ToLower(qGet(q, "type", "network"))
	switch network {
	case "", "tcp", "raw":
		p.Network = "tcp"
	case "ws", "websocket":
		p.Network = "ws"
	case "grpc", "gun":
		p.Network = "grpc"
	case "h2", "http":
		p.Network = "h2"
	default:
		p.Network = network
	}

	switch p.Network {
	case "grpc":
		// serviceName 必须带上：缺了会落到默认 GunService，服务端认不出这条流。
		// 老链接把 serviceName 写在 path 里，两种都认。
		p.Grpc = &config.GrpcOpts{
			ServiceName: qGet(q, "serviceName", "service-name", "path"),
			UserAgent:   qGet(q, "grpc-user-agent", "user-agent"),
		}
	case "h2":
		p.H2 = &config.H2Opts{Host: splitList(qGet(q, "host")), Path: qGet(q, "path")}
	case "xhttp":
		if p.XHTTP == nil {
			p.XHTTP = &config.XHTTPOpts{}
		}
		p.XHTTP.Mode = qGet(q, "mode")
		p.XHTTP.Path = qGet(q, "path")
		p.XHTTP.Host = qGet(q, "host")
		if a := qGet(q, "alpn"); a != "" {
			p.XHTTP.ALPN = splitList(a)
		}
		if extra := qGet(q, "extra"); extra != "" {
			if err := applyXHTTPExtra(p.XHTTP, extra); err != nil {
				return err
			}
		}
	default:
		if host := qGet(q, "host"); host != "" {
			if p.WS == nil {
				p.WS = &config.WSOpts{}
			}
			if p.WS.Headers == nil {
				p.WS.Headers = map[string]string{}
			}
			p.WS.Headers["Host"] = host
			p.WS.Path = qGet(q, "path")
		} else if path := qGet(q, "path"); path != "" {
			if p.WS == nil {
				p.WS = &config.WSOpts{}
			}
			p.WS.Path = path
		}
		if a := qGet(q, "alpn"); a != "" {
			p.ALPN = splitList(a)
		}
	}

	security := strings.ToLower(qGet(q, "security"))
	switch security {
	case "tls", "xtls":
		p.TLS = true
	case "reality":
		p.TLS = true
		p.Reality = &config.RealityOpts{
			PublicKey: qGet(q, "pbk", "public-key"),
			ShortID:   qGet(q, "sid", "short-id"),
		}
	}
	if sni := qGet(q, "sni", "peer", "servername"); sni != "" {
		p.SNI = sni
	}
	if fp := qGet(q, "fp", "client-fingerprint"); fp != "" {
		p.Fingerprint = fp
	}
	if qBool(q, "allowInsecure", "insecure", "skip-cert-verify") {
		p.SkipCertVerify = true
	}
	return nil
}

// normKey 把 key 归一化成"小写、无分隔符"，camelCase / kebab-case / snake_case 都能命中同一项。
func normKey(k string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'A' && r <= 'Z':
			return r + ('a' - 'A')
		case r == '-' || r == '_' || r == ' ':
			return -1
		}
		return r
	}, k)
}

func anyStr(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(t)
	case nil:
		return ""
	default:
		return fmt.Sprint(t)
	}
}

func anyBool(v any) bool {
	switch t := v.(type) {
	case bool:
		return t
	case string:
		return strings.EqualFold(t, "true") || t == "1"
	case float64:
		return t != 0
	default:
		return false
	}
}

func anyInt(v any) int {
	switch t := v.(type) {
	case float64:
		return int(t)
	case string:
		n, _ := strconv.Atoi(strings.TrimSpace(t))
		return n
	case bool:
		if t {
			return 1
		}
		return 0
	default:
		return 0
	}
}

func anyStrList(v any) []string {
	switch t := v.(type) {
	case []any:
		out := make([]string, 0, len(t))
		for _, e := range t {
			if s := anyStr(e); s != "" {
				out = append(out, s)
			}
		}
		return out
	case string:
		return splitList(t)
	default:
		return nil
	}
}

func anyStrMap(v any) map[string]string {
	m, ok := v.(map[string]any)
	if !ok {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, val := range m {
		out[k] = anyStr(val)
	}
	return out
}

// applyXHTTPExtra 把分享链接里的 extra（Xray 的 xhttpSettings JSON）映射进 XHTTPOpts。
// SiphonGe 不认识的 key 直接忽略；需要它们的服务端会拒绝连接，不会静默走默认值。
func applyXHTTPExtra(o *config.XHTTPOpts, raw string) error {
	var m map[string]any
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		return fmt.Errorf("xhttp extra 不是合法 JSON: %w", err)
	}
	n := make(map[string]any, len(m))
	for k, v := range m {
		n[normKey(k)] = v
	}
	g := func(keys ...string) any {
		for _, k := range keys {
			if v, ok := n[normKey(k)]; ok && v != nil {
				return v
			}
		}
		return nil
	}
	setStr := func(dst *string, keys ...string) {
		if v := g(keys...); v != nil {
			if s := anyStr(v); s != "" {
				*dst = s
			}
		}
	}
	setBool := func(dst *bool, keys ...string) {
		if v := g(keys...); v != nil {
			*dst = anyBool(v)
		}
	}

	setStr(&o.Host, "host")
	setStr(&o.Path, "path")
	setStr(&o.Mode, "mode")
	setStr(&o.XPaddingBytes, "xPaddingBytes")
	setBool(&o.XPaddingObfsMode, "xPaddingObfsMode")
	setStr(&o.XPaddingKey, "xPaddingKey")
	setStr(&o.XPaddingHeader, "xPaddingHeader")
	setStr(&o.XPaddingPlacement, "xPaddingPlacement")
	setStr(&o.XPaddingMethod, "xPaddingMethod")
	setStr(&o.UplinkDataKey, "uplinkDataKey")
	setStr(&o.UplinkChunkSize, "uplinkChunkSize")
	setStr(&o.SessionPlacement, "sessionPlacement")
	setStr(&o.SeqPlacement, "seqPlacement")
	setStr(&o.SessionKey, "sessionKey")
	setStr(&o.SeqKey, "seqKey")
	setStr(&o.ScMaxEachPostBytes, "scMaxEachPostBytes")
	setStr(&o.ScMinPostsIntervalMs, "scMinPostsIntervalMs")
	setStr(&o.UplinkHTTPMethod, "uplinkHTTPMethod")
	setStr(&o.UplinkDataPlacement, "uplinkDataPlacement")
	setBool(&o.NoGRPCHeader, "noGRPCHeader")
	if v := g("headers"); v != nil {
		if h := anyStrMap(v); len(h) > 0 {
			o.Headers = h
		}
	}
	if v := g("alpn"); v != nil {
		if a := anyStrList(v); len(a) > 0 {
			o.ALPN = a
		}
	}
	if v := g("xmux", "reuseSettings"); v != nil {
		if xm, ok := v.(map[string]any); ok {
			o.XMux = parseXMux(xm)
		}
	}
	return nil
}

// parseXMux 解析 extra 里的 xmux（mihomo 叫 reuse-settings）。全空返回 nil = 不启用复用。
func parseXMux(m map[string]any) *config.XMuxOpts {
	n := make(map[string]any, len(m))
	for k, v := range m {
		n[normKey(k)] = v
	}
	g := func(key string) any {
		if v, ok := n[normKey(key)]; ok {
			return v
		}
		return nil
	}
	x := &config.XMuxOpts{}
	if v := g("maxConcurrency"); v != nil {
		x.MaxConcurrency = anyStr(v)
	}
	if v := g("maxConnections"); v != nil {
		x.MaxConnections = anyStr(v)
	}
	if v := g("cMaxReuseTimes"); v != nil {
		x.CMaxReuseTimes = anyStr(v)
	}
	if v := g("hMaxRequestTimes"); v != nil {
		x.HMaxRequestTimes = anyStr(v)
	}
	if v := g("hMaxReusableSecs"); v != nil {
		x.HMaxReusableSecs = anyStr(v)
	}
	if v := g("hKeepAlivePeriod"); v != nil {
		x.HKeepAlivePeriod = anyInt(v)
	}
	if *x == (config.XMuxOpts{}) {
		return nil
	}
	return x
}

// parseSIP003 解析 ss 链接的 plugin 参数（SIP003）：
// "obfs-local;obfs=http;obfs-host=www.bing.com" → ("obfs", {obfs: http, obfs-host: www.bing.com})。
// 裸开关（如 v2ray-plugin 的 tls）记成 "true"。
func parseSIP003(s string) (string, map[string]string) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", nil
	}
	parts := strings.Split(s, ";")
	name := strings.ToLower(strings.TrimSpace(parts[0]))
	switch name {
	case "obfs", "obfs-local", "simple-obfs":
		name = "obfs"
	case "v2ray-plugin", "v2ray_plugin":
		name = "v2ray-plugin"
	}
	var opts map[string]string
	for _, kv := range parts[1:] {
		kv = strings.TrimSpace(kv)
		if kv == "" {
			continue
		}
		if opts == nil {
			opts = map[string]string{}
		}
		if i := strings.Index(kv, "="); i >= 0 {
			opts[strings.ToLower(strings.TrimSpace(kv[:i]))] = strings.TrimSpace(kv[i+1:])
		} else {
			opts[strings.ToLower(kv)] = "true"
		}
	}
	return name, opts
}

func parseVLESS(s string) (config.Proxy, error) {
	u, err := url.Parse(s)
	if err != nil {
		return config.Proxy{}, err
	}
	p := config.Proxy{Type: "vless", Raw: map[string]any{}}
	p.UUID = u.User.Username()
	if p.UUID == "" {
		return p, fmt.Errorf("vless 缺少 uuid")
	}
	host, port, err := splitHostPort(u.Host)
	if err != nil {
		return p, err
	}
	p.Server, p.Port = host, port
	q := queryOf(u.RawQuery)
	if err := fillTransport(&p, q); err != nil {
		return p, err
	}
	p.Flow = qGet(q, "flow")
	p.Name = nameOf(u)
	// VLESS 的 REALITY 一般强制 TLS1.3，指纹缺省按 chrome
	if p.Reality != nil && p.Fingerprint == "" {
		p.Fingerprint = "chrome"
	}
	return p, nil
}

func parseTrojan(s string) (config.Proxy, error) {
	u, err := url.Parse(s)
	if err != nil {
		return config.Proxy{}, err
	}
	p := config.Proxy{Type: "trojan", TLS: true, Raw: map[string]any{}}
	p.Password = u.User.Username()
	if p.Password == "" {
		return p, fmt.Errorf("trojan 缺少密码")
	}
	host, port, err := splitHostPort(u.Host)
	if err != nil {
		return p, err
	}
	p.Server, p.Port = host, port
	q := queryOf(u.RawQuery)
	if err := fillTransport(&p, q); err != nil {
		return p, err
	}
	p.TLS = true // trojan 必须 TLS
	p.Name = nameOf(u)
	if p.SNI == "" {
		p.SNI = qGet(q, "sni", "peer")
	}
	if p.SNI == "" {
		p.SNI = p.Server
	}
	return p, nil
}

// parseSS 兼容 SIP002（userinfo 是 base64url(method:password)）与老式整体 base64。
func parseSS(s string) (config.Proxy, error) {
	body := strings.TrimPrefix(s, "ss://")
	var frag, query string
	if i := strings.Index(body, "#"); i >= 0 {
		frag, body = body[i+1:], body[:i]
	}
	if i := strings.Index(body, "?"); i >= 0 {
		query, body = body[i+1:], body[:i]
	}

	var methodPass, hostPort string
	if i := strings.LastIndex(body, "@"); i >= 0 {
		userinfo, hp := body[:i], body[i+1:]
		dec, err := b64Any(userinfo)
		if err != nil {
			return config.Proxy{}, fmt.Errorf("ss userinfo 解码失败: %w", err)
		}
		methodPass, hostPort = dec, hp
	} else {
		dec, err := b64Any(body)
		if err != nil {
			return config.Proxy{}, fmt.Errorf("ss 链接解码失败: %w", err)
		}
		i := strings.LastIndex(dec, "@")
		if i < 0 {
			return config.Proxy{}, fmt.Errorf("ss 链接格式不对")
		}
		methodPass, hostPort = dec[:i], dec[i+1:]
	}
	i := strings.Index(methodPass, ":")
	if i < 0 {
		return config.Proxy{}, fmt.Errorf("ss 缺少 method:password")
	}
	host, port, err := splitHostPort(hostPort)
	if err != nil {
		return config.Proxy{}, err
	}
	p := config.Proxy{
		Type:     "ss",
		Server:   host,
		Port:     port,
		Cipher:   methodPass[:i],
		Password: methodPass[i+1:],
		Network:  "tcp",
	}
	// SIP003 插件：plugin=obfs-local;obfs=http;obfs-host=...（分号在链接里通常是 %3B）
	if query != "" {
		if pl := qGet(queryOf(query), "plugin"); pl != "" {
			p.Plugin, p.PluginOpts = parseSIP003(pl)
		}
	}
	if frag != "" {
		if n, err := url.QueryUnescape(frag); err == nil {
			p.Name = n
		} else {
			p.Name = frag
		}
	}
	return p, nil
}

func parseHy2(s string) (config.Proxy, error) {
	u, err := url.Parse(s)
	if err != nil {
		return config.Proxy{}, err
	}
	p := config.Proxy{Type: "hysteria2", Raw: map[string]any{}}
	p.Password = u.User.Username()
	host, port, err := splitHostPort(u.Host)
	if err != nil {
		return p, err
	}
	p.Server, p.Port = host, port
	p.TLS = true
	q := queryOf(u.RawQuery)
	p.SNI = qGet(q, "sni", "peer")
	if p.SNI == "" {
		p.SNI = host
	}
	p.SkipCertVerify = qBool(q, "insecure")
	p.Hy2 = &config.Hysteria2Opts{
		Ports:        qGet(q, "mport", "ports"),
		Obfs:         qGet(q, "obfs"),
		ObfsPassword: qGet(q, "obfs-password"),
		Up:           config.ParseRate(qGet(q, "up")),
		Down:         config.ParseRate(qGet(q, "down")),
	}
	if fp := qGet(q, "pinSHA256", "fingerprint"); fp != "" {
		p.Hy2.Fingerprint = fp
	}
	p.Name = nameOf(u)
	return p, nil
}

// vmess 的 JSON 是"字段类型全用字符串"的那套（v2rayN 约定），容忍数字。
func parseVMess(s string) (config.Proxy, error) {
	raw := strings.TrimPrefix(s, "vmess://")
	if i := strings.IndexAny(raw, "#?"); i >= 0 {
		raw = raw[:i]
	}
	dec, err := b64Any(raw)
	if err != nil {
		return config.Proxy{}, fmt.Errorf("vmess 链接不是合法 base64: %w", err)
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(dec), &m); err != nil {
		return config.Proxy{}, fmt.Errorf("vmess JSON 解析失败: %w", err)
	}
	get := func(k string) string {
		if v, ok := m[k]; ok && v != nil {
			return strings.TrimSpace(fmt.Sprint(v))
		}
		return ""
	}
	port, _ := strconv.Atoi(get("port"))
	if get("add") == "" || port == 0 {
		return config.Proxy{}, fmt.Errorf("vmess 缺少 add/port")
	}
	p := config.Proxy{
		Type:   "vmess",
		Name:   get("ps"),
		Server: get("add"),
		Port:   port,
		UUID:   get("id"),
		Raw:    m,
	}
	cipher := get("scy")
	if cipher == "" {
		cipher = "auto"
	}
	p.Cipher = cipher
	p.Network = strings.ToLower(get("net"))
	if p.Network == "" {
		p.Network = "tcp"
	}
	p.TLS = strings.EqualFold(get("tls"), "tls")
	p.SNI = get("sni")
	if p.SNI == "" {
		p.SNI = get("host")
	}
	if fp := get("fp"); fp != "" {
		p.Fingerprint = fp
	}
	if p.Network == "ws" {
		p.WS = &config.WSOpts{Path: get("path")}
		if h := get("host"); h != "" {
			p.WS.Headers = map[string]string{"Host": h}
		}
	}
	switch p.Network {
	case "grpc", "gun":
		// v2rayN 的 vmess JSON 把 grpc 的 serviceName 放在 path 里
		p.Network = "grpc"
		p.Grpc = &config.GrpcOpts{ServiceName: get("path"), UserAgent: get("user-agent")}
	case "h2", "http":
		p.Network = "h2"
		p.H2 = &config.H2Opts{Host: splitList(get("host")), Path: get("path")}
	case "xhttp":
		p.XHTTP = &config.XHTTPOpts{Mode: get("mode"), Path: get("path"), Host: get("host")}
		if a := get("alpn"); a != "" {
			p.XHTTP.ALPN = splitList(a)
		}
		if extra := get("extra"); extra != "" {
			if err := applyXHTTPExtra(p.XHTTP, extra); err != nil {
				return p, err
			}
		}
	}
	if a := get("alpn"); a != "" && p.Network != "xhttp" {
		p.ALPN = splitList(a)
	}
	if get("aid") != "" && get("aid") != "0" {
		// alterId != 0 走的是老式 VMess AEAD 关掉的分支，v2ray 已废弃
		return p, fmt.Errorf("vmess %s 的 alterId=%s 不受支持（请用 alterId=0）", p.Name, get("aid"))
	}
	return p, nil
}

func nameOf(u *url.URL) string {
	if u.Fragment == "" {
		return ""
	}
	if n, err := url.QueryUnescape(u.Fragment); err == nil {
		return n
	}
	return u.Fragment
}

// b64Any 兼容标准/URL-safe、带或不带 padding 的 base64。
func b64Any(s string) (string, error) {
	s = strings.TrimSpace(s)
	s = strings.TrimRight(s, "=")
	var lastErr error
	for _, enc := range []*base64.Encoding{
		base64.RawURLEncoding,
		base64.RawStdEncoding,
	} {
		if b, err := enc.DecodeString(s); err == nil {
			return string(b), nil
		} else {
			lastErr = err
		}
	}
	return "", lastErr
}
