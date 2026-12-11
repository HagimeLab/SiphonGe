package config

import (
	"fmt"
	"os"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// Load 读取并解析一份 Clash/mihomo 配置。
// 容错原则：单个节点解析失败不导致整份配置失败；缺失关键字段只记录告警。
func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(b)
}

// Parse 从字节解析配置。
func Parse(b []byte) (*Config, error) {
	var raw struct {
		Port               int     `yaml:"port"`
		SocksPort          int     `yaml:"socks-port"`
		MixedPort          int     `yaml:"mixed-port"`
		RedirPort          int     `yaml:"redir-port"`
		AllowLan           bool    `yaml:"allow-lan"`
		BindAddress        *string `yaml:"bind-address"`
		Mode               string  `yaml:"mode"`
		LogLevel           string  `yaml:"log-level"`
		ExternalController string  `yaml:"external-controller"`
		Secret             string  `yaml:"secret"`
		IPv6               bool    `yaml:"ipv6"`

		// authentication 是入站的 "user:pass" 列表（mihomo 同名字段）。
		// 支持 SOCKS5 用户名/密码（RFC 1929）与 HTTP Basic（Proxy-Authorization）。
		// 用 []any 收：YAML 里写 `- alice:`（没引号、密码为空）会被解析成 map，不能因此整份配置失败。
		Authentication []any `yaml:"authentication"`

		Proxies     []map[string]any `yaml:"proxies"`
		ProxyGroups []map[string]any `yaml:"proxy-groups"`
		Rules       []any            `yaml:"rules"`

		RuleProviders  map[string]map[string]any `yaml:"rule-providers"`
		ProxyProviders map[string]map[string]any `yaml:"proxy-providers"`

		DNS map[string]any `yaml:"dns"`

		Sniffer map[string]any `yaml:"sniffer"`
	}
	if err := yaml.Unmarshal(b, &raw); err != nil {
		return nil, fmt.Errorf("yaml 解析失败: %w", err)
	}

	c := &Config{
		Port:               raw.Port,
		SocksPort:          raw.SocksPort,
		MixedPort:          raw.MixedPort,
		RedirPort:          raw.RedirPort,
		AllowLan:           raw.AllowLan,
		Mode:               raw.Mode,
		LogLevel:           raw.LogLevel,
		ExternalController: raw.ExternalController,
		Secret:             raw.Secret,
		IPv6:               raw.IPv6,
		DNS:                raw.DNS,
		SnifferRaw:         raw.Sniffer,
	}
	// bind-address 用指针收：要能区分"没写"（allow-lan 时按 mihomo 听 0.0.0.0）
	// 与"写了 127.0.0.1"（只回环）。
	if raw.BindAddress != nil {
		c.BindAddress = *raw.BindAddress
		c.BindAddressSet = true
	}
	// authentication: "user:pass"；格式不对的项只记告警并跳过（不拖垮整份配置），
	// 但只要有格式错误就说明用户在配鉴权、别静默变成"无鉴权开放代理"，所以整体置空由调用方决定是否放行。
	c.Authentication = parseAuthentication(raw.Authentication, &c.Stats)
	c.DNSOpts = parseDNSConfig(c.DNS, &c.Stats)
	if len(raw.Sniffer) > 0 {
		c.Sniffer = parseSniffer(raw.Sniffer, &c.Stats)
		c.HasSniffer = true
	}
	if c.Mode == "" {
		c.Mode = "rule"
	}
	if c.BindAddress == "" {
		c.BindAddress = "127.0.0.1"
	}

	for _, m := range raw.Proxies {
		p, err := parseProxy(m)
		if err != nil {
			c.Stats.ProxyFailed++
			if len(c.Stats.Warnings) < 20 {
				c.Stats.Warnings = append(c.Stats.Warnings, fmt.Sprintf("proxy 解析失败: %v", err))
			}
			continue
		}
		c.Proxies = append(c.Proxies, p)
		c.Stats.Proxies++
	}

	for _, m := range raw.ProxyGroups {
		g := ProxyGroup{
			Name:                str(m, "name"),
			Type:                strings.ToLower(str(m, "type")),
			URL:                 str(m, "url"),
			Interval:            num(m, "interval"),
			Timeout:             num(m, "timeout"),
			Tolerance:           num(m, "tolerance"),
			Use:                 strList(m["use"]),
			IncludeAll:          boolean(m, "include-all"),
			IncludeAllProviders: boolean(m, "include-all-providers"),
			Filter:              str(m, "filter"),
			ExcludeFilter:       str(m, "exclude-filter"),
			ExcludeType:         str(m, "exclude-type"),
			Strategy:            strings.ToLower(str(m, "strategy")),
		}
		g.Proxies = append(g.Proxies, strList(m["proxies"])...)
		c.ProxyGroups = append(c.ProxyGroups, g)
		c.Stats.Groups++
	}

	for _, r := range raw.Rules {
		s := fmt.Sprint(r)
		if s == "" || s == "<nil>" {
			continue
		}
		c.Rules = append(c.Rules, s)
		c.Stats.Rules++
	}

	for name, m := range raw.RuleProviders {
		c.RuleProviders = mergeMap(c.RuleProviders, name, RuleProvider{
			Type:     str(m, "type"),
			Behavior: str(m, "behavior"),
			URL:      str(m, "url"),
			Path:     str(m, "path"),
			Format:   str(m, "format"),
			// interval 必须在解析期就拿到：provider.RuleManager 的刷新周期
			// 直接读 Spec.Interval（秒），漏了这一项会让用户写的 interval 全部
			// 落到 6 小时默认值。
			Interval: num(m, "interval"),
		})
		c.Stats.RuleProviders++
	}
	for name, m := range raw.ProxyProviders {
		c.ProxyProviders = mergeMap(c.ProxyProviders, name, ProxyProvider{
			Type:          str(m, "type"),
			URL:           str(m, "url"),
			Path:          str(m, "path"),
			Interval:      num(m, "interval"),
			Filter:        str(m, "filter"),
			ExcludeFilter: str(m, "exclude-filter"),
			ExcludeType:   str(m, "exclude-type"),
			Override:      parseProviderOverride(m),
			HealthCheck:   parseHealthCheck(m),
		})
		c.Stats.ProxyProviders++
	}

	return c, nil
}

func mergeMap[V any](m map[string]V, k string, v V) map[string]V {
	if m == nil {
		m = make(map[string]V, 8)
	}
	m[k] = v
	return m
}

func parseProxy(m map[string]any) (Proxy, error) {
	p := Proxy{
		Name:           str(m, "name"),
		Type:           strings.ToLower(str(m, "type")),
		Server:         str(m, "server"),
		Port:           num(m, "port"),
		UUID:           str(m, "uuid"),
		Password:       str(m, "password"),
		Username:       firstNonEmpty(str(m, "username"), str(m, "user")),
		Cipher:         str(m, "cipher"),
		Network:        strings.ToLower(str(m, "network")),
		TLS:            boolean(m, "tls"),
		SNI:            firstNonEmpty(str(m, "servername"), str(m, "sni"), str(m, "server-name")),
		Flow:           str(m, "flow"),
		Fingerprint:    str(m, "client-fingerprint"),
		SkipCertVerify: boolean(m, "skip-cert-verify"),
		ALPN:           strList(m["alpn"]),
		DialerProxy:    str(m, "dialer-proxy"),
		Plugin:         str(m, "plugin"),
		PluginOpts:     pluginOpts(m["plugin-opts"]),
		PluginHeaders:  pluginHeaders(m["plugin-opts"]),
		Raw:            m,
	}
	if p.Name == "" {
		return p, fmt.Errorf("缺少 name")
	}
	if p.Type == "" {
		return p, fmt.Errorf("%s: 缺少 type", p.Name)
	}
	if p.Server == "" || p.Port == 0 {
		return p, fmt.Errorf("%s: 缺少 server/port", p.Name)
	}
	if p.Network == "" {
		p.Network = "tcp"
	}

	if ws, ok := m["ws-opts"].(map[string]any); ok {
		p.WS = &WSOpts{Path: str(ws, "path"), Headers: strMap(ws["headers"])}
	}
	if r, ok := m["reality-opts"].(map[string]any); ok {
		p.Reality = &RealityOpts{
			PublicKey: firstNonEmpty(str(r, "public-key"), str(r, "public_key")),
			ShortID:   firstNonEmpty(str(r, "short-id"), str(r, "short_id")),
		}
	} else if _, ok := m["reality-opts"]; ok {
		// 形如 `reality-opts:` 但为空，仍标记为 REALITY
		p.Reality = &RealityOpts{}
	}

	// 部分机场用 security: reality 标记而没有 reality-opts
	if strings.EqualFold(str(m, "security"), "reality") && p.Reality == nil {
		p.Reality = &RealityOpts{}
	}

	if p.Type == "hysteria2" || p.Type == "hy2" {
		p.Hy2 = &Hysteria2Opts{
			Ports:        firstNonEmpty(str(m, "ports"), str(m, "port-hopping")),
			Obfs:         str(m, "obfs"),
			ObfsPassword: firstNonEmpty(str(m, "obfs-password"), str(m, "obfs_password")),
			Fingerprint:  str(m, "fingerprint"),
			Up:           rateToBytes(str(m, "up")),
			Down:         rateToBytes(str(m, "down")),

			CongestionController: str(m, "congestion-controller"),
			CWND:                 num(m, "cwnd"),
			BBRProfile:           str(m, "bbr-profile"),
		}
	}
	if p.Type == "tuic" {
		p.TUIC = &TUICOpts{
			UDPRelayMode:          str(m, "udp-relay-mode"),
			HeartbeatInterval:     num(m, "heartbeat-interval"),
			MaxUDPRelayPacketSize: num(m, "max-udp-relay-packet-size"),
			DisableSNI:            boolean(m, "disable-sni"),
			ALPN:                  strList(m["alpn"]),
			ReduceRTT:             boolean(m, "reduce-rtt"),
			ZeroRTTHandshake:      boolean(m, "zero-rtt-handshake"),
			CongestionController:  str(m, "congestion-controller"),
			CWND:                  num(m, "cwnd"),
			BBRProfile:            str(m, "bbr-profile"),
		}
	}
	// mux：mihomo 写 mux: {enabled, protocol, max-connections, max-streams, only-tcp ...}
	if mx, ok := m["mux"].(map[string]any); ok {
		p.Mux = &MuxOpts{
			Enabled:        boolean(mx, "enabled"),
			Protocol:       str(mx, "protocol"),
			MaxConnections: num(mx, "max-connections"),
			MinStreams:     num(mx, "min-streams"),
			MaxStreams:     num(mx, "max-streams"),
			Padding:        boolean(mx, "padding"),
			OnlyTCP:        boolean(mx, "only-tcp"),
		}
	} else if b, ok := m["mux"].(bool); ok {
		p.Mux = &MuxOpts{Enabled: b}
	}
	if g, ok := m["grpc-opts"].(map[string]any); ok {
		p.Grpc = &GrpcOpts{
			ServiceName: firstNonEmpty(str(g, "grpc-service-name"), str(g, "service-name")),
			UserAgent:   str(g, "grpc-user-agent"),
		}
	} else if p.Network == "grpc" {
		p.Grpc = &GrpcOpts{}
	}
	if h, ok := m["h2-opts"].(map[string]any); ok {
		p.H2 = &H2Opts{
			Host: strList(h["host"]),
			Path: str(h, "path"),
		}
	} else if p.Network == "h2" {
		p.H2 = &H2Opts{}
	}
	// XHTTP：mihomo 用 xhttp-opts，老配置/部分订阅用 splithttp-opts，两边都认
	var x map[string]any
	if v, ok := m["xhttp-opts"].(map[string]any); ok {
		x = v
	} else if v, ok := m["splithttp-opts"].(map[string]any); ok {
		x = v
	}
	if x != nil {
		p.XHTTP = &XHTTPOpts{
			Host:                 str(x, "host"),
			Path:                 str(x, "path"),
			Mode:                 str(x, "mode"),
			Headers:              strMap(x["headers"]),
			NoGRPCHeader:         boolean(x, "no-grpc-header"),
			XPaddingBytes:        str(x, "x-padding-bytes"),
			XPaddingObfsMode:     boolean(x, "x-padding-obfs-mode"),
			XPaddingKey:          str(x, "x-padding-key"),
			XPaddingHeader:       str(x, "x-padding-header"),
			XPaddingPlacement:    str(x, "x-padding-placement"),
			XPaddingMethod:       str(x, "x-padding-method"),
			UplinkDataKey:        str(x, "uplink-data-key"),
			UplinkChunkSize:      str(x, "uplink-chunk-size"),
			SessionPlacement:     str(x, "session-placement"),
			SeqPlacement:         str(x, "seq-placement"),
			SessionKey:           str(x, "session-key"),
			SeqKey:               str(x, "seq-key"),
			ScMaxEachPostBytes:   str(x, "sc-max-each-post-bytes"),
			ScMinPostsIntervalMs: str(x, "sc-min-posts-interval-ms"),
			UplinkHTTPMethod:     str(x, "uplink-http-method"),
			UplinkDataPlacement:  str(x, "uplink-data-placement"),
			ALPN:                 strList(x["alpn"]),
		}
		// XMUX：mihomo 写 reuse-settings，xray 写 xmux，两边都认
		var xm map[string]any
		if v, ok := x["reuse-settings"].(map[string]any); ok {
			xm = v
		} else if v, ok := x["xmux"].(map[string]any); ok {
			xm = v
		}
		if xm != nil {
			p.XHTTP.XMux = &XMuxOpts{
				MaxConcurrency:   str(xm, "max-concurrency"),
				MaxConnections:   str(xm, "max-connections"),
				CMaxReuseTimes:   str(xm, "c-max-reuse-times"),
				HMaxRequestTimes: str(xm, "h-max-request-times"),
				HMaxReusableSecs: str(xm, "h-max-reusable-secs"),
				HKeepAlivePeriod: num(xm, "h-keep-alive-period"),
			}
		}
	} else if p.Network == "xhttp" {
		p.XHTTP = &XHTTPOpts{}
	}
	// WireGuard：mihomo 用 type: wireguard，部分订阅写 wg。
	if p.Type == "wireguard" || p.Type == "wg" {
		wg, err := parseWireGuard(m)
		if err != nil {
			return p, fmt.Errorf("%s: %w", p.Name, err)
		}
		p.WG = wg
	}
	return p, nil
}

// ParseRate 把 "100 Mbps" / "10 MB/s" 这类限速串换算成字节/秒，供分享链接解析复用。
func ParseRate(s string) int64 { return rateToBytes(s) }

// rateToBytes 把 "100 Mbps" / "50 mbps" / "10 MB/s" / 纯数字（按 Mbps）统一成字节/秒。
func rateToBytes(s string) int64 {
	s = strings.TrimSpace(strings.ToLower(s))
	if s == "" {
		return 0
	}
	mult := 1e6 / 8 // 默认按 Mbps 理解
	switch {
	case strings.Contains(s, "gbit"), strings.Contains(s, "gbps"), strings.Contains(s, "g/s"):
		mult = 1e9 / 8
	case strings.Contains(s, "mbit"), strings.Contains(s, "mbps"), strings.Contains(s, "mb/s"), strings.Contains(s, "m/s"):
		mult = 1e6 / 8
	case strings.Contains(s, "kbit"), strings.Contains(s, "kbps"), strings.Contains(s, "kb/s"), strings.Contains(s, "k/s"):
		mult = 1e3 / 8
	case strings.HasSuffix(s, "b/s"):
		mult = 1
	}
	num := strings.Map(func(r rune) rune {
		if (r >= '0' && r <= '9') || r == '.' {
			return r
		}
		return -1
	}, s)
	f, err := strconv.ParseFloat(num, 64)
	if err != nil || f <= 0 {
		return 0
	}
	return int64(f * mult)
}

// ---- 取值辅助：容忍 int/string/bool 混用 ----

func str(m map[string]any, k string) string {
	v, ok := m[k]
	if !ok || v == nil {
		return ""
	}
	switch t := v.(type) {
	case string:
		return t
	case int:
		return strconv.Itoa(t)
	case int64:
		return strconv.FormatInt(t, 10)
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	case bool:
		if t {
			return "true"
		}
		return "false"
	default:
		return fmt.Sprint(t)
	}
}

func num(m map[string]any, k string) int {
	v, ok := m[k]
	if !ok || v == nil {
		return 0
	}
	switch t := v.(type) {
	case int:
		return t
	case int64:
		return int(t)
	case float64:
		return int(t)
	case string:
		n, err := strconv.Atoi(strings.TrimSpace(t))
		if err != nil {
			return 0
		}
		return n
	default:
		return 0
	}
}

func boolean(m map[string]any, k string) bool {
	v, ok := m[k]
	if !ok || v == nil {
		return false
	}
	switch t := v.(type) {
	case bool:
		return t
	case string:
		return strings.EqualFold(t, "true") || t == "1"
	case int:
		return t != 0
	default:
		return false
	}
}

func strList(v any) []string {
	switch t := v.(type) {
	case []any:
		out := make([]string, 0, len(t))
		for _, e := range t {
			out = append(out, fmt.Sprint(e))
		}
		return out
	case []string:
		return t
	case string:
		if t == "" {
			return nil
		}
		return []string{t}
	default:
		return nil
	}
}

func strMap(v any) map[string]string {
	m, ok := v.(map[string]any)
	if !ok {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, val := range m {
		out[k] = fmt.Sprint(val)
	}
	return out
}

// optBool 区分"没写"与"写了 false"：override / health-check 需要这个能力。
func optBool(m map[string]any, k string) *bool {
	if _, ok := m[k]; !ok {
		return nil
	}
	b := boolean(m, k)
	return &b
}

// subMap 取嵌套 map，不存在或类型不对返回 nil。
func subMap(m map[string]any, k string) map[string]any {
	v, ok := m[k].(map[string]any)
	if !ok {
		return nil
	}
	return v
}

// parseProviderOverride 解析 proxy-provider 的 override 块。
func parseProviderOverride(m map[string]any) *ProviderOverride {
	om := subMap(m, "override")
	if om == nil {
		return nil
	}
	o := &ProviderOverride{
		AdditionalPrefix: str(om, "additional-prefix"),
		AdditionalSuffix: str(om, "additional-suffix"),
		DialerProxy:      firstNonEmpty(str(om, "dialer-proxy"), str(om, "dialer_proxy")),
		SkipCertVerify:   optBool(om, "skip-cert-verify"),
		UDP:              optBool(om, "udp"),
	}
	if o.AdditionalPrefix == "" && o.AdditionalSuffix == "" && o.DialerProxy == "" &&
		o.SkipCertVerify == nil && o.UDP == nil {
		return nil
	}
	return o
}

// parseHealthCheck 解析 health-check 块（provider / group 通用）。
func parseHealthCheck(m map[string]any) *HealthCheckOpts {
	hm := subMap(m, "health-check")
	if hm == nil {
		return nil
	}
	h := &HealthCheckOpts{
		Enable:   true, // mihomo 写了块就默认开
		URL:      str(hm, "url"),
		Interval: num(hm, "interval"),
		Timeout:  num(hm, "timeout"),
		Lazy:     boolean(hm, "lazy"),
	}
	if _, ok := hm["enable"]; ok {
		h.Enable = boolean(hm, "enable")
	}
	return h
}

// pluginOpts 把 plugin-opts 拍平成 map[string]string（容忍 bool / 数字）。
// headers 单独按 map 解析（见 pluginHeaders），这里必须跳过，
// 否则会被 fmt.Sprint 拍成 "map[k:v]" 这种垃圾值。
func pluginOpts(v any) map[string]string {
	m, ok := v.(map[string]any)
	if !ok {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, val := range m {
		if strings.EqualFold(k, "headers") {
			continue
		}
		out[k] = fmt.Sprint(val)
	}
	return out
}

// pluginHeaders 读 plugin-opts.headers：YAML 里正常是 map，
// 也容忍写成 "K: V" / "K=V" 的列表（有些订阅这么给）。
func pluginHeaders(v any) map[string]string {
	m, ok := v.(map[string]any)
	if !ok {
		return nil
	}
	switch h := m["headers"].(type) {
	case map[string]any:
		out := make(map[string]string, len(h))
		for k, val := range h {
			out[k] = fmt.Sprint(val)
		}
		return out
	case []any:
		out := make(map[string]string, len(h))
		for _, it := range h {
			s, ok := it.(string)
			if !ok {
				continue
			}
			k, val, ok := strings.Cut(s, ":")
			if !ok {
				k, val, ok = strings.Cut(s, "=")
			}
			if !ok {
				continue
			}
			out[strings.TrimSpace(k)] = strings.TrimSpace(val)
		}
		return out
	}
	return nil
}

func firstNonEmpty(ss ...string) string {
	for _, s := range ss {
		if s != "" {
			return s
		}
	}
	return ""
}
