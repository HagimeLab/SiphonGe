package config

// Proxy 是一个代理节点的规范化表示。
// 不同协议的字段差异很大，公共字段走明确定义，其余保留在 Raw 里供对应协议解析。
type Proxy struct {
	Name   string
	Type   string
	Server string
	Port   int

	// 认证
	UUID     string
	Password string
	Cipher   string
	Username string // socks5 / http 出站的用户名（链式代理常用）

	// 传输层
	Network        string // tcp | ws | grpc | h2
	TLS            bool
	SNI            string
	Flow           string
	Fingerprint    string // client-fingerprint
	SkipCertVerify bool
	// ALPN 是节点级 ALPN（tls / ws / grpc / h2 用）。xhttp 的 ALPN 归 XHTTP.ALPN，
	// 因为 XHTTP 要按 ALPN 决定 HTTP 版本甚至是否走 QUIC，必须和传输参数放一起。
	ALPN []string
	// DialerProxy 是 mihomo 的 dialer-proxy：把这条连接的底层拨号交给另一个节点或策略组。
	// 空表示自己直连。构建出站时做环检测，解析不到下一跳直接报错（绝不静默回落 DIRECT）。
	DialerProxy string

	// 协议专属
	WS      *WSOpts
	Reality *RealityOpts
	Hy2     *Hysteria2Opts
	TUIC    *TUICOpts
	Grpc    *GrpcOpts
	H2      *H2Opts
	XHTTP   *XHTTPOpts
	Mux     *MuxOpts
	WG      *WireGuardOpts

	// ss 的 SIP003 插件：plugin（obfs / v2ray-plugin）+ plugin-opts。
	// 认不出来的插件名会在构建出站时明确报错，而不是当成裸 ss 连上去。
	Plugin     string
	PluginOpts map[string]string

	// PluginHeaders 是 plugin-opts.headers：mihomo 的扩展，v2ray-plugin 的 SIP003
	// 接口本身没有这个选项（它的 WS 只带一个 Host 头），所以只有 YAML 配置能给出。
	PluginHeaders map[string]string

	// FromProvider 记录这个节点是由哪个 proxy-provider 注入的（YAML 里没有这个字段）。
	// 用途有二：热重载时幂等重注入；API 里区分"主配置节点"与"provider 节点"。
	FromProvider string `yaml:"-"`

	Raw map[string]any
}

// Hysteria2Opts 是 hysteria2 专属参数。
type Hysteria2Opts struct {
	Ports        string // 端口跳跃，如 35000-39000 或 1000,2000
	Obfs         string // 目前只有 salamander
	ObfsPassword string
	Fingerprint  string // 证书链首张的 SHA256（十六进制）
	Up           int64  // 字节/秒，0 表示未知
	Down         int64

	// CongestionController：bbr / bbr_meta_v1 / bbr_meta_v2 / cubic / new_reno，见 outbound.applyCongestion。
	// 留空时 hy2 按 mihomo 的行为默认 bbr，tuic 留空则用 fork 默认的 cubic。
	CongestionController string
	// CWND：BBR 的初始拥塞窗口（单位是包），0 表示用 mihomo 的默认值 32。
	CWND int
	// BBRProfile：conservative / standard / aggressive，认不出时 v2 sender 落回默认参数。
	BBRProfile string
}

type WSOpts struct {
	Path    string
	Headers map[string]string
}

// TUICOpts 是 tuic v5 专属参数。
type TUICOpts struct {
	UDPRelayMode          string // quic（每包一条单向流）| native（数据报，默认）
	HeartbeatInterval     int    // 毫秒
	MaxUDPRelayPacketSize int    // 超过就分片；实现里会再按 QUIC MTU 收口
	DisableSNI            bool
	ALPN                  []string // 默认 h3
	ReduceRTT             bool     // QUIC 0-RTT 拨号（mihomo 的 reduce-rtt）
	ZeroRTTHandshake      bool     // 同上，sing-box / tuic-go 的叫法
	CongestionController  string   // bbr / bbr_meta_v1 / bbr_meta_v2 / cubic / new_reno；留空用 fork 默认 cubic
	CWND                  int      // BBR 初始拥塞窗口（包），0 = mihomo 默认 32
	BBRProfile            string   // conservative / standard / aggressive
}

// GrpcOpts 是 gRPC（gun）传输参数。
type GrpcOpts struct {
	ServiceName string
	UserAgent   string
}

// H2Opts 是 HTTP/2 传输参数。
type H2Opts struct {
	Host []string
	Path string
}

// MuxOpts 是节点级多路复用（mihomo 的 mux 字段）。
// SiphonGe 只实现 MUX.Cool（Xray 的协议）；smux / h2mux / yamux 认不出来会告警并忽略，
// 因为它们打给 Xray 服务端会被直接拒绝。
type MuxOpts struct {
	Enabled        bool
	Protocol       string // mux-cool（Xray）；其它值不支持
	MaxConnections int    // 底层连接数上限，0=不限制
	MinStreams     int    // 保留字段（smux 语义），MUX.Cool 不用
	MaxStreams     int    // 每条底层连接上的子连接上限，0=不限制
	Padding        bool   // 保留字段
	OnlyTCP        bool   // UDP 不走 mux（直接一条 VMess UDP 连接）
}

// XHTTPOpts 是 XHTTP（Xray 的 splithttp 升级版）传输参数。
// 字段名与 mihomo / Xray 的 xhttpSettings 对齐，未实现的项在构造出站时会明确报错。
type XHTTPOpts struct {
	Host                 string
	Path                 string
	Mode                 string // auto | stream-one | stream-up | packet-up
	Headers              map[string]string
	NoGRPCHeader         bool
	XPaddingBytes        string // "100-1000"
	XPaddingObfsMode     bool
	XPaddingKey          string
	XPaddingHeader       string
	XPaddingPlacement    string // header | queryInHeader | cookie | query
	XPaddingMethod       string // repeat-x | tokenish
	UplinkDataKey        string
	UplinkChunkSize      string
	SessionPlacement     string // path | header | query | cookie
	SeqPlacement         string
	SessionKey           string
	SeqKey               string
	ScMaxEachPostBytes   string
	ScMinPostsIntervalMs string
	UplinkHTTPMethod     string
	UplinkDataPlacement  string // 目前只支持 body
	ALPN                 []string
	XMux                 *XMuxOpts // mihomo 叫 reuse-settings，xray 叫 xmux
}

// XMuxOpts 是 XHTTP 的连接复用（XMUX）参数，语义与 mihomo / xray 一致：
// 一条连接上并发跑多少条流、最多开几条连接、每条连接最多被复用几次 / 多少次请求 / 多少秒。
// 全部留空表示不启用（每条流自己一条连接）。
type XMuxOpts struct {
	MaxConcurrency   string
	MaxConnections   string
	CMaxReuseTimes   string
	HMaxRequestTimes string
	HMaxReusableSecs string
	HKeepAlivePeriod int
}

type RealityOpts struct {
	PublicKey string
	ShortID   string
}

type ProxyGroup struct {
	Name      string
	Type      string // select | url-test | fallback | load-balance | relay
	Proxies   []string
	URL       string
	Interval  int // 健康检查间隔（秒）
	Timeout   int // 单次探测超时（毫秒）
	Tolerance int // url-test 迟滞（毫秒），避免在相近延迟间抖动

	// provider 相关：现代订阅的主流写法是 "proxies 里只写策略组名 + use 拉整个 provider"，
	// 只在 Proxies 里找成员会让整组变空，最终塌到 GROUP[0] 或 DIRECT。
	Use                 []string // proxy-providers 的名字
	IncludeAll          bool     // include-all：把全部节点（含所有 provider）塞进本组
	IncludeAllProviders bool     // include-all-providers：只塞 provider 的节点
	Filter              string   // 正则：成员名必须匹配
	ExcludeFilter       string   // 正则：成员名命中则剔除
	ExcludeType         string   // 按协议类型剔除，如 "ss|http"，用 | 分隔，大小写不敏感

	// Strategy 只对 load-balance 有意义：
	//	""（默认）/ round-robin        轮询
	//	consistent-hashing           按目标 host 一致性哈希，同一域名固定落到同一节点
	//	sticky-sessions              同 consistent-hashing（本实现按目标 host 作 key）
	Strategy string
}

type RuleProvider struct {
	Type     string // http | file
	Behavior string // domain | ipcidr | classical
	URL      string
	Path     string
	Format   string // yaml | text | mrs
	Interval int
}

type ProxyProvider struct {
	Type          string
	URL           string
	Path          string
	Interval      int
	Filter        string // 正则：节点名必须匹配
	ExcludeFilter string // 正则：节点名命中则剔除
	// ExcludeType 按协议类型剔除（mihomo 的 exclude-type），"ss|http" 这种写法，| 分隔。
	ExcludeType string
	// Override 是整批节点的统一改写（mihomo 的 override）。
	Override *ProviderOverride
	// HealthCheck 是 provider 自己的健康检查参数。我们的探测在策略组层做，
	// 这里只解析保留（组没写 url/interval 时可以拿来当默认），不单独起探测。
	HealthCheck *HealthCheckOpts
	// Path 为空时的缓存位置由 dir/providers/<name>.yaml 兜底，不再落到进程当前目录
}

// ProviderOverride 是 proxy-provider 的 override 块。
//
// 常见用法是多机场合并：additional-prefix 加机场名前缀避免重名，
// 或者整批节点统一挂 dialer-proxy。
type ProviderOverride struct {
	AdditionalPrefix string
	AdditionalSuffix string
	DialerProxy      string
	SkipCertVerify   *bool
	// UDP 只做解析保留：我们的 UDP 能力由出站协议自己决定（实现了 UDPOutbound 才有），
	// 没有可以按节点关掉的开关，硬塞一个反而会造成"配了却不生效"的错觉。
	UDP *bool
}

// HealthCheckOpts 对应 provider / group 里的 health-check 块。
type HealthCheckOpts struct {
	Enable   bool
	URL      string
	Interval int
	Timeout  int
	Lazy     bool
}

// Config 是 Clash/mihomo 配置的运行时表示。
type Config struct {
	Port        int    `yaml:"port"`
	SocksPort   int    `yaml:"socks-port"`
	MixedPort   int    `yaml:"mixed-port"`
	RedirPort   int    `yaml:"redir-port"`
	AllowLan    bool   `yaml:"allow-lan"`
	BindAddress string `yaml:"bind-address"`
	// BindAddressSet 记录 YAML 里是否真的写了 bind-address。
	// 必须区分"没写"与"写了 127.0.0.1"：没写时 allow-lan: true 应按 mihomo 语义听
	// 0.0.0.0，而 Case 里默认填的 127.0.0.1 会让 allow-lan 静默失效。
	BindAddressSet     bool   `yaml:"-"`
	Mode               string `yaml:"mode"`
	LogLevel           string `yaml:"log-level"`
	ExternalController string `yaml:"external-controller"`
	Secret             string `yaml:"secret"`
	IPv6               bool   `yaml:"ipv6"`

	Proxies     []Proxy      `yaml:"proxies"`
	ProxyGroups []ProxyGroup `yaml:"proxy-groups"`
	Rules       []string     `yaml:"rules"`

	RuleProviders  map[string]RuleProvider  `yaml:"rule-providers"`
	ProxyProviders map[string]ProxyProvider `yaml:"proxy-providers"`

	DNS map[string]any `yaml:"dns"`
	// DNSOpts 是 DNS 段的强类型视图（原始 DNS 保留给 /configs 原样回显）。
	DNSOpts DNSConfig `yaml:"-"`

	// Sniffer 是 sniffer: 段的强类型视图。HasSniffer 区分"没写"与"写了但字段全默认"：
	// 没写时 TUN 侧沿用 -tun-sniff 开关，写了就按配置来。
	SnifferRaw map[string]any `yaml:"sniffer"`
	Sniffer    SnifferConfig  `yaml:"-"`
	HasSniffer bool           `yaml:"-"`

	// Authentication 是入站的 "user:pass" 列表（mihomo 同名字段）。
	// 非空时 SOCKS5 走 RFC 1929 用户名/密码，HTTP 走 Proxy-Authorization: Basic。
	Authentication []string `yaml:"authentication"`

	// 解析统计，用于诊断
	Stats ParseStats `yaml:"-"`
}

// ParseStats 记录解析过程中的容错信息。
type ParseStats struct {
	Proxies        int
	ProxyFailed    int
	Groups         int
	Rules          int
	ProxyProviders int
	RuleProviders  int
	Warnings       []string
}
