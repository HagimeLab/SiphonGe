package dnsx

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

// Source 表示这条应答从哪来（上层据此更新自己的统计：缓存命中 / 隧道 / 直连）。
type Source uint8

const (
	SourceNone Source = iota
	SourceCache
	SourceHosts
	SourceUpstream // 配置里的普通上游（udp/tcp/tls/https）
	SourceTunnel   // tunnel://
	SourceFallback // fallback 列表
	SourceDirect   // 兜底直连（只在 legacy 路径出现）
	SourceFail
)

func (s Source) String() string {
	switch s {
	case SourceCache:
		return "cache"
	case SourceHosts:
		return "hosts"
	case SourceUpstream:
		return "upstream"
	case SourceTunnel:
		return "tunnel"
	case SourceFallback:
		return "fallback"
	case SourceDirect:
		return "direct"
	case SourceFail:
		return "fail"
	}
	return "none"
}

// FallbackFilter 对应 fallback-filter：判断上游答案"是否被污染"。
type FallbackFilter struct {
	GeoIP     bool
	GeoIPCode string
	IPCIDR    []netip.Prefix
	Domain    []string
}

// Config 是引擎的运行期配置（由 config.DNSConfig 转换而来，见 FromConfig）。
type Config struct {
	Nameservers        []string
	Fallback           []string
	DefaultNameservers []string
	// ProxyNameservers 对应 proxy-server-nameserver：只用于解析"代理服务器自己的域名"，
	// 绝不能让这类解析再走代理（那就是自环）。空时 respect-rules 下退回 Nameservers。
	ProxyNameservers []string
	// RespectRules 为真时，到 nameserver / fallback / policy 上游的连接按 rules 拨
	// （Deps.RuleDial），而不是一律直连。default-nameserver 永远直连：它是 bootstrap，
	// 走规则会成环。
	RespectRules bool
	// Policy 保序：FromConfig 会按 pattern 长度从长到短排好，
	// 这样 "+.a.example.com" 一定先于 "+.example.com" 命中。
	Policy [][2]any // [pattern string, []string upstreams]

	Hosts    map[string][]string
	CacheMax int
	TTLMax   time.Duration
	NegTTL   time.Duration

	FallbackFilter FallbackFilter

	// DirectFallback 只在"没配 dns:"的 legacy 路径为 true：
	// 隧道答不出来时用物理链路直连兜底，保证"永远能解析"。
	// 配了 dns: 之后不做隐式直连——那会绕开用户显式指定的加密上游。
	DirectFallback bool
	TunnelTimeout  time.Duration
	DirectTimeout  time.Duration
}

// Deps 是引擎需要的、由上层注入的能力。
type Deps struct {
	// Tunnel 走当前代理节点发一条到 dst 的 UDP 查询（TUN 侧包一层 Handler.OpenUDP）。
	Tunnel func(ctx context.Context, dst netip.AddrPort) (Session, func(), error)
	// CountryPrefixes 返回某个国家的 CIDR 列表（复用已加载的 geoip.dat，不再读 MMDB）。
	CountryPrefixes func(code string) []netip.Prefix
	// CountryPrefixesGen 返回 geoip 数据的代次：热重载换了 geoip.dat 之后 +1，
	// 用来让前缀表缓存失效。不注入时按"永不变"处理（缓存一次到底）。
	CountryPrefixesGen func() uint64
	// GeoSiteMatch 匹配 geosite:xxx（复用 rule 包已加载的 geosite.dat）。
	GeoSiteMatch func(site, domain string) bool
	// RuleSetMatch 匹配 rule-set:tag（复用 rule-providers 的集合；集合会定时刷新，
	// 实现方要按最新内容匹配，别把答案长期缓存住）。
	RuleSetMatch func(tag, domain string) bool
	// RuleSetKnown 判断 rule-set:tag 是否存在：写错 tag 必须告警，
	// 否则用户会以为"策略生效了"，实际一直走默认上游。
	RuleSetKnown func(tag string) bool
	// Bootstrap 用纯 IP 的 default-nameserver 解析 DoH/DoT 主机名。
	Bootstrap func(ctx context.Context, host string) ([]netip.Addr, error)
	// RuleDial 按 rules 把一条到 DNS 服务器的连接拨出去（respect-rules: true 时使用）。
	// 未注入（nil）时即使 RespectRules 开了也只能直连，启动期会告警。
	RuleDial func(ctx context.Context, network, addr string) (net.Conn, error)
	Logf     func(string, ...any)
}

// Engine 是 DNS 解析引擎。零值不可用，必须 New。
type Engine struct {
	cfg  Config
	deps Deps

	prim []*upstream
	fb   []*upstream
	boot []*upstream // default-nameserver，只用于 bootstrap
	// proxyPrim 是 proxy-server-nameserver：只用来解析代理服务器域名。
	// 和 prim 完全隔离——把节点域名交给"走代理的 DNS"解析就是自环。
	proxyPrim []*upstream

	policy []policyRule
	hosts  map[string][]netip.Addr

	cache *dnsCache

	geoMu  sync.Mutex
	geoSet map[string]geoCache

	warnOnce sync.Once

	q, cacheHit, hostHits, upOK, fbUsed, fails int64
}

// New 组装引擎。任何一条上游写法非法都不会让整份配置失败：
// 记一条告警并跳过这条上游，剩下的照常工作（与 mihomo 的容错语义一致）。
func New(cfg Config, deps Deps) *Engine {
	if cfg.TTLMax <= 0 {
		cfg.TTLMax = 2 * time.Minute
	}
	if cfg.NegTTL <= 0 {
		cfg.NegTTL = 10 * time.Second
	}
	if cfg.CacheMax <= 0 {
		cfg.CacheMax = 4096
	}
	if cfg.TunnelTimeout <= 0 {
		cfg.TunnelTimeout = 2500 * time.Millisecond
	}
	if cfg.DirectTimeout <= 0 {
		cfg.DirectTimeout = 2 * time.Second
	}
	// respect-rules 关掉时把钩子摘掉：upstream 只按 RuleDial 是否为 nil 决定走不走规则，
	// 免得"配置写 false、路由却注入了"这种半开状态。
	if !cfg.RespectRules {
		deps.RuleDial = nil
	}
	e := &Engine{cfg: cfg, deps: deps, cache: newCache(cfg.CacheMax), geoSet: make(map[string]geoCache)}
	e.prim = e.buildUps(cfg.Nameservers)
	e.fb = e.buildUps(cfg.Fallback)
	e.boot = e.buildUps(cfg.DefaultNameservers)
	e.proxyPrim = e.buildUps(cfg.ProxyNameservers)
	// bootstrap 必须由引擎自己实现：它要用 boot 这组纯 IP 上游，
	// 而外部注入的 Bootstrap 只在该字段为空时才作为替代（测试里会注入假实现）。
	if e.deps.Bootstrap == nil {
		e.deps.Bootstrap = e.bootstrap
	}
	if len(e.prim) == 0 {
		// 没配 nameserver 就是 legacy 路径：走隧道问应用原本的 DNS。
		e.prim = e.buildUps([]string{"tunnel://"})
	}
	e.buildPolicy()
	e.buildHosts()
	return e
}

func (e *Engine) buildUps(list []string) []*upstream {
	out := make([]*upstream, 0, len(list))
	for _, raw := range list {
		spec, err := ParseSpec(raw)
		if err != nil {
			e.logf("[DNS] 跳过上游: %v", err)
			continue
		}
		out = append(out, &upstream{spec: spec})
	}
	return out
}

// policyRule 是一条 nameserver-policy：任一 pattern 命中即用这组上游。
//
// 为什么要多 pattern：mihomo 允许一个键写多项（"geosite:private,apple"、
// "rule-set:google,cloudflare"、"www.baidu.com,+.google.cn"），语义是"或"。
// 取反项（"!geosite:cn"）命中表示"不属于该集合"，同样按或聚合。
type policyRule struct {
	pats []PolicyPattern
	ups  []*upstream
}

// match 判断域名是否命中这条规则。
func (r *policyRule) match(deps Deps, name string) bool {
	for _, p := range r.pats {
		var hit bool
		switch p.Kind {
		case "geosite":
			hit = deps.GeoSiteMatch != nil && deps.GeoSiteMatch(p.Code, name)
		case "rule-set":
			hit = deps.RuleSetMatch != nil && deps.RuleSetMatch(p.Code, name)
		case "geoip":
			continue // 按域名分流时 geoip 无意义
		default:
			hit = MatchDomain(p.Raw, name)
		}
		if p.Negate {
			hit = !hit
		}
		if hit {
			return true
		}
	}
	return false
}

// buildPolicy 把配置里的 nameserver-policy 编译成匹配规则。
//
// 一项都用不了（数据源缺失 / 写错 tag / 全是 geoip）时整条规则跳过并告警：
// 留一条永远不命中的规则只会让 /configs 看起来"配了"，实际没生效。
func (e *Engine) buildPolicy() {
	for _, kv := range e.cfg.Policy {
		key, _ := kv[0].(string)
		list, _ := kv[1].([]string)
		if len(list) == 0 {
			e.logf("[DNS] nameserver-policy %q 没有上游，已跳过", key)
			continue
		}
		var pats []PolicyPattern
		for _, one := range SplitPolicyKey(key) {
			p := ParsePolicyPattern(one)
			switch p.Kind {
			case "":
				continue
			case "geosite":
				if e.deps.GeoSiteMatch == nil {
					e.logf("[DNS] nameserver-policy %q 跳过：未加载 geosite 数据", one)
					continue
				}
			case "rule-set":
				if p.Code == "" {
					e.logf("[DNS] nameserver-policy %q 跳过：缺少 rule-set 名字", one)
					continue
				}
				if e.deps.RuleSetMatch == nil {
					e.logf("[DNS] nameserver-policy %q 跳过：没有可用的 rule-set 数据源", one)
					continue
				}
				if e.deps.RuleSetKnown != nil && !e.deps.RuleSetKnown(p.Code) {
					e.logf("[DNS] nameserver-policy %q 跳过：rule-set %q 不存在", one, p.Code)
					continue
				}
			case "geoip":
				e.logf("[DNS] nameserver-policy %q 跳过：按域名分流时 geoip 无意义", one)
				continue
			}
			pats = append(pats, p)
		}
		if len(pats) == 0 {
			e.logf("[DNS] nameserver-policy %q 没有任何可用项，已跳过", key)
			continue
		}
		ups := e.buildUps(list)
		if len(ups) == 0 {
			continue
		}
		e.policy = append(e.policy, policyRule{pats: pats, ups: ups})
	}
}

func (e *Engine) buildHosts() {
	if len(e.cfg.Hosts) == 0 {
		return
	}
	e.hosts = make(map[string][]netip.Addr, len(e.cfg.Hosts))
	for name, list := range e.cfg.Hosts {
		var ips []netip.Addr
		for _, s := range list {
			if ip, err := netip.ParseAddr(s); err == nil {
				ips = append(ips, ip)
			}
		}
		if len(ips) > 0 {
			e.hosts[name] = ips
		}
	}
}

func (e *Engine) logf(format string, a ...any) {
	if e.deps.Logf != nil {
		e.deps.Logf(format, a...)
	}
}

// HostsAnswer 命中 hosts 时直接给真实 IP 应答，返回 nil 表示未命中。
//
// 调用方必须在 fake-ip 之前调用它：hosts 是用户显式写的静态映射，
// 被假 IP 盖掉就等于配置没生效。
func (e *Engine) HostsAnswer(q []byte) []byte {
	if len(e.hosts) == 0 {
		return nil
	}
	qq, ok := ParseQuestion(q)
	if !ok {
		return nil
	}
	ips, ok := e.hosts[qq.Name]
	if !ok {
		return nil
	}
	atomic.AddInt64(&e.hostHits, 1)
	return BuildAnswer(q, qq, ips, 60)
}

// Resolve 解析一条查询，返回完整应答与来源。返回 (nil, SourceFail) 表示彻底失败。
func (e *Engine) Resolve(ctx context.Context, q []byte, dst netip.AddrPort) ([]byte, Source) {
	atomic.AddInt64(&e.q, 1)
	if len(q) < 12 {
		return nil, SourceFail
	}
	key := CacheKey(q)
	// hosts 优先于缓存与 fake-ip：用户显式写的静态映射必须压过一切。
	// （TUN 侧 answerDNS 也调了 HostsAnswer，这里再查一次是为了让 /dns/query 面板
	//   看到和真实解析一样的结果，两处都不产生上游流量。）
	if resp := e.HostsAnswer(q); resp != nil {
		return resp, SourceHosts
	}
	if key == "" {
		resp, src := e.resolveReal(ctx, q, dst)
		if resp == nil {
			return nil, SourceFail
		}
		return resp, src
	}

	cached, wait, leader := e.cache.begin(key)
	if cached != nil {
		atomic.AddInt64(&e.cacheHit, 1)
		return WithTxID(cached, q), SourceCache
	}
	if !leader {
		select {
		case <-wait:
		case <-ctx.Done():
			return nil, SourceFail
		}
		// 被唤醒后必须重新查表：广播用 close 通知（一个 channel 只有一个值，
		// N 个等待者只有 1 个拿得到），结果统一落在缓存里。
		// leader 失败（resp=nil，没落表）时这里会有人接棒重跑，
		// 不会出现"leader 白干、其他全部 SERVFAIL"。
		for round := 0; round < 2; round++ {
			cached, wait, leader = e.cache.begin(key)
			if cached != nil {
				atomic.AddInt64(&e.cacheHit, 1)
				return WithTxID(cached, q), SourceCache
			}
			if leader {
				break
			}
			select {
			case <-wait:
			case <-ctx.Done():
				return nil, SourceFail
			}
		}
		if !leader {
			return nil, SourceFail
		}
	}

	resp, src := e.resolveReal(ctx, q, dst)
	e.cache.finish(key, resp, e.ttl(resp))
	if resp == nil {
		atomic.AddInt64(&e.fails, 1)
		return nil, SourceFail
	}
	return resp, src
}

func (e *Engine) ttl(resp []byte) time.Duration {
	if resp == nil {
		return 0
	}
	if RCode(resp) != 0 {
		return e.cfg.NegTTL
	}
	ttl := time.Duration(MinTTL(resp)) * time.Second
	if ttl <= 0 {
		ttl = e.cfg.TTLMax
	}
	if ttl > e.cfg.TTLMax {
		ttl = e.cfg.TTLMax
	}
	return ttl
}

// resolveReal 是真正的解析路径：policy → 主上游竞速 → 失败/被污染时用 fallback。
func (e *Engine) resolveReal(ctx context.Context, q []byte, dst netip.AddrPort) ([]byte, Source) {
	ctx, cancel := context.WithTimeout(ctx, e.budget())
	defer cancel()

	ups := e.prim
	if r := e.matchPolicy(q); r != nil {
		ups = r.ups
	}

	resp, src := e.race(ctx, q, dst, ups)
	if resp != nil && len(e.fb) > 0 {
		if e.polluted(q, resp) {
			fb, _ := e.race(ctx, q, dst, e.fb)
			if fb != nil {
				atomic.AddInt64(&e.fbUsed, 1)
				// 这一行是排查"fallback 到底有没有在干活"的唯一凭据：
				// 命中污染时用户看到的是 fallback 的答案，主上游的答案被丢弃，
				// 只有日志能证明这条链路真的走过 DoT/DoH。
				e.logf("[DNS] %s 判为污染（%v），改用 fallback", questionName(q), responseIPs(resp))
				return fb, SourceFallback
			}
			// fallback 不可用时保留主上游答案（比 SERVFAIL 强），但必须留痕，
			// 否则用户会以为 fallback-filter 生效了。
			e.logf("[DNS] %s 判为污染但 fallback 不可用，暂用主上游答案", questionName(q))
		}
		if src == SourceUpstream {
			atomic.AddInt64(&e.upOK, 1)
		}
		return resp, src
	}
	if resp != nil {
		if src == SourceUpstream {
			atomic.AddInt64(&e.upOK, 1)
		}
		return resp, src
	}

	// 主上游全挂：有 fallback 就试 fallback，没有就走 legacy 直连兜底。
	if len(e.fb) > 0 {
		if fb, _ := e.race(ctx, q, dst, e.fb); fb != nil {
			atomic.AddInt64(&e.fbUsed, 1)
			return fb, SourceFallback
		}
	}
	if e.cfg.DirectFallback {
		if d := e.direct(ctx, q, dst); d != nil {
			e.logf("[DNS] %s 上游全部失败，走直连兜底", questionName(q))
			return d, SourceDirect
		}
	}
	e.logf("[DNS] %s 解析失败（上游与兜底都不可用）", questionName(q))
	return nil, SourceFail
}

// questionName 取查询的域名（日志用，解析不了返回空串）。
func questionName(q []byte) string {
	if qq, ok := ParseQuestion(q); ok {
		return qq.Name
	}
	return ""
}

// responseIPs 取应答里的 IP 列表（日志用）。
func responseIPs(resp []byte) []string {
	var out []string
	for _, a := range Answers(resp) {
		if a.IP.IsValid() {
			out = append(out, a.IP.String())
		}
	}
	return out
}

// budget 是单条查询的总预算。必须覆盖"隧道 + 直连兜底"，否则 leader 还在跑、
// 等待者已经先超时回 SERVFAIL，single-flight 就变成"leader 白干 + 等待者全失败"。
func (e *Engine) budget() time.Duration {
	b := 2*upstreamTimeout + time.Second
	if e.cfg.DirectFallback {
		b = e.cfg.TunnelTimeout + e.cfg.DirectTimeout + time.Second
		if b < 3*upstreamTimeout {
			b = 3 * upstreamTimeout
		}
	}
	return b
}

func (e *Engine) matchPolicy(q []byte) *policyRule {
	if len(e.policy) == 0 {
		return nil
	}
	qq, ok := ParseQuestion(q)
	if !ok {
		return nil
	}
	// cfg.Policy 已按 pattern 长度排序，所以这里按序命中即为最具体的那条。
	for i := range e.policy {
		if e.policy[i].match(e.deps, qq.Name) {
			return &e.policy[i]
		}
	}
	return nil
}

// race 并发打一组上游，先成功的那个胜出并取消其余。
func (e *Engine) race(ctx context.Context, q []byte, dst netip.AddrPort, ups []*upstream) ([]byte, Source) {
	if len(ups) == 0 {
		return nil, SourceNone
	}
	if len(ups) == 1 {
		u := ups[0]
		if !u.ready(ctx, &e.deps) {
			return nil, SourceNone
		}
		r := u.exchange(ctx, q, dst, &e.deps)
		if r == nil {
			return nil, SourceNone
		}
		if u.spec.Scheme == "tunnel" {
			return r, SourceTunnel
		}
		return r, SourceUpstream
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	type result struct {
		resp []byte
		src  Source
	}
	ch := make(chan result, len(ups))
	for _, u := range ups {
		go func(u *upstream) {
			if !u.ready(ctx, &e.deps) {
				ch <- result{}
				return
			}
			r := u.exchange(ctx, q, dst, &e.deps)
			src := SourceUpstream
			if u.spec.Scheme == "tunnel" {
				src = SourceTunnel
			}
			ch <- result{resp: r, src: src}
		}(u)
	}
	for i := 0; i < len(ups); i++ {
		select {
		case r := <-ch:
			if r.resp != nil {
				return r.resp, r.src
			}
		case <-ctx.Done():
			return nil, SourceNone
		}
	}
	return nil, SourceNone
}

// polluted 判断上游答案是否需要改用 fallback。
//
// 规则（与 mihomo 一致）：
//   - 命 fallback-filter.domain 的域名一律判污染（这些域名本来就被投毒）；
//   - 应答里只要有一个 IP 落在 fallback-filter.ipcidr 里就判污染；
//   - geoip 打开时，应答里只要有一个 IP 属于 geoip-code（默认 CN）就判污染——
//     国内 DNS 对境外域名经常给出"能连上但内容是错的"的国内 IP，这正是要绕过的东西；
//   - 没有 IP（NXDOMAIN / 空应答）不判污染：那是真实答案，换 fallback 只会更慢。
func (e *Engine) polluted(q []byte, resp []byte) bool {
	ff := e.cfg.FallbackFilter
	if !ff.GeoIP && len(ff.IPCIDR) == 0 && len(ff.Domain) == 0 {
		return false
	}
	qq, ok := ParseQuestion(q)
	if !ok {
		return false
	}
	for _, pat := range ff.Domain {
		if MatchDomain(pat, qq.Name) {
			return true
		}
	}
	var ips []netip.Addr
	for _, a := range Answers(resp) {
		if a.IP.IsValid() {
			ips = append(ips, a.IP)
		}
	}
	if len(ips) == 0 {
		return false
	}
	for _, p := range ff.IPCIDR {
		for _, ip := range ips {
			if p.Contains(ip.Unmap()) {
				return true
			}
		}
	}
	if ff.GeoIP {
		code := ff.GeoIPCode
		if code == "" {
			code = "CN"
		}
		for _, ip := range ips {
			if e.inCountry(code, ip) {
				return true
			}
		}
	}
	return false
}

// geoCache 是按国家缓存的前缀表，带数据代次：geoip.dat 热重载后 gen 变化即重建。
type geoCache struct {
	gen uint64
	set *prefixSet
}

// inCountry 用上层注入的 CIDR 列表做判断：第一次查某国时建成按首字节分桶的前缀表，
// 之后每条 IP 只扫一个桶（CN 约一万条前缀，分桶后单桶几十条），不重复解码 geoip.dat。
//
// gen 由 Deps.CountryPrefixesGen 提供：热重载换了 geoip.dat 之后旧前缀表直接作废，
// 否则用户会看到"改了 geoip-code / 换了数据文件，污染判定还是老结果"。
func (e *Engine) inCountry(code string, ip netip.Addr) bool {
	if e.deps.CountryPrefixes == nil {
		return false
	}
	ip = ip.Unmap()
	var gen uint64
	if e.deps.CountryPrefixesGen != nil {
		gen = e.deps.CountryPrefixesGen()
	}
	e.geoMu.Lock()
	ent, ok := e.geoSet[code]
	if !ok || ent.gen != gen || ent.set == nil {
		ent = geoCache{gen: gen, set: newPrefixSet(e.deps.CountryPrefixes(code))}
		e.geoSet[code] = ent
	}
	e.geoMu.Unlock()
	return ent.set.Contains(ip)
}

// direct 用物理链路直连问原始目的地址（legacy 兜底）。
func (e *Engine) direct(ctx context.Context, q []byte, dst netip.AddrPort) []byte {
	u := &upstream{spec: Spec{Scheme: "udp", Host: dst.Addr().String(), Port: int(dst.Port())}, addrs: []netip.Addr{dst.Addr()}}
	ctx, cancel := context.WithTimeout(ctx, e.cfg.DirectTimeout)
	defer cancel()
	return u.exchangeUDP(ctx, q)
}

// Query 是面板/接口用的同步解析：给名字和类型，返回解析出来的记录。
func (e *Engine) Query(ctx context.Context, name string, qtype uint16) ([]Answer, int, error) {
	q := NewQuery(name, qtype)
	if q == nil {
		return nil, -1, errBadName
	}
	resp, src := e.Resolve(ctx, q, netip.AddrPort{})
	if resp == nil || src == SourceFail {
		return nil, -1, errResolveFailed
	}
	return Answers(resp), RCode(resp), nil
}

// LookupIP 是给 netx.Lookup 用的入口：直连出站与 TUNBridge 反查走它。
//
// 只查 A（够直连用，也避免每次都多打一条 AAAA 上去）；IPv6 字面量由 netx.Lookup
// 自己短路。返回的地址已 Unmap，调用方可以直接当 4 字节用。
func (e *Engine) LookupIP(ctx context.Context, host string) ([]netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{ip.Unmap()}, nil
	}
	q := NewQuery(host, TypeA)
	if q == nil {
		return nil, errBadName
	}
	resp, src := e.Resolve(ctx, q, netip.AddrPort{})
	if resp == nil || src == SourceFail {
		return nil, errResolveFailed
	}
	var out []netip.Addr
	for _, a := range Answers(resp) {
		if a.IP.IsValid() {
			out = append(out, a.IP.Unmap())
		}
	}
	if len(out) == 0 {
		return nil, errResolveFailed
	}
	return out, nil
}

// Stats 返回累计计数（面板展示用）。
func (e *Engine) Stats() Stats {
	return Stats{
		Queries:    atomic.LoadInt64(&e.q),
		CacheHit:   atomic.LoadInt64(&e.cacheHit),
		HostsHit:   atomic.LoadInt64(&e.hostHits),
		UpstreamOK: atomic.LoadInt64(&e.upOK),
		Fallback:   atomic.LoadInt64(&e.fbUsed),
		Fail:       atomic.LoadInt64(&e.fails),
	}
}

// Stats 是引擎计数快照。
type Stats struct {
	Queries    int64 `json:"queries"`
	CacheHit   int64 `json:"cacheHit"`
	HostsHit   int64 `json:"hostsHit"`
	UpstreamOK int64 `json:"upstreamOk"`
	Fallback   int64 `json:"fallback"`
	Fail       int64 `json:"fail"`
}

// FlushCache 清空解析缓存，返回清掉的条数。
func (e *Engine) FlushCache() int { return e.cache.Flush() }

// CacheLen 返回缓存条目数。
func (e *Engine) CacheLen() int { return e.cache.Len() }

// HasFallback 表示是否配置了 fallback（诊断用）。
func (e *Engine) HasFallback() bool { return len(e.fb) > 0 }
