// Package router 负责把匹配结果解析成具体的出站，并管理分组选择状态与配置热重载。
//
// 热重载的约束是"换配置不能断流"，做法是把可变状态收敛成不可变快照：
//
//	一份配置 → 一个 Snapshot（规则引擎 + 节点 + 分组 + 顺序），构建完才原子换指针
//	每条连接 → 路由时 acquire 一份租约，连接收尾时 release
//	旧快照     → 标记 retired，引用计数归零才真正 Close 出站
//
// 于是重载的代价只有一次指针交换：老连接继续跑在老节点上，新连接走新配置，
// 在途的 TCP/QUIC 一个都不会被重置。构建失败则整份丢弃，旧快照原样继续服务。
package router

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/HagimeLab/SiphonGe/internal/config"
	"github.com/HagimeLab/SiphonGe/internal/outbound"
	"github.com/HagimeLab/SiphonGe/internal/procinfo"
	"github.com/HagimeLab/SiphonGe/internal/rule"
	"github.com/HagimeLab/SiphonGe/internal/sub"
	"github.com/HagimeLab/SiphonGe/internal/track"
)

// Group 是一个策略组。选择状态放在组内（atomic），重载时由 Router 继承过来。
//
// 三类状态要分清：
//   - cur  用户手动钉住的成员（选了就一直用它，健康检查不覆盖）
//   - auto 健康检查选出来的成员（url-test 取最低延迟、fallback 取第一个活的）
//   - alive/轮询  load-balance 专用
type Group struct {
	Name      string
	Type      string
	Members   []string
	URL       string
	Interval  int // 秒
	Timeout   int // 毫秒
	Tolerance int // 毫秒

	// Strategy 只对 load-balance 有意义：""/"round-robin" 轮询、
	// "consistent-hashing" / "sticky-sessions" 按目标 host 落环。
	Strategy string

	// probeKey 是分组专用探测规格的键（"" 表示默认规格，统计走全局 stats）。
	probeKey string

	cur   atomic.Value // string：用户钉住
	auto  atomic.Value // string：健康检查结果
	alive atomic.Value // []string：存活成员（按 Members 顺序）
	rr    atomic.Uint32
	// ring 是一致性哈希环（*lbRing），成员变化时整体替换。
	ring atomic.Value
}

// Pick 返回当前要用的成员名（不带目标信息，load-balance 走轮询或空 key）。
func (g *Group) Pick() string { return g.PickKey("") }

// PickKey 按目标 host 选成员。一致性哈希类策略靠这个 key 把同一域名钉在同一节点上。
func (g *Group) PickKey(key string) string {
	if len(g.Members) == 0 {
		return "DIRECT"
	}
	// 用户钉住优先，三类组都适用。
	if v := g.cur.Load(); v != nil {
		if s, _ := v.(string); s != "" {
			return s
		}
	}
	switch g.Type {
	case "url-test", "fallback":
		if v := g.auto.Load(); v != nil {
			if s, _ := v.(string); s != "" {
				return s
			}
		}
	case "load-balance":
		list := g.Members
		if v := g.alive.Load(); v != nil {
			if l, ok := v.([]string); ok && len(l) > 0 {
				list = l
			}
		}
		if g.hashStrategy() {
			if len(list) == 1 {
				return list[0]
			}
			// 一致性哈希：key 为空时退回轮询，避免所有空 key 全压到同一个节点。
			if key != "" {
				return g.pickHash(list, key)
			}
		}
		i := g.rr.Add(1) - 1
		return list[int(i)%len(list)]
	}
	return g.Members[0]
}

func (g *Group) hashStrategy() bool {
	switch strings.ToLower(g.Strategy) {
	case "consistent-hashing", "sticky-sessions":
		return true
	}
	return false
}

// pickHash 在一致性哈希环上找 key 顺时针方向的第一个成员。
//
// 环按成员列表缓存：成员不变就复用，变了整环重建（成员只有几十个，
// 每个 64 个虚拟节点，重建是一次排序，不发生在热路径上）。
func (g *Group) pickHash(list []string, key string) string {
	fp := strings.Join(list, "\x00")
	r, _ := g.ring.Load().(*lbRing)
	if r == nil || r.fp != fp {
		r = newLBRing(list, fp)
		g.ring.Store(r)
	}
	return r.pick(key)
}

func (g *Group) Current() string { return g.Pick() }

func (g *Group) has(name string) bool {
	for _, m := range g.Members {
		if m == name {
			return true
		}
	}
	return false
}

func (g *Group) set(name string) { g.cur.Store(name) }

// 健康检查写入用的三个 setter。它们不碰 cur：用户钉住的优先级高于自动选择，
// 只有"重新跟随自动选择"（clearPin）才会清掉 cur。
func (g *Group) setAuto(name string)    { g.auto.Store(name) }
func (g *Group) setAlive(list []string) { g.alive.Store(list) }
func (g *Group) clearPin()              { g.cur.Store("") }

// Snapshot 是一份配置编译出来的不可变运行时视图。
// 字段只读；可变的只有引用计数与退休标记。
type Snapshot struct {
	cfg    *config.Config
	engine *rule.Engine
	nodes  map[string]outbound.Outbound
	groups map[string]*Group
	// relays 是 type: relay 组的成品链（键为组名）。链上的成员是独立复制的实例，
	// 不参与 dialer-proxy 复用与热重载过户，退休时由 Snapshot 统一关掉。
	relays map[string]outbound.Outbound
	order  []string
	// hops 是"节点名 → dialer-proxy 下一跳名"，只给连接追踪展示用（解析本身在拨号时做）。
	hops map[string]string

	refs    atomic.Int32
	retired atomic.Bool
	closed  sync.Once
	done    chan struct{} // 退休时关闭，健康检查循环据此退出

	// fp 记录每个节点的配置指纹（name + 序列化后的配置），供下一代复用出站时比对。
	fp map[string]string

	// ownMu 保护 adopted / closedFlag：热重载把旧快照的出站"过户"给新快照时，
	// 旧快照的 close 不能把已经过户的那几个关掉。
	ownMu      sync.Mutex
	adopted    map[outbound.Outbound]bool
	closedFlag bool

	// inherited 记录本快照从上一代继承来的出站（出站 → 上一代快照）。
	// 构建完却没能上膛时靠它把所有权还回去，否则上一代永远不关这些会话。
	inherited map[outbound.Outbound]*Snapshot
	promoted  atomic.Bool // 冷启动后第一轮里是否已经有过"首个探活节点即上位"

	// 指向 Router 的退休计数，用来观察"重载后旧快照是否迟迟没释放"。
	reg *retiredReg
}

// retiredReg 记录仍被在途连接占用、尚未真正关闭的旧快照数量。
type retiredReg struct{ n atomic.Int32 }

// Release 归还一个引用；最后一个引用归还且已退休时才真正关闭出站。
func (s *Snapshot) Release() {
	if s.refs.Add(-1) == 0 && s.retired.Load() {
		s.close()
	}
}

func (s *Snapshot) close() {
	s.closed.Do(func() {
		s.ownMu.Lock()
		s.closedFlag = true
		skip := s.adopted
		s.adopted = nil
		s.ownMu.Unlock()
		for name, ob := range s.nodes {
			if name == "DIRECT" || name == "REJECT" {
				continue
			}
			if skip[ob] {
				continue // 已经过户给下一代快照，关它等于掐断新配置的会话
			}
			_ = ob.Close()
		}
		// relay 组的成员是独立实例，不在 nodes 里，单独关
		for _, ob := range s.relays {
			_ = ob.Close()
		}
		if s.reg != nil {
			s.reg.n.Add(-1)
		}
	})
}

// adopt 把本快照的某个出站所有权过户给下一代；本快照已关或已退休则拒绝。
// 拒绝时调用方必须自己新建出站，绝不能去用一个可能要关的实例。
func (s *Snapshot) adopt(ob outbound.Outbound) bool {
	s.ownMu.Lock()
	defer s.ownMu.Unlock()
	if s.closedFlag || s.retired.Load() {
		return false
	}
	if s.adopted == nil {
		s.adopted = make(map[outbound.Outbound]bool, 8)
	}
	s.adopted[ob] = true
	return true
}

// unadopt 撤销过户（下一代没上膛时用），把出站还给本快照，退休时重新负责关闭。
func (s *Snapshot) unadopt(ob outbound.Outbound) {
	s.ownMu.Lock()
	delete(s.adopted, ob)
	s.ownMu.Unlock()
}

// discard 放弃一份没能上膛的新快照：把继承来的出站还回上一代。
func (s *Snapshot) discard() {
	for ob, prev := range s.inherited {
		prev.unadopt(ob)
	}
	s.inherited = nil
}

// retire 标记退休：没有在途连接就立刻关，否则等最后一个租约归还。
func (s *Snapshot) retire() {
	if s.reg != nil {
		s.reg.n.Add(1)
	}
	s.retired.Store(true)
	select {
	case <-s.done:
	default:
		close(s.done) // 通知健康检查循环退出
	}
	if s.refs.Load() == 0 {
		s.close()
	}
}

func (s *Snapshot) resolve(name string, depth int, key string) outbound.Outbound {
	if depth > 32 {
		return s.nodes["DIRECT"]
	}
	switch name {
	case "DIRECT":
		return s.nodes["DIRECT"]
	case "REJECT":
		return s.nodes["REJECT"]
	}
	if g, ok := s.groups[name]; ok {
		// relay 组不是"选一个成员"，而是整条链，必须整组返回
		if strings.EqualFold(g.Type, "relay") {
			if ob, ok := s.relays[name]; ok {
				return ob
			}
			return s.nodes["DIRECT"]
		}
		return s.resolve(g.PickKey(key), depth+1, key)
	}
	if ob, ok := s.nodes[name]; ok {
		return ob
	}
	return s.nodes["DIRECT"]
}

// resolveChain 同 resolve，另外把经过的分组名和最终节点名按顺序收进 chain（最外层 → 最终节点）。
//
// 只给连接追踪与排障用；热路径不需要链路时走 resolve，省掉这几次 append。
func (s *Snapshot) resolveChain(name string, depth int, chain []string, key string) (outbound.Outbound, []string) {
	if depth > 32 {
		return s.nodes["DIRECT"], append(chain, "DIRECT")
	}
	switch name {
	case "DIRECT", "REJECT":
		return s.nodes[name], append(chain, name)
	}
	if g, ok := s.groups[name]; ok {
		if strings.EqualFold(g.Type, "relay") {
			if ob, ok := s.relays[name]; ok {
				return ob, append(chain, name)
			}
			return s.nodes["DIRECT"], append(chain, "DIRECT")
		}
		return s.resolveChain(g.PickKey(key), depth+1, append(chain, name), key)
	}
	if ob, ok := s.nodes[name]; ok {
		return ob, append(chain, name)
	}
	return s.nodes["DIRECT"], append(chain, "DIRECT")
}

// fallbackName 返回兜底出口的名字（DIRECT 表示没有任何分组）。
//
// 默认出口优先级：名字含"选择"的 selector 组 → 任意 selector 组 → 第一个组 → 直连。
// 真实配置里的组名常带 emoji 前缀（如 "🚀节点选择"），不能按精确名字找。
func (s *Snapshot) fallbackName() string {
	for _, name := range s.order {
		if g, ok := s.groups[name]; ok && g.Type == "select" && strings.Contains(name, "选择") {
			return name
		}
	}
	for _, name := range s.order {
		if g, ok := s.groups[name]; ok && g.Type == "select" {
			return name
		}
	}
	for _, name := range s.order {
		if _, ok := s.groups[name]; ok {
			return name
		}
	}
	return "DIRECT"
}

// Router 是运行时路由器：持有当前快照，并负责重载与选择状态。
type Router struct {
	cur atomic.Pointer[Snapshot]

	mode    atomic.Value // string: rule | global | direct
	modePin atomic.Bool  // 用户通过 API 显式改过模式后，重载不再覆盖

	selMu sync.Mutex
	sel   map[string]string // 分组名 → 成员名，跨重载保留

	reloadMu sync.Mutex // 串行化重载，避免两份新配置互相覆盖

	geoPath string // geoip.dat 路径；热重载时按需重新解析，不在内存里常驻 14MB 原始数据
	// geoGen 是 geoip 数据代次：每次热重载重新读 geoip.dat 就 +1。
	// dnsx 的 fallback-filter.geoip 按 code 缓存前缀表，靠它判断"要不要重建"，
	// 否则换了 geoip.dat 之后污染判定会一直用旧数据。
	geoGen atomic.Uint64

	// prov 负责把 proxy-providers 拉到的节点注入每份新配置。
	// 用接口而不是直接依赖 provider 包，避免 router ↔ provider 的循环。
	prov Expander

	// src 提供 GEOSITE / RULE-SET 的集合数据（geosite.dat + rule-providers）。
	src rule.Sources

	ret   *retiredReg
	stats sync.Map // 节点名 → *nodeStat，跨重载保留（节点名是最稳定的键）
	// specStats：分组专用探测规格（自己配了 url / timeout）的结果，键是 "规格\x00节点名"。
	// 和 stats 分开，是为了"某组测自己的 URL，不把别的组的排序带歪"。
	specStats sync.Map
	healthOn  atomic.Bool
	applyMu   sync.Mutex // 串行化 applyHealth：探测中途就提选择，和轮末那次不能并发改组状态

	direct *outbound.Direct
	reject *outbound.Reject
}

func New(c *config.Config, eng *rule.Engine) (*Router, error) {
	r := &Router{
		sel:    make(map[string]string),
		ret:    &retiredReg{},
		direct: outbound.NewDirect("DIRECT"),
		reject: outbound.NewReject("REJECT"),
	}
	s, err := r.build(c, eng)
	if err != nil {
		return nil, err
	}
	r.cur.Store(s)
	r.mode.Store(normalizeMode(c.Mode))
	r.healthOn.Store(true)
	r.startHealth(s)
	return r, nil
}

// build 把一份配置编译成快照。节点级失败只记告警，不拖垮整份配置。
func (r *Router) build(c *config.Config, eng *rule.Engine) (*Snapshot, error) {
	if c == nil {
		return nil, fmt.Errorf("配置为空")
	}
	s := &Snapshot{
		cfg:    c,
		engine: eng,
		nodes:  make(map[string]outbound.Outbound, len(c.Proxies)+2),
		groups: make(map[string]*Group, len(c.ProxyGroups)),
		relays: make(map[string]outbound.Outbound, 2),
		hops:   make(map[string]string),
		fp:     make(map[string]string, len(c.Proxies)),
		reg:    r.ret,
		done:   make(chan struct{}),
	}
	s.nodes["DIRECT"] = r.direct
	s.nodes["REJECT"] = r.reject

	// 上一代快照：配置没变的 hy2 / tuic 出站直接过户过来，省掉重新握手
	// （尤其 QUIC 的 DNS + 握手 + 认证，一次一两百毫秒起步）。
	prev := r.cur.Load()
	for _, p := range c.Proxies {
		if _, dup := s.nodes[p.Name]; dup {
			continue
		}
		fp := proxyFingerprint(p)
		if ob, ok := reuseTarget(prev, p, fp); ok && prev.adopt(ob) {
			s.nodes[p.Name] = ob
			s.fp[p.Name] = fp
			if s.inherited == nil {
				s.inherited = make(map[outbound.Outbound]*Snapshot, 8)
			}
			s.inherited[ob] = prev
			continue
		}
		ob, err := outbound.New(p)
		if ob == nil {
			if err != nil {
				c.Stats.Warnings = append(c.Stats.Warnings, fmt.Sprintf("节点 %s: %v", p.Name, err))
			}
			continue
		}
		s.nodes[p.Name] = ob
		s.fp[p.Name] = fp
	}

	for _, g := range c.ProxyGroups {
		members := make([]string, 0, len(g.Proxies))
		seen := make(map[string]bool, len(g.Proxies))
		for _, m := range g.Proxies {
			if m == "" || seen[m] {
				continue
			}
			seen[m] = true
			members = append(members, m)
		}
		grp := &Group{
			Name:      g.Name,
			Type:      g.Type,
			Members:   members,
			URL:       g.URL,
			Interval:  g.Interval,
			Timeout:   g.Timeout,
			Tolerance: g.Tolerance,
			Strategy:  g.Strategy,
		}
		// 探测规格在编译期定死（url / timeout 不支持运行期热改），
		// 空串表示用默认规格、统计走全局那份。
		grp.probeKey = groupProbeSpec(grp).key
		s.groups[g.Name] = grp
		s.order = append(s.order, g.Name)
	}
	for _, p := range c.Proxies {
		if _, ok := s.nodes[p.Name]; ok {
			s.order = append(s.order, p.Name)
		}
	}
	// relay 组必须在 dialer-proxy 接线之前建好：下一跳可能直接指向 relay 组。
	byName := make(map[string]config.Proxy, len(c.Proxies))
	for _, p := range c.Proxies {
		byName[p.Name] = p
	}
	groupNames := make(map[string]bool, len(c.ProxyGroups))
	for _, g := range c.ProxyGroups {
		groupNames[g.Name] = true
	}
	for _, g := range c.ProxyGroups {
		if !strings.EqualFold(g.Type, "relay") {
			continue
		}
		relayMembers := make([]string, 0, len(g.Proxies))
		seen := make(map[string]bool, len(g.Proxies))
		for _, m := range g.Proxies {
			if m == "" || seen[m] {
				continue
			}
			seen[m] = true
			relayMembers = append(relayMembers, m)
		}
		s.relays[g.Name] = s.buildRelay(g.Name, relayMembers, byName, groupNames)
		if u, ok := s.relays[g.Name].(*outbound.Unsupported); ok {
			c.Stats.Warnings = append(c.Stats.Warnings, fmt.Sprintf("分组 %s: relay %s", g.Name, u.Reason()))
		}
	}

	// dialer-proxy 必须在节点与分组都建好之后接线：下一跳可能是分组。
	s.wireDialerProxies()
	for _, p := range c.Proxies {
		if p.DialerProxy != "" {
			s.hops[p.Name] = p.DialerProxy
		}
	}
	warnProcessRules(runtime.GOOS, c, eng)
	return s, nil
}

// warnProcessRules 在"配置里有 PROCESS-NAME / PROCESS-PATH，但内核没有进程反查能力"时告警。
//
// 内核本身不实现进程归属判定（那是操作系统 API 的活，见 internal/procinfo）；
// 平台层没注入实现时，这两种规则是"编译得进去、永远不命中"。不报警的话，
// 用户只会看到"配置里写了分流，实际全都走了 MATCH"，几乎不可能自己定位。
func warnProcessRules(goos string, c *config.Config, eng *rule.Engine) {
	if c == nil || eng == nil {
		return
	}
	// Android 无论如何都没有 in-VPN 的进程反查：即便平台层注入了 lookup，
	// PROCESS-* 在 Android 上也只会落空，因此不能按 procinfo.Available() 提前返回。
	if goos != "android" && procinfo.Available() {
		return
	}
	bad := eng.ProcessRules()
	if len(bad) == 0 {
		return
	}
	shown := bad
	if len(shown) > 3 {
		shown = shown[:3]
	}
	hint := "按应用分流请由平台层注入进程反查实现（procinfo.SetLookup）"
	lead := "当前平台没有进程反查能力"
	if goos == "android" {
		hint = "按应用分流请改用 VpnService 的 per-app 白/黑名单"
		lead = "Android 不支持进程反查"
	}
	c.Stats.Warnings = append(c.Stats.Warnings, fmt.Sprintf(
		"%s，PROCESS-NAME/PROCESS-PATH 不会生效（共 %d 条，前几条：%s）；%s",
		lead, len(bad), strings.Join(shown, " | "), hint))
}

// proxyFingerprint 把一份节点配置压成指纹：名字 + 配置内容的序列化结果。
// encoding/json 对结构体字段和 map 键都有稳定顺序，同一份配置永远得到同一个串。
func proxyFingerprint(p config.Proxy) string {
	b, err := json.Marshal(p)
	if err != nil {
		// 序列化不了就当成"每次都不一样"，宁可不复用也不要错用旧会话。
		return p.Name + "\x00!"
	}
	return p.Name + "\x00" + string(b)
}

// reuseTarget 判断上一代快照里的同名出站能不能直接过户。
//
// 只搬 hysteria2 / tuic：它们的会话重建最贵（DNS + QUIC 握手 + 认证），
// 而且 SSH、ss、vmess 这类无状态出站重建本来就没有成本。
// 带 dialer-proxy 的不搬——那个出站里装着指向上一个快照的拨号闭包，
// 搬过来会继续按旧配置的下一跳解析，还会把旧快照钉在内存里。
func reuseTarget(prev *Snapshot, p config.Proxy, fp string) (outbound.Outbound, bool) {
	if prev == nil || p.DialerProxy != "" {
		return nil, false
	}
	if prev.fp[p.Name] != fp {
		return nil, false
	}
	ob, ok := prev.nodes[p.Name]
	if !ok {
		return nil, false
	}
	switch ob.Kind() {
	case "hysteria2", "tuic":
		return ob, true
	}
	return nil, false
}

func normalizeMode(m string) string {
	switch m {
	case "global", "direct", "rule":
		return m
	default:
		return "rule"
	}
}

func (r *Router) Mode() string {
	if v := r.mode.Load(); v != nil {
		return v.(string)
	}
	return "rule"
}

func (r *Router) SetMode(m string) {
	r.mode.Store(normalizeMode(m))
	r.modePin.Store(true)
}

// acquire 取一个快照引用，并保证返回的快照在取到之后不会被掉包。
func (r *Router) acquire() *Snapshot {
	for {
		s := r.cur.Load()
		if s == nil {
			return nil
		}
		s.refs.Add(1)
		if r.cur.Load() == s {
			return s
		}
		// 刚好被换掉了，退回去重取。
		s.refs.Add(-1)
	}
}

// Decide 是选路入口：匹配 + 解析出站，返回带引用计数的租约和这次选路的可读结果。
//
// Decision 给连接追踪与面板用：命中的规则类型/载荷、规则目标、从分组到最终节点的链路。
// 一次匹配就能同时拿到，不需要面板再回查规则引擎。
func (r *Router) Decide(c *rule.Ctx) (*outbound.Lease, *track.Decision) {
	ls, _, d := r.DecideIdx(c)
	return ls, d
}

// DecideIdx 同 Decide，另外返回命中的规则下标（-1 表示没命中或没跑规则引擎）。
//
// TUN + fake-ip 用它省掉一次必然白跑的 DNS：第一遍不填 DstIP 就能匹配到
// 域名规则时，不必先花 2 秒（被墙域名的系统 DNS 超时）解析真实 IP。
// 只有当"命中的规则前面还存在 IP 类规则"时，才需要真 IP 重算一次。
func (r *Router) DecideIdx(c *rule.Ctx) (*outbound.Lease, int, *track.Decision) {
	s := r.acquire()
	if s == nil {
		return outbound.NewLease(r.direct, nil), -1, &track.Decision{
			Target: "DIRECT",
			Chains: []string{"DIRECT"},
		}
	}
	ob, idx, d := r.decideOn(s, c)
	return outbound.NewLease(ob, s), idx, d
}

// NeedsIPBefore 返回到 idx 这条规则为止，前面是否存在依赖 DstIP 的规则。
// 结果基于快照，不会因为热重载而错位。
func (r *Router) NeedsIPBefore(idx int) bool {
	if idx < 0 {
		return false
	}
	s := r.acquire()
	if s == nil {
		return false
	}
	defer s.Release()
	if s.engine == nil {
		return false
	}
	return s.engine.NeedsIPBefore(idx)
}

// decideOn 是选路本体：返回出站、命中的规则下标、以及给面板看的决策。
func (r *Router) decideOn(s *Snapshot, c *rule.Ctx) (outbound.Outbound, int, *track.Decision) {
	switch r.Mode() {
	case "direct":
		return s.nodes["DIRECT"], -1, s.decisionOf("DIRECT", []string{"DIRECT"})
	case "global":
		// 有显式 GLOBAL 组就听它；否则走主选择器（名字含"选择"的 selector），
		// 而不是 order[0]（通常是 url-test，可能自动挑到不可用节点）。
		if g, ok := s.groups["GLOBAL"]; ok {
			ob, chain := s.resolveChain(g.PickKey(c.Host), 0, []string{"GLOBAL"}, c.Host)
			return ob, -1, s.decisionOf("GLOBAL", chain)
		}
		name := s.fallbackName()
		ob, chain := s.resolveChain(name, 0, nil, c.Host)
		return ob, -1, s.decisionOf("GLOBAL", chain)
	}

	if s.engine != nil {
		if res := s.engine.Match(c); res.Matched {
			ob, chain := s.resolveChain(res.Target, 0, nil, c.Host)
			d := s.decisionOf(res.Target, chain)
			// Rule/RulePayload 直接用编译期就有的类型与载荷，不再回解析原始行。
			d.Rule = string(res.Kind)
			d.RulePayload = res.Payload
			return ob, res.Index, d
		}
	}
	name := s.fallbackName()
	ob, chain := s.resolveChain(name, 0, nil, c.Host)
	return ob, -1, s.decisionOf(name, chain)
}

// decisionOf 把"解析结果 + 链路"包成 track.Decision，并补上最终节点的 dialer-proxy 下一跳名。
func (s *Snapshot) decisionOf(target string, chain []string) *track.Decision {
	d := &track.Decision{Target: target, Chains: chain}
	if len(chain) > 0 {
		d.DialerProxy = s.hops[chain[len(chain)-1]]
	}
	return d
}

// ResolveLease 按名字取节点租约（供延迟测试、探测等使用），调用方负责 Release。
func (r *Router) ResolveLease(name string) *outbound.Lease {
	s := r.acquire()
	if s == nil {
		return outbound.NewLease(r.direct, nil)
	}
	return outbound.NewLease(s.resolve(name, 0, ""), s)
}

// Resolve 只取节点本身，不持有引用。仅用于进程退出前的诊断路径，业务代码用 ResolveLease。
func (r *Router) Resolve(name string) (outbound.Outbound, bool) {
	s := r.cur.Load()
	if s == nil {
		return nil, false
	}
	ob := s.resolve(name, 0, "")
	return ob, ob != nil
}

func (r *Router) Group(name string) (*Group, bool) {
	s := r.cur.Load()
	if s == nil {
		return nil, false
	}
	g, ok := s.groups[name]
	return g, ok
}

// SelectGroup 切换分组选择。选择记在 Router 上，重载后若成员仍在则自动沿用。
func (r *Router) SelectGroup(group, member string) bool {
	s := r.cur.Load()
	if s == nil {
		return false
	}
	g, ok := s.groups[group]
	if !ok || !g.has(member) {
		return false
	}
	// relay 组是固定顺序的链，没有"选一个"的语义：面板发来的切换必须明确失败，
	// 否则用户以为切了，实际流量还按原链走。
	if strings.EqualFold(g.Type, "relay") {
		return false
	}
	g.set(member)
	r.selMu.Lock()
	r.sel[group] = member
	r.selMu.Unlock()
	return true
}

func (r *Router) Nodes() map[string]outbound.Outbound {
	if s := r.cur.Load(); s != nil {
		return s.nodes
	}
	return map[string]outbound.Outbound{}
}

func (r *Router) Order() []string {
	if s := r.cur.Load(); s != nil {
		return s.order
	}
	return nil
}

func (r *Router) Engine() *rule.Engine {
	if s := r.cur.Load(); s != nil {
		return s.engine
	}
	return nil
}

func (r *Router) Config() *config.Config {
	if s := r.cur.Load(); s != nil {
		return s.cfg
	}
	return nil
}

// Reload 原子替换配置。任何一步失败都保持旧快照继续服务，不会出现"能用变不能用"。
//
// force=true 跳过规模塌缩检查（用户确实要换成一份更小的配置时用）。
func (r *Router) Reload(c *config.Config, eng *rule.Engine, force bool) error {
	r.reloadMu.Lock()
	defer r.reloadMu.Unlock()

	if c == nil {
		return fmt.Errorf("配置为空")
	}
	if len(c.Proxies) == 0 {
		// 订阅拉挂时最常见的结果就是空 nodes，这种配置绝不能上膛。
		return fmt.Errorf("新配置不含任何节点，拒绝替换")
	}

	// 规模塌缩检查。订阅半截、缩进写错、provider 拉取失败都会产出"语法合法但内容残缺"
	// 的配置——它们能解析、能启动，然后把九千条规则悄悄变成一条，比直接报错危险得多。
	if !force {
		if old := r.cur.Load(); old != nil && old.engine != nil {
			oldN, newN := old.engine.Len(), 0
			if eng != nil {
				newN = eng.Len()
			}
			if oldN >= 50 && newN*10 < oldN {
				return fmt.Errorf("新配置只有 %d 条规则，旧配置有 %d 条，疑似被截断（确认要换请加 force=true）", newN, oldN)
			}
			oldNodes := len(old.nodes) - 2
			if oldNodes >= 10 && (len(c.Proxies)*5 < oldNodes) {
				return fmt.Errorf("新配置只有 %d 个节点，旧配置有 %d 个，疑似被截断（确认要换请加 force=true）", len(c.Proxies), oldNodes)
			}
		}
	}

	ns, err := r.build(c, eng)
	if err != nil {
		return err
	}
	if len(ns.nodes) <= 2 {
		ns.discard() // 继承来的出站还回去，否则上一代永远不会关它们
		return fmt.Errorf("新配置 %d 个节点全部构建失败，拒绝替换", len(c.Proxies))
	}

	// 继承选择状态：成员还在就沿用，不在就回落到第一个成员。
	r.selMu.Lock()
	for name, g := range ns.groups {
		if want, ok := r.sel[name]; ok {
			if g.has(want) {
				g.set(want)
				continue
			}
			delete(r.sel, name)
		}
		r.sel[name] = g.Pick()
	}
	r.selMu.Unlock()

	if !r.modePin.Load() {
		r.mode.Store(normalizeMode(c.Mode))
	}

	old := r.cur.Swap(ns)
	if old != nil {
		old.retire() // 旧循环随之退出
	}
	// 新快照带着新编译的 geoip 索引：代次 +1，让 dnsx 按国家缓存的前缀表失效重建。
	r.geoGen.Add(1)
	r.startHealth(ns)
	return nil
}

// CountryPrefixes 从当前快照的规则引擎取某国 CIDR（dns fallback-filter.geoip 用）。
//
// 不做启动期快照的意义：热重载换了 geoip.dat 之后，这里跟着新引擎走；
// 也支持任意国家代码（启动快照那版只认 CN，换 geoip-code 会静默失效）。
func (r *Router) CountryPrefixes(code string) []netip.Prefix {
	s := r.acquire()
	if s == nil {
		return nil
	}
	defer s.Release()
	if s.engine == nil {
		return nil
	}
	return s.engine.CountryPrefixes(code)
}

// GeoGen 返回 geoip 数据代次（每次热重载 +1）。
func (r *Router) GeoGen() uint64 { return r.geoGen.Load() }

// SetGeoPath 记录 geoip.dat 路径（可为空）。热重载时按需重解析，避免常驻 14MB 原始字节。
func (r *Router) SetGeoPath(p string) { r.geoPath = p }

// Expander 把外部数据源（proxy-providers）注入一份配置。
type Expander interface {
	Apply(c *config.Config) int
}

// SetProviders 注入 provider 管理器：此后每次 ReloadFromFile 都会先注入节点再编译。
func (r *Router) SetProviders(e Expander) { r.prov = e }

// SetSources 注入 GEOSITE / RULE-SET 的数据源：热重载时用它重新展开集合类规则。
func (r *Router) SetSources(s rule.Sources) { r.src = s }

// ReloadFromFile 从磁盘重新加载。解析失败时返回错误，旧配置不动。
func (r *Router) ReloadFromFile(path string, force bool) (*config.Config, error) {
	c, err := sub.Load(context.Background(), path)
	if err != nil {
		return nil, err
	}
	if r.prov != nil {
		r.prov.Apply(c)
	}
	var g *rule.GeoIP
	if r.geoPath != "" {
		g, _ = rule.LoadGeoIP(r.geoPath)
	}
	eng := rule.CompileWithSources(c.Rules, g, r.src)
	g = nil // 原始文件只在编译期用，编译完立刻可回收
	runtime.GC()
	if err := r.Reload(c, eng, force); err != nil {
		return c, err
	}
	return c, nil
}

// Retained 返回已退休但仍被在途连接占用的旧快照数量。
// 正常情况下它应该很快回到 0；长期居高说明有连接没归还租约。
func (r *Router) Retained() int {
	if r.ret == nil {
		return 0
	}
	return int(r.ret.n.Load())
}

// Close 让当前快照退休：无在途连接立即关闭，否则等最后一个连接收尾。
func (r *Router) Close() error {
	if s := r.cur.Load(); s != nil {
		s.retire()
	}
	return nil
}
