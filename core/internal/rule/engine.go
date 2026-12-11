package rule

import (
	"net/netip"
	"path"
	"regexp"
	"sort"
	"strings"
)

// portRule 是一条端口范围规则在引擎里的索引项。
type portRule struct {
	lo, hi uint16
	idx    int
}

// Engine 是编译后的规则集合。所有字段在 Compile 之后只读，可被并发安全地共享。
type Engine struct {
	entries []Entry
	matcher int // MATCH 的下标，-1 表示没有

	domainExact map[string]int
	suffix      *domTrie
	keywords    []Entry
	kwLower     []string
	regexes     []Entry

	ip4, ip6       *radixTrie
	srcIP4, srcIP6 *radixTrie

	dstPort map[uint16]int
	srcPort map[uint16]int

	// 端口范围规则（DST-PORT,1000-2000）。单端口走上面的哈希表快路径，
	// 范围只能线性扫；按 Idx 升序存放，命中第一条即最小下标。
	dstPortRanges []portRule
	srcPortRanges []portRule

	netTCP, netUDP int
	// inType 是 IN-TYPE 规则的索引：入站协议（小写）→ 规则下标。
	inType   map[string]int
	procName map[string]int
	procPath map[string]int

	complex []Entry

	// ipBefore[i] = 下标小于 i 的规则里，有多少条依赖 DstIP（GEOIP / IP-CIDR / IP-SUFFIX）。
	// TUN + fake-ip 用它判断"要不要为了正确性先解析真实 IP"，见 Router.NeedsIPBefore。
	ipBefore []int32
	ipRules  int32

	geo *GeoIP
	src Sources

	stats Stats
}

// Compile 按原始顺序编译规则列表。无法在本机解析的规则类型（GEOSITE/RULE-SET 等）
// 会被计数但不参与匹配，通过 Stats 暴露，避免"静默失效"却无人知晓。
func Compile(rules []string) *Engine { return CompileWithSources(rules, nil, nil) }

// CompileWithGeo 同 Compile，另外允许展开 GEOIP（需要 geoip.dat）。
func CompileWithGeo(rules []string, geo *GeoIP) *Engine {
	return CompileWithSources(rules, geo, nil)
}

// CountryPrefixes 返回某个国家的全部 CIDR（给 dns fallback-filter.geoip 用）。
//
// 直接读当前引擎持有的 geoip.dat 索引，不做启动期快照：热重载换了新的 geoip.dat
// 之后这里自然就是最新数据，也不会把整份 14MB 原文再拷一份给 DNS 引擎。
func (e *Engine) CountryPrefixes(code string) []netip.Prefix {
	if e == nil || e.geo == nil {
		return nil
	}
	return e.geo.Prefixes(code)
}

// CompileWithSources 是完整版本：GEOIP 靠 geoip.dat，GEOSITE 靠 geosite.dat，
// RULE-SET 靠 rule-providers，三者都通过 Sources 注入。
//
// 集合类规则（GEOSITE / RULE-SET）不展开成多条 Entry，只把同一个 Idx 塞进各类索引，
// 这样"第一条命中"的原始顺序语义完全不变，规则条数也不会从 9k 涨到几十万。
func CompileWithSources(rules []string, geo *GeoIP, src Sources) *Engine {
	e := &Engine{
		matcher:     -1,
		geo:         geo,
		src:         src,
		domainExact: make(map[string]int, 256),
		suffix:      newDomTrie(),
		ip4:         newRadixTrie(),
		ip6:         newRadixTrie(),
		srcIP4:      newRadixTrie(),
		srcIP6:      newRadixTrie(),
		dstPort:     make(map[uint16]int, 32),
		srcPort:     make(map[uint16]int, 16),
		netTCP:      -1,
		netUDP:      -1,
		inType:      make(map[string]int, 4),
		procName:    make(map[string]int, 32),
		procPath:    make(map[string]int, 32),
		stats: Stats{
			ByKind:       make(map[Kind]int, 20),
			UnsupportedK: make(map[Kind]int, 8),
		},
	}

	for _, s := range rules {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		entry, err := Parse(s)
		if err != nil {
			e.stats.Rules++
			e.stats.Unsupported++
			e.stats.UnsupportedK[Kind("PARSE-ERROR")]++
			continue
		}
		// Idx 必须等于在 entries 中的位置，否则按 Idx 回查会错位
		entry.Idx = len(e.entries)
		e.ipBefore = append(e.ipBefore, e.ipRules)
		e.entries = append(e.entries, entry)
		if entry.dependsOnDstIP() {
			e.ipRules++
		}
		e.stats.Rules++
		e.stats.ByKind[entry.Kind]++
		// 集合类规则展开后可能含 IP-CIDR：它们同样要求先有真实 DstIP，
		// 否则 TUN 路径会为了省一次 DNS 而漏判。
		if e.insert(entry) {
			e.ipRules++
		}
	}

	// 端口范围索引按 Idx 升序：Match 里命中第一条就 break，必须保证顺序。
	// 规则本来就是按序插入的，这里排序只是防御（防止将来改成乱序展开）。
	sort.Slice(e.dstPortRanges, func(i, j int) bool { return e.dstPortRanges[i].idx < e.dstPortRanges[j].idx })
	sort.Slice(e.srcPortRanges, func(i, j int) bool { return e.srcPortRanges[i].idx < e.srcPortRanges[j].idx })

	// 后缀树转成只读紧凑形态：每个节点一个 map 在十万级域名上是几 MB 的开销。
	e.suffix.freeze()

	// 集合类数据（geosite.dat 的索引与解码缓存）编译完就再也用不到了，
	// 让数据源自己释放；下次编译它会按路径懒加载回来（实测 8–11ms）。
	if r, ok := src.(Releaser); ok {
		r.Release()
	}

	return e
}

// NeedsIPBefore 判断 idx 之前是否存在依赖 DstIP 的规则。
// 没有 DstIP 时这些规则必定不命中，所以只有它们排在前面才必须先把真 IP 解出来。
func (e *Engine) NeedsIPBefore(idx int) bool {
	return idx >= 0 && idx < len(e.ipBefore) && e.ipBefore[idx] > 0
}

func (en *Entry) dependsOnDstIP() bool {
	switch en.Kind {
	case KGeoIP, KIpCIDR, KIpCIDR6, KIpSuffix:
		return true
	}
	return false
}

// insert 把一条规则挂进各类索引。返回它是否依赖真实 DstIP：
// GEOIP/IP-CIDR 本来就依赖；GEOSITE 不依赖；RULE-SET 取决于集合里有没有 IP 段。
func (e *Engine) insert(en Entry) bool {
	min := func(m map[uint16]int, k uint16) {
		if old, ok := m[k]; !ok || en.Idx < old {
			m[k] = en.Idx
		}
	}

	switch en.Kind {
	case KDomain:
		k := en.lower
		if old, ok := e.domainExact[k]; !ok || en.Idx < old {
			e.domainExact[k] = en.Idx
		}

	case KDomainSuffix:
		e.suffix.insert(en.lower, en.Idx)

	case KDomainKeyword:
		e.keywords = append(e.keywords, en)
		e.kwLower = append(e.kwLower, en.lower)

	case KDomainRegex:
		e.regexes = append(e.regexes, en)

	case KIpCIDR, KIpCIDR6:
		p, err := netip.ParsePrefix(en.Payload)
		if err != nil {
			e.unsupported(en.Kind)
			return false
		}
		addr := p.Addr()
		if addr.Is4() {
			e.ip4.insert(addr.AsSlice(), p.Bits(), en.Idx)
		} else {
			e.ip6.insert(addr.AsSlice(), p.Bits(), en.Idx)
		}

	case KSrcIpCIDR:
		p, err := netip.ParsePrefix(en.Payload)
		if err != nil {
			e.unsupported(en.Kind)
			return false
		}
		addr := p.Addr()
		if addr.Is4() {
			e.srcIP4.insert(addr.AsSlice(), p.Bits(), en.Idx)
		} else {
			e.srcIP6.insert(addr.AsSlice(), p.Bits(), en.Idx)
		}

	case KGeoIP, KSrcGeoIP:
		// GEOIP 需要 geoip.dat：把被引用的国家展开成前缀树，只占一个下标，
		// 因此"规则顺序"语义保持不变（同下标在 map 里就是同一个 idx）。
		if e.geo == nil {
			e.unsupported(en.Kind)
			return false
		}
		prefixes := e.geo.Prefixes(en.Payload)
		if len(prefixes) == 0 {
			e.unsupported(en.Kind)
			return false
		}
		for _, p := range prefixes {
			addr := p.Addr()
			if en.Kind == KGeoIP {
				if addr.Is4() {
					e.ip4.insert(addr.AsSlice(), p.Bits(), en.Idx)
				} else {
					e.ip6.insert(addr.AsSlice(), p.Bits(), en.Idx)
				}
			} else {
				if addr.Is4() {
					e.srcIP4.insert(addr.AsSlice(), p.Bits(), en.Idx)
				} else {
					e.srcIP6.insert(addr.AsSlice(), p.Bits(), en.Idx)
				}
			}
		}

	case KGeoSite:
		if e.src == nil {
			e.unsupported(en.Kind)
			return false
		}
		set := e.src.GeoSite(en.Payload)
		if set.Len() == 0 {
			// 分类不存在（或 geosite.dat 缺失）必须显式计数：
			// 静默不命中会让整条规则变成"透明"，用户以为在分流其实没分。
			e.unsupported(en.Kind)
			return false
		}
		e.stats.Expanded += set.Len()
		e.expandDomains(set, en.Idx)
		return false

	case KRuleSet:
		if e.src == nil {
			e.unsupported(en.Kind)
			return false
		}
		set := e.src.RuleSet(en.Payload)
		if set.Len() == 0 {
			e.unsupported(en.Kind)
			return false
		}
		e.stats.Expanded += set.Len()
		e.expandDomains(set, en.Idx)
		for _, p := range set.Prefixes {
			addr := p.Addr()
			if addr.Is4() {
				e.ip4.insert(addr.AsSlice(), p.Bits(), en.Idx)
			} else {
				e.ip6.insert(addr.AsSlice(), p.Bits(), en.Idx)
			}
		}
		return len(set.Prefixes) > 0

	case KSubRule, KIpSuffix:
		// SUB-RULE 需要嵌套规则引擎（递归编译），IP-SUFFIX 需要按尾位匹配，暂无实现。
		e.unsupported(en.Kind)

	case KDstPort:
		for _, r := range en.ports {
			if r.lo == r.hi {
				min(e.dstPort, r.lo)
			} else {
				e.dstPortRanges = append(e.dstPortRanges, portRule{lo: r.lo, hi: r.hi, idx: en.Idx})
			}
		}
	case KSrcPort:
		for _, r := range en.ports {
			if r.lo == r.hi {
				min(e.srcPort, r.lo)
			} else {
				e.srcPortRanges = append(e.srcPortRanges, portRule{lo: r.lo, hi: r.hi, idx: en.Idx})
			}
		}

	case KNetwork:
		if en.proto == "tcp" && e.netTCP < 0 {
			e.netTCP = en.Idx
		}
		if en.proto == "udp" && e.netUDP < 0 {
			e.netUDP = en.Idx
		}

	case KInType:
		// 同一个协议只留最小下标（与其它单值索引一致）
		k := normInbound(en.Payload)
		if k == "" {
			e.unsupported(en.Kind)
			break
		}
		if old, ok := e.inType[k]; !ok || en.Idx < old {
			e.inType[k] = en.Idx
		}

	case KProcessName:
		k := en.lower
		if old, ok := e.procName[k]; !ok || en.Idx < old {
			e.procName[k] = en.Idx
		}

	case KProcessPath:
		k := en.lower
		if old, ok := e.procPath[k]; !ok || en.Idx < old {
			e.procPath[k] = en.Idx
		}

	case KAnd, KOr, KNot:
		// 子表达式里的 GEOIP / GEOSITE / RULE-SET 必须在这里解析成可匹配的形态：
		// evalEntry 是包级函数，拿不到 Engine 上的 geo 库和 rule-set，不解析就恒为 false
		// （AND 永不命中、NOT 永远命中，规则静默失效）。
		e.resolveSub(en.Sub)
		e.complex = append(e.complex, en)

	case KMatch:
		if e.matcher < 0 {
			e.matcher = en.Idx
		}

	default:
		e.unsupported(en.Kind)
	}
	return false
}

// expandDomains 把集合里的域名按类型塞进对应索引，全部共用同一个 Idx。
func (e *Engine) expandDomains(set *Set, idx int) {
	for _, d := range set.Domains {
		switch d.Kind {
		case DExact:
			k := strings.ToLower(strings.TrimPrefix(d.Value, "."))
			if old, ok := e.domainExact[k]; !ok || idx < old {
				e.domainExact[k] = idx
			}
		case DSuffix:
			e.suffix.insert(strings.ToLower(strings.TrimPrefix(d.Value, ".")), idx)
		case DKeyword:
			e.keywords = append(e.keywords, Entry{Idx: idx, Kind: KDomainKeyword, Payload: d.Value, lower: strings.ToLower(d.Value)})
			e.kwLower = append(e.kwLower, strings.ToLower(d.Value))
		case DRegex:
			if re, err := regexp.Compile(d.Value); err == nil {
				e.regexes = append(e.regexes, Entry{Idx: idx, Kind: KDomainRegex, Payload: d.Value, re: re})
			} else {
				e.unsupported(KDomainRegex)
			}
		}
	}
}

func (e *Engine) unsupported(k Kind) {
	e.stats.Unsupported++
	e.stats.UnsupportedK[k]++
}

// resolveSub 在编译期把复杂规则的子表达式解析成可直接匹配的形态。
//
// 不做这一步，evalEntry（包级函数，拿不到 Engine）遇到 GEOIP / GEOSITE / RULE-SET
// 只能返回 false：AND 永不命中、NOT 永远命中。解析失败同样计入 unsupported 统计，
// 保证"规则没生效"这件事在 Stats 里看得见。
func (e *Engine) resolveSub(subs []Entry) {
	for i := range subs {
		switch subs[i].Kind {
		case KGeoIP, KSrcGeoIP:
			if e.geo == nil {
				e.unsupported(subs[i].Kind)
				continue
			}
			prefixes := e.geo.Prefixes(subs[i].Payload)
			if len(prefixes) == 0 {
				e.unsupported(subs[i].Kind)
				continue
			}
			t := newRadixTrie()
			for _, p := range prefixes {
				t.insert(p.Addr().AsSlice(), p.Bits(), 0)
			}
			subs[i].geoTrie = t

		case KGeoSite:
			if e.src == nil {
				e.unsupported(subs[i].Kind)
				continue
			}
			m := newSetMatcher(e.src.GeoSite(subs[i].Payload))
			if m == nil {
				e.unsupported(subs[i].Kind)
				continue
			}
			subs[i].set = m

		case KRuleSet:
			if e.src == nil {
				e.unsupported(subs[i].Kind)
				continue
			}
			m := newSetMatcher(e.src.RuleSet(subs[i].Payload))
			if m == nil {
				e.unsupported(subs[i].Kind)
				continue
			}
			subs[i].set = m

		case KIpSuffix, KSubRule:
			// 顶层都没实现，子表达式里同样不支持，显式计数
			e.unsupported(subs[i].Kind)

		case KAnd, KOr, KNot:
			e.resolveSub(subs[i].Sub)
		}
	}
}

// Match 返回命中结果。语义与 mihomo 一致：按规则原始顺序，第一条命中者生效。
func (e *Engine) Match(c *Ctx) Result {
	best := -1
	consider := func(idx int) {
		if idx >= 0 && (best < 0 || idx < best) {
			best = idx
		}
	}

	if c.Host != "" {
		h := strings.ToLower(c.Host)
		if idx, ok := e.domainExact[h]; ok {
			consider(idx)
		}
		consider(e.suffix.lookup(h))
		for i, k := range e.kwLower {
			if strings.Contains(h, k) {
				consider(e.keywords[i].Idx)
				break // 已按原始顺序追加，首个命中即最小下标
			}
		}
		for _, r := range e.regexes {
			if r.re.MatchString(h) {
				consider(r.Idx)
			}
		}
	}

	if len(c.DstIP) == 4 {
		consider(e.ip4.lookup(c.DstIP))
	} else if len(c.DstIP) == 16 {
		consider(e.ip6.lookup(c.DstIP))
	}
	if len(c.SrcIP) == 4 {
		consider(e.srcIP4.lookup(c.SrcIP))
	} else if len(c.SrcIP) == 16 {
		consider(e.srcIP6.lookup(c.SrcIP))
	}

	if idx, ok := e.dstPort[c.DstPort]; ok {
		consider(idx)
	}
	for _, r := range e.dstPortRanges {
		if c.DstPort >= r.lo && c.DstPort <= r.hi {
			consider(r.idx)
			break // 已按 Idx 升序，首个命中即最小下标
		}
	}
	if idx, ok := e.srcPort[c.SrcPort]; ok {
		consider(idx)
	}
	for _, r := range e.srcPortRanges {
		if c.SrcPort >= r.lo && c.SrcPort <= r.hi {
			consider(r.idx)
			break
		}
	}
	if c.Network == "tcp" {
		consider(e.netTCP)
	} else if c.Network == "udp" {
		consider(e.netUDP)
	}
	if k := normInbound(c.Inbound); k != "" {
		if idx, ok := e.inType[k]; ok {
			consider(idx)
		}
	}
	if c.Process != "" {
		name := strings.ToLower(path.Base(strings.ReplaceAll(c.Process, "\\", "/")))
		if idx, ok := e.procName[name]; ok {
			consider(idx)
		}
		if idx, ok := e.procPath[strings.ToLower(c.Process)]; ok {
			consider(idx)
		}
	}
	consider(e.matcher)

	// 复杂规则：只有下标小于当前最优时才可能改变结果
	for i := range e.complex {
		cr := &e.complex[i]
		if best >= 0 && cr.Idx >= best {
			break
		}
		if evalEntry(cr, c) {
			best = cr.Idx
			break
		}
	}

	if best < 0 || best >= len(e.entries) {
		return Result{}
	}
	en := e.entries[best]
	return Result{Matched: true, Target: en.Target, Index: best, Rule: en.Raw, Kind: en.Kind, Payload: en.Payload}
}

// MatchLinear 是按原序线性扫描的实现，仅用于基准对比与作为 Match 的参照实现。
func (e *Engine) MatchLinear(c *Ctx) Result {
	for i := range e.entries {
		en := &e.entries[i]
		if en.Kind == KMatch {
			return Result{Matched: true, Target: en.Target, Index: en.Idx, Rule: en.Raw, Kind: en.Kind, Payload: en.Payload}
		}
		if evalEntry(en, c) {
			return Result{Matched: true, Target: en.Target, Index: en.Idx, Rule: en.Raw, Kind: en.Kind, Payload: en.Payload}
		}
	}
	return Result{}
}

func evalEntry(en *Entry, c *Ctx) bool {
	switch en.Kind {
	case KDomain:
		return strings.EqualFold(c.Host, en.Payload)

	case KDomainSuffix:
		h := strings.ToLower(c.Host)
		p := strings.ToLower(strings.TrimPrefix(en.Payload, "."))
		return h == p || strings.HasSuffix(h, "."+p)

	case KDomainKeyword:
		return strings.Contains(strings.ToLower(c.Host), strings.ToLower(en.Payload))

	case KDomainRegex:
		return en.re != nil && en.re.MatchString(c.Host)

	case KIpCIDR, KIpCIDR6:
		return cidrMatch(c.DstIP, en.Payload)

	case KSrcIpCIDR:
		return cidrMatch(c.SrcIP, en.Payload)

	case KDstPort:
		for _, r := range en.ports {
			if r.has(c.DstPort) {
				return true
			}
		}
		return false

	case KSrcPort:
		for _, r := range en.ports {
			if r.has(c.SrcPort) {
				return true
			}
		}
		return false

	case KNetwork:
		return strings.EqualFold(c.Network, en.proto)

	case KInType:
		return normInbound(c.Inbound) == normInbound(en.Payload)

	case KProcessName:
		if c.Process == "" {
			return false
		}
		name := path.Base(strings.ReplaceAll(c.Process, "\\", "/"))
		return strings.EqualFold(name, en.Payload)

	case KProcessPath:
		return strings.EqualFold(c.Process, en.Payload)

	case KGeoIP, KSrcGeoIP:
		// 子表达式专用：geoTrie 在编译期由 resolveSub 建好
		if en.geoTrie == nil {
			return false
		}
		ip := c.DstIP
		if en.Kind == KSrcGeoIP {
			ip = c.SrcIP
		}
		if len(ip) != 4 && len(ip) != 16 {
			return false
		}
		return en.geoTrie.lookup(ip) >= 0

	case KGeoSite, KRuleSet:
		// 子表达式专用：集合在编译期由 resolveSub 预编译成 setMatcher
		return en.set.match(c)

	case KNot:
		return len(en.Sub) > 0 && !evalEntry(&en.Sub[0], c)

	case KAnd:
		for i := range en.Sub {
			if !evalEntry(&en.Sub[i], c) {
				return false
			}
		}
		return len(en.Sub) > 0

	case KOr:
		for i := range en.Sub {
			if evalEntry(&en.Sub[i], c) {
				return true
			}
		}
		return false

	case KMatch:
		return true
	}
	return false
}

// normInbound 归一化入站协议名，供 IN-TYPE 规则使用。
//
// 各家配置的写法不统一（SOCKS5 / socks / Socks5 / Mixed），这里统一成小写并补常见别名；
// 认不出的值原样返回（小写），交给精确比较，不会误命中。
func normInbound(s string) string {
	k := strings.ToLower(strings.TrimSpace(s))
	switch k {
	case "socks", "socks5", "socks5h":
		return "socks5"
	case "https":
		return "http"
	case "tunnel":
		return "tun"
	}
	return k
}

func cidrMatch(ip []byte, cidr string) bool {
	if len(ip) == 0 {
		return false
	}
	p, err := netip.ParsePrefix(cidr)
	if err != nil {
		return false
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	addr = addr.Unmap()
	if addr.Is4() != p.Addr().Is4() {
		return false
	}
	return p.Contains(addr)
}

// Stats 返回编译统计。
func (e *Engine) Stats() Stats { return e.stats }

// Len 返回参与匹配的规则条数。
func (e *Engine) Len() int { return len(e.entries) }

// Raw 返回按原始顺序排列的规则字符串，供 API 展示。
func (e *Engine) Raw() []string {
	out := make([]string, 0, len(e.entries))
	for i := range e.entries {
		out = append(out, e.entries[i].Raw)
	}
	return out
}

// ProcessRules 返回所有 PROCESS-NAME / PROCESS-PATH 规则的原始文本（按出现顺序）。
//
// 这两个类型只有 Windows（还有 macOS 的部分情况）能真正取到进程名：Android 上
// internal/procinfo 是空占位——SELinux 不允许普通 App 读别的 App 的 /proc/<pid>/cmdline，
// 内核启用 VpnService 后也拿不到对端 socket 的 uid。规则会被编译、会参与匹配，
// 但永远命中不了。上层据此在加载配置时明确告警，别让用户对着"规则在跑却不生效"猜。
func (e *Engine) ProcessRules() []string {
	var out []string
	for i := range e.entries {
		switch e.entries[i].Kind {
		case KProcessName, KProcessPath:
			out = append(out, e.entries[i].Raw)
		}
	}
	return out
}

// Entries 返回编译后的规则列表。Engine 在 Compile 之后不可变，
// 调用方可以并发遍历，但不要修改（切片元素含内部索引用的产物）。
// 面板展示请用它，不要再拿 Raw() 逐条 Parse——那是纯重复劳动。
func (e *Engine) Entries() []Entry { return e.entries }
