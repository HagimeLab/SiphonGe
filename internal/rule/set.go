package rule

import (
	"net/netip"
	"regexp"
	"strings"
)

// DomainKind 是域名匹配方式，取值与 v2ray/xray geosite.dat 的 Domain.Type 一一对应：
//
//	0 Plain      → 子串匹配（mihomo 的 DOMAIN-KEYWORD）
//	1 Regex      → 正则
//	2 RootDomain → 后缀匹配（DOMAIN-SUFFIX）
//	3 Full       → 精确匹配（DOMAIN）
type DomainKind uint8

const (
	DKeyword DomainKind = iota // Plain
	DRegex                     // Regex
	DSuffix                    // RootDomain
	DExact                     // Full
)

// Domain 是集合里的一条域名。
type Domain struct {
	Kind  DomainKind
	Value string
}

// Set 是一组可展开的匹配项，GEOSITE 与 RULE-SET 共用同一种表示。
//
// 之所以不把集合展开成"很多条规则"：规则下标（Idx）是全局顺序的唯一标识，
// 一条 GEOSITE,cn 展开成几千条规则会打乱后续下标，还会让 9263 条规则变成几万条。
// 所以集合只往索引里塞同一个 Idx —— 顺序语义不变，匹配仍然 O(1)。
type Set struct {
	Domains  []Domain
	Prefixes []netip.Prefix

	// Skipped / SkippedDetail 记录集合里表达不了、被跳过的条目（端口、进程、AND-OR-NOT…）。
	// 只用于诊断与告警：静默丢掉规则会让"规则集生效了"变成假象。
	Skipped       int
	SkippedDetail string
}

// Len 返回集合里的匹配项总数。
func (s *Set) Len() int {
	if s == nil {
		return 0
	}
	return len(s.Domains) + len(s.Prefixes)
}

// Sources 为规则引擎提供外部集合。GEOSITE 来自 geosite.dat，
// RULE-SET 来自 rule-providers（本地缓存/远端拉取）。
type Sources interface {
	// GeoSite 返回 GEOSITE,<code> 对应的域名集合；未收录返回 nil。
	GeoSite(code string) *Set
	// RuleSet 返回 RULE-SET,<tag> 对应的集合；未收录返回 nil。
	RuleSet(tag string) *Set
}

// Releaser 是"编译完就能把原始数据扔掉"的数据源（geosite.dat 这种）。
// CompileWithSources 收尾时会调用一次；实现方要保证之后仍能按需重建，
// 否则第二次编译的 GEOSITE / RULE-SET 会静默失效。
//
// 注意：包装类（provider.Sources）必须转发到它包着的 GeoSite，
// 否则规则层拿到的是包装类型，类型断言落空，数据照样常驻。
type Releaser interface {
	Release()
}

// setMatcher 是集合的预编译形态，只给 AND/OR/NOT 的子表达式用。
//
// 顶层规则把集合展开进索引（domainExact / suffix trie / radix trie），
// 但子表达式没有索引可用，只能直接扫；预编译把正则编译、域名小写这些
// 一次性做完，匹配期不再分配。
type setMatcher struct {
	exact    map[string]struct{}
	suffix   []string
	keyword  []string
	regex    []*regexp.Regexp
	prefixes []netip.Prefix
}

// SetMatcher 是 Set 的预编译形态（正则已编译、域名已小写），可以长期持有，
// 匹配期不再分配。**Set 换了一份就要重新 Compile**：rule-providers 定时刷新后
// 会生成新的 Set，旧 matcher 不会跟着变。
//
// 只给"按域名查询"的场景用（nameserver-policy 的 rule-set:）：那里手上只有查询名，
// 没有目标 IP，所以 IP 前缀部分被忽略。
type SetMatcher struct {
	m *setMatcher
}

// Compile 预编译集合。空集合返回 nil，调用方按"永不命中"处理。
func (s *Set) Compile() *SetMatcher {
	if s == nil {
		return nil
	}
	m := newSetMatcher(s)
	if m == nil {
		return nil
	}
	return &SetMatcher{m: m}
}

// MatchDomain 判断域名是否命中集合（只比域名，忽略 IP 前缀）。
func (m *SetMatcher) MatchDomain(domain string) bool {
	if m == nil || m.m == nil {
		return false
	}
	return m.m.match(&Ctx{Host: domain})
}

func newSetMatcher(s *Set) *setMatcher {
	if s == nil || s.Len() == 0 {
		return nil
	}
	m := &setMatcher{prefixes: s.Prefixes}
	for _, d := range s.Domains {
		v := strings.ToLower(strings.TrimPrefix(d.Value, "."))
		switch d.Kind {
		case DExact:
			if m.exact == nil {
				m.exact = make(map[string]struct{}, len(s.Domains))
			}
			m.exact[v] = struct{}{}
		case DSuffix:
			m.suffix = append(m.suffix, v)
		case DKeyword:
			m.keyword = append(m.keyword, strings.ToLower(d.Value))
		case DRegex:
			if re, err := regexp.Compile(d.Value); err == nil {
				m.regex = append(m.regex, re)
			}
		}
	}
	return m
}

func (m *setMatcher) match(c *Ctx) bool {
	if m == nil {
		return false
	}
	if h := strings.ToLower(c.Host); h != "" {
		if _, ok := m.exact[h]; ok {
			return true
		}
		for _, p := range m.suffix {
			if h == p || strings.HasSuffix(h, "."+p) {
				return true
			}
		}
		for _, k := range m.keyword {
			if strings.Contains(h, k) {
				return true
			}
		}
		for _, re := range m.regex {
			if re.MatchString(h) {
				return true
			}
		}
	}
	if len(c.DstIP) == 4 || len(c.DstIP) == 16 {
		if addr, ok := netip.AddrFromSlice(c.DstIP); ok {
			for _, p := range m.prefixes {
				if p.Contains(addr) {
					return true
				}
			}
		}
	}
	return false
}
