package rule

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// Kind 是规则类型。
type Kind string

const (
	KDomain        Kind = "DOMAIN"
	KDomainSuffix  Kind = "DOMAIN-SUFFIX"
	KDomainKeyword Kind = "DOMAIN-KEYWORD"
	KDomainRegex   Kind = "DOMAIN-REGEX"
	KGeoSite       Kind = "GEOSITE"
	KIpCIDR        Kind = "IP-CIDR"
	KIpCIDR6       Kind = "IP-CIDR6"
	KIpSuffix      Kind = "IP-SUFFIX"
	KGeoIP         Kind = "GEOIP"
	KSrcIpCIDR     Kind = "SRC-IP-CIDR"
	KSrcGeoIP      Kind = "SRC-GEOIP"
	KDstPort       Kind = "DST-PORT"
	KSrcPort       Kind = "SRC-PORT"
	KNetwork       Kind = "NETWORK"
	// KInType 按入站协议分流：HTTP / SOCKS5 / TUN（mixed 入站会按实际握手协议分别给出）。
	KInType      Kind = "IN-TYPE"
	KProcessName Kind = "PROCESS-NAME"
	KProcessPath Kind = "PROCESS-PATH"
	KRuleSet     Kind = "RULE-SET"
	KSubRule     Kind = "SUB-RULE"
	KAnd         Kind = "AND"
	KOr          Kind = "OR"
	KNot         Kind = "NOT"
	KMatch       Kind = "MATCH"
)

// Entry 是一条解析后的规则，Idx 为其在原始规则列表中的下标（用于维持"第一条命中"语义）。
type Entry struct {
	Idx     int
	Kind    Kind
	Payload string
	Target  string
	Flags   []string
	Raw     string

	// 复杂规则的子表达式
	Sub []Entry

	// 编译产物
	re    *regexp.Regexp
	ports []portRange // DST-PORT / SRC-PORT：单端口、多端口、范围都归一化成闭区间
	proto string

	// 复杂规则子表达式的编译产物：集合与 GEO 规则在编译期就解析好，
	// 这样 evalEntry 不需要访问 Engine（geo 库 / rule-set 都在 Engine 上）。
	set     *setMatcher
	geoTrie *radixTrie

	// lower 是 payload 的小写形式（去掉前导点），供匹配期零分配使用
	lower string
}

// Ctx 是一次匹配所需的上下文。
type Ctx struct {
	Host    string
	DstIP   []byte // 4 或 16 字节
	DstPort uint16
	SrcPort uint16
	SrcIP   []byte
	Network string // tcp | udp
	Inbound string // 入站协议：HTTP | SOCKS5 | TUN（IN-TYPE 规则用）
	Process string
}

// Result 是匹配结果。
type Result struct {
	Matched bool
	Target  string
	Index   int
	Rule    string

	// Kind / Payload 是命中规则在编译期就定下来的类型与载荷。
	// 直接带出来，调用方（面板 / 日志）不必再 Parse 一遍原始行——
	// 那是每条连接一次的正则+切分+分配，纯浪费。
	Kind    Kind
	Payload string
}

// Stats 是编译统计。
type Stats struct {
	Rules       int
	Supported   int
	Unsupported int
	// Expanded 是 GEOSITE / RULE-SET 展开出来的匹配项总数（不是规则条数）。
	Expanded     int
	ByKind       map[Kind]int
	UnsupportedK map[Kind]int
}

// Parse 解析一条规则字符串。
func Parse(s string) (Entry, error) {
	e := Entry{Raw: s}
	kindStr, rest := cutComma(s)
	e.Kind = Kind(strings.ToUpper(strings.TrimSpace(kindStr)))
	rest = strings.TrimSpace(rest)

	switch e.Kind {
	case KMatch:
		e.Target = strings.TrimSpace(rest)
		return e, nil

	case KAnd, KOr, KNot:
		expr, target := cutLastComma(rest)
		e.Target = strings.TrimSpace(target)
		subs, err := parseExpr(expr)
		if err != nil {
			return e, err
		}
		e.Sub = subs
		return e, nil
	}

	parts := splitTop(rest, ',')
	if len(parts) < 2 {
		return e, fmt.Errorf("规则字段不足: %q", s)
	}
	e.Payload = strings.TrimSpace(parts[0])
	e.Target = strings.TrimSpace(parts[1])
	for _, f := range parts[2:] {
		f = strings.TrimSpace(f)
		if f != "" {
			e.Flags = append(e.Flags, f)
		}
	}

	switch e.Kind {
	case KDomainRegex:
		re, err := regexp.Compile(e.Payload)
		if err != nil {
			return e, fmt.Errorf("DOMAIN-REGEX 编译失败 %q: %w", e.Payload, err)
		}
		e.re = re
	case KDstPort, KSrcPort:
		rs, err := parsePortRanges(e.Payload)
		if err != nil {
			return e, err
		}
		e.ports = rs
	case KNetwork:
		e.proto = strings.ToLower(e.Payload)
	}
	e.lower = strings.ToLower(strings.TrimPrefix(e.Payload, "."))
	return e, nil
}

// portRange 是一个闭区间端口范围；lo == hi 就是单端口。
type portRange struct{ lo, hi uint16 }

func (r portRange) has(p uint16) bool { return p >= r.lo && p <= r.hi }

// parsePortRanges 解析 DST-PORT / SRC-PORT 的 payload。
//
// 支持 "80"、"1000-2000"、"80/443/1000-2000"，与 mihomo 一致（多段用 / 分隔）。
// 逗号不能当分隔符：规则行本身就是逗号分隔的字段，payload 里出现逗号会先把规则拆坏。
// 段数上限与 mihomo 相同（28），超了直接报错而不是静默截断。
func parsePortRanges(s string) ([]portRange, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, fmt.Errorf("端口为空")
	}
	items := strings.Split(s, "/")
	if len(items) > 28 {
		return nil, fmt.Errorf("端口段数 %d 超过上限 28: %q", len(items), s)
	}
	out := make([]portRange, 0, len(items))
	for _, it := range items {
		it = strings.TrimSpace(it)
		if it == "" {
			continue
		}
		lo, hi, err := parsePortRange(it)
		if err != nil {
			return nil, err
		}
		out = append(out, portRange{lo: lo, hi: hi})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("端口非法 %q", s)
	}
	return out, nil
}

func parsePortRange(it string) (lo, hi uint16, err error) {
	if i := strings.IndexByte(it, '-'); i >= 0 {
		a, err1 := strconv.Atoi(strings.TrimSpace(it[:i]))
		b, err2 := strconv.Atoi(strings.TrimSpace(it[i+1:]))
		if err1 != nil || err2 != nil || a < 0 || a > 65535 || b < 0 || b > 65535 {
			return 0, 0, fmt.Errorf("端口范围非法 %q", it)
		}
		if a > b {
			return 0, 0, fmt.Errorf("端口范围 %q 的起点大于终点", it)
		}
		return uint16(a), uint16(b), nil
	}
	n, err := strconv.Atoi(it)
	if err != nil || n < 0 || n > 65535 {
		return 0, 0, fmt.Errorf("端口非法 %q", it)
	}
	return uint16(n), uint16(n), nil
}

// parseExpr 解析 `(A,b),(C,d)` 形式的子表达式列表。
func parseExpr(s string) ([]Entry, error) {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "(") && strings.HasSuffix(s, ")") {
		// 只剥最外层，且必须是单一组
		inner := s[1 : len(s)-1]
		if balanced(inner) {
			s = inner
		}
	}
	var out []Entry
	for _, part := range splitTop(s, ',') {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		part = strings.TrimPrefix(part, "(")
		part = strings.TrimSuffix(part, ")")
		// 子表达式只有 (KIND,PAYLOAD)，没有目标；补一个逗号让通用解析器接受
		e, err := Parse(part + ",")
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("子表达式为空: %q", s)
	}
	return out, nil
}

func balanced(s string) bool {
	depth := 0
	for _, r := range s {
		switch r {
		case '(':
			depth++
		case ')':
			depth--
			if depth < 0 {
				return false
			}
		}
	}
	return depth == 0
}

func cutComma(s string) (string, string) {
	if i := strings.IndexByte(s, ','); i >= 0 {
		return s[:i], s[i+1:]
	}
	return s, ""
}

func cutLastComma(s string) (string, string) {
	depth := 0
	last := -1
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '(':
			depth++
		case ')':
			depth--
		case ',':
			if depth == 0 {
				last = i
			}
		}
	}
	if last < 0 {
		return s, ""
	}
	return s[:last], s[last+1:]
}

// splitTop 按分隔符切分，忽略括号内的分隔符。
func splitTop(s string, sep byte) []string {
	var out []string
	depth, start := 0, 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '(':
			depth++
		case ')':
			depth--
		case sep:
			if depth == 0 {
				out = append(out, s[start:i])
				start = i + 1
			}
		}
	}
	out = append(out, s[start:])
	return out
}
