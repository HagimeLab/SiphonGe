package dnsx

import "strings"

// 域名匹配规则（mihomo 的写法）：
//
//	example.com      精确匹配这个域名
//	+.example.com    匹配 example.com 及其所有子域（mihomo 的官方写法）
//	.example.com     同上（老写法，mihomo 仍接受）
//	*.example.com    通配一层，但这里按"任意层"处理——DNS 分流场景下多匹配一层
//	                 只会让更多域名走指定上游，不会造成泄漏，行为比漏匹配安全
//	example          关键字匹配（不含点且不是 geosite: 前缀时）
func MatchDomain(pattern, domain string) bool {
	p := strings.ToLower(strings.TrimSpace(pattern))
	d := strings.ToLower(strings.TrimSuffix(domain, "."))
	if p == "" || d == "" {
		return false
	}
	var base string
	switch {
	case strings.HasPrefix(p, "+."), strings.HasPrefix(p, "*."):
		base = p[2:]
	case strings.HasPrefix(p, "."):
		base = p[1:]
	}
	if base != "" {
		return d == base || strings.HasSuffix(d, "."+base)
	}
	switch {
	case strings.HasPrefix(p, "*"):
		base := strings.TrimPrefix(p, "*")
		base = strings.TrimPrefix(base, ".")
		return strings.HasSuffix(d, "."+base) || d == base
	case strings.HasPrefix(p, "geosite:"), strings.HasPrefix(p, "geoip:"):
		// 由调用方用 GeoSiteMatch 处理，这里不猜
		return false
	case strings.Contains(p, "."):
		return d == p
	default:
		return strings.Contains(d, p)
	}
}

// IsGeoPattern 判断这是不是需要外部数据（geosite/geoip）才能匹配的模式。
func IsGeoPattern(pattern string) (kind, code string, ok bool) {
	p := strings.ToLower(strings.TrimSpace(pattern))
	switch {
	case strings.HasPrefix(p, "geosite:"):
		return "geosite", strings.TrimPrefix(p, "geosite:"), true
	case strings.HasPrefix(p, "geoip:"):
		return "geoip", strings.TrimPrefix(p, "geoip:"), true
	}
	return "", "", false
}
