package dnsx

import (
	"errors"
	"net/netip"
)

var (
	errBadName       = errors.New("非法域名")
	errResolveFailed = errors.New("解析失败")
)

// prefixSet 是按首字节分桶的前缀集合。
//
// 为什么不用一个通用 CIDR 树：这个集合只有两个用途（judge "这个 IP 是不是 CN"），
// 而且查询频率极低（只在带 fallback 且主上游返回了结果时）。分桶后单次判断只扫
// 一个桶（CN 约一万条前缀 → 单桶几十条），实现三十行、零依赖、无并发写。
type prefixSet struct {
	v4 [256][]netip.Prefix
	v6 [256][]netip.Prefix
	n  int
}

func newPrefixSet(list []netip.Prefix) *prefixSet {
	s := &prefixSet{}
	for _, p := range list {
		a := p.Addr().Unmap()
		if !a.IsValid() {
			continue
		}
		raw := a.AsSlice()
		if a.Is4() {
			s.v4[raw[0]] = append(s.v4[raw[0]], p)
		} else {
			s.v6[raw[0]] = append(s.v6[raw[0]], p)
		}
		s.n++
	}
	return s
}

func (s *prefixSet) Len() int { return s.n }

func (s *prefixSet) Contains(ip netip.Addr) bool {
	if s == nil || !ip.IsValid() {
		return false
	}
	ip = ip.Unmap()
	raw := ip.AsSlice()
	var bucket []netip.Prefix
	if ip.Is4() {
		bucket = s.v4[raw[0]]
	} else {
		bucket = s.v6[raw[0]]
	}
	for _, p := range bucket {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}
