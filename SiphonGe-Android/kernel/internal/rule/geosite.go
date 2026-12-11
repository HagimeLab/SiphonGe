package rule

import (
	"fmt"
	"os"
	"strings"
	"sync"
)

// GeoSite 是 v2ray/xray 的 geosite.dat 的只读索引。
//
// 与 GeoIP 同样的取舍：geosite.dat 约 4MB、收录一千多个分类，全量解码成字符串
// 常驻内存要多几十 MB，而规则里真正引用的分类通常只有两三个（cn / geolocation-!cn / ads）。
// 所以只记下每条域名的"类型 + 在文件中的偏移/长度"（每条 12 字节），等编译时
// 只解码被引用的那几个 code。
//
// 更进一步：整个索引（data 4MB + parts 2.4MB + 解码缓存）在编译结束后就不再需要，
// CompileWithSources 会自动 Release 掉；下一次编译再按 path 懒加载回来。
// 实测这份数据全开时索引 + 缓存约 11MB，而一次重载重新索引只要 8–11ms。
type GeoSite struct {
	path  string
	data  []byte
	parts map[string][]siteSpan // code(大写) -> 该分类的域名位置

	mu    sync.Mutex
	cache map[string]*Set // 解码结果缓存：一次编译里多个规则引用同一分类只解码一次

	// matchCache 是 geosite:<code> 的"按域名匹配"预编译形态（dnsx 的
	// nameserver-policy 用）。和 cache 分开：那边要的是可展开进索引的原始条目，
	// 这边要的是能 O(1)/O(log) 判定的 matcher。
	matchCache map[string]*setMatcher
}

type siteSpan struct {
	typ DomainKind
	off uint32
	n   uint32
}

// LoadGeoSite 读取 geosite.dat。文件缺失返回 (nil, nil)，调用方按"不支持 GEOSITE"处理。
func LoadGeoSite(path string) (*GeoSite, error) {
	g := &GeoSite{path: path}
	g.mu.Lock()
	err := g.ensureLocked()
	g.mu.Unlock()
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	if g.data == nil {
		return nil, nil
	}
	return g, nil
}

// ensureLocked 保证索引在内存里；Release 之后第一次用到会重新读盘。
// 返回 false 表示这份数据不可用（没有 path 或读失败）。
func (g *GeoSite) ensureLocked() error {
	if g.data != nil {
		return nil
	}
	if g.path == "" {
		return nil
	}
	b, err := os.ReadFile(g.path)
	if err != nil {
		return err
	}
	g.data = b
	g.parts = make(map[string][]siteSpan, 256)
	g.cache = make(map[string]*Set, 16)
	if err := g.index(); err != nil {
		g.data = nil
		g.parts = nil
		g.cache = nil
		return fmt.Errorf("geosite.dat 解析失败: %w", err)
	}
	return nil
}

func (g *GeoSite) index() error {
	b := g.data
	// GeoSiteList { repeated GeoSite entry = 1 }
	return pbEach(b, 0, func(num int, wire int, _ uint64, val []byte, off int) error {
		if num != 1 || wire != 2 {
			return nil
		}
		// GeoSite { string country_code = 1; repeated Domain domain = 2; }
		code := ""
		var spans []siteSpan
		if err := pbEach(val, off, func(n int, w int, vv uint64, sub []byte, soff int) error {
			switch {
			case n == 1 && w == 2:
				code = string(sub)
			case n == 2 && w == 2:
				// Domain { Type type = 1; string value = 2; repeated Attribute attribute = 3; }
				var typ uint64
				has := false
				var voff, vlen int
				_ = pbEach(sub, soff, func(nn int, ww int, v uint64, s2 []byte, o2 int) error {
					switch {
					case nn == 1 && ww == 0:
						typ = v
					case nn == 2 && ww == 2:
						voff, vlen, has = o2, len(s2), true
					}
					return nil
				})
				if !has || vlen == 0 {
					return nil
				}
				spans = append(spans, siteSpan{typ: DomainKind(typ), off: uint32(voff), n: uint32(vlen)})
			}
			return nil
		}); err != nil {
			return err
		}
		if code != "" && len(spans) > 0 {
			g.parts[strings.ToUpper(code)] = spans
		}
		return nil
	})
}

// Release 释放索引与解码缓存（编译结束后确实不再需要）。
// 之后任何查询都会按 path 重新加载，所以这是"按需占用"而不是"永久失效"。
func (g *GeoSite) Release() {
	if g == nil {
		return
	}
	g.mu.Lock()
	g.data = nil
	g.parts = nil
	g.cache = nil
	g.matchCache = nil
	g.mu.Unlock()
}

// Go 里跳过没用的字段：attribute 字段（num=3）在 pbEach 里自然被忽略。

// Domains 解码某个分类的全部域名。未收录返回 nil。
func (g *GeoSite) Domains(code string) []Domain {
	if g == nil {
		return nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	_ = g.ensureLocked()
	return g.domainsLocked(code)
}

func (g *GeoSite) domainsLocked(code string) []Domain {
	if g.data == nil {
		return nil
	}
	spans, ok := g.parts[strings.ToUpper(code)]
	if !ok {
		return nil
	}
	out := make([]Domain, 0, len(spans))
	for _, sp := range spans {
		if int(sp.off)+int(sp.n) > len(g.data) {
			continue
		}
		v := string(g.data[sp.off : sp.off+sp.n])
		switch sp.typ {
		case 0: // Plain → 子串
			out = append(out, Domain{Kind: DKeyword, Value: strings.ToLower(v)})
		case 1: // Regex
			out = append(out, Domain{Kind: DRegex, Value: v})
		case 2: // RootDomain → 后缀
			out = append(out, Domain{Kind: DSuffix, Value: strings.ToLower(v)})
		case 3: // Full → 精确
			out = append(out, Domain{Kind: DExact, Value: strings.ToLower(v)})
		}
	}
	return out
}

// GeoSite 实现 Sources 接口的一半：返回可直接塞进索引的集合。
func (g *GeoSite) GeoSite(code string) *Set {
	if g == nil {
		return nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.geoSiteLocked(code)
}

func (g *GeoSite) geoSiteLocked(code string) *Set {
	key := strings.ToUpper(code)
	if s, ok := g.cache[key]; ok {
		return s
	}
	if err := g.ensureLocked(); err != nil {
		return nil
	}
	list := g.domainsLocked(key)
	if len(list) == 0 {
		g.cache[key] = nil
		return nil
	}
	s := &Set{Domains: list}
	g.cache[key] = s
	return s
}

// Match 判断域名是否落在某个 geosite 分类里（geosite:<code> 的语义）。
//
// 这是给 dnsx 的 nameserver-policy 用的：那边只要一个布尔值，不需要展开成规则。
// 分类的预编译形态会缓存，正则只编译一次；分类不存在（或没有 geosite.dat）返回 false，
// 调用方据此跳过这条 policy，而不是把整条规则当"命中"。
func (g *GeoSite) Match(code, host string) bool {
	if g == nil || host == "" {
		return false
	}
	key := strings.ToUpper(code)
	g.mu.Lock()
	m, ok := g.matchCache[key]
	if !ok {
		if s := g.geoSiteLocked(code); s != nil {
			m = newSetMatcher(&Set{Domains: s.Domains})
		}
		if g.matchCache == nil {
			g.matchCache = make(map[string]*setMatcher, 8)
		}
		g.matchCache[key] = m
	}
	g.mu.Unlock()
	return m.match(&Ctx{Host: host})
}

// Codes 返回文件里出现的分类（调试用）。
func (g *GeoSite) Codes() []string {
	if g == nil {
		return nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	_ = g.ensureLocked()
	out := make([]string, 0, len(g.parts))
	for k := range g.parts {
		out = append(out, k)
	}
	return out
}

// RuleSet 让 GeoSite 单独也能满足 Sources（无 rule-providers 时）。
func (g *GeoSite) RuleSet(string) *Set { return nil }
