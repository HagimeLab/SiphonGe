package provider

import (
	"sync"

	"github.com/HagimeLab/SiphonGe/internal/rule"
)

// Sources 把 geosite.dat 与 rule-providers 合起来，实现 rule.Sources。
//
// geosite.dat 是**懒加载**：文件 3.8MB、一千多个分类，而大部分订阅一条 GEOSITE 都没有。
// 只有规则里真的出现 GEOSITE 时才会被读到内存（首次编译触发），
// 省掉 3.8MB 常驻和无谓的 1–2ms 解析。
type Sources struct {
	GeoPath string       // geosite.dat 路径，空表示不可用
	Rules   *RuleManager // rule-providers，nil 表示没有
	Logf    func(string, ...any)

	mu  sync.Mutex
	geo *rule.GeoSite // 懒加载结果，nil 表示尚未加载或加载失败
}

func (s *Sources) GeoSite(code string) *rule.Set {
	if s == nil {
		return nil
	}
	g := s.geo
	if g == nil {
		if s.GeoPath == "" {
			return nil
		}
		s.mu.Lock()
		if s.geo == nil {
			loaded, err := rule.LoadGeoSite(s.GeoPath)
			if err != nil {
				if s.Logf != nil {
					s.Logf("geosite.dat 加载失败（GEOSITE 规则将跳过）: %v", err)
				}
				s.geo = nil
				s.GeoPath = ""
			} else {
				s.geo = loaded
				if loaded != nil && s.Logf != nil {
					s.Logf("geosite.dat 已索引: %s（%d 个分类）", s.GeoPath, len(loaded.Codes()))
				}
			}
		}
		s.mu.Unlock()
		g = s.geo
	}
	if g == nil {
		return nil
	}
	return g.GeoSite(code)
}

func (s *Sources) RuleSet(tag string) *rule.Set {
	if s == nil || s.Rules == nil {
		return nil
	}
	return s.Rules.RuleSet(tag)
}

// Ready 表示至少有一个数据源可用（否则引擎可以直接跳过集合类规则）。
func (s *Sources) Ready() bool {
	return s != nil && (s.GeoPath != "" || s.Rules != nil)
}
