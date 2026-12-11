package provider

import (
	"os"
	"testing"

	"github.com/HagimeLab/SiphonGe/internal/rule"
)

func geositePath() string {
	for _, p := range []string{
		os.Getenv("SIPHONGE_GEOSITE"),
		`C:\Users\fan\AppData\Roaming\io.github.clash-verge-rev.clash-verge-rev\geosite.dat`,
		"geosite.dat",
		"bin/geosite.dat",
	} {
		if p == "" {
			continue
		}
		if st, err := os.Stat(p); err == nil && st.Size() > 0 {
			return p
		}
	}
	return ""
}

// 包装类必须转发 Release，否则规则层的 Releaser 断言会落空：
// 实机（main.go 传的是 *provider.Sources）几 MB 数据一直常驻。
func TestSourcesReleasesAndReloads(t *testing.T) {
	path := geositePath()
	if path == "" {
		t.Skip("本机没有 geosite.dat")
	}
	s := &Sources{GeoPath: path}
	if got := s.GeoSite("cn"); got == nil || len(got.Domains) == 0 {
		t.Skip("这份 geosite.dat 里没有 cn")
	}

	s.Release() // 不 panic 且不该把 GeoPath 一起清掉

	// Release 之后仍然能按路径懒加载回来（否则第二次编译 GEOSITE 会静默失效）
	again := s.GeoSite("cn")
	if again == nil || len(again.Domains) == 0 {
		t.Fatal("Release 之后 GEOSITE 无法重新加载")
	}
}

// 空指针 / 未加载时调用也不能炸。
func TestSourcesReleaseNoop(t *testing.T) {
	var s *Sources
	s.Release()
	(&Sources{}).Release()
	(&Sources{GeoPath: ""}).Release()
}

// 编译期断言：包装类必须满足 rule.Releaser。
var _ rule.Releaser = (*Sources)(nil)
