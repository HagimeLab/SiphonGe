package rule

import (
	"sync/atomic"
	"testing"
)

// releaseSpy 记录编译结束时有没有被要求释放。
type releaseSpy struct {
	released atomic.Bool
}

func (r *releaseSpy) GeoSite(string) *Set { return nil }
func (r *releaseSpy) RuleSet(string) *Set { return nil }
func (r *releaseSpy) Release()            { r.released.Store(true) }

// 编译收尾必须调用 Releaser.Release：不调用的话 geosite 索引会一直常驻。
func TestCompileReleasesSources(t *testing.T) {
	spy := &releaseSpy{}
	CompileWithSources([]string{"GEOSITE,cn,DIRECT", "MATCH,PROXY"}, nil, spy)
	if !spy.released.Load() {
		t.Fatal("编译结束没有释放数据源")
	}
}

// 单包 GeoSite 也满足 Releaser（直连用法）。
func TestGeoSiteImplementsReleaser(t *testing.T) {
	var _ Releaser = (*GeoSite)(nil)
	var _ Sources = (*GeoSite)(nil)
}
