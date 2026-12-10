package rule

import (
	"net/netip"
	"os"
	"testing"
)

// 需要一个真的 geoip.dat 才能跑：PV_GEOIP_TEST 指向文件路径。
// 仓库里不带数据集（14MB），所以没设置就跳过，不算失败。
func TestGeoIPRealFile(t *testing.T) {
	path := os.Getenv("PV_GEOIP_TEST")
	if path == "" {
		t.Skip("未设置 PV_GEOIP_TEST，跳过")
	}
	g, err := LoadGeoIP(path)
	if err != nil || g == nil {
		t.Fatalf("加载失败: %v", err)
	}
	cn := g.Prefixes("cn")
	if len(cn) < 1000 {
		t.Fatalf("CN 前缀数量异常: %d", len(cn))
	}
	in := func(ip string) bool {
		a := netip.MustParseAddr(ip)
		for _, p := range cn {
			if p.Contains(a) {
				return true
			}
		}
		return false
	}
	if !in("223.5.5.5") {
		t.Error("223.5.5.5 应属 CN")
	}
	if in("1.1.1.1") {
		t.Error("1.1.1.1 不应属 CN")
	}
	t.Logf("CN 前缀 %d 条", len(cn))

	// 端到端：GEOIP,cn 规则应命中 CN 目的地址
	eng := CompileWithGeo([]string{"GEOIP,cn,DIRECT", "MATCH,PROXY"}, g)
	if eng.stats.Unsupported != 0 {
		t.Fatalf("不该有未实现规则: %+v", eng.stats.UnsupportedK)
	}
	res := eng.Match(&Ctx{
		DstIP:   netip.MustParseAddr("223.5.5.5").AsSlice(),
		DstPort: 443,
		Network: "tcp",
	})
	if !res.Matched || res.Target != "DIRECT" {
		t.Fatalf("GEOIP,cn 未命中: %+v", res)
	}
	res = eng.Match(&Ctx{
		DstIP:   netip.MustParseAddr("1.1.1.1").AsSlice(),
		DstPort: 443,
		Network: "tcp",
	})
	if res.Target != "PROXY" {
		t.Fatalf("非 CN 地址应落到 MATCH: %+v", res)
	}
}

// 没有 geoip.dat 时，GEOIP 必须计入"未实现"，不能静默失效。
func TestGeoIPWithoutData(t *testing.T) {
	eng := Compile([]string{"GEOIP,cn,DIRECT", "MATCH,PROXY"})
	if eng.stats.UnsupportedK[KGeoIP] != 1 {
		t.Fatalf("应统计 1 条未实现 GEOIP: %+v", eng.stats.UnsupportedK)
	}
	res := eng.Match(&Ctx{DstIP: netip.MustParseAddr("223.5.5.5").AsSlice(), DstPort: 443, Network: "tcp"})
	if res.Target != "PROXY" {
		t.Fatalf("没有 geoip.dat 时应直接落到 MATCH: %+v", res)
	}
}
