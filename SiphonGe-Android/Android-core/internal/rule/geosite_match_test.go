package rule

import (
	"os"
	"path/filepath"
	"testing"
)

// pbVarint / pbTag / pbBytes：只够造最小 geosite.dat 的手写 protobuf 编码。
func pbVarint(v uint64) []byte {
	var out []byte
	for v >= 0x80 {
		out = append(out, byte(v)|0x80)
		v >>= 7
	}
	return append(out, byte(v))
}

func pbTag(num, wire int) []byte { return pbVarint(uint64(num)<<3 | uint64(wire)) }

func pbBytes(num int, b []byte) []byte {
	out := append(pbTag(num, 2), pbVarint(uint64(len(b)))...)
	return append(out, b...)
}

func pbuint(num int, v uint64) []byte {
	return append(pbTag(num, 0), pbVarint(v)...)
}

// writeTinyGeoSite 造一个只有两个分类的最小 geosite.dat：
// cn = {RootDomain qq.com, Full www.baidu.com, Keyword weibo, Regex ^ads\d+\.example$}
// ads = {RootDomain doubleclick.net}
func writeTinyGeoSite(t *testing.T) string {
	t.Helper()
	domain := func(typ uint64, val string) []byte {
		var d []byte
		if typ != 0 {
			d = append(d, pbuint(1, typ)...)
		}
		d = append(d, pbBytes(2, []byte(val))...)
		return d
	}
	site := func(code string, domains ...[]byte) []byte {
		var s []byte
		s = append(s, pbBytes(1, []byte(code))...)
		for _, d := range domains {
			s = append(s, pbBytes(2, d)...)
		}
		return s
	}
	var list []byte
	list = append(list, pbBytes(1, site("cn",
		domain(2, "qq.com"),        // RootDomain → 后缀
		domain(3, "www.baidu.com"), // Full → 精确
		domain(0, "weibo"),         // Plain → 子串
		domain(1, `^ads\d+\.example$`),
	))...)
	list = append(list, pbBytes(1, site("ads", domain(2, "doubleclick.net")))...)

	path := filepath.Join(t.TempDir(), "geosite.dat")
	if err := os.WriteFile(path, list, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// Match 是 dnsx 的 nameserver-policy 依赖的入口：语义必须和 GEOSITE,cn 规则一致。
func TestGeoSiteMatch(t *testing.T) {
	g, err := LoadGeoSite(writeTinyGeoSite(t))
	if err != nil || g == nil {
		t.Fatalf("加载失败: %v", err)
	}
	cases := []struct {
		code, host string
		want       bool
	}{
		{"cn", "www.qq.com", true},    // 后缀
		{"cn", "qq.com", true},        // 后缀自身
		{"cn", "WWW.BAIDU.COM", true}, // 精确（大小写不敏感）
		{"cn", "baidu.com", false},    // 精确不吃子域
		{"cn", "s.weibo.cn", true},    // 关键词
		{"cn", "ads42.example", true}, // 正则
		{"cn", "google.com", false},   // 不在集合里
		{"CN", "www.qq.com", true},    // 分类名大小写不敏感
		{"ads", "ad.doubleclick.net", true},
		{"ads", "www.qq.com", false},
		{"nosuchcode", "www.qq.com", false}, // 分类不存在
		{"cn", "", false},
	}
	for _, c := range cases {
		if got := g.Match(c.code, c.host); got != c.want {
			t.Errorf("Match(%q, %q) = %v，期望 %v", c.code, c.host, got, c.want)
		}
	}
}

// Release 之后 Match 必须仍能用（按 path 懒加载回来），否则换网/重载后会静默失效。
func TestGeoSiteMatchAfterRelease(t *testing.T) {
	g, err := LoadGeoSite(writeTinyGeoSite(t))
	if err != nil || g == nil {
		t.Fatalf("加载失败: %v", err)
	}
	if !g.Match("cn", "www.qq.com") {
		t.Fatal("预热失败")
	}
	g.Release()
	if !g.Match("cn", "www.qq.com") {
		t.Fatal("Release 之后应能重新加载并匹配")
	}
	if g.Match("ads", "www.qq.com") {
		t.Fatal("Release 之后不该误命中")
	}
}

// 没有数据（path 为空或文件不存在）时 Match 一律 false，不能 panic。
func TestGeoSiteMatchNoData(t *testing.T) {
	var nilSite *GeoSite
	if nilSite.Match("cn", "qq.com") {
		t.Fatal("nil GeoSite 应返回 false")
	}
	g, err := LoadGeoSite(filepath.Join(t.TempDir(), "missing.dat"))
	if err != nil || g != nil {
		t.Fatalf("文件不存在时应返回 (nil, nil): %v %v", g, err)
	}
}
