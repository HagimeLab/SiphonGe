package dnsx

import "testing"

func TestMatchDomain(t *testing.T) {
	cases := []struct {
		pattern string
		domain  string
		want    bool
	}{
		{"example.com", "example.com", true},
		{"example.com", "www.example.com", false},
		{"+.example.com", "example.com", true},
		{"+.example.com", "a.b.example.com", true},
		{"+.example.com", "badexample.com", false},
		{".example.com", "x.example.com", true},
		{"*.example.com", "x.example.com", true},
		{"*.example.com", "x.y.example.com", true}, // 通配按任意层：多匹配不会泄漏
		{"keyword", "a-keyword-site.com", true},
		{"keyword", "example.com", false},
		{"geosite:cn", "qq.com", false}, // geo 不在这里猜，交给回调
		{"EXAMPLE.COM", "Example.Com.", true},
		{"", "example.com", false},
	}
	for _, c := range cases {
		if got := MatchDomain(c.pattern, c.domain); got != c.want {
			t.Fatalf("MatchDomain(%q, %q) = %v，期望 %v", c.pattern, c.domain, got, c.want)
		}
	}
}

func TestIsGeoPattern(t *testing.T) {
	if k, code, ok := IsGeoPattern("geosite:cn"); !ok || k != "geosite" || code != "cn" {
		t.Fatalf("geosite 识别失败: %s %s %v", k, code, ok)
	}
	if k, _, ok := IsGeoPattern("geoip:cn"); !ok || k != "geoip" {
		t.Fatalf("geoip 识别失败: %s %v", k, ok)
	}
	if _, _, ok := IsGeoPattern("+.example.com"); ok {
		t.Fatal("普通域名不该判成 geo")
	}
}
