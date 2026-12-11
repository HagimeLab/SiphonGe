package dnsx

import "testing"

func TestSplitPolicyKey(t *testing.T) {
	got := SplitPolicyKey(" geosite:private, rule-set:cn_domain ,,.example.com,, ")
	want := []string{"geosite:private", "rule-set:cn_domain", ".example.com"}
	if len(got) != len(want) {
		t.Fatalf("拆分结果不对: %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("第 %d 项: 期望 %q 得到 %q", i, want[i], got[i])
		}
	}
	if len(SplitPolicyKey("")) != 0 {
		t.Fatal("空键应拆成 0 项")
	}
}

func TestParsePolicyPattern(t *testing.T) {
	cases := []struct {
		raw    string
		kind   string
		code   string
		negate bool
	}{
		{"+.example.com", "domain", "+.example.com", false},
		{"example.com", "domain", "example.com", false},
		{"geosite:cn", "geosite", "cn", false},
		{"!geosite:cn", "geosite", "cn", true},
		{"rule-set:cn_domain", "rule-set", "cn_domain", false},
		{"!rule-set:cn_domain", "rule-set", "cn_domain", true},
		{"geoip:cn", "geoip", "cn", false},
		{"  geosite:private  ", "geosite", "private", false},
		{"!", "", "", true},
	}
	for _, c := range cases {
		p := ParsePolicyPattern(c.raw)
		if p.Kind != c.kind || p.Code != c.code || p.Negate != c.negate {
			t.Fatalf("%q 解析成 %+v，期望 kind=%s code=%s negate=%v", c.raw, p, c.kind, c.code, c.negate)
		}
	}
}
