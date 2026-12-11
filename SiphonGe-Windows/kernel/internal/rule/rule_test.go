package rule

import (
	"net/netip"
	"testing"
)

func ctx(host string, ip string, port uint16) *Ctx {
	c := &Ctx{Host: host, DstPort: port, Network: "tcp"}
	if ip != "" {
		c.DstIP = parseIP(ip)
	}
	return c
}

func parseIP(s string) []byte {
	a, err := netip.ParseAddr(s)
	if err != nil {
		return nil
	}
	return a.AsSlice()
}

func TestOrderSemantics(t *testing.T) {
	e := Compile([]string{
		"DOMAIN,ads.google.com,REJECT",
		"DOMAIN-SUFFIX,google.com,DIRECT",
		"MATCH,PROXY",
	})

	cases := []struct {
		host string
		want string
	}{
		{"ads.google.com", "REJECT"},
		{"www.google.com", "DIRECT"},
		{"google.com", "DIRECT"},
		{"notgoogle.com", "PROXY"},
		{"other.com", "PROXY"},
	}
	for _, c := range cases {
		got := e.Match(ctx(c.host, "", 443))
		if !got.Matched || got.Target != c.want {
			t.Fatalf("%s: 期望 %s，实际 %+v", c.host, c.want, got)
		}
	}
}

func TestOrderMatters(t *testing.T) {
	// 后缀规则在前时，精确规则不应该抢先生效
	e := Compile([]string{
		"DOMAIN-SUFFIX,google.com,DIRECT",
		"DOMAIN,ads.google.com,REJECT",
	})
	got := e.Match(ctx("ads.google.com", "", 443))
	if got.Target != "DIRECT" {
		t.Fatalf("顺序语义错误：期望 DIRECT，实际 %s", got.Target)
	}
}

func TestIPAndPort(t *testing.T) {
	e := Compile([]string{
		"IP-CIDR,10.0.0.0/8,REJECT",
		"IP-CIDR6,fd00::/8,REJECT6",
		"DST-PORT,22,REJECTSSH",
		"MATCH,PROXY",
	})

	if got := e.Match(ctx("", "10.1.2.3", 443)); got.Target != "REJECT" {
		t.Fatalf("IPv4 段匹配失败: %+v", got)
	}
	if got := e.Match(ctx("", "11.1.2.3", 443)); got.Target != "PROXY" {
		t.Fatalf("IPv4 段误命中: %+v", got)
	}
	if got := e.Match(ctx("", "fd12::1", 443)); got.Target != "REJECT6" {
		t.Fatalf("IPv6 段匹配失败: %+v", got)
	}
	if got := e.Match(ctx("example.com", "", 22)); got.Target != "REJECTSSH" {
		t.Fatalf("端口匹配失败: %+v", got)
	}
}

func TestComplexRules(t *testing.T) {
	e := Compile([]string{
		"AND,((DOMAIN-SUFFIX,corp.example),(DST-PORT,443)),INTERNAL",
		"OR,((DOMAIN-KEYWORD,ads),(DOMAIN-KEYWORD,analytics)),BLOCK",
		"NOT,((DOMAIN-SUFFIX,trusted.example)),DEFAULT",
		"MATCH,PROXY",
	})

	if got := e.Match(ctx("api.corp.example", "", 443)); got.Target != "INTERNAL" {
		t.Fatalf("AND 匹配失败: %+v", got)
	}
	if got := e.Match(ctx("api.corp.example", "", 80)); got.Target != "DEFAULT" {
		t.Fatalf("AND 端口不应命中: %+v", got)
	}
	if got := e.Match(ctx("cdn.ads.example", "", 80)); got.Target != "BLOCK" {
		t.Fatalf("OR 匹配失败: %+v", got)
	}
	if got := e.Match(ctx("ok.trusted.example", "", 80)); got.Target != "PROXY" {
		t.Fatalf("NOT 语义错误: %+v", got)
	}
}

func TestIndexedMatchesLinear(t *testing.T) {
	rules := []string{
		"DOMAIN,exact.example,D1",
		"DOMAIN-SUFFIX,corp.example,D2",
		"DOMAIN-KEYWORD,ads,D3",
		"DOMAIN-REGEX,^api[0-9]+\\.example$,D4",
		"IP-CIDR,192.168.0.0/16,D5",
		"IP-CIDR,192.168.1.0/24,D6",
		"DST-PORT,8080,D7",
		"NETWORK,udp,D8",
		"PROCESS-NAME,curl.exe,D9",
		"GEOSITE,cn,D10",
		"RULE-SET,ads-list,D11",
		"MATCH,D12",
	}
	e := Compile(rules)

	hosts := []string{"exact.example", "a.corp.example", "xadsx.example", "api12.example",
		"other.example", "deep.sub.corp.example"}
	ips := []string{"", "192.168.1.5", "192.168.9.9", "8.8.8.8"}
	ports := []uint16{443, 8080, 22}

	for _, h := range hosts {
		for _, ip := range ips {
			for _, p := range ports {
				c := ctx(h, ip, p)
				a := e.Match(c)
				b := e.MatchLinear(c)
				if a.Target != b.Target || a.Index != b.Index {
					t.Fatalf("索引匹配与线性扫描不一致 host=%q ip=%q port=%d: 索引=%+v 线性=%+v",
						h, ip, p, a, b)
				}
			}
		}
	}
}

func TestUnsupportedCounted(t *testing.T) {
	e := Compile([]string{
		"GEOSITE,cn,DIRECT",
		"GEOIP,CN,DIRECT",
		"RULE-SET,foo,PROXY",
		"MATCH,PROXY",
	})
	st := e.Stats()
	if st.Unsupported != 3 {
		t.Fatalf("未实现规则计数错误: %+v", st)
	}
}

func TestParseMalformed(t *testing.T) {
	if _, err := Parse("DOMAIN-ONLY-ONE-FIELD"); err == nil {
		t.Fatal("字段不足应当报错")
	}
	if _, err := Parse("IP-CIDR,not-a-cidr,PROXY"); err != nil {
		// 语法层不校验 CIDR，交给编译期
		t.Logf("IP-CIDR 解析: %v", err)
	}
}
