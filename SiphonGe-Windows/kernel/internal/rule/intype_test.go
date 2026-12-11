package rule

import "testing"

// IN-TYPE 的分流语义：命中的是"入站协议"，与域名/IP 无关；
// 大小写、socks 别名都要能对上，否则从 mihomo 抄来的规则会静默失效。
func TestInTypeMatch(t *testing.T) {
	e := Compile([]string{
		"IN-TYPE,HTTP,PROXY-HTTP",
		"IN-TYPE,SOCKS5,PROXY-SOCKS",
		"MATCH,DIRECT",
	})
	cases := []struct {
		inbound string
		want    string
	}{
		{"HTTP", "PROXY-HTTP"},
		{"http", "PROXY-HTTP"},
		{"SOCKS5", "PROXY-SOCKS"},
		{"socks", "PROXY-SOCKS"},
		{"TUN", "DIRECT"},
		{"", "DIRECT"},
	}
	for _, c := range cases {
		res := e.Match(&Ctx{Network: "tcp", DstPort: 443, Inbound: c.inbound})
		if !res.Matched || res.Target != c.want {
			t.Fatalf("inbound=%q 命中 %q/%v，期望 %q", c.inbound, res.Target, res.Matched, c.want)
		}
	}
	if st := e.Stats(); st.Unsupported != 0 {
		t.Fatalf("IN-TYPE 不该进 unsupported，得到 %+v", st.UnsupportedK)
	}
}

// 顺序语义：IN-TYPE 与其它规则混排时，第一条命中者生效，不能被"后插入的更好匹配"抢走。
func TestInTypeKeepsOriginalOrder(t *testing.T) {
	e := Compile([]string{
		"IN-TYPE,SOCKS5,REJECT",
		"DOMAIN-SUFFIX,example.com,PROXY",
		"MATCH,DIRECT",
	})
	res := e.Match(&Ctx{Network: "tcp", Host: "www.example.com", DstPort: 443, Inbound: "SOCKS5"})
	if res.Target != "REJECT" {
		t.Fatalf("第一条 IN-TYPE 应该赢，得到 %q（规则 %d）", res.Target, res.Index)
	}
	res = e.Match(&Ctx{Network: "tcp", Host: "www.example.com", DstPort: 443, Inbound: "HTTP"})
	if res.Target != "PROXY" {
		t.Fatalf("HTTP 入站应落到域名规则，得到 %q", res.Target)
	}
}

// 子表达式里的 IN-TYPE 必须能用（AND/OR/NOT 走的是 evalEntry 那条路）。
func TestInTypeInComplexRule(t *testing.T) {
	e := Compile([]string{
		"AND,((IN-TYPE,SOCKS5),(NETWORK,tcp),(DST-PORT,443)),PROXY",
		"MATCH,DIRECT",
	})
	if res := e.Match(&Ctx{Network: "tcp", DstPort: 443, Inbound: "SOCKS5"}); res.Target != "PROXY" {
		t.Fatalf("AND(IN-TYPE) 应命中 PROXY，得到 %q", res.Target)
	}
	if res := e.Match(&Ctx{Network: "tcp", DstPort: 443, Inbound: "HTTP"}); res.Target != "DIRECT" {
		t.Fatalf("HTTP 不该命中 AND(IN-TYPE,SOCKS5)，得到 %q", res.Target)
	}
}

func TestNormInbound(t *testing.T) {
	pairs := map[string]string{
		"SOCKS":   "socks5",
		"socks5h": "socks5",
		"HTTPS":   "http",
		"Tunnel":  "tun",
		"TUN":     "tun",
		"Mixed":   "mixed",
		"":        "",
	}
	for in, want := range pairs {
		if got := normInbound(in); got != want {
			t.Fatalf("normInbound(%q)=%q，期望 %q", in, got, want)
		}
	}
}
