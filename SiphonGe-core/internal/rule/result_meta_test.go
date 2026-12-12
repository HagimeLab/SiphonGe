package rule

import "testing"

// Match 的结果要自带编译期的类型与载荷：调用方（面板、日志、连接追踪）
// 不该为了显示一条规则再 Parse 一遍。
func TestMatchCarriesRuleMetadata(t *testing.T) {
	eng := Compile([]string{
		"DOMAIN-SUFFIX,example.com,PROXY",
		"DST-PORT,8080,REJECT",
		"MATCH,DIRECT",
	})

	res := eng.Match(&Ctx{Host: "a.example.com", Network: "tcp"})
	if !res.Matched || res.Kind != KDomainSuffix || res.Payload != "example.com" {
		t.Fatalf("结果缺元数据: %+v", res)
	}

	res = eng.Match(&Ctx{Host: "other.org", DstPort: 8080, Network: "tcp"})
	if !res.Matched || res.Kind != KDstPort || res.Payload != "8080" {
		t.Fatalf("端口规则结果缺元数据: %+v", res)
	}

	res = eng.MatchLinear(&Ctx{Host: "a.example.com", Network: "tcp"})
	if res.Kind != KDomainSuffix || res.Payload != "example.com" {
		t.Fatalf("MatchLinear 也应带元数据: %+v", res)
	}
}

// Entries() 供面板直接用，字段必须与解析结果一致。
func TestEntriesExposeParsedFields(t *testing.T) {
	eng := Compile([]string{"GEOSITE,cn,DIRECT", "MATCH,PROXY"})
	entries := eng.Entries()
	if len(entries) != 2 {
		t.Fatalf("应有 2 条，实际 %d", len(entries))
	}
	if entries[0].Kind != KGeoSite || entries[0].Payload != "cn" || entries[0].Target != "DIRECT" {
		t.Fatalf("第一条元数据不对: %+v", entries[0])
	}
	if entries[1].Kind != KMatch || entries[1].Target != "PROXY" {
		t.Fatalf("第二条元数据不对: %+v", entries[1])
	}
}
