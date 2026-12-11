package config

import "testing"

func TestParseAuthentication(t *testing.T) {
	c, err := Parse([]byte(`
port: 7890
authentication:
  - fan:secret
  - alice:
  - bad
`))
	if err != nil {
		t.Fatalf("解析失败: %v", err)
	}
	if len(c.Authentication) != 2 {
		t.Fatalf("应只留下 2 条合法凭据，实际 %v", c.Authentication)
	}
	if c.Authentication[0] != "fan:secret" || c.Authentication[1] != "alice:" {
		t.Fatalf("解析结果不对: %v", c.Authentication)
	}
	if len(c.Stats.Warnings) == 0 {
		t.Fatal("格式非法的项必须留下告警")
	}
}

// 同一个用户写两次：后者覆盖前者（mihomo 的 map 语义），不能变成两条。
func TestParseAuthenticationDuplicateUser(t *testing.T) {
	c, err := Parse([]byte("authentication:\n  - fan:old\n  - fan:new\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Authentication) != 1 || c.Authentication[0] != "fan:new" {
		t.Fatalf("重复用户应以后者为准，实际 %v", c.Authentication)
	}
}

func TestParseAuthenticationAbsent(t *testing.T) {
	c, err := Parse([]byte("port: 7890\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Authentication) != 0 {
		t.Fatalf("没写 authentication 时不该有凭据: %v", c.Authentication)
	}
}
