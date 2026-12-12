package api

import "testing"

// TestNormalizeAddr 覆盖 external-controller / -api 的常见写法。
//
// 背景：`-api 9095`（只给端口）曾经让 API 完全起不来，日志却仍打印"已监听"，
// 上位机（GUI / siphonge-svc）看到日志以为成功、实际连不上。
func TestNormalizeAddr(t *testing.T) {
	cases := []struct{ in, want string }{
		{"", "127.0.0.1:9090"},        // 没配 → 默认回环
		{"9095", "127.0.0.1:9095"},    // 只给端口（曾经的 bug）
		{" :9095 ", "127.0.0.1:9095"}, // 前导冒号 + 空白 → 仍然只监听回环
		{"127.0.0.1:9095", "127.0.0.1:9095"},
		{"0.0.0.0:9095", "0.0.0.0:9095"}, // 显式指定就尊重，不擅自改
		{"[::1]:9095", "[::1]:9095"},     // IPv6 字面量不当作端口
	}
	for _, c := range cases {
		if got := normalizeAddr(c.in); got != c.want {
			t.Errorf("normalizeAddr(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}
