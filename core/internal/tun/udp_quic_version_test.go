package tun

import "testing"

// 命中日志里打印的版本标签。v2 的命中必须能一眼看出是 v2，
// 未知版本按十六进制原样打，不能静默说成 v1。
func TestQUICVersionLabel(t *testing.T) {
	cases := []struct {
		v    uint32
		want string
	}{
		{0x00000001, "v1"},
		{0x6b3343cf, "v2"},
		{0, "v?"},
		{0xff00001d, "0xff00001d"},
	}
	for _, c := range cases {
		if got := quicVersionLabel(c.v); got != c.want {
			t.Fatalf("quicVersionLabel(0x%08x) = %q, want %q", c.v, got, c.want)
		}
	}
}
