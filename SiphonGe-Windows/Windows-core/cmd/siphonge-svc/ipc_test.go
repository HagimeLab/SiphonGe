//go:build windows

package main

import "testing"

// 事务 sha256 校验：空值不能绕过诊断绑定，大小写归一化，非法字符拒绝。
func TestNormalizeTxSHA(t *testing.T) {
	good := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	cases := []struct {
		name string
		in   string
		want string
		ok   bool
	}{
		{"空值被拒绝", "", "", false},
		{"只有空白被拒绝", "   ", "", false},
		{"63 位被拒绝", good[:63], "", false},
		{"65 位被拒绝", good + "a", "", false},
		{"非十六进制被拒绝", "z" + good[1:], "", false},
		{"大写归一化为小写", "0123456789ABCDEF0123456789abcdef0123456789abcdef0123456789ABCDEF", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", true},
		{"合法值原样返回", good, good, true},
	}
	for _, c := range cases {
		got, err := normalizeTxSHA(c.in)
		if c.ok {
			if err != nil || got != c.want {
				t.Fatalf("%s: got=%q err=%v want=%q", c.name, got, err, c.want)
			}
			continue
		}
		if err == nil {
			t.Fatalf("%s: 期望失败，实际通过（%q）", c.name, got)
		}
	}
}
