//go:build windows

package main

import (
	"os"
	"path/filepath"
	"testing"
)

// writeTunState 造一份 tun.state（内核写的开关状态）。
func writeTunState(t *testing.T, dir string, on bool) {
	t.Helper()
	body := `{"enable":false}`
	if on {
		body = `{"enable":true}`
	}
	if err := os.WriteFile(filepath.Join(dir, "tun.state"), []byte(body), 0o644); err != nil {
		t.Fatalf("写 tun.state: %v", err)
	}
}

func writeTunFail(t *testing.T, dir, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, "tun.lastfail.json"), []byte(body), 0o644); err != nil {
		t.Fatalf("写 tun.lastfail.json: %v", err)
	}
}

const tunFailBody = `{"at":"2026-12-12T22:58:00+08:00","reason":"TUN 设备重建连续 3 次失败（网卡消失）","attempts":3,"errors":["a","b","c"],"adapter":"siphonmi"}`

func TestReadTunDegraded(t *testing.T) {
	cases := []struct {
		name string
		prep func(t *testing.T, dir string)
		want bool
	}{
		{"两个文件都没有", func(*testing.T, string) {}, false},
		{"只有 tun.state(false)", func(t *testing.T, d string) { writeTunState(t, d, false) }, false},
		{"只有 lastfail", func(t *testing.T, d string) { writeTunFail(t, d, tunFailBody) }, false},
		{"lastfail + TUN 关", func(t *testing.T, d string) {
			writeTunState(t, d, false)
			writeTunFail(t, d, tunFailBody)
		}, true},
		{"lastfail + TUN 开（已重新接管）", func(t *testing.T, d string) {
			writeTunState(t, d, true)
			writeTunFail(t, d, tunFailBody)
		}, false},
		{"lastfail 非法 JSON", func(t *testing.T, d string) {
			writeTunState(t, d, false)
			writeTunFail(t, d, "{not json")
		}, false},
		{"lastfail 缺 reason", func(t *testing.T, d string) {
			writeTunState(t, d, false)
			writeTunFail(t, d, `{"at":"x"}`)
		}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			c.prep(t, dir)
			info, got := readTunDegraded(dir)
			if got != c.want {
				t.Fatalf("降级判定 = %v，期望 %v", got, c.want)
			}
			if got {
				if info == nil || info.Adapter != "siphonmi" || info.At == "" {
					t.Fatalf("降级信息不完整: %+v", info)
				}
			} else if info != nil {
				t.Fatalf("不该返回降级信息: %+v", info)
			}
		})
	}
}

// 空目录（单测里 store 可能就是空 dir）不能崩，也不能误报。
func TestReadTunDegradedEmptyDir(t *testing.T) {
	if info, ok := readTunDegraded(""); ok || info != nil {
		t.Fatalf("空目录应返回 false/nil，实际 %v %+v", ok, info)
	}
	if info, ok := readTunDegraded(filepath.Join(t.TempDir(), "missing")); ok || info != nil {
		t.Fatalf("不存在的目录应返回 false/nil，实际 %v %+v", ok, info)
	}
}
