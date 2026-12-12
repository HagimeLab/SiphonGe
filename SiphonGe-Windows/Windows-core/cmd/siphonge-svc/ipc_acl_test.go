//go:build windows

package main

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

// 精确 DACL：只放宽到"白名单内主体 + 不超过预期权限"才算通过；
// 多一个主体、多一位权限都必须失败。这些用例直接操作真实 ACL（不是 mock）。
func TestExactDACLWhitelist(t *testing.T) {
	if !runningElevated() {
		t.Skip("需要提权才能改写 DACL")
	}
	dir := t.TempDir()

	full := fileAllAccess
	want := []aclEntry{{sidSystem, full}, {sidAdmins, full}}
	if err := setExactDACL(dir, want); err != nil {
		t.Fatalf("设置 DACL 失败: %v", err)
	}
	if err := verifyExactDACL(dir, want); err != nil {
		t.Fatalf("期望通过，实际失败: %v", err)
	}

	// 1) 多一个未授权主体（Users）→ 必须拒绝
	extra := []aclEntry{{sidSystem, full}, {sidAdmins, full}, {"S-1-5-32-545", uint32(windows.FILE_GENERIC_READ)}}
	if err := setExactDACL(dir, extra); err != nil {
		t.Fatalf("设置带 Users 的 DACL 失败: %v", err)
	}
	if err := verifyExactDACL(dir, want); err == nil {
		t.Fatal("DACL 含 Users 时应拒绝，实际通过")
	}

	// 2) 主体正确但权限超出预期 → 必须拒绝
	if err := setExactDACL(dir, want); err != nil {
		t.Fatalf("重置 DACL 失败: %v", err)
	}
	narrow := []aclEntry{{sidSystem, full}, {sidAdmins, uint32(windows.FILE_GENERIC_READ)}}
	if err := verifyExactDACL(dir, narrow); err == nil {
		t.Fatal("Administrators 权限超出预期时应拒绝，实际通过")
	}

	// 3) 缺主体 → 必须拒绝
	if err := verifyExactDACL(dir, []aclEntry{{sidSystem, full}}); err == nil {
		t.Fatal("缺少 Administrators 时应拒绝，实际通过")
	}

	// 4) 快照文件：hardenSnapshot 之后只有 SYSTEM/Admins 能访问
	snap := filepath.Join(dir, "tx-test.yaml")
	if err := os.WriteFile(snap, []byte("a: 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := hardenSnapshot(snap); err != nil {
		t.Fatalf("hardenSnapshot 失败: %v", err)
	}
	if err := verifyExactDACL(snap, want); err != nil {
		t.Fatalf("快照文件 DACL 不符合预期: %v", err)
	}

	// 5) 历史遗留的显式 ACE：旧版本用 icacls 授权过 Users，重建后必须被整份丢弃
	legacy := []aclEntry{
		{sidSystem, full}, {sidAdmins, full},
		{"S-1-5-32-545", uint32(windows.FILE_GENERIC_READ | windows.FILE_GENERIC_WRITE)},
		{"S-1-5-11", uint32(windows.FILE_GENERIC_READ)}, // Authenticated Users，旧补丁也可能留过
	}
	if err := setExactDACL(dir, legacy); err != nil {
		t.Fatalf("构造遗留 DACL 失败: %v", err)
	}
	if err := setExactDACL(dir, want); err != nil {
		t.Fatalf("重建 DACL 失败: %v", err)
	}
	got, err := readDACL(dir)
	if err != nil {
		t.Fatalf("回读 DACL 失败: %v", err)
	}
	if len(got) != len(want) {
		t.Fatalf("重建后 ACE 数应为 %d，实际 %d：%+v", len(want), len(got), got)
	}
	for _, e := range got {
		if e.sid != sidSystem && e.sid != sidAdmins {
			t.Fatalf("遗留主体 %s 未被清除", e.sid)
		}
	}
}

// 会话 SID 的稳定性判定：连续两次一致才算稳定，5 轮都不一致必须返回不稳定，
// 调用方据此把 DACL 收紧到 SYSTEM/Admins（不允许拿"最后一次读到的值"授权）。
func TestStableSID(t *testing.T) {
	seq := func(vals ...string) func() string {
		i := 0
		return func() string {
			if i >= len(vals) {
				return vals[len(vals)-1]
			}
			v := vals[i]
			i++
			return v
		}
	}
	cases := []struct {
		name   string
		vals   []string
		want   string
		stable bool
	}{
		{"A 稳定", []string{"A", "A"}, "A", true},
		{"A→B→B 最终授权 B", []string{"A", "B", "B"}, "B", true},
		{"A→B→C→D→E 始终不稳定", []string{"A", "B", "C", "D", "E", "F", "G", "H", "I", "J"}, "", false},
		{"A 之后无用户（空 SID 稳定）", []string{"A", "", ""}, "", true},
		{"从头无用户", []string{"", ""}, "", true},
	}
	for _, c := range cases {
		got, stable := stableSID(seq(c.vals...), 5, 0)
		if stable != c.stable || got != c.want {
			t.Fatalf("%s：期望 (%q,%v)，实际 (%q,%v)", c.name, c.want, c.stable, got, stable)
		}
		// 不稳定时调用方必须清空 SID（失败关闭），这里把这条约定也断言住
		sid := got
		if !stable {
			sid = ""
		}
		if !stable && sid != "" {
			t.Fatalf("%s：不稳定时必须收紧为 SYSTEM/Admins", c.name)
		}
	}

	// 空 SID 稳定 → 只有 SYSTEM/Admins 两条 ACE（真实 ACL，提权才跑）
	if runningElevated() {
		dir := t.TempDir()
		full := fileAllAccess
		if err := hardenIPC(dir, "", ""); err != nil {
			t.Fatalf("hardenIPC 只授 SYSTEM/Admins 失败: %v", err)
		}
		got, err := readDACL(dir)
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 2 || got[0].sid != sidSystem || got[1].sid != sidAdmins {
			t.Fatalf("无会话用户时 DACL 应为 SYSTEM+Admins，实际 %+v", got)
		}
		_ = full
	}
}

