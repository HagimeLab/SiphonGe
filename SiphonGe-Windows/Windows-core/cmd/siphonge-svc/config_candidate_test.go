//go:build windows

package main

// 候选配置路径校验的单测。
//
// 这组用例守的不是"能不能读文件"，而是"能不能被本地任意进程用来指挥 SYSTEM 读别的东西"：
// 目录穿越、兄弟目录前缀（candidates2 冒充 candidates）、junction/symlink 绕过后缀、
// 非 YAML、空文件、超大文件、目录本身当文件，都必须被拒绝。

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func withTempStore(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	old := store
	store = newStateStore(filepath.Join(dir, "state"))
	t.Cleanup(func() { store = old })
	if err := ensureCandidateDir(); err != nil {
		t.Fatalf("ensureCandidateDir: %v", err)
	}
	return candidateDir()
}

func writeCandidate(t *testing.T, dir, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, data, 0o644); err != nil {
		t.Fatalf("写候选文件: %v", err)
	}
	return p
}

func TestValidateCandidatePathAcceptsNormalYAML(t *testing.T) {
	dir := withTempStore(t)
	p := writeCandidate(t, dir, "a.yaml", []byte("proxies: []\n"))
	got, err := validateCandidatePath(p)
	if err != nil {
		t.Fatalf("合法候选被拒: %v", err)
	}
	if !strings.EqualFold(got, p) {
		t.Fatalf("返回路径应规范化到原文件: got %s want %s", got, p)
	}
}

func TestValidateCandidatePathRejectsTraversal(t *testing.T) {
	dir := withTempStore(t)
	// 候选目录外放一个合法 YAML，再用 .. 穿越过去。
	outside := writeCandidate(t, filepath.Dir(dir), "outside.yaml", []byte("proxies: []\n"))
	evil := filepath.Join(dir, "..", filepath.Base(outside))
	if _, err := validateCandidatePath(evil); err == nil {
		t.Fatal("目录穿越应被拒绝")
	}
	// 绝对路径直接指向目录外同样拒绝。
	if _, err := validateCandidatePath(outside); err == nil {
		t.Fatal("目录外绝对路径应被拒绝")
	}
}

func TestValidateCandidatePathRejectsSiblingPrefix(t *testing.T) {
	dir := withTempStore(t)
	// candidates2 与 candidates 前缀相同，不能被当成同一个目录。
	sibling := dir + "2"
	if err := os.MkdirAll(sibling, 0o755); err != nil {
		t.Fatal(err)
	}
	p := writeCandidate(t, sibling, "b.yaml", []byte("proxies: []\n"))
	if _, err := validateCandidatePath(p); err == nil {
		t.Fatal("前缀相同但不同目录应被拒绝")
	}
}

func TestValidateCandidatePathRejectsNonYAMLAndEmpty(t *testing.T) {
	dir := withTempStore(t)
	if p := writeCandidate(t, dir, "c.txt", []byte("proxies: []\n")); p != "" {
		if _, err := validateCandidatePath(p); err == nil {
			t.Fatal(".txt 应被拒绝")
		}
	}
	if p := writeCandidate(t, dir, "empty.yaml", nil); p != "" {
		if _, err := validateCandidatePath(p); err == nil {
			t.Fatal("空文件应被拒绝")
		}
	}
}

func TestValidateCandidatePathRejectsTooLarge(t *testing.T) {
	dir := withTempStore(t)
	p := filepath.Join(dir, "big.yaml")
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(candidateMaxBytes + 1); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	if _, err := validateCandidatePath(p); err == nil {
		t.Fatal("超过上限应被拒绝")
	}
}

func TestValidateCandidatePathRejectsDirectory(t *testing.T) {
	dir := withTempStore(t)
	sub := filepath.Join(dir, "sub.yaml")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := validateCandidatePath(sub); err == nil {
		t.Fatal("目录当文件应被拒绝")
	}
}

func TestValidateCandidatePathRejectsMissing(t *testing.T) {
	dir := withTempStore(t)
	if _, err := validateCandidatePath(filepath.Join(dir, "nope.yaml")); err == nil {
		t.Fatal("不存在的文件应被拒绝")
	}
}

func TestValidateCandidatePathRejectsRootItself(t *testing.T) {
	dir := withTempStore(t)
	if _, err := validateCandidatePath(dir); err == nil {
		t.Fatal("候选目录本身不是候选配置")
	}
}

func TestSnapshotCandidateRejectsChangedContent(t *testing.T) {
	dir := withTempStore(t)
	body := []byte("proxies: []\n")
	p := writeCandidate(t, dir, "snap.yaml", body)
	// 模拟"诊断的是 A，事务读到 B"：传一个和实际内容不同的 sha 必须被拒绝。
	if _, _, err := snapshotCandidate(p, strings.Repeat("0", 64)); err == nil {
		t.Fatal("候选内容与诊断 sha 不一致时应拒绝")
	}
}

func TestSnapshotCandidateWritesFrozenCopy(t *testing.T) {
	dir := withTempStore(t)
	body := []byte("proxies: []\n")
	p := writeCandidate(t, dir, "snap2.yaml", body)
	got, snap, err := snapshotCandidate(p, sha256Hex(body))
	if err != nil {
		t.Fatalf("快照失败: %v", err)
	}
	if string(got) != string(body) {
		t.Fatal("快照内容与候选内容不一致")
	}
	if !strings.HasPrefix(filepath.Clean(snap), filepath.Clean(txSnapshotDir())) {
		t.Fatalf("快照不在事务快照目录: %s", snap)
	}
	if b, err := os.ReadFile(snap); err != nil || string(b) != string(body) {
		t.Fatalf("快照文件内容不一致: %v", err)
	}
}
