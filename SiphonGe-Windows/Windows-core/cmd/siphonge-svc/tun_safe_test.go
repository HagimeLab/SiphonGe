//go:build windows

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// 回滚收尾必须在"内核启动之前"把 TUN 状态改回关闭：
// 否则内核按 tun.state 自动恢复，用户会被重新塞回那张可能已经坏掉的网络。
func TestRecoverTunTransactionBeforeCoreStart(t *testing.T) {
	st := newStateStore(t.TempDir())
	tunState := filepath.Join(st.dir, "tun.state")
	if err := os.WriteFile(tunState, []byte("{\"enable\":true}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	rep := &tunTxReport{ID: "tx-test", Phase: txPhaseApplying, StartedAt: time.Now().Format(time.RFC3339)}
	if err := st.saveTx(rep); err != nil {
		t.Fatal(err)
	}

	recoverTunTransactionAt(st, tunState)

	if _, err := os.Stat(st.tunTxPath()); !os.IsNotExist(err) {
		t.Fatalf("未完成事务日志应被删除，err=%v", err)
	}
	b, err := os.ReadFile(tunState)
	if err != nil {
		t.Fatal(err)
	}
	var ts struct {
		Enable bool `json:"enable"`
	}
	if err := json.Unmarshal(b, &ts); err != nil {
		t.Fatalf("tun.state 不是合法 JSON: %v", err)
	}
	if ts.Enable {
		t.Fatal("tun.state 应被重置为 false，否则内核启动会自动恢复 TUN")
	}
	last := st.lastTunTx()
	if last == nil || last.Result != "rolled_back" || last.Phase != txPhaseRolledBack {
		t.Fatalf("应留下回滚报告，得到 %+v", last)
	}
}

func TestRecoverNoopWithoutJournal(t *testing.T) {
	st := newStateStore(t.TempDir())
	tunState := filepath.Join(st.dir, "tun.state")
	if err := os.WriteFile(tunState, []byte("{\"enable\":true}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	recoverTunTransactionAt(st, tunState)

	b, _ := os.ReadFile(tunState)
	if string(b) != "{\"enable\":true}\n" {
		t.Fatalf("没有未完成事务时不应改动 tun.state，得到 %q", string(b))
	}
}

func TestAdapterExistsNegative(t *testing.T) {
	ok, detail := adapterExists("siphonge-no-such-adapter")
	if ok {
		t.Fatalf("不存在的适配器不应被判定为存在: %s", detail)
	}
	if detail == "" {
		t.Fatal("应返回诊断详情")
	}
}

// 写 tun.state 失败时必须保留事务日志：那是下次启动唯一的恢复依据。
func TestRecoverTunWriteFailureKeepsJournal(t *testing.T) {
	st := newStateStore(t.TempDir())
	// 用"目录占位"制造写入失败：writeAtomic 最后一步 rename 到目录会失败。
	tunState := filepath.Join(st.dir, "tun.state")
	if err := os.MkdirAll(tunState, 0o755); err != nil {
		t.Fatal(err)
	}
	rep := &tunTxReport{ID: "tx-wfail", Phase: txPhaseApplying, StartedAt: time.Now().Format(time.RFC3339)}
	if err := st.saveTx(rep); err != nil {
		t.Fatal(err)
	}

	recoverTunTransactionAt(st, tunState)

	if _, err := os.Stat(st.tunTxPath()); err != nil {
		t.Fatalf("写入失败时事务日志必须保留，err=%v", err)
	}
	last := st.lastTunTx()
	if last == nil || last.Result != "failed" || last.Phase != txPhaseFailed {
		t.Fatalf("恢复失败应如实报告 failed，得到 %+v", last)
	}
	if last.Error == "" {
		t.Fatal("失败报告必须带原因")
	}
}

func TestVerifyTunDisabled(t *testing.T) {
	dir := t.TempDir()
	cases := map[string]bool{ // 内容 -> 是否应通过
		"{\"enable\":false}\n": true,
		"{\"enable\":true}\n":  false,
		"{}\n":                 false,
		"not-json":             false,
	}
	for content, want := range cases {
		p := filepath.Join(dir, "tun.state")
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		err := verifyTunDisabled(p)
		if want && err != nil {
			t.Fatalf("%q 应通过校验: %v", content, err)
		}
		if !want && err == nil {
			t.Fatalf("%q 应被拒绝", content)
		}
	}
}

// 恢复成功但日志删不掉：状态已安全，报告降级为 journal_stale，下次启动重试。
func TestRecoverTunJournalRemoveFailure(t *testing.T) {
	st := newStateStore(t.TempDir())
	tunState := filepath.Join(st.dir, "tun.state")
	rep := &tunTxReport{ID: "tx-rmfail", Phase: txPhaseVerifying, StartedAt: time.Now().Format(time.RFC3339)}
	if err := st.saveTx(rep); err != nil {
		t.Fatal(err)
	}

	old := removeFile
	removeFile = func(string) error { return os.ErrPermission }
	defer func() { removeFile = old }()

	recoverTunTransactionAt(st, tunState)

	if err := verifyTunDisabled(tunState); err != nil {
		t.Fatalf("tun.state 应已被重置: %v", err)
	}
	if _, err := os.Stat(st.tunTxPath()); err != nil {
		t.Fatalf("删除失败时日志应保留，err=%v", err)
	}
	last := st.lastTunTx()
	if last == nil || last.Result != "rolled_back_journal_stale" {
		t.Fatalf("应报告 journal_stale，得到 %+v", last)
	}
}
