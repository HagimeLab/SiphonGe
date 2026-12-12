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
