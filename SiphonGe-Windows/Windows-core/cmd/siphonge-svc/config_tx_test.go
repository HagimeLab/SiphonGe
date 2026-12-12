//go:build windows

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const goodCfg = `mixed-port: 17890
proxies:
  - {name: a, type: socks5, server: 127.0.0.1, port: 1}
  - {name: b, type: socks5, server: 127.0.0.1, port: 2}
proxy-groups:
  - {name: PROXY, type: select, proxies: [a, b, DIRECT]}
rules:
  - MATCH,PROXY
`

func TestValidateConfigOK(t *testing.T) {
	c, err := parseConfig([]byte(goodCfg))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if err := validateConfig(c); err != nil {
		t.Fatalf("应通过校验: %v", err)
	}
	if len(c.Proxies) != 2 || len(c.ProxyGroups) != 1 || len(c.Rules) != 1 {
		t.Fatalf("解析数量不对: %+v", c)
	}
}

func TestValidateConfigRejects(t *testing.T) {
	cases := map[string]string{
		"空配置":      "mixed-port: 17890\n",
		"坏 YAML":   "proxies: [oops\n",
		"端口越界":     "mixed-port: 70000\nproxies:\n  - {name: a, type: socks5}\n",
		"引用不存在的节点": "proxies:\n  - {name: a, type: socks5}\nproxy-groups:\n  - {name: G, type: select, proxies: [nope]}\n",
		"节点缺 name": "proxies:\n  - {type: socks5, server: 1.1.1.1, port: 1}\n",
	}
	for name, src := range cases {
		c, err := parseConfig([]byte(src))
		if err == nil {
			err = validateConfig(c)
		}
		if err == nil {
			t.Fatalf("%s 应被拒绝", name)
		}
	}
}

// 服务重启时发现未完成事务，必须在内核启动前把活动配置换回 last-good。
func TestRecoverConfigTransactionRestoresLastGood(t *testing.T) {
	st := newStateStore(t.TempDir())
	_ = os.MkdirAll(st.configDir(), 0o755)
	active := filepath.Join(t.TempDir(), "config.yaml")
	oldActive := "mixed-port: 17890\nproxies:\n  - {name: good, type: socks5}\n"
	badActive := "mixed-port: 17890\nproxies:\n  - {name: never-verified, type: socks5}\n"
	if err := os.WriteFile(active, []byte(badActive), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := st.writeAtomic(st.configLastGood(), []byte(oldActive)); err != nil {
		t.Fatal(err)
	}
	rep := &configTxReport{ID: "cfg-test", Phase: cfgPhaseApplying, ActiveAt: active}
	if err := st.saveCfgTx(rep); err != nil {
		t.Fatal(err)
	}

	// 用测试注入替换包级 opt/store，跑完恢复原值
	oldOpt, oldStore := opt, store
	defer func() { opt, store = oldOpt, oldStore }()
	opt.cfg = active
	store = st

	recoverConfigTransaction()

	b, err := os.ReadFile(active)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != oldActive {
		t.Fatalf("活动配置应被回退为 last-good，实际:\n%s", string(b))
	}
	if _, err := os.Stat(st.configTxPath()); !os.IsNotExist(err) {
		t.Fatalf("事务日志应被清理，err=%v", err)
	}
	last := st.lastCfgTx()
	if last == nil || last.Result != "rolled_back" {
		t.Fatalf("应留下回滚报告，得到 %+v", last)
	}
}

func TestRecoverConfigTransactionNoJournal(t *testing.T) {
	st := newStateStore(t.TempDir())
	oldOpt, oldStore := opt, store
	defer func() { opt, store = oldOpt, oldStore }()
	active := filepath.Join(t.TempDir(), "config.yaml")
	content := "mixed-port: 17890\nproxies:\n  - {name: k, type: socks5}\n"
	_ = os.WriteFile(active, []byte(content), 0o644)
	opt.cfg = active
	store = st

	recoverConfigTransaction()

	b, _ := os.ReadFile(active)
	if string(b) != content {
		t.Fatalf("没有事务日志时不应改动配置")
	}
}

func TestConfigReportStepsAccumulate(t *testing.T) {
	rep := &configTxReport{ID: "x"}
	rep.step("a", time.Now(), true, "ok")
	rep.step("b", time.Now(), false, "bad")
	if len(rep.Steps) != 2 || !rep.Steps[0].OK || rep.Steps[1].OK {
		t.Fatalf("步骤记录不正确: %+v", rep.Steps)
	}
	if !strings.Contains(rep.Steps[0].Name, "a") {
		t.Fatal("步骤名未记录")
	}
}

// 没有可信回退配置时必须保留日志并报告 recovery_blocked，且不能把未验证配置当 last-good。
func TestRecoverConfigNoFallbackBlocks(t *testing.T) {
	st := newStateStore(t.TempDir())
	_ = os.MkdirAll(st.configDir(), 0o755)
	active := filepath.Join(t.TempDir(), "config.yaml")
	content := "mixed-port: 17890\nproxies:\n  - {name: unverified, type: socks5}\n"
	_ = os.WriteFile(active, []byte(content), 0o644)
	_ = st.saveCfgTx(&configTxReport{ID: "cfg-nofb", Phase: cfgPhaseApplying})

	blocked, reason := recoverConfigTransactionAt(st, active)
	if !blocked || reason == "" {
		t.Fatalf("应报告恢复受阻，得到 blocked=%v reason=%q", blocked, reason)
	}
	if _, err := os.Stat(st.configTxPath()); err != nil {
		t.Fatalf("恢复受阻时事务日志必须保留，err=%v", err)
	}
	if _, err := os.Stat(st.configLastGood()); !os.IsNotExist(err) {
		t.Fatalf("不得把未验证的活动配置升级为 last-good，err=%v", err)
	}
	b, _ := os.ReadFile(active)
	if string(b) != content {
		t.Fatal("恢复受阻时不应改动活动配置")
	}
	if last := st.lastCfgTx(); last == nil || last.Result != "recovery_blocked" {
		t.Fatalf("应留下 recovery_blocked 报告，得到 %+v", last)
	}
}

// 回退文件本身坏掉时不能写回：宁可保持现状并保留日志。
func TestRecoverConfigBadFallbackBlocks(t *testing.T) {
	st := newStateStore(t.TempDir())
	_ = os.MkdirAll(st.configDir(), 0o755)
	active := filepath.Join(t.TempDir(), "config.yaml")
	content := "mixed-port: 17890\nproxies:\n  - {name: new, type: socks5}\n"
	_ = os.WriteFile(active, []byte(content), 0o644)
	_ = st.writeAtomic(st.configLastGood(), []byte("proxies: [oops\n"))
	_ = st.saveCfgTx(&configTxReport{ID: "cfg-badfb", Phase: cfgPhaseApplying})

	blocked, _ := recoverConfigTransactionAt(st, active)
	if !blocked {
		t.Fatal("坏回退配置应导致受阻")
	}
	b, _ := os.ReadFile(active)
	if string(b) != content {
		t.Fatal("坏回退配置不应写回活动配置")
	}
	if _, err := os.Stat(st.configTxPath()); err != nil {
		t.Fatalf("日志必须保留，err=%v", err)
	}
}

// 已提交事务的残留日志只清理、不回退（那份配置是验证过的）。
func TestRecoverConfigCommittedCleanup(t *testing.T) {
	st := newStateStore(t.TempDir())
	_ = os.MkdirAll(st.configDir(), 0o755)
	active := filepath.Join(t.TempDir(), "config.yaml")
	content := "mixed-port: 17890\nproxies:\n  - {name: committed, type: socks5}\n"
	_ = os.WriteFile(active, []byte(content), 0o644)
	_ = st.writeAtomic(st.configLastGood(), []byte("mixed-port: 17890\nproxies:\n  - {name: old, type: socks5}\n"))
	_ = st.saveCfgTx(&configTxReport{ID: "cfg-done", Phase: cfgPhaseCommitted, SHA256: sha256Hex([]byte(content))})

	blocked, _ := recoverConfigTransactionAt(st, active)
	if blocked {
		t.Fatal("已提交事务不应报告恢复受阻")
	}
	b, _ := os.ReadFile(active)
	if string(b) != content {
		t.Fatal("已提交事务的配置不能被回退")
	}
	if _, err := os.Stat(st.configTxPath()); !os.IsNotExist(err) {
		t.Fatalf("已提交事务的日志应被清理，err=%v", err)
	}
	if last := st.lastCfgTx(); last == nil || last.Result != "committed_cleanup" {
		t.Fatalf("应报告 committed_cleanup，得到 %+v", last)
	}
}

// 提交阶段 last-good 写不进去，绝不能报告提交成功，且日志要保留。
func TestPersistCommitHardFailure(t *testing.T) {
	st := newStateStore(t.TempDir())
	_ = os.MkdirAll(st.configDir(), 0o755)
	active := filepath.Join(t.TempDir(), "config.yaml")
	newBytes := []byte("mixed-port: 17890\nproxies:\n  - {name: a, type: socks5}\n")
	_ = os.WriteFile(active, newBytes, 0o644)
	// 目录占位让 last-good 的 rename 失败
	if err := os.MkdirAll(st.configLastGood(), 0o755); err != nil {
		t.Fatal(err)
	}
	rep := &configTxReport{ID: "cfg-hard", SHA256: sha256Hex(newBytes)}
	if err := st.saveCfgTx(rep); err != nil {
		t.Fatal(err)
	}

	out := persistCommit(st, rep, active, newBytes)
	if out.Hard == nil {
		t.Fatalf("last-good 写入失败必须算关键失败，得到 %+v", out)
	}
	if _, err := os.Stat(st.configTxPath()); err != nil {
		t.Fatalf("关键持久化失败时事务日志必须保留，err=%v", err)
	}
}

func TestPersistCommitSuccess(t *testing.T) {
	st := newStateStore(t.TempDir())
	_ = os.MkdirAll(st.configDir(), 0o755)
	active := filepath.Join(t.TempDir(), "config.yaml")
	newBytes := []byte("mixed-port: 17890\nproxies:\n  - {name: a, type: socks5}\n")
	_ = os.WriteFile(active, newBytes, 0o644)
	rep := &configTxReport{ID: "cfg-ok", SHA256: sha256Hex(newBytes)}
	if err := st.saveCfgTx(rep); err != nil {
		t.Fatal(err)
	}

	out := persistCommit(st, rep, active, newBytes)
	if out.Hard != nil || out.Soft != nil || out.JournalStale != nil {
		t.Fatalf("正常提交不应有问题: %+v", out)
	}
	got, err := os.ReadFile(st.configLastGood())
	if err != nil || sha256Hex(got) != rep.SHA256 {
		t.Fatalf("last-good 内容不对: %v", err)
	}
	if _, err := os.Stat(st.configTxPath()); !os.IsNotExist(err) {
		t.Fatalf("提交完成后日志应被清理，err=%v", err)
	}
	if _, err := os.Stat(st.configMetaPath()); err != nil {
		t.Fatalf("应写入 active.json: %v", err)
	}
}

// 提交成功但日志清理失败：journal 里必须已经是 COMMITTED，
// 否则下次启动会把一份验证通过、正在运行的配置当成未完成事务回退。
func TestPersistCommitJournalIsCommitted(t *testing.T) {
	st := newStateStore(t.TempDir())
	_ = os.MkdirAll(st.configDir(), 0o755)
	active := filepath.Join(t.TempDir(), "config.yaml")
	newBytes := []byte("mixed-port: 17890\nproxies:\n  - {name: a, type: socks5}\n")
	_ = os.WriteFile(active, newBytes, 0o644)
	rep := &configTxReport{ID: "cfg-journal", Phase: cfgPhaseVerifying, SHA256: sha256Hex(newBytes)}
	if err := st.saveCfgTx(rep); err != nil {
		t.Fatal(err)
	}

	oldRemove := removeFile
	removeFile = func(string) error { return os.ErrPermission }
	out := persistCommit(st, rep, active, newBytes)
	removeFile = oldRemove
	if out.JournalStale == nil {
		t.Fatalf("清理失败应报告 JournalStale: %+v", out)
	}

	persisted, err := st.loadCfgTx()
	if err != nil || persisted == nil {
		t.Fatalf("日志应保留且可读: %v", err)
	}
	if persisted.Phase != cfgPhaseCommitted || persisted.Result != "committed" {
		t.Fatalf("journal 落盘阶段必须是 COMMITTED/committed，实际 %s/%s", persisted.Phase, persisted.Result)
	}

	// 重启后按 COMMITTED 只清理，不得回退。
	blocked, _ := recoverConfigTransactionAt(st, active)
	if blocked {
		t.Fatal("COMMITTED 残留日志不应导致恢复受阻")
	}
	if b, _ := os.ReadFile(active); string(b) != string(newBytes) {
		t.Fatal("已验证配置不得因残留日志被回退")
	}
}

// 在 COMMITTED 落盘之前崩溃：日志仍是 VERIFYING，last-good 已等于新配置。
// 恢复会重放 last-good（内容相同），属于安全幂等，但不能丢配置。
func TestRecoverCrashBeforeCommittedJournal(t *testing.T) {
	st := newStateStore(t.TempDir())
	_ = os.MkdirAll(st.configDir(), 0o755)
	active := filepath.Join(t.TempDir(), "config.yaml")
	newBytes := []byte("mixed-port: 17890\nproxies:\n  - {name: a, type: socks5}\n")
	_ = os.WriteFile(active, newBytes, 0o644)
	_ = st.writeAtomic(st.configLastGood(), newBytes)
	_ = st.saveCfgTx(&configTxReport{ID: "cfg-crash", Phase: cfgPhaseVerifying, SHA256: sha256Hex(newBytes)})

	blocked, _ := recoverConfigTransactionAt(st, active)
	if blocked {
		t.Fatal("last-good 可用时不应受阻")
	}
	b, _ := os.ReadFile(active)
	if sha256Hex(b) != sha256Hex(newBytes) {
		t.Fatal("重放 last-good 后配置内容不应改变")
	}
	if _, err := os.Stat(st.configTxPath()); !os.IsNotExist(err) {
		t.Fatalf("恢复完成的日志应被清理，err=%v", err)
	}
}

func TestSelectionRestoreComplete(t *testing.T) {
	ok := selectionRestore{Total: 3, Restored: 1, Unchanged: 2}
	if !ok.complete() {
		t.Fatal("没有失败项应算完整")
	}
	partial := selectionRestore{Total: 2, Failed: []string{"G1"}}
	if partial.complete() {
		t.Fatal("存在失败组不能算完整")
	}
	if !strings.Contains(partial.detail(), "G1") {
		t.Fatalf("详情必须点名失败组: %s", partial.detail())
	}
}
