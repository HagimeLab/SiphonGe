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
