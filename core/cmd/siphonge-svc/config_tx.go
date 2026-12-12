//go:build windows

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"
)

// 配置事务。
//
// 一次配置变更里有三种"成功"，它们绝不能混为一谈：
//
//	写文件成功   ≠ 内核加载成功 ≠ 代理实际可用
//
// 只做第一种的实现在断电、写坏、内核拒绝加载时会留下"看起来换了、实际上没生效"
// 的配置，用户下次启动才发现代理是坏的。所以这里把一次变更做成事务：
//
//	PREPARING  备份现网配置（backups/ + last-good 指针）
//	VALIDATING 结构校验（YAML、端口、节点/策略组引用）
//	APPLYING   原子替换配置文件 + 让内核按新文件热重载
//	VERIFYING  内核在线、节点数>0、经代理真实出网
//	COMMITTED  提交，last-good 指向新配置
//	ROLLING_BACK / ROLLED_BACK / FAILED
//
// 事务日志（state\config.transaction）在动手之前落盘；服务重启时若发现它还在，
// 说明上次没走完——按"宁可回退"处理，把 last-good 写回活动配置再启动内核。

const (
	cfgPhasePreparing   = "PREPARING"
	cfgPhaseValidating  = "VALIDATING"
	cfgPhaseApplying    = "APPLYING"
	cfgPhaseVerifying   = "VERIFYING"
	cfgPhaseCommitted   = "COMMITTED"
	cfgPhaseRollingBack = "ROLLING_BACK"
	cfgPhaseRolledBack  = "ROLLED_BACK"
	cfgPhaseFailed      = "FAILED"

	maxConfigBytes  = 8 << 20
	defaultVerifyWc = 15 * time.Second
)

var cfgTxMu sync.Mutex

type configTxReport struct {
	ID        string    `json:"id"`
	Phase     string    `json:"phase"`
	DryRun    bool      `json:"dry_run"`
	StartedAt string    `json:"started_at"`
	Source    string    `json:"source"`
	ActiveAt  string    `json:"active_path"`
	Backup    string    `json:"backup,omitempty"`
	SHA256    string    `json:"sha256,omitempty"`
	Proxies   int       `json:"proxies"`
	Groups    int       `json:"groups"`
	Rules     int       `json:"rules"`
	// Selection 是事务开始前各策略组的选择，回滚后要按名字放回去：
	// 热重载会把 URLTest 的选择重置到默认成员，不恢复的话就是"配置回去了、节点没回去"。
	Selection map[string]string `json:"selection,omitempty"`
	Steps     []tunStep         `json:"steps"` // 复用 TUN 事务的步骤结构：名字/是否通过/详情/耗时
	Result    string            `json:"result"`
	Error     string            `json:"error,omitempty"`
}

func (r *configTxReport) step(name string, started time.Time, ok bool, detail string) {
	r.Steps = append(r.Steps, tunStep{Name: name, OK: ok, Detail: detail, Ms: time.Since(started).Milliseconds()})
}

// cfgShape 只解析事务关心的字段：够用来判断"这份配置是不是一份能跑的配置"。
type cfgShape struct {
	MixedPort   int `yaml:"mixed-port"`
	Port        int `yaml:"port"`
	Proxies     []struct{ Name string `yaml:"name"` } `yaml:"proxies"`
	ProxyGroups []struct {
		Name    string   `yaml:"name"`
		Proxies []string `yaml:"proxies"`
		Use     []string `yaml:"use"`
	} `yaml:"proxy-groups"`
	Rules []string `yaml:"rules"`
}

func parseConfig(b []byte) (cfgShape, error) {
	var c cfgShape
	if err := yaml.Unmarshal(b, &c); err != nil {
		return c, fmt.Errorf("YAML 解析失败: %w", err)
	}
	return c, nil
}

// validateConfig 是"能不能加载"的第一道闸，只挡住确定跑不起来的东西：
// 语法、端口范围、空配置、策略组引用了不存在的节点。
// 更深层的协议校验交给内核 reload（它失败会保留原配置）。
func validateConfig(c cfgShape) error {
	if len(c.Proxies) == 0 && len(c.ProxyGroups) == 0 {
		return fmt.Errorf("配置里既没有 proxies 也没有 proxy-groups")
	}
	port := c.MixedPort
	if port == 0 {
		port = c.Port
	}
	if port != 0 && (port < 1 || port > 65535) {
		return fmt.Errorf("端口 %d 超出范围", port)
	}
	names := make(map[string]bool, len(c.Proxies)+len(c.ProxyGroups)+3)
	for _, p := range c.Proxies {
		if p.Name == "" {
			return fmt.Errorf("存在没有 name 的节点")
		}
		names[p.Name] = true
	}
	for _, g := range c.ProxyGroups {
		if g.Name == "" {
			return fmt.Errorf("存在没有 name 的策略组")
		}
		names[g.Name] = true
	}
	for _, g := range c.ProxyGroups {
		for _, ref := range g.Proxies {
			switch ref {
			case "", "DIRECT", "REJECT", "PASS", "REJECT-DROP", "COMPATIBLE":
				continue
			}
			if !names[ref] {
				return fmt.Errorf("策略组 %q 引用了不存在的节点/组 %q", g.Name, ref)
			}
		}
	}
	return nil
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func (s *stateStore) saveCfgTx(r *configTxReport) error {
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	return s.writeAtomic(s.configTxPath(), append(b, '\n'))
}

func (s *stateStore) saveCfgLast(r *configTxReport) {
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return
	}
	_ = s.writeAtomic(s.configLastPath(), append(b, '\n'))
}

func (s *stateStore) loadCfgTx() (*configTxReport, error) {
	b, err := os.ReadFile(s.configTxPath())
	if err != nil {
		return nil, err
	}
	var r configTxReport
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, err
	}
	return &r, nil
}

func (s *stateStore) lastCfgTx() *configTxReport {
	b, err := os.ReadFile(s.configLastPath())
	if err != nil {
		return nil
	}
	var r configTxReport
	if err := json.Unmarshal(b, &r); err != nil {
		return nil
	}
	return &r
}

// writeConfigMeta 记录"当前活动配置是谁、什么时候、哪个事务"，
// 出事时运维能一眼看出这份配置从哪来。
func (s *stateStore) writeConfigMeta(r *configTxReport, path string, b []byte) {
	meta := map[string]any{
		"path":     path,
		"sha256":   sha256Hex(b),
		"bytes":    len(b),
		"updated":  time.Now().Format(time.RFC3339),
		"tx":       r.ID,
		"proxies":  r.Proxies,
		"groups":   r.Groups,
		"rules":    r.Rules,
		"source":   r.Source,
		"updated_by": "config-transaction",
	}
	out, _ := json.MarshalIndent(meta, "", "  ")
	_ = s.writeAtomic(s.configMetaPath(), append(out, '\n'))
}

// runConfigTransaction 是配置事务主体。
func (h *handler) runConfigTransaction(newPath string, verifyWindow time.Duration, dryRun bool) (*configTxReport, error) {
	if verifyWindow <= 0 {
		verifyWindow = defaultVerifyWc
	}
	rep := &configTxReport{
		ID:        "cfg-" + newTxID(),
		Phase:     cfgPhasePreparing,
		DryRun:    dryRun,
		StartedAt: time.Now().Format(time.RFC3339),
		Source:    newPath,
		ActiveAt:  opt.cfg,
	}
	if err := store.ensure(); err != nil {
		return rep, err
	}
	for _, d := range []string{store.configDir(), store.configBackups()} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return rep, fmt.Errorf("创建配置目录失败: %w", err)
		}
	}

	if !dryRun {
		if err := store.saveCfgTx(rep); err != nil {
			return rep, fmt.Errorf("写事务日志失败，拒绝在无回滚保障下改配置: %w", err)
		}
	}

	// 1) 读入新配置
	t := time.Now()
	newBytes, err := os.ReadFile(newPath)
	if err != nil {
		rep.step("准备:读取新配置", t, false, err.Error())
		return cfgFail(rep, err)
	}
	if len(newBytes) == 0 || len(newBytes) > maxConfigBytes {
		msg := fmt.Sprintf("配置大小异常（%d 字节，允许 1..%d）", len(newBytes), maxConfigBytes)
		rep.step("准备:读取新配置", t, false, msg)
		return cfgFail(rep, fmt.Errorf("%s", msg))
	}
	rep.SHA256 = sha256Hex(newBytes)
	rep.step("准备:读取新配置", t, true, fmt.Sprintf("%d 字节 sha256=%s", len(newBytes), rep.SHA256[:12]))

	// 2) 备份现网配置：先备份再动手，顺序不能反。
	t = time.Now()
	oldBytes, err := os.ReadFile(opt.cfg)
	if err != nil {
		rep.step("准备:备份现网配置", t, false, err.Error())
		return cfgFail(rep, err)
	}
	rep.Backup = filepath.Join(store.configBackups(), "config-"+time.Now().Format("20060102-150405")+".yaml")
	if err := store.writeAtomic(rep.Backup, oldBytes); err != nil {
		rep.step("准备:备份现网配置", t, false, err.Error())
		return cfgFail(rep, err)
	}
	// last-good 只在新配置提交成功后才前进；此刻它仍指向"上一份能跑的配置"。
	if _, err := os.Stat(store.configLastGood()); os.IsNotExist(err) {
		_ = store.writeAtomic(store.configLastGood(), oldBytes)
	}
	rep.step("准备:备份现网配置", t, true, filepath.Base(rep.Backup))

	// 2.1 记下当前各策略组选中的节点，回滚时按名字还原（热重载会重置选择）。
	t = time.Now()
	if sel, err := h.core().proxySelections(); err == nil {
		rep.Selection = sel
		rep.step("准备:记录节点选择", t, true, fmt.Sprintf("%d 个策略组", len(sel)))
	} else {
		rep.step("准备:记录节点选择", t, false, "读取失败（回滚时无法还原选择）: "+err.Error())
	}

	// 3) 结构校验
	t = time.Now()
	rep.Phase = cfgPhaseValidating
	_ = store.saveCfgTx(rep)
	shape, err := parseConfig(newBytes)
	if err != nil {
		rep.step("校验:YAML 结构", t, false, err.Error())
		return cfgFail(rep, err)
	}
	rep.Proxies, rep.Groups, rep.Rules = len(shape.Proxies), len(shape.ProxyGroups), len(shape.Rules)
	if err := validateConfig(shape); err != nil {
		rep.step("校验:配置语义", t, false, err.Error())
		return cfgFail(rep, err)
	}
	rep.step("校验:配置语义", t, true,
		fmt.Sprintf("proxies=%d groups=%d rules=%d", rep.Proxies, rep.Groups, rep.Rules))

	if dryRun {
		rep.Phase, rep.Result = cfgPhaseCommitted, "dry_run"
		rep.step("dry-run:未改动配置", time.Now(), true, "只做读取/备份/校验")
		store.saveCfgLast(rep)
		return rep, nil
	}

	// 4) 应用：原子替换 + 让内核按新文件重载
	rep.Phase = cfgPhaseApplying
	_ = store.saveCfgTx(rep)
	t = time.Now()
	if err := store.writeAtomic(opt.cfg, newBytes); err != nil {
		rep.step("应用:写入活动配置", t, false, err.Error())
		rollbackConfig(h, rep, oldBytes, "写入失败: "+err.Error())
		return rep, err
	}
	if err := h.core().reloadConfig(opt.cfg); err != nil {
		rep.step("应用:内核热重载", t, false, err.Error())
		rollbackConfig(h, rep, oldBytes, "内核拒绝新配置: "+err.Error())
		return rep, err
	}
	rep.step("应用:内核热重载", t, true, "已按新文件加载")

	// 5) 验证：内核在线、节点可见、经代理真实出网
	rep.Phase = cfgPhaseVerifying
	_ = store.saveCfgTx(rep)
	port, verr := h.verifyConfigHealthy(verifyWindow)
	if verr != nil {
		rep.step("验证:内核+节点+真实出网", time.Now(), false, verr.Error())
		rollbackConfig(h, rep, oldBytes, "验证未通过: "+verr.Error())
		return rep, verr
	}
	rep.step("验证:内核+节点+真实出网", time.Now(), true, fmt.Sprintf("mixed_port=%d", port))

	// 6) 提交
	rep.Phase, rep.Result = cfgPhaseCommitted, "committed"
	_ = store.writeAtomic(store.configLastGood(), newBytes)
	store.writeConfigMeta(rep, opt.cfg, newBytes)
	_ = os.Remove(store.configTxPath())
	store.saveCfgLast(rep)
	log.Printf("配置事务 %s 已提交：proxies=%d groups=%d rules=%d", rep.ID, rep.Proxies, rep.Groups, rep.Rules)
	return rep, nil
}

func cfgFail(rep *configTxReport, err error) (*configTxReport, error) {
	rep.Phase, rep.Result = cfgPhaseFailed, "failed"
	rep.Error = err.Error()
	_ = store.saveCfgTx(rep)
	store.saveCfgLast(rep)
	return rep, err
}

// verifyConfigHealthy 在确认窗口内反复确认"新配置真的能用"。
// 三件事缺一不可：内核回得来 / 节点看得见 / 经代理能出网。
func (h *handler) verifyConfigHealthy(window time.Duration) (int, error) {
	deadline := time.Now().Add(window)
	var last error
	port := 0
	for {
		cfg, err := h.core().configs()
		if err != nil {
			last = fmt.Errorf("内核不可达: %w", err)
		} else {
			port = cfg.MixedPort
			var prox struct {
				Proxies map[string]any `json:"proxies"`
			}
			if code, data, err := h.core().raw("/proxies"); err != nil || code != 200 {
				last = fmt.Errorf("读取节点列表失败: code=%d err=%v", code, err)
			} else if err := json.Unmarshal(data, &prox); err != nil {
				last = fmt.Errorf("解析节点列表失败: %w", err)
			} else if len(prox.Proxies) == 0 {
				last = fmt.Errorf("新配置加载后没有任何节点")
			} else if err := probeThroughProxy(port, 6*time.Second); err != nil {
				last = fmt.Errorf("经代理出网失败: %w", err)
			} else {
				return port, nil
			}
		}
		if time.Now().After(deadline) {
			return port, last
		}
		time.Sleep(700 * time.Millisecond)
	}
}

// rollbackConfig 幂等回滚：写回旧配置 → 重载 → 还原节点选择 → 复核真实可用性。
//
// 只把文件换回去是不够的：热重载会重置 URLTest 的选择，用户会看到"配置回滚了，
// 但代理连一个死节点"。所以回滚的验收标准跟提交一样——必须真的能出网；
// 还不行就重启内核（清掉半初始化的出站），再不行才把事务标记失败并保留日志。
func rollbackConfig(h *handler, rep *configTxReport, oldBytes []byte, reason string) {
	rep.Phase = cfgPhaseRollingBack
	rep.Error = reason
	_ = store.saveCfgTx(rep)

	t := time.Now()
	err := store.writeAtomic(opt.cfg, oldBytes)
	rep.step("回滚:写回旧配置", t, err == nil, errText(err))
	if err != nil {
		rep.Phase, rep.Result = cfgPhaseFailed, "failed"
		store.saveCfgLast(rep)
		log.Printf("配置回滚写入失败（%s），事务日志保留待下次启动重试: %v", rep.ID, err)
		return
	}

	t = time.Now()
	rerr := h.core().reloadConfig(opt.cfg)
	rep.step("回滚:重载旧配置", t, rerr == nil, errText(rerr))
	if rerr != nil {
		rep.Phase, rep.Result = cfgPhaseFailed, "failed"
		store.saveCfgLast(rep)
		log.Printf("配置回滚重载失败（%s）: %v", rep.ID, rerr)
		return
	}

	t = time.Now()
	rep.step("回滚:还原节点选择", t, true, h.restoreSelections(rep.Selection))

	t = time.Now()
	port, verr := h.verifyConfigHealthy(20 * time.Second)
	if verr != nil {
		rep.step("回滚:复核代理可用", t, false, verr.Error())
		// 出站可能处于半初始化状态，重启内核是最低风险的复位手段。
		t = time.Now()
		_ = h.restartCore()
		rep.step("回滚:重启内核复位", t, true, "已重启内核，等待出站恢复")
		port, verr = h.verifyConfigHealthy(25 * time.Second)
		if verr != nil {
			rep.step("回滚:复核代理可用", t, false, verr.Error())
			rep.Phase, rep.Result = cfgPhaseFailed, "failed"
			rep.Error = reason + "；回滚后代理仍不可用: " + verr.Error()
			store.saveCfgLast(rep)
			log.Printf("严重：配置事务 %s 回滚后代理仍不可用: %v", rep.ID, verr)
			return
		}
	}
	rep.step("回滚:复核代理可用", t, true, fmt.Sprintf("mixed_port=%d", port))

	rep.Phase, rep.Result = cfgPhaseRolledBack, "rolled_back"
	_ = os.Remove(store.configTxPath())
	store.saveCfgLast(rep)
	log.Printf("配置事务 %s 已回滚：%s", rep.ID, reason)
}

// restoreSelections 把事务前的策略组选择按名字放回去；只动仍存在的组。
func (h *handler) restoreSelections(sel map[string]string) string {
	if len(sel) == 0 {
		return "无历史选择可还原"
	}
	cur, err := h.core().proxySelections()
	if err != nil {
		return "读取当前选择失败: " + err.Error()
	}
	restored, failed := 0, 0
	for g, name := range sel {
		if cur[g] == name {
			continue
		}
		if err := h.core().selectProxy(g, name); err != nil {
			failed++
			continue
		}
		restored++
	}
	return fmt.Sprintf("恢复 %d 组，跳过/失败 %d 组", restored, failed)
}

// rollbackToLastGood 供用户/诊断主动回退到上一份"提交过"的配置。
func (h *handler) rollbackToLastGood() (*configTxReport, error) {
	rep := &configTxReport{
		ID: "cfg-rollback-" + newTxID(), Phase: cfgPhasePreparing,
		StartedAt: time.Now().Format(time.RFC3339), ActiveAt: opt.cfg, Source: "last-good",
	}
	b, err := os.ReadFile(store.configLastGood())
	if err != nil {
		return rep, fmt.Errorf("没有可用的 last-good 配置: %w", err)
	}
	cur, err := os.ReadFile(opt.cfg)
	if err != nil {
		return rep, err
	}
	t := time.Now()
	if err := store.writeAtomic(opt.cfg, b); err != nil {
		rep.step("回退:写入 last-good", t, false, err.Error())
		return cfgFail(rep, err)
	}
	rep.step("回退:写入 last-good", t, true, fmt.Sprintf("%d 字节", len(b)))

	t = time.Now()
	if err := h.core().reloadConfig(opt.cfg); err != nil {
		rep.step("回退:重载", t, false, err.Error())
		rollbackConfig(h, rep, cur, "last-good 重载失败: "+err.Error())
		return rep, err
	}
	port, verr := h.verifyConfigHealthy(defaultVerifyWc)
	if verr != nil {
		rep.step("回退:验证", t, false, verr.Error())
		rollbackConfig(h, rep, cur, "last-good 验证失败: "+verr.Error())
		return rep, verr
	}
	rep.step("回退:验证", t, true, fmt.Sprintf("mixed_port=%d", port))
	rep.Phase, rep.Result = cfgPhaseCommitted, "rolled_back_to_last_good"
	store.writeConfigMeta(rep, opt.cfg, b)
	store.saveCfgLast(rep)
	return rep, nil
}

// recoverConfigTransaction 在服务启动、内核起来之前收尾未完成的配置事务。
//
// 启动内核之前必须把活动配置换成 last-good：内核只会按文件加载，
// 如果上次是"文件已替换、内核还没加载成功"时被打断，直接用新文件启动等于
// 把用户送进一份从未验证过的配置里。
func recoverConfigTransaction() {
	rep, err := store.loadCfgTx()
	if err != nil {
		return
	}
	log.Printf("发现未完成的配置事务 %s（phase=%s），启动前回退到 last-good", rep.ID, rep.Phase)
	target := store.configLastGood()
	b, rerr := os.ReadFile(target)
	if rerr != nil && rep.Backup != "" {
		target = rep.Backup
		b, rerr = os.ReadFile(target)
	}
	if rerr != nil {
		log.Printf("没有可用的回退配置（last-good/backup 都不可读），保持现状: %v", rerr)
		rep.Phase, rep.Result = cfgPhaseFailed, "failed"
		rep.Error = "服务重启时发现未完成事务，但没有可用回退配置"
		store.saveCfgLast(rep)
		_ = os.Remove(store.configTxPath())
		return
	}
	if err := store.writeAtomic(opt.cfg, b); err != nil {
		log.Printf("回退写入活动配置失败: %v", err)
		return
	}
	rep.Phase, rep.Result = cfgPhaseRolledBack, "rolled_back"
	rep.Error = "服务重启时发现未完成事务，已回退到 last-good（内核启动前）"
	rep.Steps = append(rep.Steps, tunStep{Name: "恢复:启动前回退 last-good", OK: true, Detail: target})
	_ = os.Remove(store.configTxPath())
	store.saveCfgLast(rep)
}

// listConfigBackups 给诊断用：最近 N 个备份。
func listConfigBackups(limit int) []map[string]any {
	ents, err := os.ReadDir(store.configBackups())
	if err != nil {
		return nil
	}
	var out []map[string]any
	for i := len(ents) - 1; i >= 0 && len(out) < limit; i-- {
		e := ents[i]
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".yaml") {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		out = append(out, map[string]any{
			"name": e.Name(), "bytes": info.Size(),
			"mtime": info.ModTime().Format(time.RFC3339),
			"path":  filepath.Join(store.configBackups(), e.Name()),
		})
	}
	return out
}
