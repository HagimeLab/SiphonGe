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
	ID        string `json:"id"`
	Phase     string `json:"phase"`
	DryRun    bool   `json:"dry_run"`
	StartedAt string `json:"started_at"`
	Source    string `json:"source"`
	ActiveAt  string `json:"active_path"`
	Backup    string `json:"backup,omitempty"`
	SHA256    string `json:"sha256,omitempty"`
	// SourceSHA 是事务实际使用内容的 sha256（= SHA256，保留字段名是为了日志里能一眼看出
	// "这是从候选文件中读出来的那份内容"，而不是活动配置的 sha）。
	SourceSHA string `json:"source_sha256,omitempty"`
	// Snapshot 是事务读取候选时落下的不可变快照路径（SYSTEM/Administrators 独占）。
	// 诊断、结构校验、写入活动配置都用这一份内容，避免"诊断 A、执行 B"的竞态。
	Snapshot  string `json:"snapshot,omitempty"`
	Proxies   int    `json:"proxies"`
	Groups    int    `json:"groups"`
	Rules     int    `json:"rules"`
	// Selection 是事务开始前各策略组的选择，回滚后要按名字放回去：
	// 热重载会把 URLTest 的选择重置到默认成员，不恢复的话就是"配置回去了、节点没回去"。
	Selection map[string]string `json:"selection,omitempty"`
	// SelectionRestore 是回滚时还原选择的结构化结果：失败的组必须能被上层看见，
	// 不能只返回一句"恢复 N 组"就把回滚报成完全成功。
	SelectionRestore *selectionRestore `json:"selection_restore,omitempty"`
	// Diagnostics 是应用前跑过的配置诊断（DNS 引导依赖等），WARNING 会随事务报告一起返回。
	Diagnostics *dnsDiagnostics `json:"diagnostics,omitempty"`
	Steps       []tunStep       `json:"steps"` // 复用 TUN 事务的步骤结构：名字/是否通过/详情/耗时
	Result      string          `json:"result"`
	Error       string          `json:"error,omitempty"`
}

// selectionRestore 说明回滚后策略组选择的还原情况。
//
// Failed 与 Unrecoverable 必须分开：前者是"组还在、但没放回去"（真问题），
// 后者是"新配置里这个组本来就被删了"（无法恢复，但不是故障）。
type selectionRestore struct {
	Total         int      `json:"total"`
	Restored      int      `json:"restored"`
	Unchanged     int      `json:"unchanged"`
	Failed        []string `json:"failed,omitempty"`
	Unrecoverable []string `json:"unrecoverable,omitempty"`
	Error         string   `json:"error,omitempty"`
}

func (r selectionRestore) complete() bool { return r.Error == "" && len(r.Failed) == 0 }

func (r selectionRestore) detail() string {
	s := fmt.Sprintf("恢复 %d 组，未变 %d 组", r.Restored, r.Unchanged)
	if len(r.Failed) > 0 {
		s += fmt.Sprintf("，失败 %d 组(%s)", len(r.Failed), strings.Join(r.Failed, ","))
	}
	if len(r.Unrecoverable) > 0 {
		s += fmt.Sprintf("，新配置已删除 %d 组(%s)", len(r.Unrecoverable), strings.Join(r.Unrecoverable, ","))
	}
	if r.Error != "" {
		s += "，" + r.Error
	}
	return s
}

func (r *configTxReport) step(name string, started time.Time, ok bool, detail string) {
	r.Steps = append(r.Steps, tunStep{Name: name, OK: ok, Detail: detail, Ms: time.Since(started).Milliseconds()})
}

// cfgShape 只解析事务关心的字段：够用来判断"这份配置是不是一份能跑的配置"。
type cfgShape struct {
	MixedPort int `yaml:"mixed-port"`
	Port      int `yaml:"port"`
	Proxies   []struct {
		Name string `yaml:"name"`
	} `yaml:"proxies"`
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
func (s *stateStore) writeConfigMeta(r *configTxReport, path string, b []byte) error {
	meta := map[string]any{
		"path":       path,
		"sha256":     sha256Hex(b),
		"bytes":      len(b),
		"updated":    time.Now().Format(time.RFC3339),
		"tx":         r.ID,
		"proxies":    r.Proxies,
		"groups":     r.Groups,
		"rules":      r.Rules,
		"source":     r.Source,
		"updated_by": "config-transaction",
	}
	out, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return err
	}
	return s.writeAtomic(s.configMetaPath(), append(out, '\n'))
}

// backupFileName 让备份文件名带事务 ID。
//
// 只精确到秒的时间戳在"连续两次事务"时会同名，后一次把前一次的备份覆盖掉——
// 而那份备份可能正是回滚要用的唯一一份旧配置。事务 ID 本身就以时间戳开头，
// 直接用它就够唯一，不必再拼一遍时间。
func (r *configTxReport) backupFileName() string {
	id := strings.TrimPrefix(r.ID, "cfg-")
	id = strings.NewReplacer(":", "", "\\", "", "/", "").Replace(id)
	return "config-" + id + ".yaml"
}

// runConfigTransaction 是配置事务主体。
func (h *handler) runConfigTransaction(newPath, expectedSHA string, verifyWindow time.Duration, dryRun bool) (*configTxReport, error) {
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
	// 配置目录与备份目录要在动手之前建好并收紧权限：里面是订阅凭证，
	// 权限失败必须在改任何网络状态之前就暴露。
	if err := store.ensureConfigDirs(); err != nil {
		rep.step("准备:配置目录与权限", time.Now(), false, err.Error())
		return cfgFail(rep, err)
	}
	rep.step("准备:配置目录与权限", time.Now(), true, store.configDir())

	if !dryRun {
		if err := store.saveCfgTx(rep); err != nil {
			return rep, fmt.Errorf("写事务日志失败，拒绝在无回滚保障下改配置: %w", err)
		}
	}

	// 1) 读入新配置：从"拒绝写/删共享"的句柄读出，落成 SYSTEM 独占快照，
	//    后面的结构校验、诊断、写入活动配置、sha256 全部用这份快照内容。
	t := time.Now()
	newBytes, snapshotPath, err := snapshotCandidate(newPath, expectedSHA)
	if err != nil {
		rep.step("准备:读取新配置", t, false, err.Error())
		return cfgFail(rep, err)
	}
	rep.Snapshot = snapshotPath
	// 事务正常收尾（提交/试运行）后删快照；失败/回滚保留快照作为取证材料（目录仅 SYSTEM/Admins 可读写）。
	defer func() {
		if rep.Snapshot != "" && (rep.Result == "committed" || rep.Result == "dry_run") {
			if err := os.Remove(rep.Snapshot); err == nil {
				rep.Snapshot = ""
			}
		}
	}()
	if len(newBytes) == 0 || len(newBytes) > maxConfigBytes {
		msg := fmt.Sprintf("配置大小异常（%d 字节，允许 1..%d）", len(newBytes), maxConfigBytes)
		rep.step("准备:读取新配置", t, false, msg)
		return cfgFail(rep, fmt.Errorf("%s", msg))
	}
	rep.SHA256 = sha256Hex(newBytes)
	rep.SourceSHA = rep.SHA256
	rep.step("准备:读取新配置", t, true, fmt.Sprintf("%d 字节 sha256=%s snapshot=%s", len(newBytes), rep.SHA256[:12], filepath.Base(snapshotPath)))

	// 2) 备份现网配置：先备份再动手，顺序不能反。
	t = time.Now()
	oldBytes, err := os.ReadFile(opt.cfg)
	if err != nil {
		rep.step("准备:备份现网配置", t, false, err.Error())
		return cfgFail(rep, err)
	}
	rep.Backup = filepath.Join(store.configBackups(), rep.backupFileName())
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

	// 3.1 DNS 引导依赖诊断：在动手之前跑。
	//     ERROR 级别的自噬/自指会让 TUN 一开就全网上不去，必须在 APPLYING 之前挡住；
	//     WARNING 允许继续，但结果随事务报告一起返回，由上层决定怎么提示用户。
	t = time.Now()
	rep.Diagnostics = diagnoseConfig(newBytes, newPath)
	if rep.Diagnostics.hasError() {
		rep.step("校验:DNS 引导依赖", t, false, rep.Diagnostics.summary())
		return cfgFail(rep, fmt.Errorf("配置诊断发现致命问题：%s", rep.Diagnostics.summary()))
	}
	rep.step("校验:DNS 引导依赖", t, true, rep.Diagnostics.summary())

	if dryRun {
		rep.Phase, rep.Result = cfgPhaseCommitted, "dry_run"
		rep.step("dry-run:未改动配置", time.Now(), true, "只做读取/备份/校验")
		store.saveCfgLast(rep)
		return rep, nil
	}

	// 4) 应用：原子替换 + 让内核按新文件重载
	rep.Phase = cfgPhaseApplying
	_ = store.saveCfgTx(rep)
	faultHold("config-apply-hold") // 测试钩子：在这之后被强杀，重启必须回退到 last-good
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
	faultHold("config-verify-hold") // 测试钩子：验证阶段被强杀，重启必须回退
	port, verr := h.verifyConfigHealthy(verifyWindow)
	if verr != nil {
		rep.step("验证:内核+节点+真实出网", time.Now(), false, verr.Error())
		rollbackConfig(h, rep, oldBytes, "验证未通过: "+verr.Error())
		return rep, verr
	}
	rep.step("验证:内核+节点+真实出网", time.Now(), true, fmt.Sprintf("mixed_port=%d", port))

	// 6) 提交：每一项关键持久化都要"写完再验"，任何一步失败都不能报完整成功。
	//    顺序是 last-good（含回读校验）→ active.json → COMMITTED 状态 → 清日志。
	//    COMMITTED 状态落盘后再清日志：中途崩溃时日志还在，恢复流程会看到
	//    "已提交"，只做清理而不会把一份已经验证可用的配置回退掉。
	out := persistCommit(store, rep, opt.cfg, newBytes)
	rep.Steps = append(rep.Steps, out.Steps...)
	if out.Hard != nil {
		rep.Phase, rep.Result = cfgPhaseFailed, "failed"
		rep.Error = "应用已验证但提交持久化失败: " + out.Hard.Error()
		_ = store.saveCfgTx(rep) // 日志保留：下次启动仍按未完成事务收尾
		store.saveCfgLast(rep)
		return rep, out.Hard
	}
	rep.Phase, rep.Result = cfgPhaseCommitted, "committed"
	if out.Soft != nil {
		rep.Result = "committed_incomplete"
		rep.Error = out.Soft.Error()
	}
	if out.JournalStale != nil {
		rep.Result = "committed_journal_stale"
		rep.Error = appendErr(rep.Error, "事务日志清理失败: "+out.JournalStale.Error())
	}
	store.saveCfgLast(rep)
	log.Printf("配置事务 %s 已提交：proxies=%d groups=%d rules=%d", rep.ID, rep.Proxies, rep.Groups, rep.Rules)
	return rep, nil
}

// commitOutcome 把提交阶段的三类问题分开：关键失败、记录不完整、日志残留。
// 只有 Hard==nil 才能说"提交完成"。
type commitOutcome struct {
	Steps        []tunStep
	Hard         error // last-good 没写成/校验不过：事务不能算提交
	Soft         error // 元数据没写成：配置已生效，但记录不完整
	JournalStale error // 日志没清掉：下次启动会按 COMMITTED 只做清理
}

// persistCommit 按固定顺序落盘提交产物：
//
//	标记 COMMITTED → 写 last-good → 回读校验 sha256 → 写 active.json
//	→ 持久化 COMMITTED journal → 清日志
//
// COMMITTED 必须**先写进 journal 再清日志**，否则下次启动看到的是一份 VERIFYING 的
// 残留日志，会把一份已经验证通过、正在正常运行的配置当成"未完成事务"回退掉。
// 顺序同样不能反：last-good 是下次启动的唯一可信来源，它没写成就清日志，
// 等于把"未完成的变更"抹掉，下次启动只能盲目相信一份没验证过的配置。
func persistCommit(st *stateStore, rep *configTxReport, activePath string, newBytes []byte) commitOutcome {
	var out commitOutcome
	step := func(name string, started time.Time, ok bool, detail string) {
		out.Steps = append(out.Steps, tunStep{Name: name, OK: ok, Detail: detail, Ms: time.Since(started).Milliseconds()})
	}

	// 进入提交阶段：内存里的状态先改成 COMMITTED，第 4 步才会把它落进 journal。
	rep.Phase, rep.Result = cfgPhaseCommitted, "committed"

	t := time.Now()
	if err := st.writeAtomic(st.configLastGood(), newBytes); err != nil {
		step("提交:写入 last-good", t, false, err.Error())
		out.Hard = fmt.Errorf("写入 last-good 失败: %w", err)
		return out
	}
	got, err := os.ReadFile(st.configLastGood())
	if err != nil {
		step("提交:回读 last-good", t, false, err.Error())
		out.Hard = fmt.Errorf("last-good 写入后回读失败: %w", err)
		return out
	}
	if sum := sha256Hex(got); sum != rep.SHA256 {
		msg := fmt.Sprintf("last-good 校验不一致（期望 %s，实际 %s）", rep.SHA256, sum)
		step("提交:回读 last-good", t, false, msg)
		out.Hard = fmt.Errorf("%s", msg)
		return out
	}
	step("提交:写入并校验 last-good", t, true, "sha256 一致")

	t = time.Now()
	if err := st.writeConfigMeta(rep, activePath, newBytes); err != nil {
		step("提交:写入活动配置元数据", t, false, err.Error())
		out.Soft = fmt.Errorf("配置已生效并验证，但元数据写入失败: %w", err)
		log.Printf("配置事务 %s 元数据写入失败: %v", rep.ID, err)
	} else {
		step("提交:写入活动配置元数据", t, true, st.configMetaPath())
	}

	t = time.Now()
	if err := st.saveCfgTx(rep); err != nil {
		step("提交:持久化 COMMITTED", t, false, err.Error())
		out.Soft = fmt.Errorf("%v；COMMITTED 状态写入失败: %w", errOrNil(out.Soft), err)
		return out
	}
	step("提交:持久化 COMMITTED", t, true, rep.ID)

	t = time.Now()
	if err := removeFile(st.configTxPath()); err != nil && !os.IsNotExist(err) {
		step("提交:清理事务日志", t, false, err.Error())
		out.JournalStale = err
		log.Printf("配置事务 %s 日志清理失败: %v", rep.ID, err)
		return out
	}
	step("提交:清理事务日志", t, true, "")
	return out
}

func errOrNil(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func appendErr(base, add string) string {
	if base == "" {
		return add
	}
	return base + "；" + add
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
	sr := h.restoreSelections(rep.Selection)
	rep.SelectionRestore = &sr
	rep.step("回滚:还原节点选择", t, sr.complete(), sr.detail())
	if !sr.complete() {
		log.Printf("配置事务 %s 回滚后策略组选择未完全恢复: %s", rep.ID, sr.detail())
	}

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
	if rep.SelectionRestore != nil && !rep.SelectionRestore.complete() {
		// 配置与出网都回来了，但用户的组选择没完全回来：如实降级报告，不能算"完全回滚"。
		rep.Result = "rolled_back_partial"
		rep.Error = appendErr(reason, "策略组选择未完全恢复: "+rep.SelectionRestore.detail())
	}
	if err := removeFile(store.configTxPath()); err != nil && !os.IsNotExist(err) {
		rep.Result = "rolled_back_journal_stale"
		rep.Error = appendErr(rep.Error, "事务日志清理失败: "+err.Error())
		log.Printf("配置回滚成功但事务日志清理失败: %v", err)
	}
	store.saveCfgLast(rep)
	log.Printf("配置事务 %s 已回滚：%s", rep.ID, reason)
}

// restoreSelections 把事务前的策略组选择按名字放回去；只动仍存在的组。
//
// 返回结构化结果而不是一句字符串：调用方要能判断"有没有组没恢复"，
// 并区分"组还在但放不回去"（失败）与"新配置把组删了"（不可恢复）。
func (h *handler) restoreSelections(sel map[string]string) selectionRestore {
	res := selectionRestore{Total: len(sel)}
	if len(sel) == 0 {
		return res
	}
	cur, err := h.core().proxySelections()
	if err != nil {
		res.Error = "读取当前选择失败: " + err.Error()
		return res
	}
	for g, name := range sel {
		now, exists := cur[g]
		if !exists {
			res.Unrecoverable = append(res.Unrecoverable, g)
			continue
		}
		if now == name {
			res.Unchanged++
			continue
		}
		if err := h.core().selectProxy(g, name); err != nil {
			res.Failed = append(res.Failed, g)
			continue
		}
		res.Restored++
	}
	return res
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
	if err := store.writeConfigMeta(rep, opt.cfg, b); err != nil {
		rep.Result = "rolled_back_incomplete"
		rep.Error = "已回退到 last-good 并验证可用，但元数据写入失败: " + err.Error()
		log.Printf("回退到 last-good 后元数据写入失败: %v", err)
	}
	store.saveCfgLast(rep)
	return rep, nil
}

// recoverConfigTransaction 在服务启动、内核起来之前收尾未完成的配置事务。
// 返回 blocked=true 表示"没有可信的回退配置"，启动流程必须把它当成异常状态处理
// （不设置系统代理、在 /status 里暴露），而不是当成一次普通启动。
func recoverConfigTransaction() (blocked bool, reason string) {
	return recoverConfigTransactionAt(store, opt.cfg)
}

// recoverConfigTransactionAt 是可测试的实现：注入状态目录与活动配置路径。
//
// 三条底线：
//   - 已提交（COMMITTED）的事务只需要清日志，绝不回退——那份配置是验证过的；
//   - 没有可信回退配置时保留事务日志，它是唯一线索；
//   - 只有"回退内容可解析 + 写入成功 + 回读哈希一致"才允许清日志。
func recoverConfigTransactionAt(st *stateStore, activePath string) (bool, string) {
	rep, err := st.loadCfgTx()
	if err != nil {
		return false, ""
	}
	log.Printf("发现未完成的配置事务 %s（phase=%s），启动前处理", rep.ID, rep.Phase)

	// 1) 已提交、只是日志没清干净：确认活动配置就是事务提交的那份，仅清理。
	if rep.Phase == cfgPhaseCommitted {
		if b, rerr := os.ReadFile(activePath); rerr == nil && (rep.SHA256 == "" || sha256Hex(b) == rep.SHA256) {
			rep.Result = "committed_cleanup"
			rep.Error = "服务重启时发现已提交事务的残留日志，活动配置与事务记录一致，仅清理日志"
			rep.Steps = append(rep.Steps, tunStep{Name: "恢复:清理已提交事务日志", OK: true, Detail: "sha256 一致，未回退"})
			if err := removeFile(st.configTxPath()); err != nil && !os.IsNotExist(err) {
				rep.Result = "committed_journal_stale"
				rep.Error = appendErr(rep.Error, "事务日志清理失败: "+err.Error())
			}
			st.saveCfgLast(rep)
			log.Printf("配置事务 %s 已提交，残留日志已清理（未回退配置）", rep.ID)
			return false, ""
		}
		log.Printf("事务 %s 标为已提交，但活动配置与其 sha256 不一致，按未完成事务处理", rep.ID)
	}

	// 2) 选可信回退源：last-good 优先，其次本次事务自己的备份。
	target := st.configLastGood()
	b, rerr := os.ReadFile(target)
	if rerr != nil && rep.Backup != "" {
		target = rep.Backup
		b, rerr = os.ReadFile(target)
	}
	if rerr != nil {
		return blockConfigRecovery(st, rep, "没有可用回退配置（last-good 与事务备份都不可读）: "+rerr.Error())
	}
	if _, perr := parseConfig(b); perr != nil {
		// 回退文件本身是坏的：写回去等于用坏配置启动内核。
		return blockConfigRecovery(st, rep, "回退配置无法解析，拒绝写回: "+perr.Error())
	}

	// 3) 写回 + 回读校验，两步都过才算回退成功。
	if werr := st.writeAtomic(activePath, b); werr != nil {
		return blockConfigRecovery(st, rep, "写回活动配置失败: "+werr.Error())
	}
	got, gerr := os.ReadFile(activePath)
	if gerr != nil || sha256Hex(got) != sha256Hex(b) {
		cause := "回读失败: " + errText(gerr)
		if gerr == nil {
			cause = fmt.Sprintf("回读哈希不一致（期望 %s，实际 %s）", sha256Hex(b), sha256Hex(got))
		}
		return blockConfigRecovery(st, rep, "回退写入后校验失败，"+cause)
	}

	rep.Phase, rep.Result = cfgPhaseRolledBack, "rolled_back"
	rep.Error = "服务重启时发现未完成事务，已回退到 " + filepath.Base(target) + "（内核启动前，已校验）"
	rep.Steps = append(rep.Steps, tunStep{Name: "恢复:启动前回退 last-good", OK: true, Detail: target})
	if err := removeFile(st.configTxPath()); err != nil && !os.IsNotExist(err) {
		rep.Result = "rolled_back_journal_stale"
		rep.Error = appendErr(rep.Error, "事务日志清理失败: "+err.Error())
		log.Printf("配置回退成功但事务日志清理失败: %v", err)
	}
	st.saveCfgLast(rep)
	log.Printf("配置事务 %s 已回退到 %s（启动前）", rep.ID, target)
	return false, ""
}

// blockConfigRecovery 进入"恢复受阻"：保留日志作为唯一依据，并让启动流程知道这不是正常启动。
func blockConfigRecovery(st *stateStore, rep *configTxReport, reason string) (bool, string) {
	rep.Phase, rep.Result = cfgPhaseFailed, "recovery_blocked"
	rep.Error = reason
	rep.Steps = append(rep.Steps, tunStep{Name: "恢复:回退到 last-good", OK: false, Detail: reason})
	if err := st.saveCfgTx(rep); err != nil {
		log.Printf("写回受阻事务日志失败（原日志仍在）: %v", err)
	}
	st.saveCfgLast(rep)
	log.Printf("严重：配置恢复受阻，保留事务日志待人工处理: %s", reason)
	return true, reason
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
