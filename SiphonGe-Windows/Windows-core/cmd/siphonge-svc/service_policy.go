//go:build windows

package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/mgr"
)

// 服务启动策略的单一事实来源。
//
// 产品默认是 delayed-auto（Automatic + DelayedAutoStart）：开机由 SCM 拉起，
// 但延后到网络栈基本就绪之后，避开"服务比 TCP/IP 栈先起、内核握不上手"的窗口。
// 这里集中定义，install 和 repair 都从这里取，避免出现"安装在 Manual、某台机器
// 是 delayed-auto、文档写 Automatic"的三方不一致。
const (
	policyDemand      = "demand"
	policyAutomatic   = "automatic"
	policyDelayedAuto = "delayed-auto"

	defaultServicePolicy = policyDelayedAuto
)

// recoveryActions 是 SCM 的失败恢复动作：1 分钟内连挂三次逐级退避。
func recoveryActions() []mgr.RecoveryAction {
	return []mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 3 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 10 * time.Second},
	}
}

const recoveryResetPeriod = 60

// startPolicy 把人类可读的策略名翻成 SCM 的 (StartType, DelayedAutoStart)。
// 空字符串表示"不改动"，由 repairService 解释为只修恢复动作。
func startPolicy(name string) (uint32, bool, error) {
	switch name {
	case "":
		return 0, false, nil
	case policyDemand:
		return mgr.StartManual, false, nil
	case policyAutomatic:
		return mgr.StartAutomatic, false, nil
	case policyDelayedAuto:
		return mgr.StartAutomatic, true, nil
	}
	return 0, false, fmt.Errorf("未知启动策略 %q（可选 demand / automatic / delayed-auto）", name)
}

// describeStart 把 SCM 的原始值说成人话，日志和证据里都用这一种写法。
func describeStart(startType uint32, delayed bool) string {
	switch startType {
	case mgr.StartAutomatic:
		if delayed {
			return "AUTO_START (DELAYED)"
		}
		return "AUTO_START"
	case mgr.StartManual:
		return "DEMAND_START"
	case mgr.StartDisabled:
		return "DISABLED"
	}
	return fmt.Sprintf("START_TYPE=%d", startType)
}

// serviceHistoryRecord 是"改动前先记账"的落盘格式。
//
// 记不下原值就不动手：一旦 SCM 配置被改坏，用户至少能从这份文件里看到
// 原来是什么、什么时候被谁改的。
type serviceHistoryRecord struct {
	At             string `json:"at"`
	Action         string `json:"action"`
	Policy         string `json:"target_policy"`
	OldStart       string `json:"old_start_type"`
	OldDelayedAuto bool   `json:"old_delayed_auto_start"`
	OldBinaryPath  string `json:"old_binary_path_name"`
	NewStart       string `json:"new_start_type,omitempty"`
	NewDelayedAuto *bool  `json:"new_delayed_auto_start,omitempty"`
	NewBinaryPath  string `json:"new_binary_path_name,omitempty"`
	Result         string `json:"result"`
	Error          string `json:"error,omitempty"`
}

// recoveryState 是"回读出来的失败恢复配置"，用于证明 SetRecoveryActions 真的生效。
type recoveryState struct {
	ResetPeriodSeconds uint32
	Actions            []recoveryAction
}

type recoveryAction struct {
	Type    uint32
	DelayMS uint32
}

// queryRecovery 读 SCM 的失败恢复动作。
//
// SetRecoveryActions 只有写没有读，所以"写成功"不等于"真生效"——必须回读，
// 否则迁移动完 SCM 却仍是旧恢复策略时，没人会发现。
func queryRecovery(s *mgr.Service) (recoveryState, error) {
	var st recoveryState
	n := uint32(4096)
	var buf []byte
	var err error
	for i := 0; i < 3; i++ {
		buf = make([]byte, n)
		err = windows.QueryServiceConfig2(s.Handle, windows.SERVICE_CONFIG_FAILURE_ACTIONS, &buf[0], n, &n)
		if err == nil {
			break
		}
		if err != syscall.ERROR_INSUFFICIENT_BUFFER {
			return st, err
		}
	}
	if err != nil {
		return st, err
	}
	fa := (*windows.SERVICE_FAILURE_ACTIONS)(unsafe.Pointer(&buf[0]))
	st.ResetPeriodSeconds = fa.ResetPeriod
	if fa.Actions == nil || fa.ActionsCount == 0 {
		return st, nil
	}
	base := unsafe.Pointer(fa.Actions)
	size := unsafe.Sizeof(windows.SC_ACTION{})
	for i := uint32(0); i < fa.ActionsCount; i++ {
		a := (*windows.SC_ACTION)(unsafe.Pointer(uintptr(base) + uintptr(i)*size))
		st.Actions = append(st.Actions, recoveryAction{Type: a.Type, DelayMS: a.Delay})
	}
	return st, nil
}

// recoveryMatches 比对回读值与产品期望（3 条 restart、3s/5s/10s、60s 重置）。
func recoveryMatches(got recoveryState, want []mgr.RecoveryAction) bool {
	if got.ResetPeriodSeconds != recoveryResetPeriod || len(got.Actions) != len(want) {
		return false
	}
	for i, a := range want {
		if got.Actions[i].Type != uint32(a.Type) || got.Actions[i].DelayMS != uint32(a.Delay/time.Millisecond) {
			return false
		}
	}
	return true
}

// applyAndVerifyRecovery 写恢复动作并回读确认；失败时按调用方给的清理动作收拾现场。
//
// 抽出来是为了让"写入失败/回读失败/回读不一致"这三种情况能在没有管理员权限的
// 单测里被真实覆盖：安装时最怕的就是 SCM 拒写恢复动作却照样打印"安装成功"。
func applyAndVerifyRecovery(s setRecovery, read func() (recoveryState, error), onFail func() error) error {
	want := recoveryActions()
	if err := s.SetRecoveryActions(want, recoveryResetPeriod); err != nil {
		msg := fmt.Sprintf("写入失败恢复动作失败: %v", err)
		return appendCleanupResult(fmt.Errorf("%s", msg), onFail)
	}
	got, err := read()
	if err != nil {
		return appendCleanupResult(fmt.Errorf("回读失败恢复动作失败: %w", err), onFail)
	}
	if !recoveryMatches(got, want) {
		return appendCleanupResult(fmt.Errorf(
			"失败恢复动作回读不一致：期望 3 条 restart（3s/5s/10s）/重置 %ds，实际 %d 条/重置 %ds",
			recoveryResetPeriod, len(got.Actions), got.ResetPeriodSeconds), onFail)
	}
	return nil
}

// appendCleanupResult 把"失败后清理现场"的结果拼进错误里：
// 清理成功说清已回滚，清理失败必须明确告诉用户服务可能处于半装状态。
func appendCleanupResult(base error, onFail func() error) error {
	if onFail == nil {
		return base
	}
	if err := onFail(); err != nil {
		return fmt.Errorf("%w；且清理刚创建的服务失败（可能处于半安装状态，需要人工 sc delete %s）：%v",
			base, serviceName, err)
	}
	return fmt.Errorf("%w；已删除刚创建的服务，系统未被改变", base)
}

// setRecovery 是 applyAndVerifyRecovery 的最小依赖，便于单测注入写入失败。
type setRecovery interface {
	SetRecoveryActions(actions []mgr.RecoveryAction, resetPeriod uint32) error
}

func (s *stateStore) serviceHistoryPath() string {
	return filepath.Join(s.dir, "service-history.json")
}

// recordServiceHistory 追加一条记录。
//
// 读取语义是严格的：文件不存在才允许从空历史开始；文件存在但读不出来，
// 或者内容不是合法 JSON，一律报错让调用方中止——绝不"读坏了就重开一份"，
// 那等于用一次失败把之前所有变更记录抹掉。
func recordServiceHistory(s *stateStore, rec serviceHistoryRecord) error {
	if s == nil {
		return fmt.Errorf("状态目录未初始化")
	}
	if err := s.ensure(); err != nil {
		return err
	}
	var list []serviceHistoryRecord
	b, err := os.ReadFile(s.serviceHistoryPath())
	switch {
	case err == nil:
		if jsonErr := json.Unmarshal(b, &list); jsonErr != nil {
			return fmt.Errorf("服务历史存在但 JSON 无效（%s），拒绝覆盖：%w", s.serviceHistoryPath(), jsonErr)
		}
	case os.IsNotExist(err):
		// 第一次修复：空历史即可
	default:
		return fmt.Errorf("读取服务历史失败（%s），拒绝覆盖：%w", s.serviceHistoryPath(), err)
	}
	list = append(list, rec)
	out, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	return s.writeAtomic(s.serviceHistoryPath(), out)
}

// repairService 是唯一允许改动"已存在服务"启动策略的路径。
//
// 只在明确的安装/升级/修复流程里被调用；GUI 的启动/停服逻辑一律不碰 SCM 配置。
//
// policy 为空 = **不改动现有 StartType**，只重投并回读验证失败恢复动作；
// 只有调用方显式写明目标策略时才迁移启动类型。这样"跑一次修复"不会被理解成
// "悄悄改了用户的启动方式"。
func repairService(policy string) error {
	startType, delayed, err := startPolicy(policy)
	if err != nil {
		return err
	}
	migrate := policy != ""
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("连接服务管理器失败（需要管理员权限）: %w", err)
	}
	defer m.Disconnect()
	s, err := m.OpenService(serviceName)
	if err != nil {
		return fmt.Errorf("服务 %s 不存在，先 -install: %w", serviceName, err)
	}
	defer s.Close()

	old, err := s.Config()
	if err != nil {
		return fmt.Errorf("读取当前服务配置失败: %w", err)
	}
	oldRec, err := queryRecovery(s)
	if err != nil {
		return fmt.Errorf("读取当前失败恢复动作失败: %w", err)
	}
	oldDesc := describeStart(old.StartType, old.DelayedAutoStart)
	targetDesc := "保持 " + oldDesc
	if migrate {
		targetDesc = describeStart(startType, delayed)
	}
	fmt.Printf("服务 %s：当前 %s（目标 %s），恢复动作 %d 条/重置 %ds\n",
		serviceName, oldDesc, targetDesc, len(oldRec.Actions), oldRec.ResetPeriodSeconds)

	rec := serviceHistoryRecord{
		At:             time.Now().Format(time.RFC3339),
		Action:         "repair",
		Policy:         policy,
		OldStart:       oldDesc,
		OldDelayedAuto: old.DelayedAutoStart,
		OldBinaryPath:  old.BinaryPathName,
	}
	if err := recordServiceHistory(store, rec); err != nil {
		// 记不下账就不改：宁可不动，也不留下"改过但说不清原来是什么"的状态。
		return fmt.Errorf("记录原启动策略失败，已中止修复: %w", err)
	}

	if migrate {
		cfg := old
		cfg.StartType = startType
		cfg.DelayedAutoStart = delayed
		if err := s.UpdateConfig(cfg); err != nil {
			rec.Result, rec.Error = "failed", "写入启动策略失败: "+err.Error()
			_ = recordServiceHistory(store, rec)
			return fmt.Errorf("写入启动策略失败: %w", err)
		}

		got, err := s.Config()
		if err != nil {
			rec.Result, rec.Error = "unverified", "回读配置失败: "+err.Error()
			_ = recordServiceHistory(store, rec)
			return fmt.Errorf("回读服务配置失败（改动结果未知，需要人工 sc qc %s 核对）: %w", serviceName, err)
		}
		if got.StartType != startType || got.DelayedAutoStart != delayed {
			gotDesc := describeStart(got.StartType, got.DelayedAutoStart)
			rec.Result, rec.Error = "failed", "回读不一致: "+gotDesc
			_ = recordServiceHistory(store, rec)
			return fmt.Errorf("启动策略回读不一致：期望 %s，实际 %s", targetDesc, gotDesc)
		}
		rec.NewStart = describeStart(got.StartType, got.DelayedAutoStart)
		nd := got.DelayedAutoStart
		rec.NewDelayedAuto = &nd
		rec.NewBinaryPath = got.BinaryPathName
	} else {
		rec.NewStart = oldDesc
	}

	want := recoveryActions()
	if err := s.SetRecoveryActions(want, recoveryResetPeriod); err != nil {
		rec.Result, rec.Error = "failed", "重投恢复策略失败: "+err.Error()
		_ = recordServiceHistory(store, rec)
		return fmt.Errorf("启动策略已生效（%s），但重投失败恢复动作失败: %w", rec.NewStart, err)
	}

	// 回读恢复动作：SetRecoveryActions 没有返回值证明"真的写进去了"。
	gotRec, err := queryRecovery(s)
	if err != nil {
		rec.Result, rec.Error = "unverified", "回读恢复动作失败: "+err.Error()
		_ = recordServiceHistory(store, rec)
		return fmt.Errorf("启动策略已生效（%s），但回读失败恢复动作失败: %w", rec.NewStart, err)
	}
	if !recoveryMatches(gotRec, want) {
		rec.Result, rec.Error = "failed", fmt.Sprintf("恢复动作回读不一致: %d 条/重置 %ds", len(gotRec.Actions), gotRec.ResetPeriodSeconds)
		_ = recordServiceHistory(store, rec)
		return fmt.Errorf("失败恢复动作回读不一致：期望 3 条 restart（3s/5s/10s）/重置 %ds，实际 %d 条/重置 %ds",
			recoveryResetPeriod, len(gotRec.Actions), gotRec.ResetPeriodSeconds)
	}

	rec.Result = "ok"
	if err := recordServiceHistory(store, rec); err != nil {
		// 改动已经生效且回读通过，记账失败只降级为告警：不谎报"没改"。
		fmt.Printf("警告：修复已生效（%s），但修复记录写入失败：%v\n", rec.NewStart, err)
	}
	fmt.Printf("服务 %s 启动策略 %s（原 %s），恢复动作 3s/5s/10s 已回读确认\n",
		serviceName, rec.NewStart, oldDesc)
	return nil
}
