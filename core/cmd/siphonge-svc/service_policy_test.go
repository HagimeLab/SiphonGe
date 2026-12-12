//go:build windows

package main

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strings"
	"syscall"
	"testing"

	"github.com/HagimeLab/SiphonGe/internal/sysproxy"
	"golang.org/x/sys/windows/svc/mgr"
)

// TestInstallServiceDelayedAutoStartGuard 是"防回退"闸门：
// 它解析本包的 main.go 源码，断言 installService() 里的 mgr.Config 必须同时是
// StartType: mgr.StartAutomatic 和 DelayedAutoStart: true，且函数体内不允许再出现
// mgr.StartManual。有人把安装策略改回 demand 时，这里会直接失败——不需要管理员权限，
// 也不依赖某台机器的 SCM 现状。
func TestInstallServiceDelayedAutoStartGuard(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "main.go", nil, 0)
	if err != nil {
		t.Fatalf("解析 main.go 失败: %v", err)
	}

	var fn *ast.FuncDecl
	for _, d := range f.Decls {
		if fd, ok := d.(*ast.FuncDecl); ok && fd.Name.Name == "installService" {
			fn = fd
			break
		}
	}
	if fn == nil || fn.Body == nil {
		t.Fatal("main.go 里找不到 installService()")
	}

	pos := func(n ast.Node) string { return fset.Position(n.Pos()).String() }
	var cfg *ast.CompositeLit
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		cl, ok := n.(*ast.CompositeLit)
		if !ok {
			return true
		}
		if sel, ok := cl.Type.(*ast.SelectorExpr); ok && sel.Sel.Name == "Config" {
			cfg = cl
		}
		if id, ok := cl.Type.(*ast.Ident); ok && id.Name == "Config" {
			cfg = cl
		}
		return true
	})
	if cfg == nil {
		t.Fatal("installService() 里找不到 mgr.Config 字面量")
	}

	gotStart, gotDelayed := "", ""
	for _, el := range cfg.Elts {
		kv, ok := el.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		key, ok := kv.Key.(*ast.Ident)
		if !ok {
			continue
		}
		switch key.Name {
		case "StartType":
			gotStart = exprString(kv.Value)
		case "DelayedAutoStart":
			gotDelayed = exprString(kv.Value)
		}
	}
	if gotStart != "mgr.StartAutomatic" {
		t.Errorf("安装策略回退：installService 的 StartType = %q（%s），期望 mgr.StartAutomatic", gotStart, pos(cfg))
	}
	if gotDelayed != "true" {
		t.Errorf("安装策略回退：installService 的 DelayedAutoStart = %q（%s），期望 true（必须是 delayed-auto，不能是普通 Automatic）", gotDelayed, pos(cfg))
	}

	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if sel, ok := n.(*ast.SelectorExpr); ok && sel.Sel.Name == "StartManual" {
			t.Errorf("%s：installService 里出现 mgr.StartManual，产品默认必须是 delayed-auto；"+
				"要让已有服务迁移请用 -service-repair", pos(sel))
		}
		return true
	})
}

// TestRecoveryActionsGuard 钉住失败恢复策略：3s/5s/10s、60s 重置窗口。
func TestRecoveryActionsGuard(t *testing.T) {
	acts := recoveryActions()
	if len(acts) != 3 {
		t.Fatalf("恢复动作应有 3 条，实际 %d", len(acts))
	}
	want := []int{3, 5, 10}
	for i, a := range acts {
		if a.Type != 1 || int(a.Delay.Seconds()) != want[i] {
			t.Errorf("第 %d 条恢复动作 = type %d delay %v，期望 restart %ds", i+1, a.Type, a.Delay, want[i])
		}
	}
	if recoveryResetPeriod != 60 {
		t.Errorf("恢复计数重置窗口 = %ds，期望 60s", recoveryResetPeriod)
	}
}

func TestStartPolicyMapping(t *testing.T) {
	cases := []struct {
		name    string
		want    uint32
		delayed bool
		desc    string
	}{
		{policyDemand, 3, false, "DEMAND_START"},
		{policyAutomatic, 2, false, "AUTO_START"},
		{policyDelayedAuto, 2, true, "AUTO_START (DELAYED)"},
	}
	for _, c := range cases {
		st, delayed, err := startPolicy(c.name)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if st != c.want || delayed != c.delayed {
			t.Errorf("%s → (%d,%v)，期望 (%d,%v)", c.name, st, delayed, c.want, c.delayed)
		}
		if got := describeStart(st, delayed); got != c.desc {
			t.Errorf("%s 描述 = %q，期望 %q", c.name, got, c.desc)
		}
	}
	if defaultServicePolicy != policyDelayedAuto {
		t.Errorf("产品默认策略 = %q，期望 delayed-auto", defaultServicePolicy)
	}
	if _, _, err := startPolicy("auto-delayed"); err == nil {
		t.Error("未知策略名必须报错，不能静默当作默认值")
	}
	// 空字符串 = 不改动，必须被 startPolicy 接受（repairService 据此跳过迁移）
	if st, delayed, err := startPolicy(""); err != nil || st != 0 || delayed {
		t.Errorf(`startPolicy("") = (%d,%v,%v)，期望 (0,false,nil)`, st, delayed, err)
	}
}

// TestRecoveryMatches 钉住"回读恢复动作"的判定：条数、类型、延迟、重置窗口都要一致。
func TestRecoveryMatches(t *testing.T) {
	want := recoveryActions()
	good := recoveryState{ResetPeriodSeconds: 60, Actions: []recoveryAction{
		{Type: 1, DelayMS: 3000}, {Type: 1, DelayMS: 5000}, {Type: 1, DelayMS: 10000},
	}}
	if !recoveryMatches(good, want) {
		t.Error("标准 3s/5s/10s 应判定一致")
	}
	bad := []recoveryState{
		{ResetPeriodSeconds: 0, Actions: good.Actions},
		{ResetPeriodSeconds: 60, Actions: good.Actions[:2]},
		{ResetPeriodSeconds: 60, Actions: []recoveryAction{{Type: 1, DelayMS: 3000}, {Type: 1, DelayMS: 5000}, {Type: 1, DelayMS: 60000}}},
	}
	for i, b := range bad {
		if recoveryMatches(b, want) {
			t.Errorf("第 %d 组异常恢复动作被误判为一致", i+1)
		}
	}
}

// fakeRecovery 让"SCM 拒写/回读失败/回读不一致"三种最危险的安装失败
// 能在普通单测里被真实触发，而不需要一台真的会拒绝写恢复动作的机器。
type fakeRecovery struct {
	setErr   error
	setCalls int
}

func (f *fakeRecovery) SetRecoveryActions(_ []mgr.RecoveryAction, _ uint32) error {
	f.setCalls++
	return f.setErr
}

func goodRecovery() recoveryState {
	return recoveryState{ResetPeriodSeconds: 60, Actions: []recoveryAction{
		{Type: 1, DelayMS: 3000}, {Type: 1, DelayMS: 5000}, {Type: 1, DelayMS: 10000},
	}}
}

// TestInstallRecoveryFailureBlocksSuccess 是 P1-1 的闸门：
// 恢复动作写不进去、读不回来、读回来不一致，三种情况都必须返回错误，
// 且都要走"删除刚创建的服务"的清理路径——安装不能报成功。
func TestInstallRecoveryFailureBlocksSuccess(t *testing.T) {
	cases := []struct {
		name    string
		setErr  error
		readErr error
		read    *recoveryState
		wantSub string
	}{
		{name: "写入失败", setErr: syscall.ERROR_ACCESS_DENIED, wantSub: "写入失败恢复动作失败"},
		{name: "回读失败", readErr: syscall.ERROR_ACCESS_DENIED, wantSub: "回读失败恢复动作失败"},
		{name: "回读不一致", read: &recoveryState{ResetPeriodSeconds: 0, Actions: []recoveryAction{{Type: 1, DelayMS: 3000}}}, wantSub: "回读不一致"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := &fakeRecovery{setErr: c.setErr}
			cleaned := 0
			err := applyAndVerifyRecovery(f, func() (recoveryState, error) {
				if c.readErr != nil {
					return recoveryState{}, c.readErr
				}
				if c.read != nil {
					return *c.read, nil
				}
				return goodRecovery(), nil
			}, func() error { cleaned++; return nil })
			if err == nil || !strings.Contains(err.Error(), c.wantSub) {
				t.Fatalf("期望包含 %q 的失败，实际 %v", c.wantSub, err)
			}
			if cleaned != 1 {
				t.Fatalf("失败后必须清理刚创建的服务，实际清理 %d 次", cleaned)
			}
			if !strings.Contains(err.Error(), "已删除") {
				t.Errorf("清理成功时错误里要说明系统已回滚，实际 %v", err)
			}
		})
	}
}

// TestInstallRecoveryCleanupFailureReported 删除也失败时，错误必须暴露"半安装"，
// 不能只报一个笼统失败让用户以为环境干净。
func TestInstallRecoveryCleanupFailureReported(t *testing.T) {
	f := &fakeRecovery{setErr: syscall.ERROR_ACCESS_DENIED}
	err := applyAndVerifyRecovery(f, func() (recoveryState, error) { return goodRecovery(), nil },
		func() error { return syscall.ERROR_ACCESS_DENIED })
	if err == nil || !strings.Contains(err.Error(), "半安装状态") {
		t.Fatalf("清理失败必须报告半安装状态与人工处理指引，实际 %v", err)
	}
	if !strings.Contains(err.Error(), "sc delete") {
		t.Errorf("应给出具体人工处理命令，实际 %v", err)
	}
}

// TestInstallRecoverySuccessPath 正常路径：写一次、回读通过、不触发清理。
func TestInstallRecoverySuccessPath(t *testing.T) {
	f := &fakeRecovery{}
	cleaned := 0
	err := applyAndVerifyRecovery(f, func() (recoveryState, error) { return goodRecovery(), nil },
		func() error { cleaned++; return nil })
	if err != nil {
		t.Fatalf("标准恢复动作不应失败: %v", err)
	}
	if f.setCalls != 1 || cleaned != 0 {
		t.Errorf("写 %d 次、清理 %d 次，期望 1/0", f.setCalls, cleaned)
	}
}

// TestInstallServiceAppliesVerifiedRecoveryGuard 解析 main.go，钉住安装路径
// 不再出现"忽略 SetRecoveryActions 错误"的写法。
func TestInstallServiceAppliesVerifiedRecoveryGuard(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "main.go", nil, 0)
	if err != nil {
		t.Fatalf("解析 main.go 失败: %v", err)
	}
	var fn *ast.FuncDecl
	for _, d := range f.Decls {
		if fd, ok := d.(*ast.FuncDecl); ok && fd.Name.Name == "installService" {
			fn = fd
		}
	}
	if fn == nil || fn.Body == nil {
		t.Fatal("main.go 里找不到 installService()")
	}
	hasVerify := false
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok && id.Name == "applyAndVerifyRecovery" {
			hasVerify = true
		}
		return true
	})
	if !hasVerify {
		t.Error("installService 必须调用 applyAndVerifyRecovery 回读验证恢复动作")
	}
	bad := false
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		as, ok := n.(*ast.AssignStmt)
		if !ok || len(as.Lhs) != 1 || len(as.Rhs) != 1 {
			return true
		}
		if id, ok := as.Lhs[0].(*ast.Ident); !ok || id.Name != "_" {
			return true
		}
		if call, ok := as.Rhs[0].(*ast.CallExpr); ok {
			if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "SetRecoveryActions" {
				bad = true
				t.Errorf("%s 仍忽略 SetRecoveryActions 的错误", fset.Position(as.Pos()))
			}
		}
		return true
	})
	if bad {
		t.FailNow()
	}
}

// TestRecordServiceHistoryKeepsFullOriginalConfig 历史必须能还原"原来是什么"。
func TestRecordServiceHistoryKeepsFullOriginalConfig(t *testing.T) {
	store := newStateStore(t.TempDir())
	rec := serviceHistoryRecord{
		At: "2026-12-12T16:00:00+08:00", Action: "repair", Policy: "delayed-auto",
		OldStart: "DEMAND_START", OldDelayedAuto: false,
		OldBinaryPath: `"C:\Program Files\SiphonGe\siphonge-svc.exe" -run -state-dir C:\ProgramData\SiphonGe\state -ipc C:\ProgramData\SiphonGe\control.sock`,
		NewStart:      "AUTO_START (DELAYED)", Result: "ok",
	}
	if err := recordServiceHistory(store, rec); err != nil {
		t.Fatalf("首次写入应成功: %v", err)
	}
	if err := recordServiceHistory(store, rec); err != nil {
		t.Fatalf("追加写入应成功: %v", err)
	}
	b, err := os.ReadFile(store.serviceHistoryPath())
	if err != nil {
		t.Fatal(err)
	}
	var list []serviceHistoryRecord
	if err := json.Unmarshal(b, &list); err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 {
		t.Fatalf("期望 2 条历史，实际 %d", len(list))
	}
	if list[0].OldBinaryPath != rec.OldBinaryPath || list[0].OldStart != "DEMAND_START" {
		t.Errorf("历史未保存完整原始配置: %+v", list[0])
	}
}

// TestRecordServiceHistoryRefusesToOverwriteCorruptFile 是 P1-2 的闸门：
// 历史存在但内容坏了，绝不能被"重开一份空历史"覆盖掉。
func TestRecordServiceHistoryRefusesToOverwriteCorruptFile(t *testing.T) {
	dir := t.TempDir()
	store := newStateStore(dir)
	corrupt := []byte(`[{"at":"2026-01-01T00:00:00Z","old_start_type":"DEMAND_START"`)
	if err := os.WriteFile(store.serviceHistoryPath(), corrupt, 0o644); err != nil {
		t.Fatal(err)
	}
	err := recordServiceHistory(store, serviceHistoryRecord{At: "x", Action: "repair"})
	if err == nil || !strings.Contains(err.Error(), "JSON 无效") {
		t.Fatalf("损坏历史必须拒绝写入，实际 %v", err)
	}
	after, _ := os.ReadFile(store.serviceHistoryPath())
	if string(after) != string(corrupt) {
		t.Error("拒绝写入时不得改动原文件")
	}
}

// TestRecordServiceHistoryReadErrorRefuses 读取失败（此处用目录占位制造 EISDIR）
// 同样必须中止，不能当成"没有历史"。
func TestRecordServiceHistoryReadErrorRefuses(t *testing.T) {
	dir := t.TempDir()
	store := newStateStore(dir)
	if err := os.Mkdir(store.serviceHistoryPath(), 0o755); err != nil {
		t.Fatal(err)
	}
	err := recordServiceHistory(store, serviceHistoryRecord{At: "x"})
	if err == nil || !strings.Contains(err.Error(), "拒绝覆盖") {
		t.Fatalf("历史读取失败必须拒绝迁移，实际 %v", err)
	}
}

// TestRepairServiceRejectsUnknownPolicy 确保非法参数在碰 SCM 之前就被拒绝。
func TestRepairServiceRejectsUnknownPolicy(t *testing.T) {
	err := repairService("auto-magic")
	if err == nil || !strings.Contains(err.Error(), "未知启动策略") {
		t.Fatalf("期望参数校验错误，实际 %v", err)
	}
}

// TestSanitizeDisabledProxy 钉住"禁用态残留字符串不算用户设置"的语义：
// 只在 enable=0 且地址恰是本服务时才清空 server，别的值一律不动。
func TestSanitizeDisabledProxy(t *testing.T) {
	addr := "127.0.0.1:17890"

	ours := sysproxy.State{ProxyEnable: 0, ProxyServer: addr, ProxyOverride: "<local>"}
	got, changed := sanitizeDisabledProxy(ours, addr)
	if !changed || got.ProxyServer != "" || got.ProxyEnable != 0 || got.ProxyOverride != "<local>" {
		t.Fatalf("禁用态 + 本服务地址应清空 server 且保留 override，实际 %+v changed=%v", got, changed)
	}

	if _, changed := sanitizeDisabledProxy(sysproxy.State{ProxyEnable: 1, ProxyServer: addr}, addr); changed {
		t.Error("启用态下的本服务地址是正在生效的代理，不能清")
	}

	other := sysproxy.State{ProxyEnable: 0, ProxyServer: "127.0.0.1:8080"}
	if got, changed := sanitizeDisabledProxy(other, addr); changed || got.ProxyServer != "127.0.0.1:8080" {
		t.Errorf("别的代理地址不能被改写，实际 %+v changed=%v", got, changed)
	}

	bare := sysproxy.State{ProxyEnable: 0, ProxyServer: "127.0.0.1"}
	if _, changed := sanitizeDisabledProxy(bare, addr); changed {
		t.Error("地址必须完全一致（含端口）才清理，避免误伤用户自己的 127.0.0.1")
	}
}

// exprString 把 AST 表达式还原成便于比对的短字符串（只覆盖本测试需要的形状）。
func exprString(e ast.Expr) string {
	switch v := e.(type) {
	case *ast.SelectorExpr:
		if x, ok := v.X.(*ast.Ident); ok {
			return x.Name + "." + v.Sel.Name
		}
		return v.Sel.Name
	case *ast.Ident:
		return v.Name
	case *ast.BasicLit:
		return strings.Trim(v.Value, "\"")
	}
	return ""
}
