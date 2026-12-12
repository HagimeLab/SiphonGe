//go:build windows

package main

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// 故障注入挂起点（仅测试用）。
//
// 为什么需要它：崩溃恢复的正确性只能靠"在事务进行到某个阶段时把进程干掉"来验证，
// 而这个时间窗口通常只有几十毫秒——外部脚本靠 sleep 抢不到。所以在事务的关键
// 阶段加一个"读文件→挂起"的钩子，让测试可以稳定地在 APPLYING / VERIFYING 中间强杀。
//
// 触发文件放在状态目录（ACL 只允许 SYSTEM/Administrators 写）：
// %ProgramData%\SiphonGe\state\fault.point，内容形如 "config-apply-hold 8"。
// 没有这个文件时函数只做一次 os.ReadFile（失败即返回），不影响正常路径。

// faultOverride 允许测试在进程内直接激活注入点（不依赖 state 目录里的 fault.point）。
// 生产路径永远为空；读多写少，用互斥保护即可。
var (
	faultOverrideMu sync.RWMutex
	faultOverride   = map[string]bool{}
)

func setFaultOverride(point string, on bool) {
	faultOverrideMu.Lock()
	defer faultOverrideMu.Unlock()
	if on {
		faultOverride[point] = true
	} else {
		delete(faultOverride, point)
	}
}

// faultActive 报告某个注入点是否激活（只读文件，不挂起）。
//
// 给"必须失败但不能等"的场景用：模拟开机早期没有活动控制台会话，让 Snapshot
// 立刻失败。有了它，正常机器也能复现"读不到用户代理"这条分支，不必真的等到
// 开机那一刻。
func faultActive(point string) bool {
	faultOverrideMu.RLock()
	on := faultOverride[point]
	faultOverrideMu.RUnlock()
	if on {
		return true
	}
	if store == nil {
		return false
	}
	b, err := os.ReadFile(filepath.Join(store.dir, "fault.point"))
	if err != nil {
		return false
	}
	fields := strings.Fields(strings.TrimSpace(string(b)))
	return len(fields) > 0 && strings.EqualFold(fields[0], point)
}

// faultHold 在事务关键阶段挂起，等待外部强杀。
func faultHold(point string) {
	path := filepath.Join(store.dir, "fault.point")
	b, err := os.ReadFile(path)
	if err != nil {
		return
	}
	fields := strings.Fields(strings.TrimSpace(string(b)))
	if len(fields) == 0 || !strings.EqualFold(fields[0], point) {
		return
	}
	hold := 8 * time.Second
	if len(fields) > 1 {
		if n, err := strconv.Atoi(fields[1]); err == nil && n > 0 && n <= 120 {
			hold = time.Duration(n) * time.Second
		}
	}
	log.Printf("故障注入: 在 %s 阶段挂起 %s，等待外部强杀（删除 %s 可解除）", point, hold, path)
	time.Sleep(hold)
	if _, err := os.Stat(path); err == nil {
		log.Printf("故障注入: %s 挂起结束，未收到强杀，继续执行", point)
	} else {
		fmt.Println() // 保持 stdout 行为一致（服务模式下无接收方）
	}
}
