//go:build windows

package main

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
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
