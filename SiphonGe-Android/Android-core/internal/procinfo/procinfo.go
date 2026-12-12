// Package procinfo 回答"这条本机连接属于哪个进程"。
//
// 这件事天生依赖操作系统（Windows 的 GetExtendedTcpTable、Linux 的 /proc/net + fd 反查、
// macOS 的 libproc），所以内核自己不实现任何一份：平台层把实现注入进来，
// 没注入时 PROCESS-NAME / PROCESS-PATH 规则永远不命中——这是明确的能力缺失，
// 而不是静默的假命中。
package procinfo

import (
	"net/netip"
	"sync"
)

// LookupFunc 按连接四元组的一端（本机地址:端口）反查进程。
type LookupFunc func(netip.AddrPort) (string, bool)

var (
	mu  sync.RWMutex
	tcp LookupFunc
	udp LookupFunc
)

// SetLookup 由平台层注入进程反查实现（nil 表示撤销）。
func SetLookup(t, u LookupFunc) {
	mu.Lock()
	tcp, udp = t, u
	mu.Unlock()
}

// Available 报告当前是否有进程反查能力（启动日志用它提示"进程规则不会生效"）。
func Available() bool {
	mu.RLock()
	defer mu.RUnlock()
	return tcp != nil || udp != nil
}

// LookupTCP 返回该本机 TCP 端点所属的进程路径；没有能力或查不到时返回 ("", false)。
func LookupTCP(a netip.AddrPort) (string, bool) {
	mu.RLock()
	f := tcp
	mu.RUnlock()
	if f == nil {
		return "", false
	}
	return f(a)
}

// LookupUDP 同上，UDP 版。
func LookupUDP(a netip.AddrPort) (string, bool) {
	mu.RLock()
	f := udp
	mu.RUnlock()
	if f == nil {
		return "", false
	}
	return f(a)
}
