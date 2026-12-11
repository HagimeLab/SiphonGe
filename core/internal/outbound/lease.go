package outbound

import "sync/atomic"

// Releaser 是租约的归还对象，实际由配置快照实现。
type Releaser interface {
	Release()
}

// Lease 是一次路由结果的租约。
//
// 存在的唯一理由是热重载：连接不能再死死抓住出站对象，否则换配置时
// 只能二选一 —— 要么立刻关旧出站（在途连接全断），要么永不关（内存泄漏）。
// 改成租约后，快照按引用计数决定何时真正关闭，老连接跑完最后一段，
// 新连接已经走新配置，中间不需要重置任何 TCP。
//
// 使用约定：拿到租约的那个人负责在连接收尾时调用一次 Release。
type Lease struct {
	OB  Outbound
	rel Releaser

	done atomic.Bool
}

func NewLease(ob Outbound, rel Releaser) *Lease {
	return &Lease{OB: ob, rel: rel}
}

// Release 归还租约，可重复调用（只有第一次生效）。
func (l *Lease) Release() {
	if l == nil || l.rel == nil {
		return
	}
	if l.done.CompareAndSwap(false, true) {
		l.rel.Release()
	}
}

// Tag 透传，方便调用方只拿租约时打日志。
func (l *Lease) Tag() string {
	if l == nil || l.OB == nil {
		return ""
	}
	return l.OB.Tag()
}
