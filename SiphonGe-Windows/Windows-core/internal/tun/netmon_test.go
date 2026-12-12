//go:build windows

package tun

import (
	"testing"
	"time"

	"github.com/HagimeLab/SiphonGe/internal/netx"
)

// 换网自愈的核心行为：当绑定失效（网卡 index 变了/拔线）时，监视器必须把
// 出站重新绑回"当前真正能出流的网卡"，而不是一直挂在旧 index 上。
//
// 测试手法：故意把绑定设成一个不存在的 index，看监视器能否自己纠正回真实 index。
func TestWatchNetRebindsToCurrentPhysical(t *testing.T) {
	real, err := physicalInterfaceIndex()
	if err != nil {
		t.Skipf("当前环境探测不到物理出口，跳过: %v", err)
	}
	defer netx.BindToInterface(0)

	bogus := real + 12345
	netx.BindToInterface(bogus)

	tu := &Tun{
		cfg:  Config{Name: "pv-tun-does-not-exist", DNSBypass: false, Logf: t.Logf},
		done: make(chan struct{}),
	}
	// 等监视器 goroutine 真正退出再结束测试：它可能正在 tick 中间写日志，
	// 而 t.Logf 在测试结束后调用会 panic（-race 下尤其明显）。
	exited := make(chan struct{})
	go func() {
		defer close(exited)
		tu.watchNetLoop(50 * time.Millisecond)
	}()
	defer func() {
		close(tu.done)
		<-exited
	}()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if netx.BoundInterface() == real {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("监视器没有把绑定纠正回真实网卡（当前 %d，期望 %d）", netx.BoundInterface(), real)
}
