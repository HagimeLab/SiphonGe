//go:build windows

package platform

// Windows 网络事件订阅：NotifyIpInterfaceChange + NotifyRouteChange2。
//
// 本轮（R2/M2）只用它们做"发生了什么"的提示，不解析 MIB 行内容：
// 行结构体随系统版本有差异，错读字段比多探测一次代价大得多。
// 消费方（internal/tun/netmon）收到事件后重新探测出口网卡，300ms 去抖后执行重绑。

import (
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	procNotifyIpInterfaceChange = modiphlpapi.NewProc("NotifyIpInterfaceChange")
	procNotifyRouteChange2      = modiphlpapi.NewProc("NotifyRouteChange2")
	procCancelMibChangeNotify2  = modiphlpapi.NewProc("CancelMibChangeNotify2")
)

// Subscription 是一次事件订阅（两个通知句柄共享一个分发器）。
type Subscription struct {
	sub      *Subscriber
	handles  []windows.Handle
	mu       sync.Mutex
	closedOK bool
}

// Events 返回事件流。
func (s *Subscription) Events() <-chan Event { return s.sub.Events() }

// Dropped 返回丢帧数。
func (s *Subscription) Dropped() uint64 { return s.sub.Dropped() }

// SubscribeEvents 注册接口与路由两类通知。
// initialNotification=false：注册时不补发"当前状态"，避免启动瞬间被当成变化。
func SubscribeEvents() (*Subscription, error) {
	// 先确认符号存在，缺符号时返回错误而不是 panic。
	for _, p := range []*syscall.LazyProc{procNotifyIpInterfaceChange, procNotifyRouteChange2, procCancelMibChangeNotify2} {
		if err := p.Find(); err != nil {
			return nil, err
		}
	}

	s := &Subscription{sub: NewSubscriber(1024)}
	cb := syscall.NewCallback(func(_ uintptr, _ uintptr, ntype uintptr) uintptr {
		if ntype == uintptr(windows.MibInitialNotification) {
			return 0
		}
		s.sub.deliver(Event{Kind: EventRouteChange, At: time.Now()})
		return 0
	})
	// 接口变化的回调与路由分开关注册，Kind 在回调里区分。
	cbIf := syscall.NewCallback(func(_ uintptr, _ uintptr, ntype uintptr) uintptr {
		if ntype == uintptr(windows.MibInitialNotification) {
			return 0
		}
		s.sub.deliver(Event{Kind: EventInterfaceChange, At: time.Now()})
		return 0
	})

	var hIf, hRoute windows.Handle
	r1, _, _ := procNotifyIpInterfaceChange.Call(
		uintptr(windows.AF_UNSPEC),
		cbIf,
		0,
		0, // initialNotification=false
		uintptr(unsafe.Pointer(&hIf)),
	)
	if r1 != 0 {
		return nil, windows.Errno(r1)
	}
	r1, _, _ = procNotifyRouteChange2.Call(
		uintptr(windows.AF_UNSPEC),
		cb,
		0,
		0,
		uintptr(unsafe.Pointer(&hRoute)),
	)
	if r1 != 0 {
		// 路由订阅失败：先把接口订阅取消，避免泄漏句柄。
		procCancelMibChangeNotify2.Call(uintptr(hIf))
		return nil, windows.Errno(r1)
	}
	s.handles = []windows.Handle{hIf, hRoute}
	return s, nil
}

// Close 取消订阅并关闭事件流。幂等；返回后保证不再有回调投递。
func (s *Subscription) Close() {
	s.mu.Lock()
	if s.closedOK {
		s.mu.Unlock()
		return
	}
	s.closedOK = true
	s.mu.Unlock()

	if !s.sub.markClosed() { // 同一把锁里置位：之后不再有新的 Add(1)
		return
	}
	for _, h := range s.handles {
		if h != 0 {
			procCancelMibChangeNotify2.Call(uintptr(h))
		}
	}
	s.sub.waitInFlight() // 锁外等待在途回调
	s.sub.closeChan()    // 此时已无发送者
}
