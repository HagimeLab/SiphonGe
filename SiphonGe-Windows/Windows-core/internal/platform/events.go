package platform

// 事件订阅的通用部分（与平台无关，便于单测）。
//
// 并发规则（R1.2 §7，审核点）：closed 的检查与 inFlight.Add(1) 必须在同一把锁内，
// 关闭时也用同一把锁置位，锁内不做 Wait/close，从而保证：
//   ① Wait 返回后不可能再出现新的 Add(1)；
//   ② close(ch) 之后没有发送者，不会 send on closed channel；
//   ③ 系统回调线程永远不会被业务侧阻塞（投递是非阻塞的，满了丢帧并计数）。

import (
	"sync"
	"sync/atomic"
	"time"
)

// EventKind 是事件类别。不带行内容：消费方一律"收到就重新探测"，
// 这样既避免了跨版本 MIB 结构体布局风险，也不会因为拿错字段做出错误决策。
type EventKind uint8

const (
	EventInterfaceChange EventKind = iota + 1
	EventRouteChange
)

// Event 是投递给消费方的一条事件。
type Event struct {
	Kind EventKind
	At   time.Time
}

// Subscriber 是事件分发器：系统回调调用 deliver，消费方读 Events()。
type Subscriber struct {
	mu       sync.Mutex // 保护 closed 与 inFlight.Add；不得跨 Wait/close 持有
	closed   bool
	inFlight sync.WaitGroup
	ch       chan Event
	dropped  atomic.Uint64
}

// NewSubscriber 建一个投递缓冲为 buf 的分发器。
func NewSubscriber(buf int) *Subscriber {
	return &Subscriber{ch: make(chan Event, buf)}
}

// Events 返回只读事件流；close 之后该 channel 会被关闭。
func (s *Subscriber) Events() <-chan Event { return s.ch }

// Dropped 返回因缓冲满被丢弃的事件数（暴露到 /status 用）。
func (s *Subscriber) Dropped() uint64 { return s.dropped.Load() }

// deliver 由系统回调线程调用：只加锁判位、Add、解锁、非阻塞投递。
func (s *Subscriber) deliver(e Event) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.inFlight.Add(1)
	s.mu.Unlock()

	defer s.inFlight.Done()
	select {
	case s.ch <- e:
	default:
		s.dropped.Add(1)
	}
}

// markClosed 置位并返回本次是否真的完成了状态翻转（用于 close 幂等）。
func (s *Subscriber) markClosed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	s.closed = true
	return true
}

// waitInFlight 等待已进入 deliver 的回调退出（必须在锁外调用）。
func (s *Subscriber) waitInFlight() { s.inFlight.Wait() }

// closeChan 关闭事件 channel（只能在 waitInFlight 之后调用）。
func (s *Subscriber) closeChan() { close(s.ch) }
