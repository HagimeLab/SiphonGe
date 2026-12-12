package platform

import (
	"sync"
	"testing"
	"time"
)

// 并发关闭：多生产者持续投递时 cancel，必须不 panic、不死锁、不丢已投递事件之外的语义。
// 这是 R1.2 §7 审核点的直接回归测试（WaitGroup 竞态 / send on closed channel）。
func TestSubscriberConcurrentClose(t *testing.T) {
	const (
		rounds   = 50
		producers = 8
		perProd  = 200
	)
	for r := 0; r < rounds; r++ {
		s := NewSubscriber(4)
		var wg sync.WaitGroup
		for i := 0; i < producers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for j := 0; j < perProd; j++ {
					s.deliver(Event{Kind: EventRouteChange, At: time.Now()})
				}
			}()
		}

		got := make(chan int, 1)
		go func() {
			n := 0
			for range s.Events() {
				n++
			}
			got <- n
		}()

		time.Sleep(time.Millisecond)
		if !s.markClosed() {
			t.Fatal("首次 markClosed 应为 true")
		}
		s.waitInFlight()
		s.closeChan()

		wg.Wait()
		select {
		case n := <-got:
			if n > producers*perProd {
				t.Fatalf("收到的事件多于投递数: %d", n)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("channel 未关闭，消费者阻塞（疑似 close 未执行）")
		}

		// 幂等：重复关闭不应再翻转状态，也不应重复 close(channel) 而 panic。
		if s.markClosed() {
			t.Fatal("重复 markClosed 应为 false")
		}
	}
}

// 关闭之后继续投递必须被静默丢弃（系统回调可能在 CancelMibChangeNotify2 返回前已经在飞）。
func TestSubscriberDeliverAfterCloseIsDropped(t *testing.T) {
	s := NewSubscriber(2)
	if !s.markClosed() {
		t.Fatal("markClosed 应为 true")
	}
	s.waitInFlight()
	s.closeChan()
	s.deliver(Event{Kind: EventInterfaceChange, At: time.Now()}) // 不应 panic
	if n := len(s.Events()); n != 0 {
		t.Fatalf("关闭后仍投递了 %d 条", n)
	}
}

// 缓冲满时丢帧并计数，不阻塞"系统回调线程"。
func TestSubscriberDropsWhenFull(t *testing.T) {
	s := NewSubscriber(1)
	s.deliver(Event{Kind: EventRouteChange, At: time.Now()})
	done := make(chan struct{})
	go func() {
		for i := 0; i < 10; i++ {
			s.deliver(Event{Kind: EventRouteChange, At: time.Now()})
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("缓冲满时 deliver 阻塞了")
	}
	if s.Dropped() == 0 {
		t.Fatal("缓冲满时应累计 dropped")
	}
}
