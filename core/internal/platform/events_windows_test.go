//go:build windows

package platform

import (
	"testing"
	"time"
)

// 真实 API 冒烟：注册→等 2s→取消→再取消（幂等）。只读，不修改系统状态。
func TestSubscribeEventsRealAPICancel(t *testing.T) {
	s, err := SubscribeEvents()
	if err != nil {
		t.Fatalf("SubscribeEvents: %v", err)
	}
	closed := make(chan struct{})
	consumed := 0
	go func() {
		defer close(closed)
		timeout := time.After(3 * time.Second)
		for {
			select {
			case _, ok := <-s.Events():
				if !ok {
					return
				}
				consumed++
				if consumed > 10000 {
					return
				}
			case <-timeout:
				return
			}
		}
	}()

	time.Sleep(2 * time.Second)
	t0 := time.Now()
	s.Close()
	if d := time.Since(t0); d > 2*time.Second {
		t.Fatalf("Close 耗时 %v，疑似在等一个不会返回的回调", d)
	}
	s.Close() // 幂等：不应 panic 或死锁

	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatal("Close 之后事件流没有关闭")
	}
	if n := s.Dropped(); n > 0 {
		t.Logf("2s 内丢帧 %d（系统事件密集，非错误）", n)
	}
}
