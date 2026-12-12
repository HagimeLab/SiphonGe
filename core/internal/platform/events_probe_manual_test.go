//go:build windows

package platform

import (
	"os"
	"testing"
	"time"
)

// 手动实机探针：SG_EVENT_PROBE=1 go test ./internal/platform -run EventProbe -v
// 订阅真实系统事件 N 秒（SG_EVENT_PROBE_SEC 可改，默认 20），打印每条的到达间隔。
// 只读，不修改任何系统状态；不进 CI（默认 Skip）。
func TestEventProbeManual(t *testing.T) {
	if os.Getenv("SG_EVENT_PROBE") != "1" {
		t.Skip("手动探针：设置 SG_EVENT_PROBE=1 才运行")
	}
	sec := 20
	if v := os.Getenv("SG_EVENT_PROBE_SEC"); v != "" {
		if n, err := time.ParseDuration(v + "s"); err == nil {
			sec = int(n.Seconds())
		}
	}
	s, err := SubscribeEvents()
	if err != nil {
		t.Fatalf("SubscribeEvents: %v", err)
	}
	defer s.Close()

	t0 := time.Now()
	deadline := time.After(time.Duration(sec) * time.Second)
	var prev time.Time
	n := 0
	kinds := map[EventKind]int{}
	for {
		select {
		case ev, ok := <-s.Events():
			if !ok {
				t.Fatalf("事件流意外关闭")
			}
			n++
			kinds[ev.Kind]++
			gap := int64(-1)
			if !prev.IsZero() {
				gap = ev.At.Sub(prev).Milliseconds()
			}
			prev = ev.At
			t.Logf("事件 #%d kind=%d 距上一条=%dms（订阅后 %dms）", n, ev.Kind, gap, time.Since(t0).Milliseconds())
		case <-deadline:
			t.Logf("汇总：%ds 内收到 %d 条（接口 %d / 路由 %d），dropped=%d",
				sec, n, kinds[EventInterfaceChange], kinds[EventRouteChange], s.Dropped())
			return
		}
	}
}
