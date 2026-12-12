//go:build windows

package tun

import (
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/HagimeLab/SiphonGe/internal/netx"
	"github.com/HagimeLab/SiphonGe/internal/platform"
)

type logSink struct {
	mu    sync.Mutex
	lines []string
}

func (s *logSink) add(format string, args ...any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	// cfg.Logf 是 printf 风格（tun.logf 直接透传 format+args）
	s.lines = append(s.lines, fmt.Sprintf(format, args...))
}

func (s *logSink) find(sub string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, l := range s.lines {
		if strings.Contains(l, sub) {
			return l, true
		}
	}
	return "", false
}

// 事件路径：一串密集事件应被 300ms 去抖合并成一次重绑，并记录真实耗时。
func TestWatchNetEventsDebounces(t *testing.T) {
	real, err := physicalInterfaceIndex()
	if err != nil {
		t.Skipf("当前环境探测不到物理出口，跳过: %v", err)
	}
	defer netx.BindToInterface(0)
	netx.BindToInterface(real + 12345) // 制造"绑定失效"

	sink := &logSink{}
	tu := &Tun{
		cfg:  Config{Name: "pv-tun-does-not-exist", Logf: sink.add},
		done: make(chan struct{}),
	}
	ch := make(chan platform.Event, 16)
	exited := make(chan struct{})
	go func() {
		defer close(exited)
		tu.watchNetEvents(ch)
	}()
	defer func() {
		close(tu.done)
		<-exited // 等它退出，避免测试结束后还在 t.Logf（-race 下会 panic）
	}()

	// 5 条事件，间隔 50ms（模拟 Windows 一次换网连发多条通知）
	for i := 0; i < 5; i++ {
		ch <- platform.Event{Kind: platform.EventInterfaceChange, At: time.Now()}
		time.Sleep(50 * time.Millisecond)
	}

	// 绑定先于 repairRoutes 完成；耗时日志在 repairRoutes（可能走 netsh）之后才写，
	// 所以要等日志出现，而不是只看绑定。
	deadline := time.Now().Add(8 * time.Second)
	var line string
	var ok bool
	for time.Now().Before(deadline) {
		if l, found := sink.find("事件 → 重绑"); found {
			line, ok = l, true
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if got := netx.BoundInterface(); got != real {
		t.Fatalf("事件路径没有重绑回真实网卡（当前 %d，期望 %d）", got, real)
	}
	if !ok {
		sink.mu.Lock()
		for _, l := range sink.lines {
			t.Logf("日志: %s", l)
		}
		sink.mu.Unlock()
		t.Fatal("没有输出「事件 → 重绑」耗时日志（R2 验收要求的证据）")
	}
	t.Logf("证据：%s", line)
	if n := sink.countContains("出口网卡变化"); n != 1 {
		t.Fatalf("5 条事件应合并成 1 次重绑，实际 %d 次", n)
	}
}

func (s *logSink) countContains(sub string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, l := range s.lines {
		if strings.Contains(l, sub) {
			n++
		}
	}
	return n
}
