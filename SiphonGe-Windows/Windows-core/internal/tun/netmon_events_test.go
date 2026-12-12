//go:build windows

package tun

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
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

	// 第二轮：审核抓到的 bug 就在这里——首轮去抖触发后若只清 debC 不清 deb，
	// 后续事件只 Reset 而不再挂 debC，换网从此永久失效。
	netx.BindToInterface(real + 12346) // 再制造一次失效
	for i := 0; i < 3; i++ {
		ch <- platform.Event{Kind: platform.EventInterfaceChange, At: time.Now()}
		time.Sleep(50 * time.Millisecond)
	}
	deadline2 := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline2) {
		if netx.BoundInterface() == real && sink.countContains("出口网卡变化") >= 2 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if got := netx.BoundInterface(); got != real {
		t.Fatalf("第二轮事件没有重绑（当前 %d，期望 %d）——去抖只工作一次", got, real)
	}
	if n := sink.countContains("出口网卡变化"); n != 2 {
		t.Fatalf("两轮事件应各重绑 1 次（共 2），实际 %d 次", n)
	}
}

// 轮询先累加 tunMiss、事件后到（fast，limit=1）也必须触发自愈，且只触发一条自愈链；
// 自愈连续失败时 OnFatal 只报一次（R3 起 netTick 不再直接 fatal）。
func TestNetTickFatalOnceAcrossPollAndEvent(t *testing.T) {
	real, err := physicalInterfaceIndex()
	if err != nil {
		t.Skipf("当前环境探测不到物理出口，跳过: %v", err)
	}
	defer netx.BindToInterface(0)
	netx.BindToInterface(real) // 绑定正常，排除重绑干扰

	var attempts atomic.Int32
	var fatal atomic.Int32
	tu := &Tun{
		cfg: Config{
			Name: "pv-tun-does-not-exist",
			Logf: t.Logf,
			OnFatal: func(string) {
				fatal.Add(1)
			},
		},
		done:             make(chan struct{}),
		healDelays:       []time.Duration{0, 0, 0},
		failPathOverride: filepath.Join(t.TempDir(), "tun.lastfail.json"),
		rebuildHook:      func(*Tun) error { attempts.Add(1); return errors.New("注入：建卡失败") },
	}
	st := &netWatchState{}

	tu.netTick(st, false, time.Time{}) // tunMiss = 1
	tu.netTick(st, true, time.Time{})  // tunMiss = 2，limit=1：必须触发自愈
	tu.netTick(st, true, time.Time{})  // 不应开第二条自愈链
	tu.netTick(st, false, time.Time{})

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && fatal.Load() == 0 {
		time.Sleep(10 * time.Millisecond)
	}
	if got := fatal.Load(); got != 1 {
		t.Fatalf("自愈失败后 OnFatal 应恰好触发 1 次，实际 %d（尝试 %d 次）", got, attempts.Load())
	}
	if got := attempts.Load(); got != 3 {
		t.Fatalf("自愈应尝试 3 次，实际 %d（重复触发会翻倍）", got)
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
