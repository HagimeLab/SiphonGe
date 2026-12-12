package tun

import (
	"context"
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// withFakeResolver 换掉全局解析器与 lookup，测试结束恢复。
// 这些用例改的是包级单例，不能并行。
func withFakeResolver(t *testing.T, fn func(context.Context, string) ([]netip.Addr, error)) {
	t.Helper()
	oldR, oldL := fakeResolution, resolveLookup
	fakeResolution = newFakeResolver()
	resolveLookup = fn
	t.Cleanup(func() {
		fakeResolution = oldR
		resolveLookup = oldL
	})
}

// 同一 host 的并发解析（多个源端口 = 多条 NAT 会话）只该真正查一次。
func TestFakeResolveSingleflight(t *testing.T) {
	var calls atomic.Int32
	withFakeResolver(t, func(ctx context.Context, host string) ([]netip.Addr, error) {
		calls.Add(1)
		time.Sleep(60 * time.Millisecond)
		return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
	})

	var bad atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if addrs := resolveTargetHost(context.Background(), "quic.example.com"); len(addrs) != 1 {
				bad.Add(1)
			}
		}()
	}
	wg.Wait()
	if n := bad.Load(); n != 0 {
		t.Fatalf("并发解析应全部拿到结果，失败 %d 个", n)
	}
	if n := calls.Load(); n != 1 {
		t.Fatalf("同一 host 并发只该查一次，实际 %d 次", n)
	}

	// 第二次走缓存，不该再查
	if addrs := resolveTargetHost(context.Background(), "quic.example.com"); len(addrs) != 1 {
		t.Fatalf("缓存应返回 1 个地址，实际 %v", addrs)
	}
	if n := calls.Load(); n != 1 {
		t.Fatalf("缓存命中不该再查，实际 %d 次", n)
	}
}

// 会话退出只是不再等，不掐掉别人也在等的同一个查询；查询结果仍然进缓存。
func TestFakeResolveCtxCancelDoesNotKillQuery(t *testing.T) {
	var finished atomic.Int32
	withFakeResolver(t, func(ctx context.Context, host string) ([]netip.Addr, error) {
		time.Sleep(200 * time.Millisecond)
		finished.Add(1)
		return []netip.Addr{netip.MustParseAddr("1.1.1.1")}, nil
	})

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	start := time.Now()
	if addrs := resolveTargetHost(ctx, "slow.example.com"); len(addrs) != 0 {
		t.Fatalf("ctx 取消后不该返回结果，实际 %v", addrs)
	}
	if el := time.Since(start); el > 150*time.Millisecond {
		t.Fatalf("ctx 取消后应立即返回，实际等了 %v", el)
	}

	waitUntil(t, 2*time.Second, func() bool { return finished.Load() == 1 })
	waitUntil(t, 2*time.Second, func() bool {
		addrs, ok := fakeResolution.cached("slow.example.com")
		return ok && len(addrs) == 1
	})
}

// 缓存必须有界：超过上限整表重建，不无限长。
func TestFakeResolveCacheBounded(t *testing.T) {
	withFakeResolver(t, func(ctx context.Context, host string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("1.1.1.1")}, nil
	})
	for i := 0; i < resolveCacheMax+80; i++ {
		resolveTargetHost(context.Background(), fmt.Sprintf("h%d.example.com", i))
	}
	fakeResolution.mu.Lock()
	n := len(fakeResolution.cache)
	fakeResolution.mu.Unlock()
	if n > resolveCacheMax {
		t.Fatalf("缓存必须是有界的，实际 %d 条（上限 %d）", n, resolveCacheMax)
	}
	if n == 0 {
		t.Fatal("重建后应保留最后一轮结果，实际空表")
	}
}

// 解析回来时会话可能已经结束：不能再往已摘掉的目标里写 realIP。
func TestSetRealIPRequiresAliveSession(t *testing.T) {
	s := &natSess{done: make(chan struct{})}
	nt := &natTarget{}
	first := netip.MustParseAddr("1.1.1.1")
	if !s.setRealIP(nt, []netip.Addr{first}) {
		t.Fatal("活着的会话应写入 realIP")
	}
	s.stop()
	if s.setRealIP(nt, []netip.Addr{netip.MustParseAddr("2.2.2.2")}) {
		t.Fatal("已退出的会话不该再写 realIP")
	}
	if len(nt.realIP) != 1 || nt.realIP[0] != first {
		t.Fatalf("realIP 应保持原值 %v，实际 %v", first, nt.realIP)
	}
}
