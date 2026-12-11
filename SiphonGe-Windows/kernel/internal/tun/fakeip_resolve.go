// fake-ip 目标的域名解析：singleflight + 全局并发闸 + 有界缓存。
//
// 为什么要自己写而不是 golang.org/x/sync/singleflight：本仓库构建机 GOPROXY=off，
// 模块缓存里也没有 x/sync，加依赖等于让构建机联网。
//
// 为什么需要 singleflight：NAT 会话按 (srcIP, srcPort) 合并，一个应用对一个 QUIC
// 域名开好几个源端口就是好几条会话，它们会在建表时同时解析同一个 host。dnsx 引擎
// 的缓存能挡住大部分，但冷启动那一批会真的并发出去。
//
// 取消语义：查询本身跑在独立 goroutine 里、只受 resolveTimeout 约束；调用方（会话）
// 退出只是放弃等待，不会掐掉别的会话正在等的同一个查询。这样既不会留下长时间
// 挂着的 goroutine，也不会互相误杀。
package tun

import (
	"context"
	"net/netip"
	"sync"
	"time"

	"github.com/HagimeLab/SiphonGe/internal/netx"
)

const (
	// resolveTimeout 是单次解析的硬上限。fake-ip 解析只为"回包源地址认领"服务，
	// 慢一点没关系，但不能把 goroutine 吊在这里。
	resolveTimeout = 800 * time.Millisecond
	// resolveMaxConc 是同时在飞的解析数上限：不让 NAT 侧把几百个 host 一次顶出去。
	resolveMaxConc = 8
	// resolveCacheMax / resolveCacheTTL 是 host → addrs 的有界缓存，量级对齐
	// fake-ip 目标的会话生命周期，不替代 DNS 引擎自己的缓存。
	resolveCacheMax = 512
	resolveCacheTTL = 5 * time.Minute
)

// resolveLookup 便于测试注入；生产走 netx.Lookup（dnsx 引擎优先，系统解析兜底）。
var resolveLookup = netx.Lookup

type resolveEntry struct {
	addrs []netip.Addr
	exp   time.Time
}

// resolveFlight 是一次在飞的解析。addrs 在 close(done) 之前写、之后读，
// close 提供 happens-before，所以不需要额外锁。
type resolveFlight struct {
	done  chan struct{}
	addrs []netip.Addr
}

type fakeResolver struct {
	sem chan struct{}

	mu      sync.Mutex
	flights map[string]*resolveFlight
	cache   map[string]resolveEntry
}

func newFakeResolver() *fakeResolver {
	return &fakeResolver{
		sem:     make(chan struct{}, resolveMaxConc),
		flights: make(map[string]*resolveFlight, 8),
		cache:   make(map[string]resolveEntry, 64),
	}
}

var fakeResolution = newFakeResolver()

// resolveTargetHost 解析 fake-ip 目标背后的域名，用于回包源地址认领。
//
// ctx 只影响"还要不要继续等"，不影响查询本身：会话被回收时立即返回，查询在
// resolveTimeout 内自然结束并写进缓存，后来者直接命中。
func resolveTargetHost(ctx context.Context, host string) []netip.Addr {
	if host == "" {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if addrs, ok := fakeResolution.cached(host); ok {
		return addrs
	}
	f, leader := fakeResolution.begin(host)
	if leader {
		go func() {
			addrs := fakeResolution.resolveNow(host)
			fakeResolution.finish(host, f, addrs)
		}()
	}
	select {
	case <-f.done:
		return f.addrs
	case <-ctx.Done():
		return nil
	}
}

func (r *fakeResolver) resolveNow(host string) []netip.Addr {
	select {
	case r.sem <- struct{}{}:
		defer func() { <-r.sem }()
	case <-time.After(resolveTimeout):
		return nil // 并发闸排不上：这次放弃，下次再试
	}
	ctx, cancel := context.WithTimeout(context.Background(), resolveTimeout)
	defer cancel()
	addrs, err := resolveLookup(ctx, host)
	if err != nil || len(addrs) == 0 {
		return nil
	}
	if len(addrs) > 4 {
		addrs = addrs[:4]
	}
	out := make([]netip.Addr, 0, len(addrs))
	for _, a := range addrs {
		out = append(out, a.Unmap())
	}
	return out
}

func (r *fakeResolver) begin(host string) (*resolveFlight, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if f, ok := r.flights[host]; ok {
		return f, false
	}
	f := &resolveFlight{done: make(chan struct{})}
	r.flights[host] = f
	return f, true
}

func (r *fakeResolver) finish(host string, f *resolveFlight, addrs []netip.Addr) {
	r.mu.Lock()
	f.addrs = addrs
	if cur, ok := r.flights[host]; ok && cur == f {
		delete(r.flights, host)
	}
	if len(addrs) > 0 {
		if len(r.cache) >= resolveCacheMax {
			// 满了整表重建：fake-ip 目标本来就按会话轮换，没必要做精细 LRU。
			r.cache = make(map[string]resolveEntry, resolveCacheMax)
		}
		r.cache[host] = resolveEntry{addrs: addrs, exp: time.Now().Add(resolveCacheTTL)}
	}
	r.mu.Unlock()
	close(f.done)
}

func (r *fakeResolver) cached(host string) ([]netip.Addr, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	e, ok := r.cache[host]
	if !ok {
		return nil, false
	}
	if time.Now().After(e.exp) {
		delete(r.cache, host)
		return nil, false
	}
	return e.addrs, true
}
