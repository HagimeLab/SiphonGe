package dnsx

import (
	"sort"
	"sync"
	"time"
)

// DNS 应答缓存 + single-flight。
//
// 这两件事必须一起做：只缓存不合并，冷启动时同一域名的 N 个并发查询会打出 N 份上游流量；
// 只合并不缓存，热点域名的每一次查询都要等一轮上游。实测量级（TUN 首轮）：
// 1400 查询/秒、8000+ 会话、1.9GB 内存，就是"既不缓存也不合并"的直接后果。

type cacheEntry struct {
	resp []byte
	exp  time.Time
}

type dnsCache struct {
	mu       sync.Mutex
	m        map[string]cacheEntry
	inflight map[string]chan []byte
	max      int
}

func newCache(max int) *dnsCache {
	if max <= 0 {
		max = 4096
	}
	return &dnsCache{
		m:        make(map[string]cacheEntry, 256),
		inflight: make(map[string]chan []byte, 32),
		max:      max,
	}
}

// begin 返回（命中 / 等待 chan / 是否 leader）。
func (c *dnsCache) begin(key string) (cached []byte, wait chan []byte, leader bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e, ok := c.m[key]; ok {
		if time.Now().Before(e.exp) {
			return e.resp, nil, false
		}
		delete(c.m, key)
	}
	if ch, ok := c.inflight[key]; ok {
		return nil, ch, false
	}
	ch := make(chan []byte, 1)
	c.inflight[key] = ch
	return nil, ch, true
}

// finish 落缓存并唤醒等待者。channel 只当"可以看了"的信号（close 广播），
// 结果本身从缓存里取——一个 channel 只有一个值，N 个等待者只有 1 个能拿到，
// 用 send 会被测试直接抓出来。resp 为 nil 表示失败：等待者会有人接棒重跑，
// 同时这里必须把 inflight 摘掉，否则这个 key 永远卡在"有人在做"上。
func (c *dnsCache) finish(key string, resp []byte, ttl time.Duration) {
	c.mu.Lock()
	ch, ok := c.inflight[key]
	if ok {
		delete(c.inflight, key)
	}
	if resp != nil && ttl > 0 {
		if len(c.m) >= c.max {
			c.evictLocked()
		}
		c.m[key] = cacheEntry{resp: resp, exp: time.Now().Add(ttl)}
	}
	c.mu.Unlock()
	if ok {
		close(ch)
	}
}

// evictLocked 在满表时腾位置：先清过期的，仍然满就丢到期最早的那批（1/8）。
// 整表重建会让正在用的映射一起没，这里只淘汰冷门条目。
func (c *dnsCache) evictLocked() {
	now := time.Now()
	for k, e := range c.m {
		if !now.Before(e.exp) {
			delete(c.m, k)
		}
	}
	if len(c.m) < c.max {
		return
	}
	type kv struct {
		k   string
		exp time.Time
	}
	list := make([]kv, 0, len(c.m))
	for k, e := range c.m {
		list = append(list, kv{k, e.exp})
	}
	sort.Slice(list, func(i, j int) bool { return list[i].exp.Before(list[j].exp) })
	n := len(list) / 8
	if n < 1 {
		n = 1
	}
	for _, it := range list[:n] {
		delete(c.m, it.k)
	}
}

// Len 返回缓存条目数（面板/测试用）。
func (c *dnsCache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.m)
}

// Flush 清空缓存，返回清掉的条目数。
func (c *dnsCache) Flush() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := len(c.m)
	c.m = make(map[string]cacheEntry, 256)
	return n
}
