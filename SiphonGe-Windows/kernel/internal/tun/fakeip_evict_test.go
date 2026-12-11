package tun

import (
	"fmt"
	"net/netip"
	"testing"
	"time"
)

// 满表淘汰的取舍：以前是整表 make()，在用的映射也会跟着没，那些流下一个包
// 就按 198.18.x.x 这个假地址去拨，等于全断。现在只淘汰到期最早的一小批。
func TestFakePoolEvictKeepsRecent(t *testing.T) {
	p := newFakePool(netip.MustParsePrefix("198.19.0.0/16"))
	p.maxDomains = 64

	ipOf := make(map[string]netip.Addr, 64)
	for i := 0; i < 64; i++ {
		d := fmt.Sprintf("d%d.example.com", i)
		ipOf[d] = p.Get(d)
	}
	// 时间戳在同一时钟粒度里会撞成一样的值，排序就变成任意淘汰；
	// 这里显式拉开到期时间，让"淘汰最早的 1/8"有确定结果。
	base := time.Now().Add(time.Minute)
	p.mu.Lock()
	for i := 0; i < 64; i++ {
		if e, ok := p.byDomain[fmt.Sprintf("d%d.example.com", i)]; ok {
			e.exp = base.Add(time.Duration(i) * time.Millisecond)
		}
	}
	p.mu.Unlock()

	// 再塞一个：触发一次淘汰（扫过期清 0 条，按到期时间淘汰最早的 1/8）
	p.Get("overflow.example.com")

	if p.Len() > p.maxDomains {
		t.Fatalf("淘汰后映射数 %d 仍超过上限 %d", p.Len(), p.maxDomains)
	}
	// 最近的必须还在，而且假 IP 不变
	last := "d63.example.com"
	if got, ok := p.Lookup(ipOf[last]); !ok || got != last {
		t.Fatalf("最近使用的映射被淘汰了: ok=%v got=%q", ok, got)
	}
	// 最老的一批被牺牲掉是预期行为，但绝不能整表清空
	alive := 0
	for d, ip := range ipOf {
		if got, ok := p.Lookup(ip); ok && got == d {
			alive++
		}
	}
	if alive < 48 {
		t.Fatalf("淘汰过狠：64 个里只剩 %d 个", alive)
	}
}

// 过期的先被扫掉，不占名额。
func TestFakePoolEvictDropsExpired(t *testing.T) {
	p := newFakePool(netip.MustParsePrefix("198.19.0.0/16"))
	p.maxDomains = 4

	for i := 0; i < 4; i++ {
		p.Get(fmt.Sprintf("old%d.example.com", i))
	}
	// 手动把两个标成过期
	p.mu.Lock()
	n := 0
	for _, e := range p.byDomain {
		e.exp = time.Now().Add(-time.Minute)
		if n++; n == 2 {
			break
		}
	}
	p.mu.Unlock()

	p.Get("new.example.com")
	if got := p.Len(); got != 3 {
		t.Fatalf("过期项没被扫掉：期望 3 条（2 个过期 + 1 个新的），实际 %d", got)
	}
	if _, ok := p.Lookup(p.Get("new.example.com")); !ok {
		t.Fatal("新域名反查失败")
	}
}
