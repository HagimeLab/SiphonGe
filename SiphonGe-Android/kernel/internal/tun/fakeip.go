package tun

import (
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"
)

// fake-ip 池。
//
// 为什么要它：TUN 抓到的是 IP 包，规则里那 538 条 DOMAIN + 8485 条 DOMAIN-SUFFIX
// 在 TUN 路径上一条都用不上，只剩 IP/GEOIP 规则。fake-ip 的做法是：
// 应用来问 DNS 时，我们立刻回一个"假 IP"（不动真格去解析），并把这个假 IP 和域名对上；
// 应用拿着假 IP 建连接时，我们从假 IP 反查出域名，用**域名**去匹配规则、去拨号。
// 这样 TUN 和 Mixed 入站就共用同一套规则精度了。
//
// 坑与约束：
//   - 假 IP 段必须避开 TUN 自己的网段（dstOf 会把落在 TUN 网段的目的地址当成自环拒掉）；
//   - 映射必须稳定：同一个域名在 TTL 内必须拿到同一个假 IP，否则同一站点的多条连接会乱序；
//   - 池要封顶：域名是无限长的集合，靠过期+整表回卷兜底，绝不无界增长。

type fakeEnt struct {
	domain string
	ip     netip.Addr
	exp    time.Time
}

type fakePool struct {
	mu         sync.Mutex
	base       netip.Addr
	size       uint32
	next       uint32
	ttl        time.Duration
	maxDomains int
	byDomain   map[string]*fakeEnt
	byAddr     map[netip.Addr]*fakeEnt
}

func newFakePool(prefix netip.Prefix) *fakePool {
	p := &fakePool{
		ttl:        30 * time.Minute,
		maxDomains: 16384,
		byDomain:   make(map[string]*fakeEnt, 256),
		byAddr:     make(map[netip.Addr]*fakeEnt, 256),
	}
	if !prefix.IsValid() || !prefix.Addr().Is4() {
		prefix = netip.MustParsePrefix("198.19.0.0/16")
	}
	p.base = prefix.Masked().Addr()
	bits := prefix.Bits()
	total := uint32(1) << uint(32-bits)
	// 留掉网络地址与广播地址
	p.size = total - 2
	if p.size == 0 {
		p.size = 1
	}
	// 域名上限不能超过地址空间，否则必然走到"池满"那条整表清空的分支。
	if int(p.size) < p.maxDomains {
		p.maxDomains = int(p.size)
	}
	p.next = 1
	return p
}

func normDomain(d string) string {
	d = strings.ToLower(strings.TrimSpace(d))
	return strings.TrimSuffix(d, ".")
}

func (p *fakePool) addrAt(off uint32) netip.Addr {
	b := p.base.As4()
	v := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	v += off
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
}

// Get 给域名分配（或复用）一个假 IP。
func (p *fakePool) Get(domain string) netip.Addr {
	d := normDomain(domain)
	p.mu.Lock()
	defer p.mu.Unlock()

	now := time.Now()
	if e, ok := p.byDomain[d]; ok && now.Before(e.exp) {
		e.exp = now.Add(p.ttl) // 滑动续期
		return e.ip
	}
	if len(p.byDomain) >= p.maxDomains {
		// 满表：先清过期，仍然满就淘汰到期最早的一批。
		// 以前这里是整表重建——正在用的映射会跟着一起没，那些流下一个包
		// 就按 198.18.x.x 这个假地址去拨，等于全断。淘汰最老的一批只牺牲冷门域名。
		p.evictLocked(now)
	}
	for i := uint32(0); i < p.size; i++ {
		off := p.next
		p.next++
		if p.next > p.size {
			p.next = 1
		}
		ip := p.addrAt(off)
		if old, ok := p.byAddr[ip]; ok {
			if now.Before(old.exp) {
				continue // 还被别人占着，往后找
			}
			delete(p.byDomain, old.domain)
		}
		e := &fakeEnt{domain: d, ip: ip, exp: now.Add(p.ttl)}
		p.byDomain[d] = e
		p.byAddr[ip] = e
		return ip
	}
	// 池满：清表重来
	p.byDomain = make(map[string]*fakeEnt, 256)
	p.byAddr = make(map[netip.Addr]*fakeEnt, 256)
	e := &fakeEnt{domain: d, ip: p.addrAt(1), exp: now.Add(p.ttl)}
	p.byDomain[d] = e
	p.byAddr[e.ip] = e
	p.next = 2
	return e.ip
}

// evictLocked 在满表时腾位置：先扫掉已过期的，仍然满就淘汰到期最早的 1/8。
// 16k 条目排序一次约 2ms，而且只在满表时发生，可以接受。
func (p *fakePool) evictLocked(now time.Time) {
	for d, e := range p.byDomain {
		if !now.Before(e.exp) {
			delete(p.byDomain, d)
			delete(p.byAddr, e.ip)
		}
	}
	if len(p.byDomain) < p.maxDomains {
		return
	}
	type kv struct {
		d   string
		exp time.Time
	}
	list := make([]kv, 0, len(p.byDomain))
	for d, e := range p.byDomain {
		list = append(list, kv{d, e.exp})
	}
	sort.Slice(list, func(i, j int) bool { return list[i].exp.Before(list[j].exp) })
	n := len(list) / 8
	if n < 1 {
		n = 1
	}
	for _, it := range list[:n] {
		if e, ok := p.byDomain[it.d]; ok {
			delete(p.byDomain, it.d)
			delete(p.byAddr, e.ip)
		}
	}
}

// Lookup 反查：这个假 IP 属于哪个域名。
func (p *fakePool) Lookup(ip netip.Addr) (string, bool) {
	ip = ip.Unmap()
	p.mu.Lock()
	defer p.mu.Unlock()
	e, ok := p.byAddr[ip]
	if !ok || !time.Now().Before(e.exp) {
		return "", false
	}
	return e.domain, true
}

// Flush 清空整张映射表，返回清掉的条数。
//
// 给面板的 POST /cache/fakeip/flush 用：用户切了规则、怀疑假 IP 缓存了旧映射时手动清。
// 清空后仍在用旧假 IP 的连接会反查不到域名，按 IP 匹配规则（通常落到 IP-CIDR/GEOIP 或直连），
// 这是"主动清缓存"的预期后果，不做特殊处理。
//
// **刻意不重置 p.next**：下游系统 DNS / 浏览器还缓存着上次下发的假 IP（TTL 60 秒）。
// 一旦把游标归 1，紧接着的新域名就会拿到池头地址，和缓存里的旧映射撞车——旧缓存拿着
// 198.19.0.1 来建连，反查却成了另一个域名，轻则证书错配，重则串站。沿当前游标继续
// 环形分配，刚释放的那段地址要几万次分配之后才会被复用，远超 60 秒，天然隔离。
func (p *fakePool) Flush() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := len(p.byDomain)
	p.byDomain = make(map[string]*fakeEnt, 256)
	p.byAddr = make(map[netip.Addr]*fakeEnt, 256)
	return n
}

// Len 返回当前映射数量（统计用）。
func (p *fakePool) Len() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.byDomain)
}
