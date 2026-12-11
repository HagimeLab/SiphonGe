package tun

import (
	"encoding/binary"
	"net/netip"
	"testing"

	"github.com/HagimeLab/SiphonGe/internal/dnsx"
)

func TestFakePoolStable(t *testing.T) {
	p := newFakePool(netip.MustParsePrefix("198.19.0.0/16"))

	a1 := p.Get("www.example.com")
	a2 := p.Get("www.example.com.")
	a3 := p.Get("WWW.Example.COM")
	if a1 != a2 || a1 != a3 {
		t.Fatalf("同一域名必须拿到同一假 IP：%s %s %s", a1, a2, a3)
	}
	if !a1.Is4() || !netip.MustParsePrefix("198.19.0.0/16").Contains(a1) {
		t.Fatalf("假 IP 应落在 198.19.0.0/16 内，得到 %s", a1)
	}

	b := p.Get("other.example.com")
	if b == a1 {
		t.Fatalf("不同域名不该复用同一个假 IP")
	}
	if host, ok := p.Lookup(a1); !ok || host != "www.example.com" {
		t.Fatalf("反查失败：%q %v", host, ok)
	}
	if _, ok := p.Lookup(netip.MustParseAddr("1.1.1.1")); ok {
		t.Fatalf("真 IP 不该被反查成域名")
	}
}

func TestFakePoolNoOverlapWithTun(t *testing.T) {
	// 假 IP 段必须避开 TUN 自己的网段，否则 dstOf 会把它当自环拒掉
	tunNet := netip.MustParsePrefix("198.18.0.0/16")
	p := newFakePool(netip.MustParsePrefix("198.19.0.0/16"))
	if tunNet.Overlaps(netip.MustParsePrefix("198.19.0.0/16")) {
		t.Fatal("测试前提不成立")
	}
	ip := p.Get("a.b.c")
	if tunNet.Contains(ip) {
		t.Fatalf("假 IP %s 落在 TUN 网段里了", ip)
	}
}

func TestFakeDNSAnswer(t *testing.T) {
	q := buildQuery("www.example.com", 1) // A
	qq, ok := dnsx.ParseQuestion(q)
	if !ok || qq.Name != "www.example.com" || qq.QType != 1 {
		t.Fatalf("解析 question 失败: %q %d %v", qq.Name, qq.QType, ok)
	}
	qend := qq.End
	ip := netip.MustParseAddr("198.19.0.7")
	resp := dnsx.FakeAAnswer(q, qend, ip, 60)
	if resp == nil {
		t.Fatal("应答为空")
	}
	if resp[2]&0x80 == 0 {
		t.Fatal("QR 位没置上")
	}
	if got := binary.BigEndian.Uint16(resp[6:8]); got != 1 {
		t.Fatalf("ANCOUNT 应为 1，得到 %d", got)
	}
	if got := binary.BigEndian.Uint16(resp[4:6]); got != 1 {
		t.Fatalf("QDCOUNT 应为 1，得到 %d", got)
	}
	// 先确认 question 没被写坏
	if q2, ok2 := dnsx.ParseQuestion(resp); !ok2 || q2.Name != "www.example.com" || q2.End != qend {
		t.Fatalf("应答里的 question 被写坏")
	}
	rdlen := binary.BigEndian.Uint16(resp[qend+10 : qend+12])
	if rdlen != 4 {
		t.Fatalf("RDLENGTH 应为 4，得到 %d", rdlen)
	}
	got := netip.AddrFrom4([4]byte{resp[qend+12], resp[qend+13], resp[qend+14], resp[qend+15]})
	if got != ip {
		t.Fatalf("应答里的 IP 不对：%s != %s", got, ip)
	}

	// AAAA 应该回空应答
	q6 := buildQuery("www.example.com", 28)
	q6q, _ := dnsx.ParseQuestion(q6)
	r6 := dnsx.EmptyAnswer(q6, q6q.End)
	if r6 == nil || binary.BigEndian.Uint16(r6[6:8]) != 0 {
		t.Fatal("AAAA 应回 ANCOUNT=0")
	}
}

func TestFakeFiltered(t *testing.T) {
	for _, d := range []string{"localhost", "printer.local", "router.lan", "x.home.arpa", "www.msftconnecttest.com"} {
		if !fakeBuiltinFiltered(d) {
			t.Fatalf("%s 应被过滤", d)
		}
	}
	for _, d := range []string{"www.example.com", "github.com", "localization.com"} {
		if fakeBuiltinFiltered(d) {
			t.Fatalf("%s 不该被过滤", d)
		}
	}
}

// buildQuery 造一个最小 A/AAAA 查询报文。
func buildQuery(host string, qtype uint16) []byte {
	b := []byte{0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}
	start := 0
	for i := 0; i <= len(host); i++ {
		if i == len(host) || host[i] == '.' {
			b = append(b, byte(i-start))
			b = append(b, host[start:i]...)
			start = i + 1
		}
	}
	b = append(b, 0)
	b = append(b, byte(qtype>>8), byte(qtype), 0, 1)
	return b
}

// TestFakePoolFlush 清表后：旧映射查不到，条数为 0，且重新分配从池头开始。
func TestFakePoolFlush(t *testing.T) {
	p := newFakePool(netip.MustParsePrefix("198.19.0.0/16"))
	a := p.Get("a.example.com")
	p.Get("b.example.com")
	if p.Len() != 2 {
		t.Fatalf("清空前应有 2 条，实际 %d", p.Len())
	}
	if n := p.Flush(); n != 2 {
		t.Fatalf("Flush 应返回清掉的 2 条，实际 %d", n)
	}
	if p.Len() != 0 {
		t.Fatalf("清空后应为 0 条，实际 %d", p.Len())
	}
	if _, ok := p.Lookup(a); ok {
		t.Fatal("清空后旧假 IP 不该还能反查到域名")
	}
	// 游标不重置：下游 DNS 还缓存着旧假 IP（TTL 60s），立刻复用池头会串站。
	// 沿当前游标继续分配，新地址必须和刚释放的那个不同。
	if got := p.Get("a.example.com"); got == a {
		t.Fatalf("清空后不该立刻复用刚释放的 %s（会和下游 60s 缓存撞车）", a)
	}
}