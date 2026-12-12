package dnsx

import (
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
)

// fallback-filter.geoip 的前缀表必须跟着 geoip 数据代次失效：
// 热重载换了 geoip.dat（或换了 geoip-code）之后，污染判定不能还用旧数据。
func TestFallbackGeoIPFollowsGeneration(t *testing.T) {
	var gen atomic.Uint64
	var calls int32
	var mu sync.Mutex
	prefixes := []netip.Prefix{netip.MustParsePrefix("1.2.3.0/24")}

	e := New(Config{
		Nameservers:    []string{"udp://1.1.1.1"},
		FallbackFilter: FallbackFilter{GeoIP: true, GeoIPCode: "CN"},
	}, Deps{
		CountryPrefixes: func(code string) []netip.Prefix {
			atomic.AddInt32(&calls, 1)
			mu.Lock()
			defer mu.Unlock()
			return append([]netip.Prefix(nil), prefixes...)
		},
		CountryPrefixesGen: func() uint64 { return gen.Load() },
	})

	answer := func(ip string) []byte {
		q := NewQuery("polluted.example.com", TypeA)
		qq, ok := ParseQuestion(q)
		if !ok {
			t.Fatal("造查询失败")
		}
		return BuildAnswer(q, qq, []netip.Addr{netip.MustParseAddr(ip)}, 60)
	}
	q := NewQuery("polluted.example.com", TypeA)
	respCN := answer("1.2.3.4")
	respUS := answer("9.9.9.4")

	if !e.polluted(q, respCN) {
		t.Fatal("1.2.3.4 应判为 CN 污染")
	}
	// 同一代次再判一次：命中缓存，不该再向注入方取数据。
	if !e.polluted(q, respCN) {
		t.Fatal("1.2.3.4 应判为 CN 污染（第二次）")
	}
	if n := atomic.LoadInt32(&calls); n != 1 {
		t.Fatalf("同代次应只取一次前缀，实际 %d", n)
	}

	// 换一份 geoip 数据并推进代次：旧缓存必须作废。
	mu.Lock()
	prefixes = []netip.Prefix{netip.MustParsePrefix("9.9.9.0/24")}
	mu.Unlock()
	gen.Add(1)

	if e.polluted(q, respCN) {
		t.Fatal("换代之后 1.2.3.4 不该再判为污染（旧数据未失效）")
	}
	if !e.polluted(q, respUS) {
		t.Fatal("换代之后 9.9.9.4 应判为污染（新数据未生效）")
	}
	if n := atomic.LoadInt32(&calls); n != 2 {
		t.Fatalf("换代后应重新取一次前缀，累计 %d", n)
	}
}

// 任意国家代码都要能取到（旧实现只认 CN，换 geoip-code 会静默失效）。
func TestFallbackGeoIPTakesRequestedCode(t *testing.T) {
	var mu sync.Mutex
	seen := map[string]bool{}
	e := New(Config{
		Nameservers:    []string{"udp://1.1.1.1"},
		FallbackFilter: FallbackFilter{GeoIP: true, GeoIPCode: "US"},
	}, Deps{
		CountryPrefixes: func(code string) []netip.Prefix {
			mu.Lock()
			seen[code] = true
			mu.Unlock()
			if code == "US" {
				return []netip.Prefix{netip.MustParsePrefix("8.8.8.8/32")}
			}
			return nil
		},
	})
	q := NewQuery("a.example.com", TypeA)
	qq, _ := ParseQuestion(q)
	resp := BuildAnswer(q, qq, []netip.Addr{netip.MustParseAddr("8.8.8.8")}, 60)
	if !e.polluted(q, resp) {
		t.Fatal("8.8.8.8 应按 US 判为污染")
	}
	mu.Lock()
	defer mu.Unlock()
	if !seen["US"] {
		fmt.Println("seen:", seen)
		t.Fatalf("应按 geoip-code 取 US，实际取过 %v", seen)
	}
}
