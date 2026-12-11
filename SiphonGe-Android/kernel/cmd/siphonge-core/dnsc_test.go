package main

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/HagimeLab/SiphonGe/internal/config"
	"github.com/HagimeLab/SiphonGe/internal/dnsx"
)

// startFakeA 起一个极简 UDP DNS：所有 A 查询都答 ip。
func startFakeA(t *testing.T, ip string) (string, func()) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			q := append([]byte(nil), buf[:n]...)
			if n < 12 {
				continue
			}
			off := 12
			for off < n && q[off] != 0 {
				off += int(q[off]) + 1
			}
			if off+5 > n {
				continue
			}
			qend := off + 5
			resp := append([]byte(nil), q[:qend]...)
			resp[2], resp[3] = 0x81, 0x80
			binary.BigEndian.PutUint16(resp[6:8], 1)
			ans := make([]byte, 16)
			ans[0], ans[1] = 0xc0, 0x0c
			binary.BigEndian.PutUint16(ans[2:4], 1)
			binary.BigEndian.PutUint16(ans[4:6], 1)
			binary.BigEndian.PutUint32(ans[6:10], 30)
			binary.BigEndian.PutUint16(ans[10:12], 4)
			copy(ans[12:16], net.ParseIP(ip).To4())
			_, _ = pc.WriteTo(append(resp, ans...), from)
		}
	}()
	return pc.LocalAddr().String(), func() { _ = pc.Close(); wg.Wait() }
}

func dnsOptsFor(addr string, filter ...string) config.DNSConfig {
	return config.DNSConfig{
		Enable:       true,
		Nameserver:   []string{"udp://" + addr},
		FakeIPFilter: filter,
		EnhancedMode: "fake-ip",
	}
}

// 热重载的核心语义：换引擎之后，四处引用者立刻看到新答案，且 fake-ip-filter 一起换。
func TestDNSReloaderSwap(t *testing.T) {
	a, stopA := startFakeA(t, "1.1.1.1")
	defer stopA()
	b, stopB := startFakeA(t, "2.2.2.2")
	defer stopB()

	h := &dnsReloader{deps: dnsx.Deps{Logf: func(string, ...any) {}}}
	h.set(dnsx.New(dnsx.Config{Nameservers: []string{"udp://" + a}}, dnsx.Deps{}), []string{"+.a.example"})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ask := func(h *dnsReloader) string {
		ans, _, err := h.Query(ctx, "swap.example", dnsx.TypeA)
		if err != nil || len(ans) == 0 {
			t.Fatalf("查询失败: %v %v", ans, err)
		}
		return ans[0].IP.String()
	}
	if got := ask(h); got != "1.1.1.1" {
		t.Fatalf("初始引擎应回 1.1.1.1，实际 %s", got)
	}
	if f := h.FakeIPFilter(); len(f) != 1 || f[0] != "+.a.example" {
		t.Fatalf("初始 filter 不对: %v", f)
	}

	h.Rebuild(&config.Config{DNSOpts: dnsOptsFor(b, "+.b.example")})
	if got := ask(h); got != "2.2.2.2" {
		t.Fatalf("重载后应回 2.2.2.2，实际 %s", got)
	}
	if f := h.FakeIPFilter(); len(f) != 1 || f[0] != "+.b.example" {
		t.Fatalf("重载后 filter 未切换: %v", f)
	}

	// 配置里去掉了 dns: 段 → 回到 legacy（这里用一个不存在的上游，只要不 panic、
	// 且引擎不再是刚才那台假上游即可）
	h.Rebuild(&config.Config{})
	if h.Load() == nil {
		t.Fatal("legacy 分支也必须装上引擎")
	}
	if _, _, err := h.Query(ctx, "swap.example", dnsx.TypeA); err == nil {
		t.Log("legacy 引擎返回了结果（隧道不可用时应报错，视环境而定）")
	}
}

// fake-ip-filter 每次现取：重载后 fakeFiltered 立刻按新名单判定。
func TestDNSReloaderFilterLive(t *testing.T) {
	a, stopA := startFakeA(t, "1.1.1.1")
	defer stopA()

	h := &dnsReloader{deps: dnsx.Deps{Logf: func(string, ...any) {}}}
	h.set(dnsx.New(dnsx.Config{Nameservers: []string{"udp://" + a}}, dnsx.Deps{}), nil)
	if h.FakeIPFilter() != nil {
		t.Fatalf("初始应为空名单")
	}
	h.Rebuild(&config.Config{DNSOpts: dnsOptsFor(a, "+.lan")})
	if f := h.FakeIPFilter(); len(f) != 1 || f[0] != "+.lan" {
		t.Fatalf("重载后应拿到 +.lan: %v", f)
	}
}

// 没有引擎时各方法必须安全返回（不能 panic）：重载失败后仍可能被调用。
func TestDNSReloaderEmpty(t *testing.T) {
	h := &dnsReloader{}
	if h.Load() != nil {
		t.Fatal("应为空")
	}
	if _, err := h.LookupIP(context.Background(), "x.example"); err == nil {
		t.Fatal("应报错")
	}
	if _, _, err := h.Query(context.Background(), "x.example", 1); err == nil {
		t.Fatal("应报错")
	}
	if h.FlushCache() != 0 || h.CacheLen() != 0 {
		t.Fatal("空引擎应回 0")
	}
	if h.HostsAnswer([]byte{0, 0}) != nil {
		t.Fatal("空引擎 HostsAnswer 应回 nil")
	}
	if _, src := h.Resolve(context.Background(), []byte{0, 0}, netip.AddrPort{}); src != dnsx.SourceFail {
		t.Fatalf("空引擎 Resolve 应回 Fail，实际 %v", src)
	}
	if h.FakeIPFilter() != nil {
		t.Fatal("空引擎 filter 应为 nil")
	}
}
