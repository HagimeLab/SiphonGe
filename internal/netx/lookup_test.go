package netx

import (
	"context"
	"net/netip"
	"testing"
)

// 注入钩子后 Lookup 必须走钩子；IP 字面量直接短路，连钩子都不惊动。
func TestLookupUsesHook(t *testing.T) {
	var calls int
	SetLookup(func(ctx context.Context, host string) ([]netip.Addr, error) {
		calls++
		if host == "hooked.test" {
			return []netip.Addr{netip.MustParseAddr("::ffff:1.2.3.4")}, nil
		}
		return nil, context.DeadlineExceeded
	})
	t.Cleanup(func() { SetLookup(nil) })

	addrs, err := Lookup(context.Background(), "hooked.test")
	if err != nil {
		t.Fatalf("Lookup 失败: %v", err)
	}
	// 返回值必须已经 Unmap：调用方会直接 AsSlice 当 4 字节用
	if len(addrs) != 1 || addrs[0].String() != "1.2.3.4" || !addrs[0].Is4() {
		t.Fatalf("应返回未映射的 IPv4，得到 %v", addrs)
	}
	if calls != 1 {
		t.Fatalf("钩子应被调 1 次，实际 %d", calls)
	}

	before := calls
	if _, err := Lookup(context.Background(), "1.1.1.1"); err != nil {
		t.Fatalf("IP 字面量应直接返回: %v", err)
	}
	if calls != before {
		t.Fatal("IP 字面量不该惊动钩子")
	}
}

// WithoutLookup 的语义：引擎内部的解析绝不能再问引擎（否则成环）。
// 这里用"钩子被调用就把标记翻成 true"来证明钩子没被调。
func TestLookupBypass(t *testing.T) {
	called := false
	SetLookup(func(ctx context.Context, host string) ([]netip.Addr, error) {
		called = true
		return []netip.Addr{netip.MustParseAddr("9.9.9.9")}, nil
	})
	t.Cleanup(func() { SetLookup(nil) })

	// 带绕过标记：钩子不该被调（随后会走系统解析，这里只断言钩子没被调）
	_, _ = Lookup(WithoutLookup(context.Background()), "bypass.invalid")
	if called {
		t.Fatal("带 WithoutLookup 时不该调钩子")
	}

	// 不带标记：钩子生效
	addrs, err := Lookup(context.Background(), "x.test")
	if !called || err != nil || len(addrs) != 1 || addrs[0].String() != "9.9.9.9" {
		t.Fatalf("钩子应生效: called=%v addrs=%v err=%v", called, addrs, err)
	}
}

func TestPreferIPv4(t *testing.T) {
	v6 := netip.MustParseAddr("2001:db8::1")
	v4 := netip.MustParseAddr("1.2.3.4")
	addrs := []netip.Addr{v6, v4}

	if ip, ok := PreferIPv4(addrs, "tcp4"); !ok || !ip.Is4() {
		t.Fatalf("tcp4 应挑 IPv4，得到 %v %v", ip, ok)
	}
	if ip, ok := PreferIPv4(addrs, "tcp"); !ok || ip != v6 {
		t.Fatalf("不限定族时应按原顺序取第一个，得到 %v", ip)
	}
	if _, ok := PreferIPv4([]netip.Addr{v6}, "tcp4"); ok {
		t.Fatal("只有 IPv6 时 tcp4 应判不可用")
	}
	if _, ok := PreferIPv4(nil, "tcp"); ok {
		t.Fatal("空列表应判不可用")
	}
}
