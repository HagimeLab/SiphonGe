//go:build windows

package platform

import (
	"net/netip"
	"testing"
)

// 本机真实 API 冒烟：只读，不修改任何系统状态（R2/M1 验收要求）。
func TestInterfacesReturnsRealAdapters(t *testing.T) {
	list, err := Interfaces()
	if err != nil {
		t.Fatalf("Interfaces: %v", err)
	}
	if len(list) == 0 {
		t.Fatal("Interfaces 返回 0 张网卡，GetAdaptersAddresses 行为异常")
	}
	var idx uint32
	for _, it := range list {
		if it.Index == 0 {
			t.Fatalf("网卡索引不应为 0: %+v", it)
		}
		if idx == 0 && it.Name != "" {
			idx = it.Index
		}
	}
	if idx == 0 {
		t.Fatal("没有任何带 FriendlyName 的网卡，无法验证 LUID 转换")
	}
	luid, err := LUIDFromIndex(idx)
	if err != nil {
		t.Fatalf("LUIDFromIndex(%d): %v", idx, err)
	}
	if luid == 0 {
		t.Fatalf("LUIDFromIndex(%d) 返回 0", idx)
	}
}

func TestDefaultRoutesShape(t *testing.T) {
	routes, err := DefaultRoutes()
	if err != nil {
		t.Fatalf("DefaultRoutes: %v", err)
	}
	for i, r := range routes {
		if !r.Prefix.Addr().Is4() || r.Prefix.Bits() != 0 {
			t.Fatalf("第 %d 条不是 IPv4 默认路由: %v", i, r.Prefix)
		}
		if !r.NextHop.IsValid() || r.NextHop.IsUnspecified() {
			t.Fatalf("第 %d 条下一跳无效: %v", i, r.NextHop)
		}
		if i > 0 && routes[i].Metric < routes[i-1].Metric {
			t.Fatalf("未按 metric 升序: [%d]=%d < [%d]=%d", i, routes[i].Metric, i-1, routes[i-1].Metric)
		}
	}
}

func TestSockaddrRoundTrip(t *testing.T) {
	for _, s := range []string{"10.1.2.3", "192.168.0.1", "fd00::1", "2408:8207::1"} {
		a := netip.MustParseAddr(s)
		got, ok := addrFromSockaddr(Sockaddr(a))
		if !ok {
			t.Fatalf("%s: 族未识别", s)
		}
		if got != a {
			t.Fatalf("%s: 往返得到 %s", s, got)
		}
	}
}
