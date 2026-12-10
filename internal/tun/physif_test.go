//go:build windows

package tun

import (
	"net"
	"testing"
)

// TestParseDefaultRoutes 锁住"只认 0.0.0.0/0、按 metric 升序、按列位置解析"这三点。
//
// 这条解析是 TUN 自环修复的核心：TUN 起来后 UDP 探测会返回 TUN 自己的 index，
// 所以物理出口必须从默认路由里取（SiphonGe 只加 /1，默认路由永远指向物理网卡）。
func TestParseDefaultRoutes(t *testing.T) {
	// 中文 Windows 的真实输出形态：表头是中文，数据行按列固定。
	out := `
===========================================================================
IPv4 路由表
===========================================================================
活动路由:
网络目标        网络掩码          网关       接口   跃点数
          0.0.0.0          0.0.0.0      192.0.2.1   192.0.2.10     25
        127.0.0.0        255.0.0.0            在链路上         127.0.0.1    331
          0.0.0.0          0.0.0.0      192.168.1.1    192.168.1.20      5
          0.0.0.0          0.0.0.0     198.18.0.2     198.18.0.1      1
        198.18.0.0    255.255.0.0            在链路上       198.18.0.1    257
===========================================================================
永久路由:
  无
`
	cands := parseDefaultRoutes(out)
	if len(cands) != 3 {
		t.Fatalf("应解析出 3 条默认路由，实际 %d 条: %+v", len(cands), cands)
	}
	// metric 升序：1（别人的 TUN，调用方会按 IfType 排除）→ 5 → 25
	want := []defaultRoute{
		{ifIP: "198.18.0.1", metric: 1},
		{ifIP: "192.168.1.20", metric: 5},
		{ifIP: "192.0.2.10", metric: 25},
	}
	for i, w := range want {
		if cands[i] != w {
			t.Fatalf("第 %d 条 = %+v，期望 %+v", i, cands[i], w)
		}
	}
}

// TestParseDefaultRoutesIgnoresNonDefault 保证 /1 路由（0.0.0.0/1、128.0.0.0/1）
// 不会被当成默认路由 —— 否则物理出口又会被判成 TUN。
func TestParseDefaultRoutesIgnoresNonDefault(t *testing.T) {
	out := `          0.0.0.0          0.0.0.0      192.0.2.1   192.0.2.10     25
          0.0.0.0        128.0.0.0            在链路上       198.18.0.1      1
        128.0.0.0        128.0.0.0            在链路上       198.18.0.1      1
`
	cands := parseDefaultRoutes(out)
	if len(cands) != 1 || cands[0].ifIP != "192.0.2.10" {
		t.Fatalf("只应认 1 条默认路由且指向物理网卡，实际 %+v", cands)
	}
}

// TestParseDefaultRoutesSkipsPersistent 永久路由只有 4 列，必须跳过（否则会误判）。
func TestParseDefaultRoutesSkipsPersistent(t *testing.T) {
	out := `          0.0.0.0          0.0.0.0      192.0.2.1   192.0.2.10     25
          0.0.0.0          0.0.0.0      192.0.2.1     25
`
	cands := parseDefaultRoutes(out)
	if len(cands) != 1 || cands[0].ifIP != "192.0.2.10" {
		t.Fatalf("永久路由行应被跳过，实际 %+v", cands)
	}
}

func TestNameExcluded(t *testing.T) {
	if !nameExcluded("pv-tun", []string{"pv-tun"}) {
		t.Fatal("同名应被排除")
	}
	if !nameExcluded("PV-TUN", []string{"pv-tun"}) {
		t.Fatal("Windows 网卡名不区分大小写，应被排除")
	}
	if nameExcluded("WLAN", []string{"pv-tun", ""}) {
		t.Fatal("不同名不应被排除")
	}
	if nameExcluded("WLAN", nil) {
		t.Fatal("空名单不应排除任何网卡")
	}
}

// TestIfIndexByAddrInvalid 只测"查不到就返回 0"。
//
// 注意：net.Interface.Addrs() 是按 Index 去系统里查真实地址的，
// 手工构造的 Interface 拿不到假地址，所以这里只断言反例。
func TestIfIndexByAddrInvalid(t *testing.T) {
	ifs := []net.Interface{{Index: 20, Name: "WLAN", Flags: net.FlagUp}}
	if got := ifIndexByAddr(ifs, "not-an-ip"); got != 0 {
		t.Fatalf("非法地址应返回 0，实际 %d", got)
	}
	if got := ifIndexByAddr(ifs, "203.0.113.9"); got != 0 {
		t.Fatalf("本机没有的地址应返回 0，实际 %d", got)
	}
}
