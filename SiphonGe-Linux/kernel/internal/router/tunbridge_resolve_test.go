package router

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/HagimeLab/SiphonGe/internal/netx"
)

// TUNBridge 的"域名 → 真 IP"反查必须优先问 DNS 引擎：
// GEOIP / IP-CIDR 规则判的是真 IP，用系统解析器判就等于绕过了 DoH 与 fallback-filter。
func TestTUNBridgeResolveUsesHook(t *testing.T) {
	var asked int
	netx.SetLookup(func(ctx context.Context, host string) ([]netip.Addr, error) {
		asked++
		if host == "bridge-lookup.test" {
			return []netip.Addr{netip.MustParseAddr("203.0.113.7")}, nil
		}
		return nil, errors.New("no such host")
	})
	t.Cleanup(func() { netx.SetLookup(nil) })

	b := &TUNBridge{}
	if ip := b.resolve("bridge-lookup.test"); ip.String() != "203.0.113.7" {
		t.Fatalf("应采用钩子返回的 IP，得到 %v", ip)
	}
	// 第二次应命中 TUNBridge 自己的 5 分钟缓存，不再问钩子
	b.resolve("bridge-lookup.test")
	if asked != 1 {
		t.Fatalf("同域名应只解析一次，实际问了 %d 次", asked)
	}
}

// 钩子失败时退回 netx.Resolve：断言拿到无效地址（而不是 panic 或空指针），调用方会按 IP 规则兜底。
//
// 这里故意用一个"名字本身非法"的主机名：本机可能挂着会吞掉并伪造答案的 DNS
// （fake-ip 代理留下的虚拟网卡就干这事），真实 NXDOMAIN 域名在这类环境里反而有答案。
func TestTUNBridgeResolveFallback(t *testing.T) {
	netx.SetLookup(func(ctx context.Context, host string) ([]netip.Addr, error) {
		return nil, errors.New("engine down")
	})
	t.Cleanup(func() { netx.SetLookup(nil) })

	b := &TUNBridge{}
	bad := strings.Repeat("a", 300) + ".invalid" // 单个 label 超过 63 字节，解析器直接拒绝
	if ip := b.resolve(bad); ip.IsValid() {
		t.Fatalf("解析失败应返回无效地址，得到 %v", ip)
	}
}
