package dnsx

import (
	"context"
	"net/netip"
	"testing"
	"time"
)

// LookupIP 是 netx.Lookup 注入的实现：直连出站拿它去建连。
func TestLookupIP(t *testing.T) {
	addr := startUDPUpstream(t, answerWith("93.184.216.34", 60), new(int32))
	e := New(Config{Nameservers: []string{"udp://" + addr}}, Deps{})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ips, err := e.LookupIP(ctx, "lookup.example")
	if err != nil {
		t.Fatalf("LookupIP 失败: %v", err)
	}
	if len(ips) != 1 || ips[0].String() != "93.184.216.34" || !ips[0].Is4() {
		t.Fatalf("LookupIP 结果不对: %v", ips)
	}

	// IP 字面量直接返回，不打上游
	ips, err = e.LookupIP(ctx, "2001:db8::1")
	if err != nil || len(ips) != 1 || ips[0].Is4() {
		t.Fatalf("IPv6 字面量应原样返回（Unmap 后仍是 v6）: %v %v", ips, err)
	}

	// 全部上游失败时必须报错，让 netx.Lookup 退回系统解析，而不是返回空列表
	dead := New(Config{Nameservers: []string{"udp://127.0.0.1:1"}}, Deps{})
	if _, err := dead.LookupIP(ctx, "dead.example"); err == nil {
		t.Fatal("上游全挂时应返回错误")
	}
}

// hosts 命中的域名必须能通过 LookupIP 拿到真实 IP（不是 fake-ip）。
func TestLookupIPHosts(t *testing.T) {
	e := New(Config{
		Nameservers: []string{"udp://127.0.0.1:1"},
		Hosts:       map[string][]string{"router.lan": {"192.168.1.1"}},
	}, Deps{})
	ips, err := e.LookupIP(context.Background(), "router.lan")
	if err != nil || len(ips) != 1 || ips[0] != netip.MustParseAddr("192.168.1.1") {
		t.Fatalf("hosts 应命中: %v %v", ips, err)
	}
}
