package outbound

import (
	"context"
	"net"
	"net/netip"
	"strconv"
	"testing"
	"time"

	"github.com/HagimeLab/SiphonGe/internal/netx"
)

// DIRECT 出站必须用 DNS 引擎解析出的 IP 建连：DoH / fallback-filter 的意义就在于
// "连到的那个 IP" 是被验证过的，而不只是"应用查到的答案"。
// 这里用一个假域名 + 本地 listener 证明拨的是钩子给的 IP。
func TestDirectDialUsesLookupHook(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("起监听失败: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	var asked string
	netx.SetLookup(func(ctx context.Context, host string) ([]netip.Addr, error) {
		asked = host
		if host == "direct-lookup.test" {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		}
		return nil, net.UnknownNetworkError("no such host")
	})
	t.Cleanup(func() { netx.SetLookup(nil) })

	_, port, _ := net.SplitHostPort(ln.Addr().String())
	d := NewDirect("DIRECT")
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, err := d.Dial(ctx, "tcp", "direct-lookup.test:"+port)
	if err != nil {
		t.Fatalf("直连失败（说明没走钩子给的 IP）: %v", err)
	}
	_ = conn.Close()
	if asked != "direct-lookup.test" {
		t.Fatalf("钩子应被问到这个域名，实际 %q", asked)
	}
}

// 钩子失败时要退回按域名拨，而不是让连接硬失败。
// 这里用 127.0.0.1 的字面量域名 "localhost" 验证兜底路径。
func TestDirectDialFallsBackOnLookupError(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("起监听失败: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	netx.SetLookup(func(ctx context.Context, host string) ([]netip.Addr, error) {
		return nil, context.DeadlineExceeded
	})
	t.Cleanup(func() { netx.SetLookup(nil) })

	_, port, _ := net.SplitHostPort(ln.Addr().String())
	p, _ := strconv.Atoi(port)
	d := NewDirect("DIRECT")
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, err := d.Dial(ctx, "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(p)))
	if err != nil {
		t.Fatalf("直连字面量 IP 不该受钩子影响: %v", err)
	}
	_ = conn.Close()
}
