package router

import (
	"context"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/HagimeLab/SiphonGe/internal/config"
)

// DialByRules 是 dns.respect-rules 的拨号入口：规则要按域名 / IP / 端口正确命中。
func TestDialByRulesMatchesAndDial(t *testing.T) {
	// 1) 域名规则：localhost 命中 REJECT，必须在拨号前拒绝。
	r1 := decideRouter(t, &config.Config{Mode: "rule"}, []string{
		"DOMAIN,localhost,REJECT",
		"MATCH,DIRECT",
	})
	if _, err := r1.DialByRules(context.Background(), "tcp", "localhost:1"); err == nil ||
		!strings.Contains(err.Error(), "REJECT") {
		t.Fatalf("域名规则应命中 REJECT，实际 err=%v", err)
	}

	// 2) IP 规则：目标写成 IP 时要填 DstIP，IP-CIDR 才能命中。
	r2 := decideRouter(t, &config.Config{Mode: "rule"}, []string{
		"IP-CIDR,127.0.0.0/8,REJECT",
		"MATCH,DIRECT",
	})
	if _, err := r2.DialByRules(context.Background(), "tcp", "127.0.0.1:1"); err == nil ||
		!strings.Contains(err.Error(), "REJECT") {
		t.Fatalf("IP-CIDR 规则应命中 REJECT，实际 err=%v", err)
	}

	// 3) 正常直连：真的把连接拨出去，关闭时租约只释放一次。
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("起 listener 失败: %v", err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		_, _ = c.Write([]byte("ok"))
		_ = c.Close()
	}()

	r3 := decideRouter(t, &config.Config{Mode: "rule"}, []string{"MATCH,DIRECT"})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, err := r3.DialByRules(ctx, "tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("DIRECT 拨号失败: %v", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	b, err := io.ReadAll(conn)
	if err != nil || string(b) != "ok" {
		t.Fatalf("读到 %q err=%v", b, err)
	}
	if err := conn.Close(); err != nil {
		t.Fatalf("关闭失败: %v", err)
	}
	// 二次 Close 不能 panic（leaseConn 用 once 兜住）
	_ = conn.Close()
}
