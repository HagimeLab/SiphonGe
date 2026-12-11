package inbound

import (
	"net"
	"strings"
	"testing"
	"time"

	"github.com/HagimeLab/SiphonGe/internal/rule"
)

// 显式代理入口必须把来源进程填进规则上下文，否则 PROCESS-NAME 在这条路上永远不命中。
func TestFillSourceSetsProcess(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()

	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer c.Close()
	time.Sleep(20 * time.Millisecond)

	m := &Mixed{}
	ctx := &rule.Ctx{}
	m.fillSource(ctx, c.LocalAddr())

	if ctx.SrcPort == 0 || len(ctx.SrcIP) == 0 {
		t.Fatalf("来源地址没填上: %+v", ctx)
	}
	if ctx.Process == "" {
		t.Skip("拿不到进程反查表（权限/环境限制），跳过")
	}
	if !strings.Contains(ctx.Process, "inbound.test") {
		t.Fatalf("反查到的不是测试进程: %q", ctx.Process)
	}
}
