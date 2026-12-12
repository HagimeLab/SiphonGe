//go:build windows

package procinfo

import (
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"
)

func ap(t *testing.T, a net.Addr) netip.AddrPort {
	t.Helper()
	var ip net.IP
	var port int
	switch v := a.(type) {
	case *net.TCPAddr:
		ip, port = v.IP, v.Port
	case *net.UDPAddr:
		ip, port = v.IP, v.Port
	default:
		t.Fatalf("未知地址类型: %T", a)
	}
	na, ok := netip.AddrFromSlice(ip)
	if !ok {
		t.Fatalf("地址解析失败: %v", ip)
	}
	return netip.AddrPortFrom(na.Unmap(), uint16(port))
}

// 自测：本进程自己开一条 TCP 连接，反查结果必须是测试二进制。
func TestLookupTCPSelf(t *testing.T) {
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

	path, ok := lookupTCPWindows(ap(t, c.LocalAddr()))
	if !ok {
		t.Skip("拿不到 TCP 表（可能是权限或环境限制），跳过")
	}
	if !strings.Contains(path, "procinfo.test") {
		t.Fatalf("反查到的不是测试进程: %q", path)
	}
	if path != strings.ToLower(path) {
		t.Fatalf("路径应统一小写，实际 %q", path)
	}
}

func TestLookupUDPSelf(t *testing.T) {
	raddr, err := net.ResolveUDPAddr("udp", "127.0.0.1:9")
	if err != nil {
		t.Skip("环境不支持 UDP，跳过")
	}
	c, err := net.DialUDP("udp", nil, raddr)
	if err != nil {
		t.Skipf("UDP 不可用: %v", err)
	}
	defer c.Close()

	path, ok := lookupUDPWindows(ap(t, c.LocalAddr()))
	if !ok {
		t.Skip("拿不到 UDP 表，跳过")
	}
	if !strings.Contains(path, "procinfo.test") {
		t.Fatalf("反查到的不是测试进程: %q", path)
	}
}

func TestLookupInvalid(t *testing.T) {
	if _, ok := lookupTCPWindows(netip.AddrPort{}); ok {
		t.Fatal("空端点不该查得到")
	}
}

func TestExeOfSelf(t *testing.T) {
	path, ok := exeOf(uint32(os.Getpid()))
	if !ok {
		t.Skip("本进程路径不可读，跳过")
	}
	if !strings.HasSuffix(path, ".exe") {
		t.Fatalf("路径不像 exe: %q", path)
	}
}
