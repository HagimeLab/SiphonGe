//go:build android

// 真 fd 路径的契约测试：在 Android 设备上用一个 AF_UNIX SOCK_DGRAM socketpair
// 冒充 VpnService 给的 tun fd（VpnService 的 fd 同样是"一包一次 read/write"的
// 非阻塞 fd，语义一致，但真机测试不需要起 VpnService）。
//
// 覆盖三件事：
//  1. fd 设备能被 Start 接住并完成一次 TCP 握手；
//  2. ReplaceFD 换成新 fd 后，新 fd 能收发包、旧 fd 被关（对端写会报错）；
//  3. 换 fd 不重建 netstack（栈指针不变），这正是"换网不断长连接"的前提。
package tun

import (
	"net/netip"
	"syscall"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/header"
)

func socketpairT(t *testing.T) (mine, tunSide int) {
	t.Helper()
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatalf("socketpair: %v", err)
	}
	t.Cleanup(func() {
		_ = syscall.Close(fds[0])
		_ = syscall.Close(fds[1])
	})
	return fds[0], fds[1]
}

// writeAll 把整包写到 socketpair 的对端（一次 write 对应一个包）。
func writeAll(t *testing.T, fd int, p []byte) {
	t.Helper()
	if _, err := syscall.Write(fd, p); err != nil {
		t.Fatalf("写 fd %d: %v", fd, err)
	}
}

// readPkt 读一个包，超时返回 nil。
func readPkt(t *testing.T, fd int, d time.Duration) []byte {
	t.Helper()
	_ = syscall.SetNonblock(fd, false)
	buf := make([]byte, 2048)
	deadline := time.Now().Add(d)
	for {
		_ = syscall.SetNonblock(fd, true)
		n, err := syscall.Read(fd, buf)
		if err == nil && n > 0 {
			return append([]byte(nil), buf[:n]...)
		}
		if time.Now().After(deadline) {
			return nil
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestAndroidFDReplaceKeepsStack(t *testing.T) {
	mineA, tunA := socketpairT(t)
	devA, err := newFDDevice(tunA)
	if err != nil {
		t.Fatalf("包装 fd: %v", err)
	}
	h := &fakeHandler{}
	tu := newTun(Config{MTU: 1500, Addr: "198.18.0.1", PrefixLen: 16, Logf: t.Logf}, h, devA)
	if err := tu.startNetstack(); err != nil {
		t.Fatalf("startNetstack: %v", err)
	}
	defer tu.Close()
	stBefore := tu.st

	app := netip.MustParseAddrPort("198.18.0.1:45000")
	dst := netip.MustParseAddrPort("93.184.216.34:80")
	writeAll(t, mineA, buildIPv4TCP(app, dst, header.TCPFlagSyn, 0x7000))
	pkt := readPkt(t, mineA, 3*time.Second)
	if len(pkt) == 0 {
		t.Fatal("旧 fd 上没拿到 SYN-ACK")
	}
	if got := header.IPv4(pkt); !got.IsValid(len(pkt)) || got.Protocol() != uint8(header.TCPProtocolNumber) {
		t.Fatalf("回包不合法（长度 %d）", len(pkt))
	}

	// 换网：VpnService 重新 establish() 拿到新 fd
	mineB, tunB := socketpairT(t)
	if err := tu.ReplaceFD(tunB); err != nil {
		t.Fatalf("ReplaceFD: %v", err)
	}
	if tu.st != stBefore {
		t.Fatal("换 fd 把 netstack 重建了（长连接会全断）")
	}
	if got := tu.DeviceGen(); got != 1 {
		t.Fatalf("设备代 = %d，想要 1", got)
	}

	// 旧 fd 必须已经关掉：往它的对端写会报错
	if _, err := syscall.Write(mineA, buildIPv4TCP(app, dst, header.TCPFlagSyn, 0x7001)); err == nil {
		t.Fatal("换 fd 后旧 fd 没关（往对端写仍成功）")
	}

	// 新 fd 能收发包
	app2 := netip.MustParseAddrPort("198.18.0.1:45001")
	writeAll(t, mineB, buildIPv4TCP(app2, dst, header.TCPFlagSyn, 0x7002))
	pkt2 := readPkt(t, mineB, 3*time.Second)
	if len(pkt2) == 0 {
		t.Fatal("新 fd 上没拿到 SYN-ACK")
	}
	if got := header.TCP(header.IPv4(pkt2).Payload()).DestinationPort(); got != app2.Port() {
		t.Fatalf("新 fd 回包目的端口 = %d，想要 %d", got, app2.Port())
	}
}
