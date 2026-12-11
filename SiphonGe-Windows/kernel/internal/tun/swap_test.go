// 设备热替换契约：Android 换网（Wi-Fi ↔ 蜂窝）时 VpnService 会重新 establish()，
// 内核只该换"包进出的口子"，不该拆 netstack，也不该让旧设备继续被写。
package tun

import (
	"net/netip"
	"runtime"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/header"
)

func closedDev(d *fakeDevice) bool {
	select {
	case <-d.done:
		return true
	default:
		return false
	}
}

// 换设备后：旧设备被关、栈指针不变、新设备的包能进 netstack、回包只出现在新设备上。
func TestSwapDeviceRewiresWithoutRebuildingStack(t *testing.T) {
	h := &fakeHandler{}
	tu, oldDev := startFakeTunWith(t, h, Config{Logf: t.Logf})

	app := netip.MustParseAddrPort("198.18.0.1:42000")
	dst := netip.MustParseAddrPort("93.184.216.34:80")

	// 换之前先确认老设备是工作的
	oldDev.in <- buildIPv4TCP(app, dst, header.TCPFlagSyn, 0x1000)
	if pkt := waitPkt(t, oldDev, 2*time.Second); len(pkt) == 0 {
		t.Fatal("老设备没回包")
	}

	stBefore := tu.st
	if stBefore == nil {
		t.Fatal("栈为空")
	}

	newDev := newFakeDevice()
	if err := tu.swapDevice(newDev); err != nil {
		t.Fatalf("swapDevice: %v", err)
	}
	if !closedDev(oldDev) {
		t.Fatal("换设备后旧设备没被关（会泄漏 fd）")
	}
	if tu.st != stBefore {
		t.Fatal("换设备把 netstack 重建了（长连接会全断）")
	}
	if got := tu.DeviceGen(); got != 1 {
		t.Fatalf("设备代 = %d，想要 1", got)
	}

	// 新设备的包必须能进栈：换个源端口再握手一次
	app2 := netip.MustParseAddrPort("198.18.0.1:42001")
	newDev.in <- buildIPv4TCP(app2, dst, header.TCPFlagSyn, 0x2000)
	pkt := waitPkt(t, newDev, 2*time.Second)
	ip := header.IPv4(pkt)
	if !ip.IsValid(len(pkt)) || ip.Protocol() != uint8(header.TCPProtocolNumber) {
		t.Fatalf("新设备回包不合法（长度 %d）", len(pkt))
	}
	if got := header.TCP(ip.Payload()).DestinationPort(); got != app2.Port() {
		t.Fatalf("回包目的端口 = %d，想要 %d", got, app2.Port())
	}
	// 旧设备不该再收到任何回包
	select {
	case p := <-oldDev.out:
		t.Fatalf("回包还写进旧设备：%d 字节", len(p))
	case <-time.After(50 * time.Millisecond):
	}
}

// 连续换 50 次：每一代都能收发包、协程数不随换的次数增长（每代只多一条读循环，
// 旧的在设备关闭后自行退出）。
func TestSwapDeviceRepeatedNoLeak(t *testing.T) {
	h := &fakeHandler{}
	tu, _ := startFakeTunWith(t, h, Config{})

	// 先跑一轮热身，把一次性协程（栈、forwarder）都拉起来再记基线
	warm := newFakeDevice()
	if err := tu.swapDevice(warm); err != nil {
		t.Fatalf("热身 swap: %v", err)
	}
	time.Sleep(50 * time.Millisecond)
	before := runtime.NumGoroutine()

	dst := netip.MustParseAddrPort("93.184.216.34:443")
	devs := make([]*fakeDevice, 0, 50)
	for i := 0; i < 50; i++ {
		dev := newFakeDevice()
		devs = append(devs, dev)
		if err := tu.swapDevice(dev); err != nil {
			t.Fatalf("第 %d 次 swap: %v", i, err)
		}
		// 只抽查每一代都能收发包：每次 SYN 都会在 netstack 里留一个未完成握手的
		// 端点（每个端点一条等 ACK 的协程），那不是换设备的开销，所以抽样喂。
		if i%10 != 0 {
			continue
		}
		app := netip.MustParseAddrPort(netip.AddrPortFrom(netip.MustParseAddr("198.18.0.1"), uint16(43000+i)).String())
		dev.in <- buildIPv4TCP(app, dst, header.TCPFlagSyn, uint32(0x3000+i))
		if pkt := waitPkt(t, dev, 2*time.Second); len(pkt) == 0 {
			t.Fatalf("第 %d 代设备没回包", i)
		}
	}

	// 除最后一次外，每一代都被关掉（fd/管道必须显式释放）
	for i, d := range devs[:len(devs)-1] {
		if !closedDev(d) {
			t.Fatalf("第 %d 代设备没被关", i)
		}
	}
	if closedDev(devs[len(devs)-1]) {
		t.Fatal("当前代设备被误关")
	}

	time.Sleep(100 * time.Millisecond) // 给旧读循环一点退出时间
	if after := runtime.NumGoroutine(); after > before+8 {
		t.Fatalf("协程数随换设备增长：before=%d after=%d", before, after)
	}
	if got := tu.DeviceGen(); got != 51 {
		t.Fatalf("设备代 = %d，想要 51", got)
	}
}

// 关闭后的 Tun 拒绝换设备；空设备直接报错且不动当前设备。
func TestSwapDeviceGuards(t *testing.T) {
	h := &fakeHandler{}
	tu, dev := startFakeTunWith(t, h, Config{})

	if err := tu.swapDevice(nil); err == nil {
		t.Fatal("swapDevice(nil) 应该报错")
	}
	if tu.currentDev() != dev {
		t.Fatal("空设备替换把当前设备弄丢了")
	}

	if err := tu.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	extra := newFakeDevice()
	if err := tu.swapDevice(extra); err == nil {
		t.Fatal("已关闭的 Tun 不该接受新设备")
	}
	if !closedDev(extra) {
		t.Fatal("被拒绝的新设备没有关闭（调用方会以为所有权已转移）")
	}
}

// ReplaceFD 走的是真 fd 路径：非法 fd 必须报错且不动当前设备。
func TestReplaceFDInvalidKeepsDevice(t *testing.T) {
	h := &fakeHandler{}
	tu, dev := startFakeTunWith(t, h, Config{})

	if err := tu.ReplaceFD(-1); err == nil {
		t.Fatal("负 fd 应该报错")
	}
	if tu.currentDev() != dev {
		t.Fatal("非法 fd 把当前设备换掉了")
	}
	if tu.DeviceGen() != 0 {
		t.Fatalf("失败不该推进设备代，当前 %d", tu.DeviceGen())
	}
}
