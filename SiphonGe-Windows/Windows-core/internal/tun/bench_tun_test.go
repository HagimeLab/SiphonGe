package tun

// 数据面基准（纯本地、不依赖网络与特权）。
//
// 覆盖范围与边界（不吹）：
//   - BenchmarkTunReadLoop：真实读循环的成本（批量 Read → sync.Pool 复制 → InjectInbound）。
//     用 ICMP 包喂 netstack：它不注册 ICMP，注入后立刻丢弃，因此测到的是"收包链路本身"，
//     不含 TCP/UDP 会话逻辑。
//   - BenchmarkUDPFrameParse / BenchmarkNATReplyBuild：Full-Cone NAT 的每包 CPU（解析 + 组包），
//     纯本地、不依赖网络。
//   - TCP 转发与端到端 NAT 需要真实出站会话（gVisor ForwarderRequest 无法在包外构造），
//     放在有完整出站环境的机器上跑，这里不编数字。

import (
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeDev 是一个"永远有包可读"的设备：Read 每次交回一批预置包，写方向丢弃。
type fakeDev struct {
	packets  [][]byte
	deliver  atomic.Int64
	total    int64
	stopOnce sync.Once
	stop     chan struct{}
	closed   atomic.Bool
}

func newFakeDev(pkt []byte) *fakeDev {
	d := &fakeDev{stop: make(chan struct{})}
	d.packets = make([][]byte, 32)
	for i := range d.packets {
		d.packets[i] = pkt
	}
	return d
}

func (d *fakeDev) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	select {
	case <-d.stop:
		return 0, errFakeClosed
	default:
	}
	n := len(bufs)
	if n > len(d.packets) {
		n = len(d.packets)
	}
	for i := 0; i < n; i++ {
		copy(bufs[i][offset:], d.packets[i])
		sizes[i] = len(d.packets[i])
	}
	d.deliver.Add(int64(n))
	return n, nil
}

func (d *fakeDev) Write(bufs [][]byte, offset int) (int, error) { return len(bufs), nil }

func (d *fakeDev) Close() error {
	d.stopOnce.Do(func() { d.closed.Store(true); close(d.stop) })
	return nil
}

type fakeErr string

func (e fakeErr) Error() string { return string(e) }

const errFakeClosed = fakeErr("fake device closed")

// icmpEcho 构造一个合法的 IPv4 ICMP Echo 包（20 + 8 + payload）。
func icmpEcho(payload int) []byte {
	total := 20 + 8 + payload
	b := make([]byte, total)
	b[0] = 0x45
	b[2] = byte(total >> 8)
	b[3] = byte(total)
	b[8] = 64
	b[9] = 1 // ICMP
	copy(b[12:16], []byte{10, 0, 0, 2})
	copy(b[16:20], []byte{1, 1, 1, 1})
	// 校验和留 0：netstack 校验失败会直接丢，成本仍然真实
	return b
}

func BenchmarkTunReadLoop(b *testing.B) {
	pkt := icmpEcho(1200)
	dev := newFakeDev(pkt)
	cfg := Config{
		Addr:        "198.18.0.1",
		PrefixLen:   16,
		MTU:         1500,
		UDPNetstack: true, // 不走 NAT，测纯收包链路
		Logf:        func(string, ...any) {},
	}
	cfg.fill()
	t := newTun(cfg, nil, dev)
	if err := t.startStack(); err != nil {
		b.Fatalf("startStack: %v", err)
	}
	b.Cleanup(func() { t.Close() })

	b.SetBytes(int64(len(pkt)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		// 等读循环把这一包消费掉，避免只测到"投递队列"
		for dev.deliver.Load() < int64(i+1) {
			time.Sleep(time.Microsecond)
		}
	}
	b.StopTimer()
}

func BenchmarkUDPFrameParse(b *testing.B) {
	frame := buildUDPReply(netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("10.0.0.2"),
		443, 51234, make([]byte, 1200))
	b.SetBytes(int64(len(frame)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, ok := parseUDPFrame(frame); !ok {
			b.Fatal("解析失败")
		}
	}
}

func BenchmarkNATReplyBuild(b *testing.B) {
	src := netip.MustParseAddr("1.1.1.1")
	dst := netip.MustParseAddr("10.0.0.2")
	payload := make([]byte, 1200)
	// 测的就是收包热路径：池化缓冲 + buildUDPReplyInto。
	buf := make([]byte, 65535)
	b.SetBytes(int64(28 + len(payload)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = buildUDPReplyInto(buf, src, dst, 443, 51234, payload)
	}
}

// 一次性包装仍然会分配（它没有池可用），这里把两个数字都固定下来，
// 避免以后有人误把热路径改回 buildUDPReply 而没人发现。
func BenchmarkNATReplyBuildAllocating(b *testing.B) {
	src := netip.MustParseAddr("1.1.1.1")
	dst := netip.MustParseAddr("10.0.0.2")
	payload := make([]byte, 1200)
	b.SetBytes(int64(28 + len(payload)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = buildUDPReply(src, dst, 443, 51234, payload)
	}
}
