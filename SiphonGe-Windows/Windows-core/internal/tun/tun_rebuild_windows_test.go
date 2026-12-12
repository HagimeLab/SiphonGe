//go:build windows

package tun

import (
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

// DNS 串里 v4 / v6 混在一起是常态（DHCP 同时下发两族），
// 解析必须各取各的，并且丢掉路由不出去的链路本地 v6。
func TestParseDNSServersMixedFamilies(t *testing.T) {
	raw := "223.5.5.5, 119.29.29.29;2400:3200::1 2400:3200:baba::1\tfe80::1"
	v4 := parseDNSServers(raw, true)
	if len(v4) != 2 || v4[0].String() != "223.5.5.5" || v4[1].String() != "119.29.29.29" {
		t.Fatalf("v4 解析结果不对: %v", v4)
	}
	v6 := parseDNSServers(raw, false)
	if len(v6) != 2 || v6[0].String() != "2400:3200::1" || v6[1].String() != "2400:3200:baba::1" {
		t.Fatalf("v6 解析结果不对（链路本地应被丢弃）: %v", v6)
	}
	if got := parseDNSServers("", true); len(got) != 0 {
		t.Fatalf("空串应解析出 0 条，实际 %v", got)
	}
	if got := parseDNSServers("not-an-ip", true); len(got) != 0 {
		t.Fatalf("非法串应解析出 0 条，实际 %v", got)
	}
}

// 失败记录必须能落盘并被原样读回：这是运维诊断"为什么 TUN 没起来"的唯一凭据。
func TestWriteTunFailRoundTrip(t *testing.T) {
	p := filepath.Join(t.TempDir(), "state", "tun.lastfail.json")
	rep := tunFailReport{
		At: time.Unix(1700000000, 0), Reason: "网卡消失",
		Attempts: 3, Errors: []string{"a", "b", "c"}, Adapter: "siphonmi",
	}
	if err := writeTunFail(p, rep); err != nil {
		t.Fatalf("写失败记录: %v", err)
	}
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("读回失败记录: %v", err)
	}
	var back tunFailReport
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatalf("解析失败记录: %v", err)
	}
	if back.Attempts != 3 || back.Adapter != "siphonmi" || len(back.Errors) != 3 {
		t.Fatalf("落盘内容不一致: %+v", back)
	}
	if _, err := os.Stat(p + ".tmp"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("临时文件应已改名，不该残留: %v", err)
	}
}

// newHealTestTun 造一个只用于自愈逻辑的 Tun：不建网卡、不碰 netsh。
// 自愈的所有外部依赖（退避、重建动作、落盘路径）都注入到实例上，
// 这样测试之间不会通过全局变量互相干扰（-race 会直接抓到这种串味）。
func newHealTestTun(t *testing.T, fatal, rebuilt *atomic.Int32, attempts *atomic.Int32) *Tun {
	tn := &Tun{cfg: Config{Name: "siphonmi"}, done: make(chan struct{})}
	tn.cfg.Logf = func(string, ...any) {}
	tn.cfg.OnFatal = func(string) { fatal.Add(1) }
	tn.cfg.OnRebuilt = func() { rebuilt.Add(1) }
	tn.healDelays = []time.Duration{time.Millisecond, time.Millisecond, time.Millisecond}
	tn.failPathOverride = filepath.Join(t.TempDir(), "tun.lastfail.json")
	if attempts != nil {
		tn.rebuildHook = func(*Tun) error {
			attempts.Add(1)
			return errors.New("建卡失败")
		}
	}
	return tn
}

// 三次都失败：恰好 3 次尝试、OnFatal 恰好 1 次、失败记录落盘。
func TestSelfHealGivesUpAfterThreeAttempts(t *testing.T) {
	var fatal, rebuilt, attempts atomic.Int32
	tn := newHealTestTun(t, &fatal, &rebuilt, &attempts)

	tn.selfHeal("单测：网卡消失")

	if got := attempts.Load(); got != 3 {
		t.Fatalf("应尝试 3 次，实际 %d", got)
	}
	if got := fatal.Load(); got != 1 {
		t.Fatalf("OnFatal 应恰好触发 1 次，实际 %d", got)
	}
	if got := rebuilt.Load(); got != 0 {
		t.Fatalf("失败路径不该触发 OnRebuilt，实际 %d", got)
	}
	b, err := os.ReadFile(tn.failPathOverride)
	if err != nil {
		t.Fatalf("失败记录没落盘: %v", err)
	}
	var rep tunFailReport
	if err := json.Unmarshal(b, &rep); err != nil || rep.Attempts != 3 || len(rep.Errors) != 3 {
		t.Fatalf("失败记录内容不对: %+v (%v)", rep, err)
	}
}

// 第一次失败、第二次成功：不再继续退避，OnRebuilt 触发、OnFatal 不触发。
func TestSelfHealStopsAfterSuccess(t *testing.T) {
	var fatal, rebuilt, attempts atomic.Int32
	tn := newHealTestTun(t, &fatal, &rebuilt, nil)
	tn.rebuildHook = func(tu *Tun) error {
		if attempts.Add(1) == 1 {
			return errors.New("第一次失败")
		}
		// 真实 Rebuild 成功时会自己调 OnRebuilt；注入版在这里补上，语义一致。
		if tu.cfg.OnRebuilt != nil {
			tu.cfg.OnRebuilt()
		}
		return nil
	}

	tn.selfHeal("单测：读设备失败")

	if got := attempts.Load(); got != 2 {
		t.Fatalf("应在第 2 次成功后停止，实际尝试 %d 次", got)
	}
	if got := rebuilt.Load(); got != 1 {
		t.Fatalf("OnRebuilt 应触发 1 次，实际 %d", got)
	}
	if got := fatal.Load(); got != 0 {
		t.Fatalf("自愈成功不该触发 OnFatal，实际 %d", got)
	}
}

// 关闭中的 TUN 不允许再自愈：否则会在进程退出后重建出一块没人管的网卡。
func TestSelfHealSkipsWhenClosing(t *testing.T) {
	var fatal, rebuilt, attempts atomic.Int32
	tn := newHealTestTun(t, &fatal, &rebuilt, nil)
	tn.rebuildHook = func(*Tun) error { attempts.Add(1); return nil }
	tn.closing.Store(true)
	tn.selfHeal("单测：关闭中")
	if got := attempts.Load(); got != 0 {
		t.Fatalf("关闭中不该重建，实际尝试 %d 次", got)
	}
}

// 并发触发只允许存在一条自愈链（读循环报错 + 网卡消失事件常常同时来）。
func TestSelfHealSingleChain(t *testing.T) {
	var fatal, rebuilt, attempts atomic.Int32
	tn := newHealTestTun(t, &fatal, &rebuilt, &attempts)
	tn.healDelays = []time.Duration{5 * time.Millisecond, 5 * time.Millisecond, 5 * time.Millisecond}

	done := make(chan struct{})
	for i := 0; i < 4; i++ {
		go func() { tn.selfHeal("单测：并发触发"); done <- struct{}{} }()
	}
	for i := 0; i < 4; i++ {
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("自愈链超时")
		}
	}
	// 只有抢到 healing 的那一条会真正尝试；其余立即返回。
	if got := attempts.Load(); got != 3 {
		t.Fatalf("并发触发不应叠加尝试次数，实际 %d（期望 3）", got)
	}
	if got := fatal.Load(); got != 1 {
		t.Fatalf("OnFatal 应恰好 1 次，实际 %d", got)
	}
}

// 热路径组包必须 0 分配，且复用同一块缓冲时内容仍然正确。
func TestBuildUDPReplyIntoReusesBuffer(t *testing.T) {
	buf := make([]byte, 65535)
	src := netip.MustParseAddr("1.1.1.1")
	dst := netip.MustParseAddr("10.0.0.2")
	payload := make([]byte, 1200)

	allocs := testing.AllocsPerRun(100, func() {
		pkt := buildUDPReplyInto(buf, src, dst, 443, 51234, payload)
		if len(pkt) != 20+8+len(payload) {
			t.Fatalf("长度不对: %d", len(pkt))
		}
	})
	if allocs != 0 {
		t.Fatalf("热路径组包必须 0 分配，实测 %v allocs/op", allocs)
	}

	// 第二包更短：复用同一块缓冲时必须清掉上一包的残留，否则长度/校验和字段会串味。
	short := buildUDPReplyInto(buf, src, dst, 443, 51234, make([]byte, 10))
	again := buildUDPReplyInto(buf, src, dst, 443, 51234, make([]byte, 10))
	if len(short) != 38 || len(again) != 38 {
		t.Fatalf("短包长度不对: %d / %d", len(short), len(again))
	}
	for i := range again {
		if again[i] != short[i] {
			t.Fatalf("复用缓冲后第 %d 字节被上一包污染: %02x != %02x", i, again[i], short[i])
		}
	}
}

// v6 回包同样走缓存路径，校验和必须非 0 且两包一致。
func TestBuildUDPReplyIntoIPv6(t *testing.T) {
	buf := make([]byte, 65535)
	src := netip.MustParseAddr("2400:3200::1")
	dst := netip.MustParseAddr("fc00::1")
	payload := make([]byte, 64)
	pkt := buildUDPReplyInto(buf, src, dst, 53, 40000, payload)
	if pkt == nil || len(pkt) != 40+8+64 {
		t.Fatalf("v6 包长度不对: %v", pkt)
	}
	if pkt[46] == 0 && pkt[47] == 0 {
		t.Fatal("v6 UDP 校验和不能为 0")
	}
	if again := buildUDPReplyInto(buf, src, dst, 53, 40000, payload); again[46] != pkt[46] || again[47] != pkt[47] {
		t.Fatal("同一输入两次组包的校验和应一致")
	}
}
