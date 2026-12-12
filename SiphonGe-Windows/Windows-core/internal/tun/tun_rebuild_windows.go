//go:build windows

// R3 设备自愈：WinTun 句柄失效 / 适配器被系统删掉（睡眠唤醒、驱动升级、网卡禁用）时，
// 不再让进程直接退出，而是原地重建设备并把地址、路由、DNS 旁路补回去。
//
// 为什么要自愈：退出重来要走"守护进程发现 → 拉起 → 重新建卡 → 重新加 /1 路由"，
// 实测 3~7 秒；这段时间系统仍把流量往一块已消失的隧道里发（表现为整机断网）。
// 原地重建只重做设备与路由，netstack、Handler、规则、fake-ip 全部保留，
// 在跑的长连接也能接着用。
package tun

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"time"

	"github.com/HagimeLab/SiphonGe/internal/netx"
	wtun "golang.zx2c4.com/wireguard/tun"
)

// tunFailReport 是"自愈失败"的落盘记录，给运维与下次启动诊断用。
type tunFailReport struct {
	At       time.Time `json:"at"`
	Reason   string    `json:"reason"`
	Attempts int       `json:"attempts"`
	Errors   []string  `json:"errors"`
	Adapter  string    `json:"adapter"`
}

// defaultSelfHealDelays 是每轮重建前的退避；长度即最大尝试次数（1s / 2s / 4s）。
// 单测通过 Tun.healDelays 覆盖，不用改全局变量（全局会被并发测试互相踩）。
var defaultSelfHealDelays = []time.Duration{time.Second, 2 * time.Second, 4 * time.Second}

func (t *Tun) healDelaysOrDefault() []time.Duration {
	if len(t.healDelays) > 0 {
		return t.healDelays
	}
	return defaultSelfHealDelays
}

func (t *Tun) rebuildOnce() error {
	if t.rebuildHook != nil {
		return t.rebuildHook(t)
	}
	return t.Rebuild()
}

func (t *Tun) failPath() string {
	if t.failPathOverride != "" {
		return t.failPathOverride
	}
	return defaultTunFailPath()
}

func defaultTunFailPath() string {
	base := os.Getenv("ProgramData")
	if base == "" {
		base = os.TempDir()
	}
	return filepath.Join(base, "SiphonGe", "state", "tun.lastfail.json")
}

// Rebuild 重建一次 WinTun 设备并把地址/路由/DNS 旁路补回去。
// 只换"包进出的口子"：netstack、Handler、并发额度、fake-ip 全部保留。
func (t *Tun) Rebuild() error {
	t.rebuildMu.Lock()
	defer t.rebuildMu.Unlock()
	if t.closing.Load() {
		return net.ErrClosed
	}

	dev, err := wtun.CreateTUN(t.cfg.Name, t.cfg.MTU)
	if err != nil {
		return fmt.Errorf("重建 WinTun 适配器失败: %w", err)
	}
	if err := t.swapDevice(dev); err != nil {
		_ = dev.Close()
		return err
	}

	// 新适配器上的地址与路由必然是空的：旧记账先作废，避免拿已经不存在的
	// 条目去删（删会失败但会刷日志，也会让 bypassSet 永远信任旧值）。
	t.routes = nil
	t.bypass = nil
	t.bypassSet = nil
	t.clearStale()
	if err := t.configureIPv4(); err != nil {
		return err
	}
	if t.cfg.IPv6 {
		if err := t.configureIPv6(); err != nil {
			t.logf("[TUN] 重建后 IPv6 配置失败，保留仅 IPv4: %v", err)
		}
	}

	t.routeMu.Lock()
	err = t.addRoutesLockedChecked(false) // 重建路径不再做"别人是否在接管"的检查
	t.routeMu.Unlock()
	if err != nil {
		return err
	}
	if t.fake == nil && t.cfg.DNSBypass {
		t.routeMu.Lock()
		t.setupDNSBypassLocked()
		t.routeMu.Unlock()
	}

	// 出口网卡也重探一次：睡眠唤醒后物理网卡 index 常常变了。
	if idx, perr := physicalInterfaceIndex(t.cfg.Name); perr == nil {
		netx.BindToInterface(idx)
		t.refreshPhysical(idx)
	}
	t.logf("[TUN] 设备已重建，地址/路由/DNS 旁路已恢复")
	if t.cfg.OnRebuilt != nil {
		t.cfg.OnRebuilt()
	}
	return nil
}

// selfHeal 按 1s/2s/4s 退避重建设备；全部失败才落盘并交给 OnFatal。
// 多条路径（读循环报错、网卡消失事件）可能同时触发，healing 保证只跑一条链。
func (t *Tun) selfHeal(reason string) {
	if t.closing.Load() {
		return
	}
	if !t.healing.CompareAndSwap(false, true) {
		return
	}
	defer t.healing.Store(false)

	var errs []string
	delays := t.healDelaysOrDefault()
	for i, d := range delays {
		select {
		case <-t.done:
			return
		case <-time.After(d):
		}
		if t.closing.Load() {
			return
		}
		err := t.rebuildOnce()
		if err == nil {
			t.logf("[TUN] 自愈成功（第 %d 次重建，原因：%s）", i+1, reason)
			return
		}
		errs = append(errs, err.Error())
		t.logf("[TUN] 第 %d/%d 次重建失败：%v", i+1, len(delays), err)
	}

	rep := tunFailReport{
		At:       time.Now(),
		Reason:   reason,
		Attempts: len(delays),
		Errors:   errs,
		Adapter:  t.cfg.Name,
	}
	if err := writeTunFail(t.failPath(), rep); err != nil {
		t.logf("[TUN] 写自愈失败记录失败: %v", err)
	}
	msg := fmt.Sprintf("TUN 设备重建连续 %d 次失败（%s），当前分流已失效", len(delays), reason)
	t.logf("[TUN] %s", msg)
	if t.cfg.OnFatal != nil {
		t.cfg.OnFatal(msg)
	}
}

// writeTunFail 原子写失败记录（临时文件 + 改名），JSON 便于运维直接看。
func writeTunFail(path string, rep tunFailReport) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}
