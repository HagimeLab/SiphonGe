//go:build windows

package tun

import (
	"net"
	"net/netip"
	"time"

	"github.com/HagimeLab/SiphonGe/internal/netx"
)

// 换网自愈。
//
// 要解决的问题：netx.BindToInterface(physIdx) 只在启动时取一次。笔记本从 Wi-Fi
// 切到有线、换热点、VPN 上下线之后，物理出口的 ifIndex 变了，而所有出站 socket
// 还绑在旧网卡上——表现是"系统看着有网，但所有节点全部超时"，用户只会以为节点挂了。
//
// 另外睡眠唤醒、网卡驱动重置会让 TUN 适配器或 /1 路由消失（这时分流已经失效，
// 但系统仍会把流量发到不存在的隧道里），这里一并盯住。
//
// 探测成本：physicalInterfaceIndex 只是做一次本地 UDP 路由查找（不发包、不查 DNS），
// 2 秒一次可以忽略；netsh 补路由只在换网或每 60 秒做一次。
func (t *Tun) watchNet() {
	defer t.wg.Done()
	t.watchNetLoop(2 * time.Second)
}

func (t *Tun) watchNetLoop(interval time.Duration) {
	tk := time.NewTicker(interval)
	defer tk.Stop()

	lastRoute := time.Now()
	noNet := 0
	tunMiss := 0

	for {
		select {
		case <-t.done:
			return
		case <-tk.C:
			idx, err := physicalInterfaceIndex(t.cfg.Name)
			if err == nil {
				noNet = 0
				// 硬保护：绝不能把出站绑到自己的 TUN 网卡上。
				// 绑上去 = SiphonGe 的 DNS 与节点拨号全进自己的隧道，自环超时（实测 index 20 → 90）。
				if own := t.ownTunIndex(); own > 0 && idx == own {
					t.logf("[TUN] 探测到的出口网卡是自己（index=%d），忽略这次重绑", idx)
				} else if cur := netx.BoundInterface(); idx != cur {
					t.logf("[TUN] 出口网卡变化：index %d → %d，重绑出站并重建 DNS 旁路", cur, idx)
					netx.BindToInterface(idx)
					t.refreshPhysical(idx)
					// 换网瞬间旧网卡上的路由会一起消失，立刻补一遍
					t.repairRoutes()
					lastRoute = time.Now()
				}
			} else {
				// 没网（Wi-Fi 掉线 / 飞行模式）：先不动绑定，等它回来
				noNet++
				if noNet == 5 {
					t.logf("[TUN] 连续 10 秒探测不到出口网卡（可能在断网中），继续等待")
				}
			}

			// TUN 适配器还在不在。连续 3 次（约 6 秒）都找不到才认账，避免瞬时抖动误判
			if _, ierr := net.InterfaceByName(t.cfg.Name); ierr != nil {
				tunMiss++
				if tunMiss == 3 {
					msg := "TUN 网卡 " + t.cfg.Name + " 已消失（睡眠唤醒或网卡驱动重置），当前分流已失效"
					t.logf("[TUN] %s", msg)
					if t.cfg.OnFatal != nil {
						t.cfg.OnFatal(msg)
					}
				}
			} else {
				if tunMiss >= 3 {
					t.logf("[TUN] TUN 网卡已恢复")
				}
				tunMiss = 0
			}

			if time.Since(lastRoute) >= 60*time.Second {
				t.repairRoutes()
				lastRoute = time.Now()
			}
		}
	}
}

// ownTunIndex 返回本进程 TUN 适配器的 ifIndex；不存在返回 -1。
func (t *Tun) ownTunIndex() int {
	ifi, err := net.InterfaceByName(t.cfg.Name)
	if err != nil {
		return -1
	}
	return ifi.Index
}

// refreshPhysical 在换网后刷新物理网卡信息，并把 DNS 直连旁路挪到新网卡上。
// 旧旁路随旧网卡一起消失（拔线/切 Wi-Fi 时 Windows 会删掉绑定在该网卡上的路由），
// 这里显式再删一次只是兜底，失败也无害。
func (t *Tun) refreshPhysical(idx int) {
	t.routeMu.Lock()
	defer t.routeMu.Unlock()
	if t.closing.Load() {
		return
	}
	prevAlias := t.physAlias
	prevIdx := t.physIdx
	t.physIdx = idx
	t.physAlias, t.physGW = "", ""
	for _, s := range t.bypass {
		if prevAlias != "" {
			if p, err := netip.ParsePrefix(s); err == nil {
				t.routeDel(prevAlias, prevIdx, p)
			}
		}
	}
	t.bypass = nil
	t.bypassSet = nil

	t.physicalNet(idx)
	if t.fake == nil && t.cfg.DNSBypass {
		t.setupDNSBypassLocked()
	}
	t.logf("[TUN] 已切到物理网卡 %s（网关 %s，index=%d）", t.physAlias, t.physGW, idx)
}

// repairRoutes 幂等地补回 TUN 路由：换网或唤醒后 /1 路由可能被系统清掉，
// 而 netsh 对已存在的路由返回 "exists"，所以直接重加一遍最省事。
func (t *Tun) repairRoutes() {
	t.routeMu.Lock()
	defer t.routeMu.Unlock()
	// Close 之后绝不能再补路由：补回来的 /1 指向一块已经关掉的网卡 = 整机断网。
	if t.closing.Load() {
		return
	}
	idx := t.ownTunIndex()
	onLink4 := netip.AddrFrom4([4]byte{})
	for _, s := range []string{"0.0.0.0/1", "128.0.0.0/1"} {
		t.routeAdd(t.cfg.Name, idx, netip.MustParsePrefix(s), onLink4, 1)
	}
	if t.cfg.IPv6 {
		for _, s := range []string{"::/1", "8000::/1"} {
			t.routeAdd(t.cfg.Name, idx, netip.MustParsePrefix(s), netip.IPv6Unspecified(), 1)
		}
	}
	if t.fake == nil && t.cfg.DNSBypass {
		t.setupDNSBypassLocked()
	}
}
