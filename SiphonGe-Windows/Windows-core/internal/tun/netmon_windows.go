//go:build windows

package tun

import (
	"net"
	"net/netip"
	"time"

	"github.com/HagimeLab/SiphonGe/internal/netx"
	"github.com/HagimeLab/SiphonGe/internal/platform"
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
// R2/M2 起改为事件驱动：NotifyIpInterfaceChange / NotifyRouteChange2 → 300ms 去抖 →
// 立即重探一次出口网卡；同时保留 5s 兜底轮询（只做一次本地 UDP 路由查找，成本可忽略），
// 防"事件没收到"这种最坏情况。探测本身不发包、不查 DNS。
func (t *Tun) watchNet() {
	defer t.wg.Done()

	sub, err := platform.SubscribeEvents()
	if err != nil {
		t.logf("[TUN] 网络事件订阅不可用（%v），退回 5s 轮询（换网恢复可能慢一个周期）", err)
		t.watchNetLoop(5 * time.Second)
		return
	}
	defer sub.Close()

	// 丢帧只在"事件密集"时出现，兜底轮询会校正；这里只记录，不重试。
	go func() {
		tk := time.NewTicker(30 * time.Second)
		defer tk.Stop()
		var last uint64
		for {
			select {
			case <-t.done:
				return
			case <-tk.C:
				if d := sub.Dropped(); d != last {
					t.logf("[TUN] 网络事件丢帧累计 %d（已由兜底轮询校正）", d)
					last = d
				}
			}
		}
	}()
	t.logf("[TUN] 已订阅接口/路由事件（300ms 去抖 + 5s 兜底轮询）")
	t.watchNetEvents(sub.Events())
}

// watchNetLoop 是纯轮询版本（无事件订阅）：既作为订阅失败时的兜底，
// 也是单测里能直接驱动的入口（轮询周期可注入）。
func (t *Tun) watchNetLoop(interval time.Duration) {
	st := &netWatchState{}
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		select {
		case <-t.done:
			return
		case <-tick.C:
			t.netTick(st, false, time.Time{})
			if time.Since(st.lastRoute) >= 60*time.Second {
				t.repairRoutes()
				st.lastRoute = time.Now()
			}
		}
	}
}

// watchNetEvents 是事件驱动版本：事件 → 300ms 去抖 → 一次 netTick，另有 5s 兜底轮询。
func (t *Tun) watchNetEvents(events <-chan platform.Event) {
	st := &netWatchState{}
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()

	var deb *time.Timer
	var debC <-chan time.Time
	var evAt time.Time

	for {
		select {
		case <-t.done:
			if deb != nil {
				deb.Stop()
			}
			return

		case ev, ok := <-events:
			if !ok {
				events = nil // 订阅已关闭：只剩兜底轮询
				continue
			}
			evAt = ev.At
			if deb == nil {
				deb = time.NewTimer(300 * time.Millisecond)
				debC = deb.C
			} else {
				// 去抖：事件密集时不断后移，安静 300ms 后才处理一次。
				if !deb.Stop() {
					select {
					case <-deb.C:
					default:
					}
				}
				deb.Reset(300 * time.Millisecond)
			}

		case <-debC:
			// 关键：deb 与 debC 必须一起清空。只清 debC 而保留 deb，
			// 下一轮事件会走 else 分支只 Reset 而不重新挂 debC，去抖从此永不触发
			//（审核在 27aceae 抓到的问题，回归测试：TestWatchNetEventsDebounces 第二轮）。
			debC = nil
			deb = nil
			t.netTick(st, true, evAt)

		case <-tick.C:
			t.netTick(st, false, time.Time{})
			// 换网瞬间旧网卡上的路由会一起消失，每 60s 幂等补一遍兜底。
			if time.Since(st.lastRoute) >= 60*time.Second {
				t.repairRoutes()
				st.lastRoute = time.Now()
			}
		}
	}
}

// netWatchState 是跨 tick 保留的计数（不能放局部变量，否则每次事件都从 0 开始）。
type netWatchState struct {
	noNet     int
	tunMiss   int
	fatalSent bool
	lastRoute time.Time
}

// netTick 做一次完整探测：出口网卡是否需要重绑 + TUN 适配器是否还在。
//
// fast=true 表示由系统事件触发：TUN 消失只查一次就认账（事件本身就是权威信号）；
// fast=false 是兜底轮询：连续 3 次才认账，避免瞬时抖动误判。
// at 非零时用于计算"事件到达 → 重绑完成"的真实耗时（R2 验收证据）。
func (t *Tun) netTick(st *netWatchState, fast bool, at time.Time) {
	idx, err := physicalInterfaceIndex(t.cfg.Name)
	if err == nil {
		st.noNet = 0
		// 硬保护：绝不能把出站绑到自己的 TUN 网卡上。
		// 绑上去 = SiphonGe 的 DNS 与节点拨号全进自己的隧道，自环超时（实测 index 20 → 90）。
		if own := t.ownTunIndex(); own > 0 && idx == own {
			t.logf("[TUN] 探测到的出口网卡是自己（index=%d），忽略这次重绑", idx)
		} else if cur := netx.BoundInterface(); idx != cur {
			t.logf("[TUN] 出口网卡变化：index %d → %d，重绑出站并重建 DNS 旁路", cur, idx)
			netx.BindToInterface(idx)
			t.refreshPhysical(idx)
			t.repairRoutes()
			st.lastRoute = time.Now()
			if !at.IsZero() {
				t.logf("[TUN] 换网处理完成：事件 → 重绑 %dms（index %d）", time.Since(at).Milliseconds(), idx)
			}
		}
	} else {
		// 没网（Wi-Fi 掉线 / 飞行模式）：先不动绑定，等它回来
		st.noNet++
		if st.noNet == 5 {
			t.logf("[TUN] 连续探测不到出口网卡（可能在断网中），继续等待")
		}
	}

	// TUN 适配器还在不在。
	if _, ierr := net.InterfaceByName(t.cfg.Name); ierr != nil {
		st.tunMiss++
		limit := 3
		if fast {
			limit = 1 // 事件路径：删网卡一定伴随事件，不需要再等两轮
		}
		// 用 >= 而不是 ==：轮询可能先把 tunMiss 推到 1~2，随后事件把它推到 2~3，
		// 而此时 limit 已是 1，用 == 会跳过 OnFatal（审核在 27aceae 抓到的第二个问题）。
		// fatalSent 保证只报一次，适配器恢复时复位。
		if st.tunMiss >= limit && !st.fatalSent {
			st.fatalSent = true
			msg := "TUN 网卡 " + t.cfg.Name + " 已消失（睡眠唤醒或网卡驱动重置）"
			t.logf("[TUN] %s，开始原地重建", msg)
			// R3：先自愈（1s/2s/4s 重建 + 补路由），连续失败才交给 OnFatal。
			// 必须另起协程：这里在自愈循环里，重建要等 wg/done，不能自己等自己。
			go t.selfHeal(msg)
		}
	} else {
		if st.tunMiss >= 3 {
			t.logf("[TUN] TUN 网卡已恢复")
		}
		st.tunMiss = 0
		st.fatalSent = false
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
