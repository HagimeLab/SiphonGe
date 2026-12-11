package router

import "github.com/HagimeLab/SiphonGe/internal/outbound"

// ResetNetwork 让所有出站清掉挂在旧网络上的持久连接/池（Android 换网后调用）。
//
// 与 Reload / Close 的区别：不重建快照、不置 closed，出站本身保持可用——
// 下一次拨号会在新网络上懒建连（Hysteria2/TUIC 重新握手、VMess 重建 MUX 流、
// WireGuard 重新解析 endpoint 后拉起隧道）。没实现 NetworkResetter 的出站跳过。
//
// relays 里的链是独立实例（不参与热重载过户），要单独遍历；链内部再逐跳下传，
// 否则前置节点的 QUIC/池仍会僵在旧路径上。
func (r *Router) ResetNetwork() int {
	s := r.cur.Load()
	if s == nil {
		return 0
	}
	seen := make(map[outbound.Outbound]bool, len(s.nodes)+len(s.relays))
	n := 0
	reset := func(o outbound.Outbound) {
		if o == nil || seen[o] {
			return
		}
		seen[o] = true
		if rs, ok := o.(outbound.NetworkResetter); ok {
			rs.ResetNetwork()
			n++
		}
	}
	for _, o := range s.nodes {
		reset(o)
	}
	for _, o := range s.relays {
		reset(o)
	}
	return n
}

// ResetNetwork 把换网清理下传到链上的每一跳。
func (r *relayChain) ResetNetwork() {
	for _, h := range r.hops {
		if rs, ok := h.(outbound.NetworkResetter); ok {
			rs.ResetNetwork()
		}
	}
}
