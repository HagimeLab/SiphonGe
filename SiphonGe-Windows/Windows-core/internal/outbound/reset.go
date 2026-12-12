// 换网后的"清连接"能力：Android 从 Wi-Fi 切到蜂窝（或 VpnService 重新 establish）后，
// 出站持有的持久连接/池全部挂在旧网络路径上——它们不会自己失效，只会让应用干等到超时。
//
// 与 Close 的区别（这一点决定了必须单独加接口）：
//   - Close 是永久关闭（WireGuard 置 closed = true、后续 Dial 直接报错），只用于热重载/退出；
//   - ResetNetwork 只清"底层连接与池"，出站本身保持可用，下一次 Dial/OpenUDP 按懒建连
//     在新网络上重新握手（新 socket 在 Android 上还会重新走一遍 protect(fd)）。
package outbound

import "net/netip"

// NetworkResetter 是出站的可选能力：清掉挂在旧网络上的持久连接/池，但保持自身可用。
type NetworkResetter interface {
	// ResetNetwork 立刻收掉持久连接与池；返回前不保证在途请求已经失败。
	ResetNetwork()
}

// SupportsNetworkReset 报告某个出站是否实现了换网清理（给日志/测试用）。
func SupportsNetworkReset(o Outbound) bool {
	_, ok := o.(NetworkResetter)
	return ok
}

// ---------- 各类出站的实现 ----------
//
// 只有"跨请求持久持有连接"的出站需要实现：
//   SS / Trojan / SOCKS5 / HTTP / Direct：每条请求一条连接，没有池，跳过；
//   Hysteria2 / TUIC：持久 QUIC 会话（含认证态）；
//   VLESS / VMess：XHTTP 池（+ VMess 的 MUX.Cool 流池）；
//   WireGuard：隧道设备 + 外层 UDP bind + endpoint 解析结果。

// ResetNetwork 丢到 Hysteria2 的 QUIC 会话与认证态；下次拨号重新握手。
func (h *Hysteria2) ResetNetwork() { _ = h.Close() }

// ResetNetwork 丢到 TUIC 的 QUIC 会话；下次拨号重新握手 + 认证。
func (t *TUIC) ResetNetwork() { _ = t.Close() }

// ResetNetwork 收掉 XHTTP 池（TCP / h2 / h3 transport / UDP socket）。
// 池对象本身保留，下一次 Dial 按需重建条目。
func (v *VLESS) ResetNetwork() { _ = v.Close() }

// ResetNetwork 收掉 MUX.Cool 流池与 XHTTP 池；两者都是"清空后按需重建"。
func (v *VMess) ResetNetwork() { _ = v.Close() }

// ResetNetwork 把 WireGuard 退回"未启动"状态：关设备与外层 bind、清掉解析出来的
// endpoint 与缓存错误，但不置 closed —— 下一次 Dial/OpenUDP 会重新解析域名
// （换网后 CDN/双栈可能给出不同 IP）并拉起一条全新的隧道。
func (w *WireGuard) ResetNetwork() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return
	}
	if w.dev != nil {
		w.dev.Close() // 内部会关 bind
		w.dev = nil
	}
	if w.bind != nil {
		_ = w.bind.shutdown()
		w.bind = nil
	}
	w.net = nil
	w.endpoint = netip.AddrPort{}
	w.started = false
	w.startErr = nil // 上次失败可能正是旧网络造成的，允许重新尝试
}
