//go:build windows

package tun

import "testing"

// 升级兼容：机器上先有旧版 pv-tun，新版必须仍然认成自己，
// 否则 otherTunnel() 会把残留实例当成"别人的 TUN"而拒绝启动。
func TestIsOwnAdapterName(t *testing.T) {
	cases := []struct {
		name string
		want bool
	}{
		{"siphonmi", true},
		{"siphonmi 2", true},
		{"siphonmi 13", true},
		{"pv-tun", true},
		{"pv-tun 2", true},
		{"Ethernet", false},
		{"WLAN", false},
		{"Meta Tunnel", false},
		{"WireGuard Tunnel", false},
		{"siphonmix", false},  // 裸前缀会误判，必须是本名或 " 数字"
		{"pv-tunnel", false},  // 同上
		{"siphonmi x", false}, // 后缀不是数字
		{"siphonmi ", false},  // 只有空格不算重名
		{"mypv-tun", false},   // 前缀位置不对
		{"", false},
	}
	for _, c := range cases {
		if got := isOwnAdapterName(c.name); got != c.want {
			t.Errorf("isOwnAdapterName(%q) = %v, want %v", c.name, got, c.want)
		}
	}
}

// 过滤链路：默认路由 → 网卡 → 是不是别人的 TUN。
// 用纯函数覆盖，不依赖真实网卡、管理员权限和系统环境。
func TestForeignTunnelName(t *testing.T) {
	// 自家 Wintun 的描述都是 "WireGuard Tunnel"，只看描述分不出敌我，
	// 所以必须靠 FriendlyName（别名）。
	ownWintun := adapterInfo{Index: 90, Desc: "WireGuard Tunnel", Name: "siphonmi"}
	oldWintun := adapterInfo{Index: 89, Desc: "WireGuard Tunnel", Name: "pv-tun"}
	oldRenamed := adapterInfo{Index: 88, Desc: "WireGuard Tunnel", Name: "pv-tun 2"}
	clash := adapterInfo{Index: 87, Desc: "WireGuard Tunnel", Name: "Meta Tunnel"}
	wlan := adapterInfo{Index: 12, Desc: "Intel(R) Wi-Fi 6E AX211 160MHz", Name: "WLAN"}
	eth := adapterInfo{Index: 8, Desc: "Realtek PCIe GbE Family Controller", Name: "Ethernet"}

	cases := []struct {
		title string
		list  []adapterInfo
		want  string
		ok    bool
	}{
		{"只有自家", []adapterInfo{ownWintun}, "", false},
		{"自有后跟物理网卡", []adapterInfo{ownWintun, wlan, eth}, "", false},
		{"升级：旧 pv-tun 仍算自己", []adapterInfo{oldWintun, wlan}, "", false},
		{"升级：旧 pv-tun 带重名后缀", []adapterInfo{oldRenamed}, "", false},
		{"别人的 Wintun", []adapterInfo{ownWintun, clash}, "Meta Tunnel", true},
		{"物理网卡不算 TUN", []adapterInfo{wlan, eth}, "", false},
		{"别名缺失时用描述兜底", []adapterInfo{{Index: 5, Desc: "pv-tun"}}, "", false},
		{"空列表", nil, "", false},
		{"只按第一个命中返回", []adapterInfo{clash, {Index: 86, Desc: "WireGuard Tunnel", Name: "Tailscale"}}, "Meta Tunnel", true},
	}
	for _, c := range cases {
		got, ok := foreignTunnelName(c.list)
		if ok != c.ok || got != c.want {
			t.Errorf("%s: foreignTunnelName() = (%q, %v), want (%q, %v)", c.title, got, ok, c.want, c.ok)
		}
	}
}
