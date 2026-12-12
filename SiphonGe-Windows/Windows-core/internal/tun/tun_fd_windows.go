//go:build windows

// Windows 端走原生 WinTun（见 tun_windows.go）：网卡、地址、路由、DNS 全由内核自己建。
// 因此这里没有"平台层先建网卡、再把 fd 交进来"的路径，只保留同名入口让
// -tun-fd / PUT /tun/fd 这类调用编译得过，并在运行时明确失败关闭。
package tun

import "errors"

// ExternalFD 在 Windows 恒为 false：TUN 设备由内核自己创建，不来自外部 fd。
// 控制面据此拒绝 PUT /tun/fd 热替换（见 cmd/siphonge-core/tunctl.go）。
const ExternalFD = false

// AttachFD 在 Windows 上明确拒绝，不做"任意 fd 当网卡"的危险猜测。
func AttachFD(int) error {
	return errors.New("Windows 走原生 WinTun，不接受外部 fd（-tun-fd / PUT /tun/fd 仅外部 fd 平台可用）")
}
