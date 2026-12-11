//go:build android

package tun

// ExternalFD 表示这个平台上的 TUN 设备来自"外部注入的 fd"（VpnService.establish），
// 因此支持运行期热替换（PUT /tun/fd）。Windows 的 TUN 是内核 WinTun 适配器，没有这回事。
const ExternalFD = true
