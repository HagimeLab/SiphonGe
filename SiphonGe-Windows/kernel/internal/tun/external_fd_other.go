//go:build !android

package tun

// ExternalFD 表示 TUN 设备是否来自"外部注入的 fd"。非 Android 平台没有这条路径，
// PUT /tun/fd 会明确拒绝，而不是把任意 fd 当成网卡。
const ExternalFD = false
