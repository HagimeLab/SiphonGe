//go:build !windows

// Package procinfo 在非 Windows 平台上没有等价物（Linux 有 SO_PEERCRED、macOS 有
// LOCAL_PEERPID，但本项目只发 Windows 版本），这里只提供占位实现，
// 让上层的调用点不用到处加 build tag。
package procinfo

import "net/netip"

func LookupTCP(netip.AddrPort) (string, bool) { return "", false }

func LookupUDP(netip.AddrPort) (string, bool) { return "", false }
