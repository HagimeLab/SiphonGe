//go:build !windows

package platform

import "net/netip"

// 非 Windows 平台桩：保证 GOOS=linux/darwin 的 go build ./... 通过。
// 这些函数不应在运行时被调用（internal/tun 的非 Windows 实现走自己的路径）。

func Interfaces() ([]Interface, error) { return nil, ErrUnsupported }

func DefaultRoutes() ([]Route, error) { return nil, ErrUnsupported }

func AddRoute(ifIndex uint32, p netip.Prefix, nextHop netip.Addr, metric uint32) error {
	return ErrUnsupported
}

func DelRoutes(ifIndex uint32, p netip.Prefix) (int, error) { return 0, ErrUnsupported }

func LUIDFromIndex(idx uint32) (uint64, error) { return 0, ErrUnsupported }
