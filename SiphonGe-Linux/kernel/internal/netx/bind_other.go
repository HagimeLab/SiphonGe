//go:build !windows && !android

package netx

import (
	"context"
	"net"
	"net/netip"
	"time"
)

// 非 Windows 平台不做网卡绑定：TUN 只在 Windows 上实现，这里给同签名空实现，
// 保证 go build ./... 在任何平台都能过。

func BindToInterface(int) {}

func BoundInterface() int { return 0 }

func Dialer(timeout time.Duration) net.Dialer {
	return net.Dialer{
		Timeout: timeout,
		Resolver: &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
				if f := resolverDial(); f != nil {
					return f(ctx, network, address)
				}
				d := net.Dialer{Timeout: 5 * time.Second}
				return d.DialContext(ctx, network, address)
			},
		},
	}
}

func ListenUDP() (*net.UDPConn, error) {
	return net.ListenUDP("udp", nil)
}

// ListenUDP6 强制 IPv6（WireGuard 的 endpoint 可能是 v6）。
func ListenUDP6() (*net.UDPConn, error) {
	return net.ListenUDP("udp6", nil)
}

// Resolve 非 Windows 下直接用系统解析器（没有 TUN 自环问题）。
func Resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{ip}, nil
	}
	NoteSelfHost(host) // 与 Windows 侧保持一致：内核自己的域名不进 fake-ip
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}
