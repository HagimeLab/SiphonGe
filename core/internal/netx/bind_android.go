//go:build android

package netx

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"time"
)

// Android 上没有"绑网卡"这回事：VPN 起来以后，本进程的 socket 默认也会被路由回 TUN，
// 于是"节点流量进 TUN → TUN 再拨节点 → 自己咬自己"在 Android 上表现为
// 死循环 + 流量原地打转。Android 的正确解法是 VpnService.protect(fd)：
// 把 socket 的 fd 交给系统，系统就把它从 VPN 路由里摘出来。
//
// 这件事只能由 Java 侧做（protect 是 VpnService 的实例方法），所以这里只留一个
// 回调钩子，由 VpnService 启动时 SetProtect 注入。没注入时（纯内核态测试）什么也不做。

var (
	protectMu sync.RWMutex
	protectFn func(fd int) bool

	dnsMu  sync.RWMutex
	dnsSrv = "223.5.5.5:53"
)

// SetProtect 注入 VpnService.protect 的 Go 侧回调：返回 false 表示系统拒绝接管该 fd。
func SetProtect(f func(fd int) bool) {
	protectMu.Lock()
	protectFn = f
	protectMu.Unlock()
}

// SetDNSServer 指定内核自己解析域名时用的上游 DNS（"1.1.1.1" 或 "1.1.1.1:53"）。
//
// Android 的 /etc/resolv.conf 不存在，Go 的解析器会退回 127.0.0.1:53（实测报
// `lookup www.baidu.com on [::1]:53: read: connection refused`），所以必须自带上游。
func SetDNSServer(addr string) {
	if addr == "" {
		return
	}
	if _, _, err := net.SplitHostPort(addr); err != nil {
		addr = net.JoinHostPort(addr, "53")
	}
	dnsMu.Lock()
	dnsSrv = addr
	dnsMu.Unlock()
}

func protect(fd int) {
	protectMu.RLock()
	f := protectFn
	protectMu.RUnlock()
	if f != nil {
		f(fd)
	}
}

// BindToInterface / BoundInterface 在 Android 上无意义，保留同签名给共用代码调用。
func BindToInterface(int) {}

func BoundInterface() int { return 0 }

func control(network, address string, c syscall.RawConn) error {
	protectMu.RLock()
	has := protectFn != nil
	protectMu.RUnlock()
	if !has {
		return nil
	}
	var serr error
	if err := c.Control(func(fd uintptr) { protect(int(fd)) }); err != nil {
		serr = err
	}
	return serr
}

// Dialer 返回"每个 socket 都 protect 过 + 自带上游解析器"的 dialer。
func Dialer(timeout time.Duration) net.Dialer {
	return net.Dialer{
		Timeout: timeout,
		Control: control,
		Resolver: &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
				if f := resolverDial(); f != nil {
					return f(ctx, network, "")
				}
				dnsMu.RLock()
				srv := dnsSrv
				dnsMu.RUnlock()
				d := net.Dialer{Timeout: 5 * time.Second, Control: control}
				return d.DialContext(ctx, "udp", srv)
			},
		},
	}
}

// ListenUDP 创建一个 protect 过的 UDP socket（QUIC/Hysteria2/直连 UDP 用）。
func ListenUDP() (*net.UDPConn, error) {
	lc := net.ListenConfig{Control: control}
	pc, err := lc.ListenPacket(context.Background(), "udp4", ":0")
	if err != nil {
		return nil, err
	}
	return pc.(*net.UDPConn), nil
}

// ListenUDP6 同上，强制 IPv6（WireGuard 的 endpoint 可能是 v6）。
func ListenUDP6() (*net.UDPConn, error) {
	lc := net.ListenConfig{Control: control}
	pc, err := lc.ListenPacket(context.Background(), "udp6", ":0")
	if err != nil {
		return nil, err
	}
	return pc.(*net.UDPConn), nil
}

// Resolve 解析域名，走自带上游 + protect 过的 socket。
//
// Android 上这是比 Windows 更要紧的安全阀：不 protect 的解析 socket 会被自己的
// VPN 抓走，而 TUN 转发又要求先解析节点域名——直接成环。
func Resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{ip}, nil
	}
	NoteSelfHost(host)
	d := Dialer(5 * time.Second)
	return d.Resolver.LookupNetIP(ctx, "ip", host)
}
