//go:build windows

package netx

import (
	"context"
	"net"
	"net/netip"
	"os"
	"runtime/debug"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

// IP_UNICAST_IF / IPV6_UNICAST_IF：Windows 上把 socket 绑到指定网卡的"轻量"做法。
// 不开 TUN 时这套东西完全不生效，开 TUN 后它保证**本进程自己的流量不回到 TUN 里**
// （否则节点流量进 TUN → TUN 再拨节点 → 自己咬自己）。
const (
	ipUnicastIF   = 31
	ipv6UnicastIF = 31
)

var bindIfIndex atomic.Int32

// bindLogged 只打第一次绑定的结果：TUN 下出站被 /1 抓进隧道时，这是唯一能看出
// "绑定到底有没有生效"的现场信息。
var bindLogged atomic.Bool

// BindToInterface 指定本进程出站 socket 绑定的网卡索引；0 表示不绑定。
func BindToInterface(idx int) { bindIfIndex.Store(int32(idx)) }

// BoundInterface 返回当前绑定的网卡索引。
func BoundInterface() int { return int(bindIfIndex.Load()) }

func htonl(v uint32) uint32 {
	return v<<24 | (v&0xff00)<<8 | (v>>8)&0xff00 | v>>24
}

// control 在 socket 创建后立刻打上网卡绑定。
//
// 字节序：IPv4 的 IP_UNICAST_IF **必须**是网络字节序（htonl）。
// 实测对照（同一台机器、不开 TUN）：主机字节序直接报
// `The requested address is not valid in its context`，网络字节序正常收发。
func control(network, address string, c syscall.RawConn) error {
	idx := uint32(bindIfIndex.Load())
	if idx == 0 {
		return nil
	}
	// 回环地址不需要（也不允许）绑物理网卡：Windows 上给回环目的地设 IP_UNICAST_IF，
	// connect 直接报 `The requested address is not valid in its context`。
	// 而 127.0.0.0/8 本来就不会被 TUN 抓走，绑了纯属自找失败。
	if isLoopbackTarget(address) {
		return nil
	}
	v6 := strings.HasSuffix(network, "6") || strings.HasPrefix(address, "[")
	var serr error
	err := c.Control(func(fd uintptr) {
		h := windows.Handle(fd)
		set4 := func() error {
			return windows.SetsockoptInt(h, windows.IPPROTO_IP, ipUnicastIF, int(htonl(idx)))
		}
		set6 := func() error {
			// IPv6 用主机字节序
			return windows.SetsockoptInt(h, windows.IPPROTO_IPV6, ipv6UnicastIF, int(idx))
		}
		if v6 {
			serr = set6()
			return
		}
		serr = set4()
		if serr == windows.WSAEINVAL {
			// 双栈 socket 上设 IPv4 选项会被拒（EINVAL）：退回 IPv6 选项，别让整个拨号失败
			serr = set6()
		}
	})
	if err != nil {
		return err
	}
	if bindLogged.CompareAndSwap(false, true) {
		println("[BIND] 首次网卡绑定 network=" + network + " addr=" + address +
			" idx=" + itoa(int(idx)) + " err=" + errString(serr))
	}
	return serr
}

func errString(err error) string {
	if err == nil {
		return "nil"
	}
	return err.Error()
}

// isLoopbackTarget 判断 dial 目的地址是不是回环（"127.0.0.1:80" / "[::1]:80"）。
func isLoopbackTarget(address string) bool {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		host = strings.Trim(address, "[]")
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	return ip.IsLoopback()
}

func itoa(v int) string {
	if v == 0 {
		return "0"
	}
	neg := v < 0
	if neg {
		v = -v
	}
	var b [20]byte
	i := len(b)
	for v > 0 {
		i--
		b[i] = byte('0' + v%10)
		v /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}

// Dialer 返回一个"带网卡绑定 + 自带解析器"的 dialer。
//
// 解析器必须也走绑定：TUN 起来以后，普通 DNS 查询会进 TUN → 出站 → 又要解析节点域名 → 递归。
// 让解析 socket 直接走物理网卡，链条就断在这里。
func Dialer(timeout time.Duration) net.Dialer {
	return net.Dialer{
		Timeout: timeout,
		Control: control,
		Resolver: &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
				if f := resolverDial(); f != nil {
					// proxy-server-nameserver：解析代理服务器域名专用（不参与 rules）
					return f(ctx, network, address)
				}
				if dnsTrace {
					println("[DNS TRACE] 出站解析 →", network, address)
				}
				d := net.Dialer{Control: control}
				return d.DialContext(ctx, network, address)
			},
		},
	}
}

// ListenUDP 创建一个绑定到物理网卡的 UDP socket（QUIC/Hysteria2/直连 UDP 用）。
//
// 必须显式用 "udp4"：用 "udp" 时 Windows 上 Go 会建双栈 socket（AF_INET6），
// 在它上面设 IPPROTO_IP 的 IP_UNICAST_IF 直接返回 WSAEINVAL，
// 报错是 `listen udp :0: An invalid argument was supplied`。
// 实测后果：TUN 下所有 DIRECT UDP 全部打不开（NTP/QUIC 直接超时）。
func ListenUDP() (*net.UDPConn, error) {
	lc := net.ListenConfig{Control: control}
	pc, err := lc.ListenPacket(context.Background(), "udp4", ":0")
	if err != nil {
		return nil, err
	}
	return pc.(*net.UDPConn), nil
}

// ListenUDP6 是 ListenUDP 的 IPv6 版本（WireGuard 的 endpoint 可能是 v6）。
// 必须显式 "udp6"：control 里对 v6 走的是 IPV6_UNICAST_IF（主机字节序）。
func ListenUDP6() (*net.UDPConn, error) {
	lc := net.ListenConfig{Control: control}
	pc, err := lc.ListenPacket(context.Background(), "udp6", ":0")
	if err != nil {
		return nil, err
	}
	return pc.(*net.UDPConn), nil
}

// Resolve 解析域名，且解析流量走物理网卡。
//
// 这个函数是 TUN 模式的安全阀：TUN 起来以后 net.DefaultResolver 的 DNS 查询会进 TUN，
// 而 TUN 转发又必须靠出站拨号，节点域名要靠 DNS 解析——直接成环。
// 实测过一次：hy2 节点用 net.DefaultResolver 解析域名，1.6 万个 UDP socket/秒、
// 内存 1.9GB、CPU 打满。所有"内核自己解析域名"的地方都必须走这里。
func Resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{ip}, nil
	}
	// 登记成"内核自己的域名"：TUN 的 fake-ip 必须绕开它，否则解析结果可能是假 IP，
	// 拨号去连假 IP 必然 i/o timeout（实测 TUN + fake-ip 下 600/627 次失败都是这个）。
	NoteSelfHost(host)
	if dnsTrace {
		n := atomic.AddInt64(&dnsCalls, 1)
		if n%500 == 1 {
			debug.PrintStack()
			println("[DNS TRACE] 第", n, "次解析:", host)
		}
	}
	d := Dialer(5 * time.Second)
	return d.Resolver.LookupNetIP(ctx, "ip", host)
}

var (
	dnsTrace = os.Getenv("PV_DNS_TRACE") != ""
	dnsCalls int64
)
