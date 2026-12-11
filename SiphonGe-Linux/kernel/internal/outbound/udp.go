package outbound

import (
	"context"
	"fmt"
	"net"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/HagimeLab/SiphonGe/internal/netx"
)

// UDPSession 是一条面向多目标的 UDP 会话。
// 之所以不直接用 net.PacketConn，是因为代理协议的 UDP 目标地址是随包携带的，
// 不能靠"先 connect 再读写"那一套。
type UDPSession interface {
	WriteTo(p []byte, addr string) error
	ReadFrom(p []byte) (int, string, error)
	SetReadDeadline(t time.Time) error
	Close() error
}

// UDPOutbound 是支持 UDP 转发的出站。没实现这个接口的出站收到 UDP 请求时由入站直接丢弃。
type UDPOutbound interface {
	OpenUDP(ctx context.Context) (UDPSession, error)
}

// StreamUDPOutbound 标记"UDP 承载在自己到服务器的 TCP 流上"的出站：
// trojan 的 UDP ASSOCIATE、vless / vmess 的 UDP-over-stream。
//
// 为什么要单独标出来：relay 链的串联方式是"用前一跳的 TCP 隧道去连下一跳的服务器"，
// 只有这类出站的 UDP 会跟着注入的拨号函数走，穿过前置节点才是真穿过。ss 的裸 UDP、
// hy2/tuic 的 QUIC、wireguard 的隧道都不走注入的 TCP 拨号，放进链里就是绕过前置直连。
type StreamUDPOutbound interface {
	UDPOutbound
	// UDPOverStream 只是标记，没有运行时语义。
	UDPOverStream()
}

// ---- 直连 UDP ----

type directUDP struct {
	c *net.UDPConn

	mu    sync.Mutex
	cache map[string]*net.UDPAddr
}

func newDirectUDP() (*directUDP, error) {
	// 必须绑物理网卡：TUN 起来以后 /1 路由指向 TUN，
	// 一个裸 ListenUDP 发出去的包会被自己抓回来 → 递归 → 应用永远收不到回包。
	// （实测：NTP/UDP 到 198.19.x.x 直接超时，QUIC 一路重试到打满会话表。）
	c, err := netx.ListenUDP()
	if err != nil {
		return nil, err
	}
	return &directUDP{c: c, cache: make(map[string]*net.UDPAddr)}, nil
}

// OpenUDP 满足 UDPOutbound。
func (d *Direct) OpenUDP(ctx context.Context) (UDPSession, error) { return newDirectUDP() }

func (d *directUDP) WriteTo(p []byte, addr string) error {
	ua, err := d.resolve(addr)
	if err != nil {
		return err
	}
	_, err = d.c.WriteToUDP(p, ua)
	return err
}

func (d *directUDP) resolve(addr string) (*net.UDPAddr, error) {
	d.mu.Lock()
	if a, ok := d.cache[addr]; ok {
		d.mu.Unlock()
		return a, nil
	}
	d.mu.Unlock()

	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("解析 %s 失败: %w", addr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return nil, fmt.Errorf("解析 %s 失败: %w", addr, err)
	}
	var ip net.IP
	if p := net.ParseIP(host); p != nil {
		ip = p
	} else {
		// 域名走 netx.Lookup：注入了 DNS 引擎就享受 DoH/fallback-filter，
		// 没注入时退回绑物理网卡的 Resolve。绝不能用 net.ResolveUDPAddr——
		// 那是系统解析器，TUN 下会把域名查成假 IP（198.19.x.x）再往假 IP 发包。
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		addrs, rerr := netx.Lookup(ctx, host)
		if rerr != nil || len(addrs) == 0 {
			return nil, fmt.Errorf("解析 %s 失败: %v", host, rerr)
		}
		ip = net.IP(addrs[0].AsSlice())
	}
	a := &net.UDPAddr{IP: ip, Port: port}

	d.mu.Lock()
	d.cache[addr] = a
	d.mu.Unlock()
	return a, nil
}

func (d *directUDP) ReadFrom(p []byte) (int, string, error) {
	n, addr, err := d.c.ReadFromUDP(p)
	if err != nil {
		return 0, "", err
	}
	return n, addr.String(), nil
}

func (d *directUDP) SetReadDeadline(t time.Time) error { return d.c.SetReadDeadline(t) }
func (d *directUDP) Close() error                      { return d.c.Close() }

// ---- 小工具 ----

var errDeadline = os.ErrDeadlineExceeded
