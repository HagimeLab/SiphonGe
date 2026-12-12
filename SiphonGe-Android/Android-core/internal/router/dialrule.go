package router

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"sync"

	"github.com/HagimeLab/SiphonGe/internal/rule"
)

// DialByRules 按 rules 把一条连接拨出去（dns.respect-rules 用）。
//
// 与 TUNBridge / 入站的区别：这里没有真实的"入站连接"，只是内核自发的一条出站，
// 所以 SrcIP / SrcPort 留空，Inbound 标成 DNS——IN-TYPE 规则可以显式匹配或排除它。
//
// 目标写域名时规则按域名匹配（这正是 respect-rules 的意义：DoH 域名能命中
// DOMAIN-SUFFIX 规则走代理），写 IP 时填 DstIP 让 GEOIP / IP-CIDR 生效。
func (r *Router) DialByRules(ctx context.Context, network, addr string) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	port, _ := strconv.Atoi(portStr)
	c := &rule.Ctx{Network: network, Host: host, DstPort: uint16(port), Inbound: "DNS"}
	if ip, err := netip.ParseAddr(host); err == nil {
		fillDst(c, ip)
		c.Host = ""
	}
	ls, _ := r.Decide(c)
	if ls == nil {
		return nil, fmt.Errorf("没有可用出站")
	}
	conn, err := ls.OB.Dial(ctx, network, addr)
	if err != nil {
		ls.Release()
		return nil, fmt.Errorf("%s: %w", ls.OB.Tag(), err)
	}
	// 租约必须活到连接关闭：持有快照引用，热重载时不会把在用的出站提前回收。
	return &leaseConn{Conn: conn, release: ls.Release}, nil
}

// leaseConn 把"关闭连接"和"归还快照租约"绑一起，且只释放一次。
type leaseConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *leaseConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.release)
	return err
}
