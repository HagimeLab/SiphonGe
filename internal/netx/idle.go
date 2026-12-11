package netx

import (
	"net"
	"sync/atomic"
	"time"
)

// idleConn 给连接加空闲超时：每次读写前把 deadline 往后推 idle。
//
// 为什么不用固定 deadline：固定 deadline 会把正在传数据的连接也砍掉。
// 为什么只包"我们自己完全掌控"的那一侧（TUN 客户端连接、Mixed 入站客户端连接）：
// 出站侧各种协议包装（TLS / VMess / XHTTP / Mux）实现 SetDeadline 的语义各不相同
// （有的直接取消流、有的干脆是空实现），包在它们外面风险大于收益；入站侧一旦超时，
// 转发循环返回，两边的连接都会一起关掉。
type idleConn struct {
	net.Conn
	idle time.Duration
	last atomic.Int64 // 上次真正设置 deadline 的时间（UnixNano）
}

// WithIdle 返回带空闲超时的连接；c 为 nil 或 idle <= 0 时原样返回。
func WithIdle(c net.Conn, idle time.Duration) net.Conn {
	if c == nil || idle <= 0 {
		return c
	}
	return &idleConn{Conn: c, idle: idle}
}

func (c *idleConn) touch() {
	now := time.Now().UnixNano()
	last := c.last.Load()
	// 每隔 idle/4 才真正下一次 deadline，省掉热路径上的系统调用。
	// 跳过期间旧 deadline 仍然有效，最坏只是超时晚了 idle/4。
	if last != 0 && now-last < int64(c.idle)/4 {
		return
	}
	if !c.last.CompareAndSwap(last, now) {
		return
	}
	_ = c.Conn.SetDeadline(time.Now().Add(c.idle))
}

func (c *idleConn) Read(p []byte) (int, error) {
	c.touch()
	return c.Conn.Read(p)
}

func (c *idleConn) Write(p []byte) (int, error) {
	c.touch()
	return c.Conn.Write(p)
}

// CloseWrite 必须透传：Bidirectional 靠它做半关闭，丢了会让对端一直等，
// 只能等宽限期（Grace）到点强拆。
func (c *idleConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}
