package dnsx

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"
)

// proxy-server-nameserver 的落地：把 Go 的 net.Resolver 查询转给这组上游。
//
// 为什么需要它：respect-rules 打开后，nameserver 的连接要按 rules 走（可能走代理），
// 而代理节点自己的域名（trojan 的 server: node.example.com）如果也用这组 DNS 解析，
// 就会"解析节点域名 → 走代理 → 代理要先连节点"死循环。proxy-server-nameserver
// 是这类域名的专用上游，永远直连（绑物理网卡 / VpnService protect），不参与 rules。
//
// Go 的 net.Resolver 只要求 Dial 返回一个"连着 DNS 服务器"的 net.Conn，之后在里面做
// 标准 DNS 消息交换。这里就用它做协议适配：Write 收一条查询 → 交给引擎的上游 →
// Read 返回应答。TCP 重试（响应被截断时 Go 会改用 TCP）明确不支持：这条路径只解析
// 少量节点域名，UDP 够用，截断概率接近 0，真发生了就报错而不是静默换一条链路。

// ProxyResolverDial 满足 net.Resolver.Dial 的签名。
//
// 传入的 ctx 是**这次查询**的 ctx，必须带进连接：调用方取消（查询超时、
// 热重载、换网重置）时，正在等的上游应答要能被立刻打断，而不是等满
// upstreamTimeout。
func (e *Engine) ProxyResolverDial(ctx context.Context, network, _ string) (net.Conn, error) {
	switch network {
	case "tcp", "tcp4", "tcp6":
		return nil, errors.New("dnsx: proxy-server-nameserver 不支持 TCP 重试（应答被截断）")
	}
	return &resolverConn{e: e, ctx: ctx}, nil
}

// proxyUps 返回解析代理服务器域名用的上游：
// 优先 proxy-server-nameserver，没配时退回 nameserver（并在启动期告警提示成环风险）。
// tunnel:// 必须排除：它本身就是"走当前节点"，用来解析节点域名必然成环。
func (e *Engine) proxyUps() []*upstream {
	list := e.proxyPrim
	if len(list) == 0 {
		list = e.prim
	}
	out := make([]*upstream, 0, len(list))
	for _, u := range list {
		if u.spec.Scheme == "tunnel" {
			continue
		}
		out = append(out, u)
	}
	return out
}

// resolverConn 是一条"假连接"：Write 一条 DNS 查询就立刻拿回一条应答，Read 把它吐出来。
// Go 的解析器在这个连接上串行收发，一把锁就够（并发查询是不同连接）。
//
// 锁的纪律：**不能**持着 mu 跑上游查询。否则 Close() 会卡在锁上，取消传播
// 不及时，极端情况下与写方互等。现在 Write 只在读写状态时持锁，等待期间把
// 当前查询的 cancel 挂在连接上，Close 取出来直接调。
type resolverConn struct {
	e   *Engine
	ctx context.Context // Dial 传进来的查询 ctx，可为 nil
	mu  sync.Mutex

	gen    uint64             // 写代次：迟到的旧 Write 不覆盖新结果
	cancel context.CancelFunc // 当前在飞查询的 cancel，Close 用它打断

	resp     []byte
	off      int
	err      error
	deadline time.Time
	closed   bool
}

func (c *resolverConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return 0, net.ErrClosed
	}
	if len(p) < 12 {
		c.mu.Unlock()
		return len(p), nil
	}
	c.resp, c.off, c.err = nil, 0, nil

	q := append([]byte(nil), p...)
	timeout := upstreamTimeout
	if !c.deadline.IsZero() {
		if left := time.Until(c.deadline); left < timeout {
			timeout = left
		}
	}
	if timeout <= 0 {
		c.err = errors.New("dnsx: 解析代理服务器域名超时")
		c.mu.Unlock()
		return 0, c.err
	}
	parent := c.ctx
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	c.gen++
	gen := c.gen
	c.cancel = cancel
	c.mu.Unlock()

	resp, _ := c.e.race(ctx, q, netip.AddrPort{}, c.e.proxyUps())
	ctxErr := ctx.Err()
	cancel()

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.gen == gen {
		c.cancel = nil
	}
	if c.closed {
		return 0, net.ErrClosed
	}
	if c.gen != gen {
		return len(p), nil // 已被更新的 Write 取代
	}
	if resp == nil {
		if ctxErr != nil {
			c.err = fmt.Errorf("dnsx: 解析代理服务器域名被取消: %w", ctxErr)
		} else {
			c.err = errors.New("dnsx: proxy-server-nameserver 无应答")
		}
		return 0, c.err
	}
	c.resp = resp
	return len(p), nil
}

func (c *resolverConn) Read(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.err != nil {
		return 0, c.err
	}
	if c.off >= len(c.resp) {
		return 0, io.EOF
	}
	n := copy(p, c.resp[c.off:])
	c.off += n
	return n, nil
}

func (c *resolverConn) Close() error {
	c.mu.Lock()
	c.closed = true
	cancel := c.cancel
	c.cancel = nil
	c.mu.Unlock()
	// 锁外取消：Close 不能因为"写方正持锁等上游"而卡住。
	if cancel != nil {
		cancel()
	}
	return nil
}

// LocalAddr / RemoteAddr 只做占位：Go 解析器不打日志、不做地址判断。
func (c *resolverConn) LocalAddr() net.Addr  { return fakeAddr("proxy-dns") }
func (c *resolverConn) RemoteAddr() net.Addr { return fakeAddr("proxy-dns") }

func (c *resolverConn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	c.deadline = t
	c.mu.Unlock()
	return nil
}

func (c *resolverConn) SetReadDeadline(t time.Time) error  { return c.SetDeadline(t) }
func (c *resolverConn) SetWriteDeadline(t time.Time) error { return c.SetDeadline(t) }

type fakeAddr string

func (a fakeAddr) Network() string { return "dns" }
func (a fakeAddr) String() string  { return string(a) }
