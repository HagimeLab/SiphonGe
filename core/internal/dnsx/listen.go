package dnsx

// dns.listen：独立 UDP/TCP DNS 服务（mihomo 的 `dns.listen`）。
//
// 与 TUN 内联 :53 的区别只在"入口"：TUN 侧是劫持/解析路径，这里是给局域网或
// 本机应用直连的普通 DNS 服务器（`dig @127.0.0.1 -p 1053 example.com`）。
// 解析逻辑完全复用同一个 Resolver，所以缓存、hosts、policy、fallback、fake-ip 一致。
//
// 两个必须守住的点：
//
//  1. Resolver 每条查询现取，不在 Accept/ReadFrom 时把引擎指针缓存到循环外。
//     否则热重载后会有一条 Established TCP 连接、或一个 UDP 事件循环继续用旧引擎，
//     表现为"改了 dns: 但一部分查询还是老答案"。
//  2. 改端口/地址时先关旧 listener 再绑新的（地址相同端口不同、或端口相同地址不同
//     都会撞 address already in use），见 Server 的重建由调用方串行化。

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"
)

// 帧与超时参数与 TUN 的 TCP DNS 保持一致（客户端重试窗口同样是秒级）。
const (
	listenTCPMaxMsg     = 4096
	listenTCPIdle       = 10 * time.Second
	listenTCPMaxQueries = 64
	listenUDPBuf        = 4096
	listenMaxInflight   = 256 // UDP 并发上限：超了直接丢（DNS 客户端本来会重试）
)

// Resolver 是 dns.listen 需要的最小能力面：*Engine 与门面的热重载代理都满足它。
type Resolver interface {
	Resolve(ctx context.Context, q []byte, dst netip.AddrPort) ([]byte, Source)
}

// Server 是一个运行中的 dns.listen 实例（UDP + TCP 同端口）。
type Server struct {
	addr     string
	resolver Resolver
	logf     func(string, ...any)

	udp *net.UDPConn
	tcp net.Listener
	sem chan struct{}

	wg     sync.WaitGroup
	mu     sync.Mutex
	closed bool
}

// StartListen 在 addr（"127.0.0.1:1053" / ":1053"）上起 UDP + TCP 两个监听。
// 任一失败会把已经绑上的那个关掉再返回错误，不留半开的监听。
// addr 为空返回 (nil, nil)：表示"没配置就不监听"，不是错误。
func StartListen(addr string, r Resolver, logf func(string, ...any)) (*Server, error) {
	if addr == "" {
		return nil, nil
	}
	if r == nil {
		return nil, errors.New("dns.listen: resolver 为空")
	}
	if logf == nil {
		logf = func(string, ...any) {}
	}
	s := &Server{addr: addr, resolver: r, logf: logf, sem: make(chan struct{}, listenMaxInflight)}

	// UDP 先绑：它是最常用的入口；TCP 绑不上时回滚 UDP。
	ua, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, fmt.Errorf("dns.listen: 解析地址 %q: %w", addr, err)
	}
	uc, err := net.ListenUDP("udp", ua)
	if err != nil {
		return nil, fmt.Errorf("dns.listen: UDP %s: %w", addr, err)
	}
	tl, err := net.Listen("tcp", tcpAddrFor(addr, uc))
	if err != nil {
		_ = uc.Close()
		return nil, fmt.Errorf("dns.listen: TCP %s: %w", addr, err)
	}
	s.udp, s.tcp = uc, tl
	logf("[DNS] listen 已启动 %s（UDP+TCP）", uc.LocalAddr().String())

	s.wg.Add(2)
	go s.serveUDP()
	go s.serveTCP()
	return s, nil
}

// Addr 返回实际绑定的地址（端口写 0 时可用来拿真实端口）。
func (s *Server) Addr() string {
	if s == nil || s.udp == nil {
		return ""
	}
	return s.udp.LocalAddr().String()
}

// Close 幂等关闭两个监听并等待在途查询退出。
// 注意：不等"正在向上游发查询"的 goroutine 无限期结束，但每条查询有自己的超时。
func (s *Server) Close() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	uc, tl := s.udp, s.tcp
	s.mu.Unlock()

	var err error
	if uc != nil {
		if e := uc.Close(); e != nil && !errors.Is(e, net.ErrClosed) {
			err = e
		}
	}
	if tl != nil {
		if e := tl.Close(); e != nil && !errors.Is(e, net.ErrClosed) {
			err = e
		}
	}
	s.wg.Wait()
	s.logf("[DNS] listen 已停止 %s", s.addr)
	return err
}

func (s *Server) serveUDP() {
	defer s.wg.Done()
	buf := make([]byte, listenUDPBuf)
	for {
		n, src, err := s.udp.ReadFromUDPAddrPort(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			// EINVAL / ICMP 端口不可达之类：继续读，不要把整个监听带走。
			continue
		}
		if n < 12 {
			continue
		}
		q := make([]byte, n)
		copy(q, buf[:n])

		select {
		case s.sem <- struct{}{}:
		default:
			continue // 打满：丢掉这一包，让客户端重试，别在这里无界堆 goroutine
		}
		s.wg.Add(1)
		go func(q []byte, src netip.AddrPort) {
			defer s.wg.Done()
			defer func() { <-s.sem }()
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			// 每条查询现取 resolver：热重载后立刻走新引擎、新缓存。
			resp, _ := s.resolver.Resolve(ctx, q, src)
			if resp == nil {
				resp = ServFail(q)
			}
			if resp == nil || len(resp) > listenUDPBuf {
				return
			}
			_, _ = s.udp.WriteToUDPAddrPort(resp, src)
		}(q, src)
	}
}

func (s *Server) serveTCP() {
	defer s.wg.Done()
	for {
		c, err := s.tcp.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		s.wg.Add(1)
		go func(c net.Conn) {
			defer s.wg.Done()
			defer c.Close()
			s.stream(c)
		}(c)
	}
}

// stream 是 DNS over TCP 的 2 字节长度前缀帧循环（与 TUN 侧口径一致）。
// 循环内每条查询都现取 resolver，所以同一条 Established 连接在热重载后会落到新引擎。
func (s *Server) stream(rw net.Conn) {
	var hdr [2]byte
	for i := 0; i < listenTCPMaxQueries; i++ {
		_ = rw.SetReadDeadline(time.Now().Add(listenTCPIdle))
		if _, err := io.ReadFull(rw, hdr[:]); err != nil {
			return
		}
		n := int(binary.BigEndian.Uint16(hdr[:]))
		if n < 12 || n > listenTCPMaxMsg {
			return // 长度非法：直接关连接，不按这个长度分配缓冲
		}
		q := make([]byte, n)
		if _, err := io.ReadFull(rw, q); err != nil {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		resp, _ := s.resolver.Resolve(ctx, q, remoteAddrPort(rw))
		cancel()
		if resp == nil {
			resp = ServFail(q)
		}
		if resp == nil || len(resp) > listenTCPMaxMsg {
			return
		}
		out := make([]byte, 2+len(resp))
		binary.BigEndian.PutUint16(out[:2], uint16(len(resp)))
		copy(out[2:], resp)
		_ = rw.SetWriteDeadline(time.Now().Add(listenTCPIdle))
		if _, err := rw.Write(out); err != nil {
			return
		}
	}
}

// tcpAddrFor 让 TCP 监听和 UDP 落在同一端口。
// 端口写 0 时 UDP 已经拿到一个临时端口，TCP 必须跟着用它，否则两端端口不同，
// Addr() 报出来的地址只有 UDP 能连（实测就是这个表现）。
func tcpAddrFor(orig string, uc *net.UDPConn) string {
	host, _, err := net.SplitHostPort(orig)
	if err != nil {
		return orig
	}
	la, ok := uc.LocalAddr().(*net.UDPAddr)
	if !ok {
		return orig
	}
	if _, port, err := net.SplitHostPort(orig); err == nil && port != "0" {
		return orig
	}
	return net.JoinHostPort(host, fmt.Sprint(la.Port))
}

func remoteAddrPort(c net.Conn) netip.AddrPort {
	if a, ok := c.RemoteAddr().(*net.TCPAddr); ok {
		if ap, ok := netip.AddrFromSlice(a.IP); ok {
			return netip.AddrPortFrom(ap.Unmap(), uint16(a.Port))
		}
	}
	return netip.AddrPort{}
}
