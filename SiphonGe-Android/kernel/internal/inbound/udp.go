package inbound

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/HagimeLab/SiphonGe/internal/outbound"
	"github.com/HagimeLab/SiphonGe/internal/procinfo"
	"github.com/HagimeLab/SiphonGe/internal/rule"
	"github.com/HagimeLab/SiphonGe/internal/track"
)

// SOCKS5 UDP ASSOCIATE（RFC 1928 第 7 节）。
//
// 客户端先用 TCP 发 CMD=0x03 要一个中继地址，之后所有 UDP 包都发到那个地址，
// 包格式：[RSV 00 00][FRAG][ATYP][ADDR][PORT][DATA]。
// 这条 TCP 控制连接的生命周期就是这个 UDP 关联的生命周期 —— 客户端关掉它，我们就拆。
func (m *Mixed) serveUDPAssociate(c net.Conn) (int64, int64, error) {
	// 控制连接的生命周期就是整个关联：这里必须清掉入站握手期的绝对 deadline，
	// 否则 10 秒后关联会被自己掐断。
	_ = c.SetDeadline(time.Time{})
	lip := net.IP{127, 0, 0, 1}
	if ta, ok := c.LocalAddr().(*net.TCPAddr); ok {
		lip = ta.IP
	}
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: lip})
	if err != nil {
		_, _ = c.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return 0, 0, err
	}
	defer pc.Close()

	relayPort := pc.LocalAddr().(*net.UDPAddr).Port
	reply := []byte{0x05, 0x00, 0x00, 0x01}
	if v4 := lip.To4(); v4 != nil {
		reply = append(reply, v4...)
	} else {
		reply[3] = 0x04
		reply = append(reply, lip.To16()...)
	}
	reply = binary.BigEndian.AppendUint16(reply, uint16(relayPort))
	if _, err := c.Write(reply); err != nil {
		return 0, 0, err
	}

	var (
		clientAddr *net.UDPAddr
		clientMu   sync.Mutex
		upBytes    int64
		downBytes  int64
		statMu     sync.Mutex
	)

	sendToClient := func(addr string, payload []byte) {
		clientMu.Lock()
		ca := clientAddr
		clientMu.Unlock()
		if ca == nil {
			return
		}
		if _, err := pc.WriteToUDP(wrapSocks5UDP(addr, payload), ca); err == nil {
			statMu.Lock()
			downBytes += int64(len(payload))
			statMu.Unlock()
		}
	}

	pool := newUDPSessionPool(m, sendToClient)
	defer pool.closeAll()

	done := make(chan struct{})
	// 控制连接一旦关闭，整个关联结束
	go func() {
		_, _ = io.Copy(io.Discard, c)
		close(done)
	}()

	// 客户端 → 目标
	go func() {
		buf := make([]byte, 64<<10)
		for {
			n, src, err := pc.ReadFromUDP(buf)
			if err != nil {
				return
			}
			fresh := false
			clientMu.Lock()
			if clientAddr == nil {
				clientAddr = src
				fresh = true
			}
			locked := clientAddr
			clientMu.Unlock()
			if fresh {
				// 第一次收到包时才知道来源端口：用它补 SRC-IP/PORT 与 PROCESS-NAME
				pool.setSrc(locked)
			}
			if !locked.IP.Equal(src.IP) {
				continue // 防伪造：只认第一个发起方
			}
			dst, payload, err := parseSocks5UDP(buf[:n])
			if err != nil || len(payload) == 0 {
				continue
			}
			sess, err := pool.get(dst)
			if err != nil {
				if outbound.Debug {
					log.Printf("[udp 入站] 丢弃 %s: %v", dst, err)
				}
				continue
			}
			if err := sess.s.WriteTo(payload, dst); err != nil {
				// 写失败说明这条会话已经废了：必须摘掉，否则后面的包会一直写进死会话，
				// 表现为 UDP 静默不通直到客户端重开控制连接。
				pool.fail(sess)
				continue
			}
			if tc := sess.conn(dst); tc != nil {
				tc.AddUp(int64(len(payload)))
			}
			statMu.Lock()
			upBytes += int64(len(payload))
			statMu.Unlock()
		}
	}()

	<-done

	statMu.Lock()
	up, down := upBytes, downBytes
	statMu.Unlock()
	return up, down, nil
}

// udpSessionPool 按出站缓存 UDP 会话，一条关联内复用；并发首包只建一次。
type udpSessionPool struct {
	m        *Mixed
	onPacket func(addr string, payload []byte)

	// src 是这条关联第一个包的真实来源（客户端 UDP 套接字），
	// 用来补 SRC-IP/SRC-PORT 和 PROCESS-NAME。第一次收包时才确定。
	src netip.AddrPort

	mu       sync.Mutex
	sessions map[string]*pooledUDP
	// byDst 是「目的地址 → 会话」的路由记忆：同一关联里同一个目的的高 PPS 流量
	// 不再每包跑一次规则匹配 + 进程反查（udpRuleCtx 里带 procinfo.LookupUDP）。
	byDst  map[string]*pooledUDP
	nextID uint64
}

// pooledUDP 把会话、出站租约和身份绑在一起。id 用来判断"池里那条是不是我"，
// 避免旧会话的 readLoop 退出时把同名 key 上新建的会话误杀。
type pooledUDP struct {
	key string
	id  uint64
	src netip.AddrPort // 这条会话所属关联的来源，用于 PROcess/SRC 匹配
	s   outbound.UDPSession
	ls  *outbound.Lease

	// conns 是"目的地址 → 追踪条目"。会话按出站 tag 共享，一条会话会带多个目的地址，
	// 所以追踪条目按目的地址建，不能按会话建。
	mu    sync.Mutex
	conns map[string]*track.Conn
}

// trackDst 为这个目的地址登记一条追踪条目（已存在就只刷新选路结果）。
//
// 条目不带 closer：会话是共享的，面板上"关闭"这条只把它从列表里摘掉，
// 不会连带掐掉同一会话上别的目的地址。
func (ps *pooledUDP) trackDst(dst string, d *track.Decision) {
	ps.mu.Lock()
	if ps.conns == nil {
		ps.conns = make(map[string]*track.Conn)
	}
	tc, ok := ps.conns[dst]
	if !ok {
		tc = track.Default().Add(metaFromCtx(udpRuleCtx(dst, ps.src), "Socks5-UDP", d), nil)
		ps.conns[dst] = tc
	}
	ps.mu.Unlock()
	if ok && d != nil {
		tc.SetDecision(*d)
	}
}

func (ps *pooledUDP) conn(dst string) *track.Conn {
	ps.mu.Lock()
	tc := ps.conns[dst]
	ps.mu.Unlock()
	return tc
}

// dropAll 把这条会话上的追踪条目全部摘掉（会话本身已经或即将关闭）。
func (ps *pooledUDP) dropAll() {
	ps.mu.Lock()
	list := make([]*track.Conn, 0, len(ps.conns))
	for _, tc := range ps.conns {
		list = append(list, tc)
	}
	ps.conns = nil
	ps.mu.Unlock()
	for _, tc := range list {
		tc.Done()
	}
}

func newUDPSessionPool(m *Mixed, onPacket func(string, []byte)) *udpSessionPool {
	return &udpSessionPool{
		m:        m,
		onPacket: onPacket,
		sessions: make(map[string]*pooledUDP),
		byDst:    make(map[string]*pooledUDP),
	}
}

// setSrc 记下关联的真实来源（第一次收包时调用）。
func (p *udpSessionPool) setSrc(a *net.UDPAddr) {
	if a == nil {
		return
	}
	ip, ok := netip.AddrFromSlice(a.IP)
	if !ok {
		return
	}
	p.mu.Lock()
	p.src = netip.AddrPortFrom(ip.Unmap(), uint16(a.Port))
	p.mu.Unlock()
}

func (p *udpSessionPool) srcOf() netip.AddrPort {
	p.mu.Lock()
	s := p.src
	p.mu.Unlock()
	return s
}

func (p *udpSessionPool) get(dst string) (*pooledUDP, error) {
	// 快路径：这个目的已经路由过了，直接复用，不再跑规则匹配。
	p.mu.Lock()
	hit := p.byDst[dst]
	p.mu.Unlock()
	if hit != nil {
		return hit, nil
	}

	ls, d := p.m.route(udpRuleCtx(dst, p.srcOf()))
	if ls == nil {
		return nil, fmt.Errorf("没有可用出站")
	}
	ob := ls.OB
	uo, ok := ob.(outbound.UDPOutbound)
	if !ok {
		ls.Release()
		return nil, fmt.Errorf("出站 %s 不支持 UDP", ob.Tag())
	}
	key := ob.Tag()

	p.mu.Lock()
	if ps, ok := p.sessions[key]; ok {
		p.byDst[dst] = ps
		p.mu.Unlock()
		ls.Release()
		ps.trackDst(dst, d)
		return ps, nil
	}
	p.mu.Unlock()

	s, err := uo.OpenUDP(context.Background())
	if err != nil {
		ls.Release()
		return nil, err
	}
	p.mu.Lock()
	if ps, ok := p.sessions[key]; ok {
		p.byDst[dst] = ps
		p.mu.Unlock()
		_ = s.Close()
		ls.Release()
		ps.trackDst(dst, d)
		return ps, nil
	}
	p.nextID++
	ps := &pooledUDP{key: key, id: p.nextID, s: s, ls: ls, src: p.src}
	p.sessions[key] = ps
	p.byDst[dst] = ps
	p.mu.Unlock()

	ps.trackDst(dst, d)
	go p.readLoop(ps)
	return ps, nil
}

func (p *udpSessionPool) readLoop(ps *pooledUDP) {
	buf := make([]byte, 64<<10)
	for {
		n, addr, err := ps.s.ReadFrom(buf)
		if err != nil {
			// 读侧出错（连接断、对端关、会话被替换）同样要摘掉，否则会话永远留着
			p.evict(ps)
			return
		}
		if n == 0 {
			continue
		}
		p.onPacket(addr, buf[:n])
		// 回包地址与发包时写进去的 dst 同形（host:port）才能对上条目；
		// 对不上只是这一路的下行不计，不影响转发。
		if tc := ps.conn(addr); tc != nil {
			tc.AddDown(int64(n))
		}
	}
}

// fail 由调用方在 WriteTo 失败时调用。
func (p *udpSessionPool) fail(ps *pooledUDP) { p.evict(ps) }

// evict 摘掉失效会话并释放租约。只有 id 仍匹配时才动手。
func (p *udpSessionPool) evict(ps *pooledUDP) {
	if ps == nil {
		return
	}
	p.mu.Lock()
	cur, ok := p.sessions[ps.key]
	if !ok || cur != ps {
		p.mu.Unlock()
		return
	}
	delete(p.sessions, ps.key)
	// 目的地址记忆一并清掉，否则后面来的包会继续命中这条已关闭的会话。
	for dst, v := range p.byDst {
		if v == ps {
			delete(p.byDst, dst)
		}
	}
	p.mu.Unlock()
	ps.dropAll()
	_ = ps.s.Close()
	ps.ls.Release()
}

func (p *udpSessionPool) closeAll() {
	p.mu.Lock()
	list := make([]*pooledUDP, 0, len(p.sessions))
	for _, ps := range p.sessions {
		list = append(list, ps)
	}
	p.sessions = make(map[string]*pooledUDP)
	p.byDst = make(map[string]*pooledUDP)
	p.mu.Unlock()
	for _, ps := range list {
		ps.dropAll()
		_ = ps.s.Close()
		ps.ls.Release()
	}
}

// parseSocks5UDP 解析 [RSV 2][FRAG 1][ATYP][ADDR][PORT][DATA]，返回 "host:port" 与业务数据。
func parseSocks5UDP(b []byte) (string, []byte, error) {
	if len(b) < 5 || b[0] != 0 || b[1] != 0 {
		return "", nil, fmt.Errorf("socks5 udp: 头部非法")
	}
	if b[2] != 0 {
		return "", nil, fmt.Errorf("socks5 udp: 不支持分片（FRAG=%d）", b[2])
	}
	var host string
	i := 4
	switch b[3] {
	case 0x01:
		if len(b) < i+4+2 {
			return "", nil, fmt.Errorf("socks5 udp: 地址截断")
		}
		host = net.IP(b[i : i+4]).String()
		i += 4
	case 0x03:
		if len(b) < i+1 {
			return "", nil, fmt.Errorf("socks5 udp: 域名长度缺失")
		}
		l := int(b[i])
		i++
		if len(b) < i+l+2 {
			return "", nil, fmt.Errorf("socks5 udp: 域名截断")
		}
		host = string(b[i : i+l])
		i += l
	case 0x04:
		if len(b) < i+16+2 {
			return "", nil, fmt.Errorf("socks5 udp: 地址截断")
		}
		host = net.IP(b[i : i+16]).String()
		i += 16
	default:
		return "", nil, fmt.Errorf("socks5 udp: 未知地址类型 %d", b[3])
	}
	port := binary.BigEndian.Uint16(b[i : i+2])
	i += 2
	return net.JoinHostPort(host, strconv.Itoa(int(port))), b[i:], nil
}

// wrapSocks5UDP 把回程数据包上目标地址头。
func wrapSocks5UDP(addr string, payload []byte) []byte {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		host, portStr = addr, "0"
	}
	port, _ := strconv.Atoi(portStr)
	out := make([]byte, 0, 4+len(host)+2+len(payload))
	out = append(out, 0, 0, 0)
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			out = append(out, 0x01)
			out = append(out, v4...)
		} else {
			out = append(out, 0x04)
			out = append(out, ip.To16()...)
		}
	} else {
		out = append(out, 0x03, byte(len(host)))
		out = append(out, host...)
	}
	out = binary.BigEndian.AppendUint16(out, uint16(port))
	return append(out, payload...)
}

// udpRuleCtx 为 UDP 包构造匹配上下文。
func udpRuleCtx(dst string, src netip.AddrPort) *rule.Ctx {
	host, portStr, err := net.SplitHostPort(dst)
	port := 0
	if err == nil {
		port, _ = strconv.Atoi(portStr)
	} else {
		host = dst
	}
	c := &rule.Ctx{Network: "udp", DstPort: uint16(port), Inbound: "SOCKS5"}
	if src.IsValid() {
		// UDP 关联也有来源可用了：SRC-IP / SRC-PORT / PROCESS-NAME 都能匹配。
		c.SrcPort = src.Port()
		if v4 := src.Addr().As4(); src.Addr().Is4() {
			c.SrcIP = v4[:]
		} else {
			v6 := src.Addr().As16()
			c.SrcIP = v6[:]
		}
		if p, ok := procinfo.LookupUDP(src); ok {
			c.Process = p
		}
	}
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			c.DstIP = v4
		} else {
			c.DstIP = ip.To16()
		}
	} else {
		c.Host = host
	}
	return c
}
