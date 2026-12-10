package outbound

// VMess 的多路复用：MUX.Cool（Xray 的那一套，线格式见 xray-core common/mux）。
//
// 与 sing-box / mihomo 的 smux 不是一回事：smux 打给 Xray 服务端会直接被拒，
// 所以这里只做 MUX.Cool，保证"Xray 能连上的节点 SiphonGe 也能连上"。
//
// 线格式（每个帧）：
//
//	[2 字节 metadata 长度][metadata][可选 2 字节数据长度 + 数据]
//
//	metadata = [2 字节 session id][1 字节 status][1 字节 option]
//	           status=New(1) 时再跟 [1 字节 network][地址（端口在前）]
//	           UDP 会话的 Keep(2) 帧也要带 network + 地址（每个包都要指明目标）
//	option 的 bit0=Data、bit1=Error；status 还有 End(3) / KeepAlive(4)
//
// 承载方式：VMess 请求头命令字用 3（Mux），地址固定 v1.mux.cool:9527，
// 请求体是普通 chunk 流（服务端按 TransferTypeStream 处理）。

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"time"
)

const (
	muxStatusNew       = 0x01
	muxStatusKeep      = 0x02
	muxStatusEnd       = 0x03
	muxStatusKeepAlive = 0x04

	muxOptData  = 0x01
	muxOptError = 0x02

	muxNetTCP = 0x01
	muxNetUDP = 0x02

	// 服务端只看地址是不是 v1.mux.cool，端口不校验；这里照 xray 写 9527。
	muxCoolAddr = "v1.mux.cool:9527"
	vmessCmdMux = 0x03

	muxMaxMeta  = 512
	muxChunkMax = 8 * 1024 // xray 对流式子连接按 8KB 切帧
)

// vmessMuxPool 管理若干条 MUX.Cool 连接：一条连接上并发跑多条子连接。
type vmessMuxPool struct {
	v          *VMess
	maxConns   int
	maxStreams int

	mu    sync.Mutex
	conns []*vmessMuxConn
}

// pick 取一条还有余量的连接；都没有就新建（受 max-connections 限制）。
func (p *vmessMuxPool) pick(ctx context.Context) (*vmessMuxConn, error) {
	p.mu.Lock()
	var best *vmessMuxConn
	bestN := 1 << 30
	alive := p.conns[:0]
	for _, c := range p.conns {
		if c.isClosed() {
			continue
		}
		alive = append(alive, c)
		if c.hasRoom() {
			if n := c.sessions(); n < bestN {
				best, bestN = c, n
			}
		}
	}
	p.conns = alive
	full := best == nil
	if full && p.maxConns > 0 && len(p.conns) >= p.maxConns {
		// 连接数封顶：退而求其次，用活跃子连接最少的那条（宁可挤一点，也不能失败）
		for _, c := range p.conns {
			if n := c.sessions(); n < bestN {
				best, bestN = c, n
			}
		}
		p.mu.Unlock()
		if best == nil {
			return nil, fmt.Errorf("%s: mux 没有可用连接", p.v.tag)
		}
		return best, nil
	}
	p.mu.Unlock()
	if best != nil {
		return best, nil
	}

	c, err := p.v.dialCmd(ctx, muxCoolAddr, vmessCmdMux, false)
	if err != nil {
		return nil, err
	}
	m := &vmessMuxConn{
		c:          c,
		sess:       make(map[uint16]*vmessMuxSession),
		maxStreams: p.maxStreams,
	}
	p.mu.Lock()
	p.conns = append(p.conns, m)
	p.mu.Unlock()
	go m.readLoop()
	dbg("%s: mux 连接已建（streams 上限 %d）", p.v.tag, p.maxStreams)
	return m, nil
}

func (p *vmessMuxPool) closeAll() {
	p.mu.Lock()
	conns := p.conns
	p.conns = nil
	p.mu.Unlock()
	for _, c := range conns {
		c.close()
	}
}

// vmessMuxConn 是一条承载 MUX.Cool 的 VMess 连接。
type vmessMuxConn struct {
	c *vmessConn

	wmu sync.Mutex // 帧必须整帧写，不能交错

	mu         sync.Mutex
	sess       map[uint16]*vmessMuxSession
	next       uint16
	maxStreams int
	closed     bool
}

func (m *vmessMuxConn) isClosed() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.closed
}

func (m *vmessMuxConn) sessions() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.sess)
}

func (m *vmessMuxConn) hasRoom() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return !m.closed && (m.maxStreams <= 0 || len(m.sess) < m.maxStreams)
}

func (m *vmessMuxConn) newSession(udp bool, dst string) (*vmessMuxSession, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return nil, fmt.Errorf("mux 连接已关闭")
	}
	if m.maxStreams > 0 && len(m.sess) >= m.maxStreams {
		return nil, fmt.Errorf("mux 子连接数已达上限 %d", m.maxStreams)
	}
	m.next++
	if m.next == 0 {
		m.next = 1 // 0 留给"无会话"
	}
	s := &vmessMuxSession{
		m:     m,
		id:    m.next,
		udp:   udp,
		dst:   dst,
		first: true,
		done:  make(chan struct{}),
	}
	if udp {
		s.uch = make(chan muxUDPPkt, 256)
	} else {
		s.ch = make(chan []byte, 64)
	}
	m.sess[s.id] = s
	return s, nil
}

func (m *vmessMuxConn) get(id uint16) *vmessMuxSession {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.sess[id]
}

func (m *vmessMuxConn) remove(id uint16) {
	m.mu.Lock()
	delete(m.sess, id)
	m.mu.Unlock()
}

// writeFrame 写一帧。netw/addr 只在 New 帧和 UDP 的 Keep 帧里带。
func (m *vmessMuxConn) writeFrame(id uint16, status, opt, netw byte, addr string, data []byte) error {
	meta := make([]byte, 0, 8+len(addr))
	meta = append(meta, byte(id>>8), byte(id), status, opt)
	if status == muxStatusNew || (netw == muxNetUDP && status == muxStatusKeep) {
		meta = append(meta, netw)
		meta = appendAddrPortVMess(meta, addr)
	}
	if len(meta) > muxMaxMeta {
		return fmt.Errorf("mux 帧头 %d 字节超过上限 %d", len(meta), muxMaxMeta)
	}
	buf := make([]byte, 0, 2+len(meta)+2+len(data))
	buf = binary.BigEndian.AppendUint16(buf, uint16(len(meta)))
	buf = append(buf, meta...)
	if opt&muxOptData != 0 {
		buf = binary.BigEndian.AppendUint16(buf, uint16(len(data)))
		buf = append(buf, data...)
	}

	m.wmu.Lock()
	defer m.wmu.Unlock()
	_, err := m.c.Write(buf)
	return err
}

// readLoop 读帧并按 session id 分发；连接断了就把所有子连接一起收掉。
func (m *vmessMuxConn) readLoop() {
	defer m.close()

	var lenBuf [2]byte
	for {
		if _, err := io.ReadFull(m.c, lenBuf[:]); err != nil {
			return
		}
		metaLen := int(binary.BigEndian.Uint16(lenBuf[:]))
		if metaLen < 4 || metaLen > muxMaxMeta {
			dbg("mux 帧头长度非法: %d", metaLen)
			return
		}
		meta := make([]byte, metaLen)
		if _, err := io.ReadFull(m.c, meta); err != nil {
			return
		}
		id := binary.BigEndian.Uint16(meta[0:2])
		status := meta[2]
		opt := meta[3]
		addr := ""
		if status == muxStatusNew || (status == muxStatusKeep && metaLen > 4 && meta[4] == muxNetUDP) {
			if a, ok := parseMuxAddr(meta[4:]); ok {
				addr = a
			}
		}

		var data []byte
		if opt&muxOptData != 0 {
			if _, err := io.ReadFull(m.c, lenBuf[:]); err != nil {
				return
			}
			n := int(binary.BigEndian.Uint16(lenBuf[:]))
			if n > 0 {
				data = make([]byte, n)
				if _, err := io.ReadFull(m.c, data); err != nil {
					return
				}
			}
		}

		s := m.get(id)
		switch status {
		case muxStatusEnd:
			if s != nil {
				s.remoteClose()
			}
		case muxStatusKeepAlive:
			// 心跳，忽略
		default: // New / Keep：服务端正常只会发 Keep
			if s == nil {
				// 对端还在发一个我们已经关掉的会话：回一个 End，让它别再发
				_ = m.writeFrame(id, muxStatusEnd, 0, 0, "", nil)
				continue
			}
			if len(data) > 0 {
				s.deliver(data, addr)
			}
		}
	}
}

func (m *vmessMuxConn) close() {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	m.closed = true
	sess := make([]*vmessMuxSession, 0, len(m.sess))
	for _, s := range m.sess {
		sess = append(sess, s)
	}
	m.sess = make(map[uint16]*vmessMuxSession)
	m.mu.Unlock()

	for _, s := range sess {
		s.remoteClose()
	}
	_ = m.c.Close()
}

// parseMuxAddr 解析 [1 字节 network][端口 2][类型 1][地址]，返回 host:port。
func parseMuxAddr(b []byte) (string, bool) {
	if len(b) < 4 {
		return "", false
	}
	port := binary.BigEndian.Uint16(b[1:3])
	typ := b[3]
	rest := b[4:]
	var host string
	switch typ {
	case 0x01:
		if len(rest) < 4 {
			return "", false
		}
		host = net.IP(rest[:4]).String()
	case 0x03:
		if len(rest) < 16 {
			return "", false
		}
		host = net.IP(rest[:16]).String()
	case 0x02:
		if len(rest) < 1 || len(rest) < 1+int(rest[0]) {
			return "", false
		}
		host = string(rest[1 : 1+int(rest[0])])
	default:
		return "", false
	}
	return net.JoinHostPort(host, strconv.Itoa(int(port))), true
}

// vmessMuxSession 是一条子连接：流式（TCP）当 net.Conn 用，包式（UDP）当通道用。
type vmessMuxSession struct {
	m   *vmessMuxConn
	id  uint16
	udp bool
	dst string

	ch  chan []byte    // TCP 下行
	uch chan muxUDPPkt // UDP 下行

	done chan struct{}
	once sync.Once

	wmu   sync.Mutex
	first bool // 还没发过 New 帧

	rmu      sync.Mutex
	buf      []byte
	deadline time.Time
}

type muxUDPPkt struct {
	data []byte
	addr string
}

func (s *vmessMuxSession) deliver(data []byte, addr string) {
	if s.udp {
		select {
		case s.uch <- muxUDPPkt{data: data, addr: addr}:
		case <-s.done:
		}
		return
	}
	select {
	case s.ch <- data:
	case <-s.done:
	}
}

// remoteClose 是对端/底层连接没了：让读侧拿到 EOF。
func (s *vmessMuxSession) remoteClose() {
	s.once.Do(func() {
		close(s.done)
		s.m.remove(s.id)
	})
}

// ---------- TCP 子连接（net.Conn） ----------

func (s *vmessMuxSession) Read(p []byte) (int, error) {
	s.rmu.Lock()
	buf := s.buf
	deadline := s.deadline
	s.rmu.Unlock()

	for len(buf) == 0 {
		var timeout <-chan time.Time
		if !deadline.IsZero() {
			t := time.NewTimer(time.Until(deadline))
			defer t.Stop()
			timeout = t.C
		}
		select {
		case b := <-s.ch:
			buf = b
		case <-s.done:
			return 0, io.EOF
		case <-timeout:
			return 0, errDeadline
		}
	}
	n := copy(p, buf)
	s.rmu.Lock()
	s.buf = buf[n:]
	s.rmu.Unlock()
	return n, nil
}

func (s *vmessMuxSession) Write(p []byte) (int, error) {
	if len(p) == 0 {
		// xray 对空写会发一个只有 metadata 的帧（告诉对端"这个会话还活着"）
		return 0, s.writeFrame(nil)
	}
	written := 0
	for len(p) > 0 {
		n := len(p)
		if n > muxChunkMax {
			n = muxChunkMax
		}
		if err := s.writeFrame(p[:n]); err != nil {
			return written, err
		}
		written += n
		p = p[n:]
	}
	return written, nil
}

func (s *vmessMuxSession) writeFrame(data []byte) error {
	s.wmu.Lock()
	status := byte(muxStatusKeep)
	if s.first {
		status = muxStatusNew
		s.first = false
	}
	s.wmu.Unlock()

	opt := byte(0)
	if data != nil {
		opt = muxOptData
	}
	netw := byte(muxNetTCP)
	if s.udp {
		netw = muxNetUDP
	}
	if err := s.m.writeFrame(s.id, status, opt, netw, s.dst, data); err != nil {
		s.remoteClose()
		return err
	}
	return nil
}

func (s *vmessMuxSession) Close() error {
	select {
	case <-s.done:
		return nil
	default:
	}
	// 告诉对端这条子连接结束
	_ = s.m.writeFrame(s.id, muxStatusEnd, 0, 0, "", nil)
	s.remoteClose()
	return nil
}

func (s *vmessMuxSession) LocalAddr() net.Addr  { return s.m.c.LocalAddr() }
func (s *vmessMuxSession) RemoteAddr() net.Addr { return s.m.c.RemoteAddr() }

func (s *vmessMuxSession) SetReadDeadline(t time.Time) error {
	s.rmu.Lock()
	s.deadline = t
	s.rmu.Unlock()
	return nil
}

// 写方向是整帧写，没有超时概念；读方向才有（与 h2Conn / xhttpConn 同一取舍）。
func (s *vmessMuxSession) SetWriteDeadline(t time.Time) error { return nil }
func (s *vmessMuxSession) SetDeadline(t time.Time) error      { return s.SetReadDeadline(t) }

// ---------- UDP 子连接（UDPSession） ----------

type vmessMuxUDP struct {
	s *vmessMuxSession
}

func (u *vmessMuxUDP) WriteTo(p []byte, addr string) error {
	if len(p) > 0xffff {
		return fmt.Errorf("mux UDP 包 %d 字节超过帧上限 65535", len(p))
	}
	u.s.wmu.Lock()
	status := byte(muxStatusKeep)
	if u.s.first {
		status = muxStatusNew
		u.s.first = false
	}
	u.s.wmu.Unlock()

	// UDP 每帧都带目标地址（服务端按帧里的地址发包）
	if err := u.s.m.writeFrame(u.s.id, status, muxOptData, muxNetUDP, addr, p); err != nil {
		u.s.remoteClose()
		return err
	}
	return nil
}

func (u *vmessMuxUDP) ReadFrom(p []byte) (int, string, error) {
	s := u.s
	s.rmu.Lock()
	dl := s.deadline
	s.rmu.Unlock()

	var timeout <-chan time.Time
	if !dl.IsZero() {
		t := time.NewTimer(time.Until(dl))
		defer t.Stop()
		timeout = t.C
	}
	select {
	case pkt := <-s.uch:
		return copy(p, pkt.data), pkt.addr, nil
	case <-timeout:
		return 0, "", errDeadline
	case <-s.done:
		return 0, "", net.ErrClosed
	}
}

func (u *vmessMuxUDP) SetReadDeadline(t time.Time) error { return u.s.SetReadDeadline(t) }

func (u *vmessMuxUDP) Close() error { return u.s.Close() }
