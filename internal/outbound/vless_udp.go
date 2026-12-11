package outbound

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"time"
)

// VLESS 的 UDP 有两条完全不同的路径，选错了服务端会直接断流：
//
//  1. 普通节点（无 flow）：命令字节 2，请求头后是 [uint16 长度][payload]。
//  2. Vision 节点：请求头必须改成**命令 3（MUX）+ 目标 v1.mux.cool:666**，
//     真实目标放在 XUDP 包元数据里。这是 Xray 的做法（proxy/vless/outbound/outbound.go:315），
//     Vision 服务端只按 mux 流处理 UDP，用命令 2 会被判成非法请求。
//
// XUDP 包格式（common/xudp/xudp.go）：
//
//	[2B 元数据长度][元数据][2B 载荷长度][载荷]
//	元数据 = [2B 会话ID][1B 命令][1B 选项][可选: 1B 0x02 + 2B 端口 + ATYP+地址 + 8B globalID]
//	命令：1=New（首包，带地址与 globalID）、2=Keep（后续）、4=Discard（读侧丢弃）
//	注意地址是**端口在前**（PortThenAddress），和普通 VLESS 头一致。
const (
	vlessCmdMux   = 3
	muxDestAddr   = "v1.mux.cool"
	muxDestPort   = 666
	xudpCmdNew    = 1
	xudpCmdKeep   = 2
	xudpCmdDiscrd = 4
)

// OpenUDP 满足 UDPOutbound。
func (v *VLESS) OpenUDP(ctx context.Context) (UDPSession, error) {
	s := &vlessUDPSession{
		v:     v,
		ch:    make(chan hy2UDPPacket, 256),
		flows: make(map[string]*vlessUDPFlow),
		quit:  make(chan struct{}),
	}
	return s, nil
}

// UDPOverStream 满足 StreamUDPOutbound：每条 UDP 流都是自己到服务器的那条连接，
// 被 dialer-proxy / relay 注入的拨号接管，所以 UDP 也跟着前置节点走。
func (v *VLESS) UDPOverStream() {}

type vlessUDPSession struct {
	v *VLESS

	mu    sync.Mutex
	flows map[string]*vlessUDPFlow

	ch   chan hy2UDPPacket
	quit chan struct{}
	once sync.Once

	dmu      sync.Mutex
	deadline time.Time
}

type vlessUDPFlow struct {
	raw    net.Conn
	stream net.Conn
	addr   string
	vision bool

	vw    *visionWriter
	vr    *visionReader
	br    *bufio.Reader
	first bool

	wmu sync.Mutex
}

func (s *vlessUDPSession) flow(addr string) (*vlessUDPFlow, error) {
	s.mu.Lock()
	if f, ok := s.flows[addr]; ok {
		s.mu.Unlock()
		return f, nil
	}
	s.mu.Unlock()

	f, err := s.v.dialUDPFlow(context.Background(), addr)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	if old, ok := s.flows[addr]; ok {
		s.mu.Unlock()
		_ = f.raw.Close()
		return old, nil
	}
	s.flows[addr] = f
	s.mu.Unlock()

	go s.readFlow(addr, f)
	return f, nil
}

// dialUDPFlow 建一条只服务该目标的 VLESS UDP 连接。
func (v *VLESS) dialUDPFlow(ctx context.Context, addr string) (*vlessUDPFlow, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("目标地址 %q 非法: %w", addr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return nil, fmt.Errorf("目标端口 %q 非法", portStr)
	}
	raw, stream, err := v.dialTransport(ctx)
	if err != nil {
		return nil, err
	}
	f := &vlessUDPFlow{
		raw:    raw,
		stream: stream,
		addr:   addr,
		vision: v.flow == flowVision && !visionRaw,
		first:  true,
	}
	if f.vision {
		hdr := v.encodeMuxRequest()
		f.vw = newVisionWriter(stream, v.uuid[:])
		f.vw.setPrefix(hdr) // 头必须与首块同批发出
		f.br = bufio.NewReaderSize(stream, 16<<10)
	} else {
		hdr := v.encodeRequestCmd(host, port, vlessCmdUDP)
		if _, err := stream.Write(hdr); err != nil {
			raw.Close()
			return nil, fmt.Errorf("写 UDP 请求头失败: %w", err)
		}
	}
	dbg("%s: UDP 连接已建 → %s（vision=%v）", v.tag, addr, f.vision)
	return f, nil
}

// buildXUDP 造一个 XUDP 包。首包用 New（带地址与 globalID），后续用 Keep（仍带地址，便于服务端跟随）。
func (f *vlessUDPFlow) buildXUDP(payload []byte) []byte {
	host, portStr, err := net.SplitHostPort(f.addr)
	if err != nil {
		host, portStr = f.addr, "0"
	}
	port, _ := strconv.Atoi(portStr)

	meta := make([]byte, 0, 32+len(host))
	meta = append(meta, 0, 0) // 会话 ID，单流单目标恒为 0
	if f.first {
		meta = append(meta, xudpCmdNew)
	} else {
		meta = append(meta, xudpCmdKeep)
	}
	meta = append(meta, 1) // 选项
	meta = append(meta, 2) // 后面跟 UDP 地址
	meta = binary.BigEndian.AppendUint16(meta, uint16(port))
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			meta = append(meta, 1)
			meta = append(meta, v4...)
		} else {
			meta = append(meta, 3)
			meta = append(meta, ip.To16()...)
		}
	} else {
		meta = append(meta, 2, byte(len(host)))
		meta = append(meta, host...)
	}
	if f.first {
		meta = append(meta, make([]byte, 8)...) // globalID，服务端会忽略
		f.first = false
	}

	out := make([]byte, 0, 2+len(meta)+2+len(payload))
	out = binary.BigEndian.AppendUint16(out, uint16(len(meta)))
	out = append(out, meta...)
	out = binary.BigEndian.AppendUint16(out, uint16(len(payload)))
	out = append(out, payload...)
	return out
}

func (s *vlessUDPSession) WriteTo(p []byte, addr string) error {
	if len(p) > 65535 {
		return fmt.Errorf("UDP 包过大（%d 字节）", len(p))
	}
	f, err := s.flow(addr)
	if err != nil {
		return err
	}
	f.wmu.Lock()
	defer f.wmu.Unlock()

	if f.vision {
		if _, err := f.vw.Write(f.buildXUDP(p)); err != nil {
			s.dropFlow(addr)
			return err
		}
		return nil
	}
	buf := make([]byte, 2+len(p))
	binary.BigEndian.PutUint16(buf, uint16(len(p)))
	copy(buf[2:], p)
	if _, err := f.stream.Write(buf); err != nil {
		s.dropFlow(addr)
		return err
	}
	return nil
}

func (s *vlessUDPSession) dropFlow(addr string) {
	s.mu.Lock()
	f := s.flows[addr]
	delete(s.flows, addr)
	s.mu.Unlock()
	if f != nil {
		_ = f.raw.Close()
	}
}

func (s *vlessUDPSession) readFlow(addr string, f *vlessUDPFlow) {
	if f.vision {
		// 先吃掉 VLESS 响应头（版本 + addons 长度 + addons），再按 Vision 帧解包
		head := make([]byte, 2)
		if _, err := io.ReadFull(f.br, head); err != nil {
			return
		}
		if head[1] > 0 {
			if _, err := io.CopyN(io.Discard, f.br, int64(head[1])); err != nil {
				return
			}
		}
		f.vr = newVisionReader(f.br, s.v.uuid[:])
		s.readXUDP(addr, f)
		return
	}
	s.readPlain(addr, f)
}

// readXUDP 解析 [2B 元数据长度][元数据][2B 载荷长度][载荷]。
func (s *vlessUDPSession) readXUDP(addr string, f *vlessUDPFlow) {
	hdr := make([]byte, 2)
	for {
		if _, err := io.ReadFull(f.vr, hdr); err != nil {
			return
		}
		metaLen := int(binary.BigEndian.Uint16(hdr))
		if metaLen < 4 || metaLen > 1024 {
			return
		}
		meta := make([]byte, metaLen)
		if _, err := io.ReadFull(f.vr, meta); err != nil {
			return
		}
		discard := meta[2] == xudpCmdDiscrd
		if _, err := io.ReadFull(f.vr, hdr); err != nil {
			return
		}
		n := int(binary.BigEndian.Uint16(hdr))
		if n == 0 {
			continue
		}
		buf := make([]byte, n)
		if _, err := io.ReadFull(f.vr, buf); err != nil {
			return
		}
		if discard {
			continue
		}
		select {
		case s.ch <- hy2UDPPacket{data: buf, addr: addr}:
		default:
		}
	}
}

func (s *vlessUDPSession) readPlain(addr string, f *vlessUDPFlow) {
	hdr := make([]byte, 2)
	buf := make([]byte, 65535)
	for {
		if _, err := io.ReadFull(f.stream, hdr); err != nil {
			return
		}
		n := int(binary.BigEndian.Uint16(hdr))
		if n == 0 {
			continue
		}
		if _, err := io.ReadFull(f.stream, buf[:n]); err != nil {
			return
		}
		cp := make([]byte, n)
		copy(cp, buf[:n])
		select {
		case s.ch <- hy2UDPPacket{data: cp, addr: addr}:
		default:
		}
	}
}

func (s *vlessUDPSession) ReadFrom(p []byte) (int, string, error) {
	s.dmu.Lock()
	dl := s.deadline
	s.dmu.Unlock()

	var timeout <-chan time.Time
	if !dl.IsZero() {
		t := time.NewTimer(time.Until(dl))
		defer t.Stop()
		timeout = t.C
	}
	select {
	case pkt := <-s.ch:
		return copy(p, pkt.data), pkt.addr, nil
	case <-timeout:
		return 0, "", errDeadline
	case <-s.quit:
		return 0, "", net.ErrClosed
	}
}

func (s *vlessUDPSession) SetReadDeadline(t time.Time) error {
	s.dmu.Lock()
	s.deadline = t
	s.dmu.Unlock()
	return nil
}

func (s *vlessUDPSession) Close() error {
	s.once.Do(func() {
		close(s.quit)
		s.mu.Lock()
		for k, f := range s.flows {
			_ = f.raw.Close()
			delete(s.flows, k)
		}
		s.mu.Unlock()
	})
	return nil
}
