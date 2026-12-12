package outbound

import (
	"encoding/binary"
	"io"
	"net"
	"sync"
	"sync/atomic"
)

// peelConn 是外层 TLS 与 TCP 之间的一道“记录边界闸门”。
//
// 为什么需要它：XTLS Vision 在探明内层 TLS1.3 之后，服务端会把自己的下行切成裸流
// （外层 TLS 之后的字节不再加密）。客户端必须跟着切到裸 TCP 读，否则会去解密明文。
// 但 crypto/tls 会把底层 conn 上“当前记录之外”的字节先读进自己的 rawInput 缓冲，
// 一旦发生预读，切换瞬间这些字节就丢了，表现就是握手完成后下行卡住、只收到半个响应。
//
// 闸门把每次读取限制在一条完整 TLS 记录之内，TLS 层因此不可能预读；切换时
// 字节流必然停在记录边界上，裸流从下一个字节开始，一个字节都不会丢。
type peelConn struct {
	net.Conn
	mu     sync.Mutex
	buf    []byte
	peeled atomic.Bool
	raw    atomic.Bool // 已以裸流方式交付过数据（仅用于统计/调试）
}

func newPeelConn(c net.Conn) *peelConn { return &peelConn{Conn: c} }

// SetPeeled 由 Vision 读侧在收到服务端的 Direct 命令时调用，此后 Read 直接透传裸 TCP。
func (p *peelConn) SetPeeled() { p.peeled.Store(true) }

func (p *peelConn) Peeled() bool { return p.peeled.Load() }

func (p *peelConn) Read(b []byte) (int, error) {
	if p.peeled.Load() {
		p.raw.Store(true)
		return p.Conn.Read(b)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for len(p.buf) == 0 {
		var hdr [5]byte
		if _, err := io.ReadFull(p.Conn, hdr[:]); err != nil {
			return 0, err
		}
		n := int(binary.BigEndian.Uint16(hdr[3:5]))
		p.buf = append(p.buf[:0], hdr[:]...)
		if n > 0 {
			body := make([]byte, n)
			if _, err := io.ReadFull(p.Conn, body); err != nil {
				return 0, err
			}
			p.buf = append(p.buf, body...)
		}
	}
	n := copy(b, p.buf)
	p.buf = p.buf[n:]
	return n, nil
}

// Write 始终写裸 TCP：切流之前它就是外层 TLS 的密文出口，切流之后就是裸流出口。
func (p *peelConn) Write(b []byte) (int, error) { return p.Conn.Write(b) }
