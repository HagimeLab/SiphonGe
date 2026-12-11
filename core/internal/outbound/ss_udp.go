package outbound

import (
	"bytes"
	"context"
	"crypto/cipher"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"strconv"
	"time"

	"github.com/HagimeLab/SiphonGe/internal/netx"
)

// ss 的 UDP 与 TCP 完全不是一套封装：每个数据报自成一体，一次 AEAD 就封完。
//
//	发送：salt(keyLen) + AEAD(nonce=全 0, 地址头 + 载荷)
//	接收：salt(keyLen) + 密文 → 明文 = 地址头 + 载荷
//
// 对照 shadowsocks-rust / mihomo 的 ss UDP，三个必须注意的点：
//  1. **每个包都用新的随机 salt**，nonce 恒为全 0（一个包只封一次，不像 TCP 那样递增）；
//  2. 没有 2 字节长度前缀、也不分片 —— 载荷必须整个塞进一个数据报，超了只能报错；
//  3. SIP003 插件只作用于 TCP，UDP 永远直连 ss 服务端（插件层在这里被忽略）。
const ssMaxUDPDatagram = 65507 // IPv4 UDP 载荷上限

// OpenUDP 满足 UDPOutbound。
//
// dialer-proxy 注入时不能像以前那样直接报错：ss 的 UDP 套不了 TCP 跳板，但可以整包
// 走下一跳的 UDPSession（目标写成本 ss 服务器），这样真实出口在下一跳那侧，不会从本机漏出去。
func (s *SS) OpenUDP(ctx context.Context) (UDPSession, error) {
	var pkt ssServerPacket
	if s.udpDial != nil {
		sess, err := s.udpDial(ctx, s.server)
		if err != nil {
			return nil, fmt.Errorf("%s: dialer-proxy 的 UDP 通道打开失败: %w", s.tag, err)
		}
		pkt = &ssSessionPacket{sess: sess, server: s.server}
	} else {
		c, err := netx.ListenUDP()
		if err != nil {
			return nil, err
		}
		server, err := s.resolveServer(ctx)
		if err != nil {
			_ = c.Close()
			return nil, err
		}
		pkt = &directSSPacket{c: c, server: server, strict: true}
	}
	if s.m22 != nil {
		u, uerr := newSS2022UDP(s.m22, pkt)
		if uerr != nil {
			_ = pkt.close()
			return nil, uerr
		}
		return u, nil
	}
	return &ssUDP{s: s, pkt: pkt, rbuf: make([]byte, ssMaxUDPDatagram)}, nil
}

type ssUDP struct {
	s   *SS
	pkt ssServerPacket

	// rbuf 复用读缓冲：入站对每条会话只跑一个读循环，不支持并发 ReadFrom。
	rbuf []byte
}

// resolveServer 解析 ss 服务端地址。域名必须走 netx.Resolve：
// TUN 起来以后系统解析器会把 DNS 查询送进 TUN，而 TUN 的出站又要解析节点域名 → 自环。
func (s *SS) resolveServer(ctx context.Context) (*net.UDPAddr, error) {
	host, portStr, err := net.SplitHostPort(s.server)
	if err != nil {
		return nil, fmt.Errorf("%s: 服务端地址 %q 非法: %w", s.tag, s.server, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return nil, fmt.Errorf("%s: 服务端端口 %q 非法", s.tag, portStr)
	}
	ip := net.ParseIP(host)
	if ip == nil {
		rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		ips, rerr := netx.Resolve(rctx, host)
		if rerr != nil || len(ips) == 0 {
			return nil, fmt.Errorf("%s: 解析 %s 失败: %v", s.tag, host, rerr)
		}
		ip = net.IP(ips[0].AsSlice())
	}
	return &net.UDPAddr{IP: ip, Port: port}, nil
}

func (u *ssUDP) WriteTo(p []byte, addr string) error {
	hdr, err := addrHeader(addr)
	if err != nil {
		return err
	}
	plain := make([]byte, 0, len(hdr)+len(p))
	plain = append(plain, hdr...)
	plain = append(plain, p...)

	out, err := u.seal(plain)
	if err != nil {
		return err
	}
	if len(out) > ssMaxUDPDatagram {
		return fmt.Errorf("%s: UDP 载荷过大（%d 字节，ss 的 UDP 不分片）", u.s.tag, len(out))
	}
	if err := u.pkt.send(out); err != nil {
		return fmt.Errorf("%s: 写 ss UDP 包失败: %w", u.s.tag, err)
	}
	return nil
}

// seal 用**新的随机 salt** 把明文封成一个 ss UDP 数据报。
func (u *ssUDP) seal(plain []byte) ([]byte, error) {
	salt := make([]byte, u.s.spec.keyLen)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return nil, err
	}
	aead, err := u.aeadFor(salt)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(salt)+len(plain)+aead.Overhead())
	out = append(out, salt...)
	return aead.Seal(out, make([]byte, aead.NonceSize()), plain, nil), nil
}

// open 按包头的 salt 派生密钥后解开，nonce 同样用全 0。
func (u *ssUDP) open(datagram []byte) ([]byte, error) {
	keyLen := u.s.spec.keyLen
	if len(datagram) <= keyLen {
		return nil, fmt.Errorf("ss udp: 数据报过短（%d 字节）", len(datagram))
	}
	aead, err := u.aeadFor(datagram[:keyLen])
	if err != nil {
		return nil, err
	}
	return aead.Open(nil, make([]byte, aead.NonceSize()), datagram[keyLen:], nil)
}

func (u *ssUDP) aeadFor(salt []byte) (cipher.AEAD, error) {
	sub, err := ssSubkey(u.s.key, salt, u.s.spec.keyLen)
	if err != nil {
		return nil, err
	}
	return u.s.spec.newAEAD(sub)
}

func (u *ssUDP) ReadFrom(p []byte) (int, string, error) {
	for {
		n, err := u.pkt.recv(u.rbuf)
		if err != nil {
			return 0, "", err
		}
		plain, err := u.open(u.rbuf[:n])
		if err != nil {
			continue // 解不开的包直接丢：可能是上一条会话的残留或噪声
		}
		// 地址头是 SOCKS5 风格，与 trojan 的 UDP 回包同格式，直接复用它的解析器
		br := bytes.NewReader(plain)
		host, port, err := readTrojanAddr(br)
		if err != nil {
			continue
		}
		body := plain[len(plain)-br.Len():]
		return copy(p, body), net.JoinHostPort(host, strconv.Itoa(port)), nil
	}
}

func (u *ssUDP) SetReadDeadline(t time.Time) error { return u.pkt.setReadDeadline(t) }
func (u *ssUDP) Close() error                      { return u.pkt.close() }
