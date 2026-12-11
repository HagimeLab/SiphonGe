package outbound

import (
	"net"
	"time"
)

// ssServerPacket 是 ss 的 UDP 服务端通道。
//
// ss 的 UDP 数据报只是"封好的载荷"，目标永远是自己那个 ss 服务器，所以这层抽象
// 刻意不带地址：send 只知道往服务端发，recv 只拿到载荷（真正的目标在明文地址头里）。
//
// 两种实现：
//   - directSSPacket：本机裸 UDP socket 直连服务端（默认路径）；
//   - ssSessionPacket：经 dialer-proxy 下一跳的 UDPSession 发到服务端。ss 的 UDP
//     没法套 TCP 跳板，但可以套下一跳的 UDP 通道（例如下一跳是另一个 ss / wg），
//     这样真实出口才不会从本机漏出去。
type ssServerPacket interface {
	send(p []byte) error
	recv(p []byte) (int, error)
	setReadDeadline(t time.Time) error
	close() error
}

type directSSPacket struct {
	c      *net.UDPConn
	server *net.UDPAddr
	// strict 只认服务端回来的包（classic ss 一直是这么做的；ss2022 历史上不做过滤，
	// 为不改变它已上线的行为，那里传 false）。
	strict bool
}

func (d *directSSPacket) send(p []byte) error {
	_, err := d.c.WriteToUDP(p, d.server)
	return err
}

func (d *directSSPacket) recv(p []byte) (int, error) {
	for {
		n, from, err := d.c.ReadFromUDP(p)
		if err != nil {
			return 0, err
		}
		if !d.strict || (from.IP.Equal(d.server.IP) && from.Port == d.server.Port) {
			return n, nil
		}
	}
}

func (d *directSSPacket) setReadDeadline(t time.Time) error { return d.c.SetReadDeadline(t) }
func (d *directSSPacket) close() error                      { return d.c.Close() }

type ssSessionPacket struct {
	sess   UDPSession
	server string
}

func (s *ssSessionPacket) send(p []byte) error {
	return s.sess.WriteTo(p, s.server)
}

func (s *ssSessionPacket) recv(p []byte) (int, error) {
	n, _, err := s.sess.ReadFrom(p)
	return n, err
}

func (s *ssSessionPacket) setReadDeadline(t time.Time) error { return s.sess.SetReadDeadline(t) }
func (s *ssSessionPacket) close() error                      { return s.sess.Close() }
