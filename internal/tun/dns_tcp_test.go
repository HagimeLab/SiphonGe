package tun

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"
)

// cannedDNSHandler 让隧道里的 DNS 查询拿到一个固定应答（ANCOUNT=0 的 NOERROR），
// 这样 TCP:53 的帧格式可以脱离真实网络验证。
type cannedDNSHandler struct {
	mu   sync.Mutex
	last []byte
}

func (h *cannedDNSHandler) DialTCP(ctx context.Context, src, dst netip.AddrPort, host string, byHost bool) (net.Conn, func(), error) {
	return nil, func() {}, io.ErrUnexpectedEOF
}

func (h *cannedDNSHandler) OpenUDP(ctx context.Context, src, dst netip.AddrPort, host string, byHost bool) (UDPSession, func(), error) {
	return &cannedSession{h: h}, func() {}, nil
}

type cannedSession struct{ h *cannedDNSHandler }

func (s *cannedSession) WriteTo(p []byte, addr string) error {
	s.h.mu.Lock()
	s.h.last = append([]byte(nil), p...)
	s.h.mu.Unlock()
	return nil
}

func (s *cannedSession) ReadFrom(p []byte) (int, string, error) {
	s.h.mu.Lock()
	q := append([]byte(nil), s.h.last...)
	s.h.mu.Unlock()
	if len(q) < 12 {
		return 0, "", io.EOF
	}
	resp := append([]byte(nil), q...)
	resp[2] = 0x80 | (q[2] & 0x01)
	resp[3] = 0x80 // RA=1 RCODE=0
	binary.BigEndian.PutUint16(resp[6:8], 0)
	binary.BigEndian.PutUint16(resp[8:10], 0)
	binary.BigEndian.PutUint16(resp[10:12], 0)
	return copy(p, resp), "", nil
}

func (s *cannedSession) SetReadDeadline(time.Time) error { return nil }
func (s *cannedSession) Close() error                    { return nil }

// dnsQuery 造一条合法的最小查询：1 个 question，A 记录。
func dnsQuery(id uint16, name string) []byte {
	b := make([]byte, 12, 64)
	binary.BigEndian.PutUint16(b[0:2], id)
	binary.BigEndian.PutUint16(b[4:6], 1) // QDCOUNT
	for _, label := range splitLabels(name) {
		b = append(b, byte(len(label)))
		b = append(b, label...)
	}
	b = append(b, 0)
	b = binary.BigEndian.AppendUint16(b, 1) // TYPE A
	b = binary.BigEndian.AppendUint16(b, 1) // CLASS IN
	return b
}

func splitLabels(name string) []string {
	var out []string
	cur := ""
	for _, r := range name {
		if r == '.' {
			out = append(out, cur)
			cur = ""
			continue
		}
		cur += string(r)
	}
	return append(out, cur)
}

// 核心用例：长度前缀帧读写正确、事务 ID 原样返回、一条连接能串多个查询。
func TestServeDNSStreamFramesQueries(t *testing.T) {
	h := &cannedDNSHandler{}
	tn, _ := startFakeTunWith(t, h, Config{})
	server, client := net.Pipe()
	defer client.Close()
	go tn.serveDNSStream(server, netip.MustParseAddrPort("1.1.1.1:53"))

	for _, id := range []uint16{0x1234, 0xbeef} {
		q := dnsQuery(id, "example.com")
		frame := make([]byte, 2+len(q))
		binary.BigEndian.PutUint16(frame[:2], uint16(len(q)))
		copy(frame[2:], q)
		if _, err := client.Write(frame); err != nil {
			t.Fatalf("写查询失败: %v", err)
		}

		_ = client.SetReadDeadline(time.Now().Add(3 * time.Second))
		var hdr [2]byte
		if _, err := io.ReadFull(client, hdr[:]); err != nil {
			t.Fatalf("读应答长度失败: %v", err)
		}
		n := int(binary.BigEndian.Uint16(hdr[:]))
		if n < 12 || n > dnsTCPMaxMsg {
			t.Fatalf("应答长度非法: %d", n)
		}
		resp := make([]byte, n)
		if _, err := io.ReadFull(client, resp); err != nil {
			t.Fatalf("读应答体失败: %v", err)
		}
		if got := binary.BigEndian.Uint16(resp[0:2]); got != id {
			t.Fatalf("应答事务 ID 不对: %#x，期望 %#x", got, id)
		}
		if resp[2]&0x80 == 0 {
			t.Fatal("应答没有 QR 位，客户端会当成非法报文丢掉")
		}
	}
}

// 非法长度必须直接关连接，不能按报文里的大小去分配缓冲。
func TestServeDNSStreamRejectsBadLength(t *testing.T) {
	h := &cannedDNSHandler{}
	tn, _ := startFakeTunWith(t, h, Config{})
	server, client := net.Pipe()
	defer client.Close()
	done := make(chan struct{})
	go func() {
		tn.serveDNSStream(server, netip.MustParseAddrPort("1.1.1.1:53"))
		close(done)
	}()

	var hdr [2]byte
	binary.BigEndian.PutUint16(hdr[:], 3) // 小于最小 DNS 报文
	if _, err := client.Write(hdr[:]); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("非法长度没有让帧循环退出")
	}
}

// dns-hijack 开关：默认劫持 UDP/TCP 的 :53；关掉后 :53 按普通流量走，
// 名额计数才能和转发路径对上（否则 udpLive 会被减成负数）。
func TestDNSHijackSwitch(t *testing.T) {
	on, _ := startFakeTunWith(t, &cannedDNSHandler{}, Config{})
	if !on.dnsHijacked(netip.MustParseAddrPort("8.8.8.8:53")) {
		t.Fatal("默认应该劫持 :53")
	}
	if on.dnsHijacked(netip.MustParseAddrPort("8.8.8.8:443")) {
		t.Fatal("非 53 端口不该被 DNS 接管")
	}

	off, _ := startFakeTunWith(t, &cannedDNSHandler{}, Config{DNSHijackOff: true})
	if off.dnsHijacked(netip.MustParseAddrPort("8.8.8.8:53")) {
		t.Fatal("关掉劫持后 :53 不该再进 DNS 通道")
	}
}
