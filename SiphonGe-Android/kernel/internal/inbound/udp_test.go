package inbound

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"
	"time"

	"github.com/HagimeLab/SiphonGe/internal/outbound"
	"github.com/HagimeLab/SiphonGe/internal/rule"
	"github.com/HagimeLab/SiphonGe/internal/track"
)

// 端到端验证 SOCKS5 UDP ASSOCIATE：客户端 → 混合入站 → DIRECT 出站 → 本地 UDP 回声。
func TestSocks5UDPAssociate(t *testing.T) {
	// 1. 本地 UDP 回声服务
	echo, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IP{127, 0, 0, 1}})
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := echo.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = echo.WriteToUDP(buf[:n], addr)
		}
	}()

	// 2. 混合入站，路由全部走 DIRECT
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	m := NewMixed(ln, func(c *rule.Ctx) (*outbound.Lease, *track.Decision) {
		return outbound.NewLease(outbound.NewDirect("DIRECT"), nil), &track.Decision{Target: "DIRECT", Chains: []string{"DIRECT"}}
	})
	go func() { _ = m.Serve() }()
	defer m.Close()

	// 3. SOCKS5 握手 + UDP ASSOCIATE
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))

	if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatal(err)
	}
	rsp := make([]byte, 2)
	if _, err := readFull(c, rsp); err != nil {
		t.Fatal(err)
	}
	if rsp[0] != 0x05 || rsp[1] != 0x00 {
		t.Fatalf("握手失败: %v", rsp)
	}

	req := []byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0}
	if _, err := c.Write(req); err != nil {
		t.Fatal(err)
	}
	head := make([]byte, 4)
	if _, err := readFull(c, head); err != nil {
		t.Fatal(err)
	}
	if head[1] != 0x00 {
		t.Fatalf("UDP ASSOCIATE 被拒: rep=%d", head[1])
	}
	var relayHost net.IP
	if head[3] == 0x01 {
		ip := make([]byte, 4)
		if _, err := readFull(c, ip); err != nil {
			t.Fatal(err)
		}
		relayHost = net.IP(ip)
	} else {
		ip := make([]byte, 16)
		if _, err := readFull(c, ip); err != nil {
			t.Fatal(err)
		}
		relayHost = net.IP(ip)
	}
	pb := make([]byte, 2)
	if _, err := readFull(c, pb); err != nil {
		t.Fatal(err)
	}
	relay := &net.UDPAddr{IP: relayHost, Port: int(binary.BigEndian.Uint16(pb))}

	// 4. 通过中继发一个 UDP 包到回声服务
	echoAddr := echo.LocalAddr().(*net.UDPAddr)
	payload := []byte("pv-udp-echo")
	pkt := []byte{0, 0, 0, 0x01}
	pkt = append(pkt, echoAddr.IP.To4()...)
	pkt = binary.BigEndian.AppendUint16(pkt, uint16(echoAddr.Port))
	pkt = append(pkt, payload...)

	uc, err := net.DialUDP("udp", nil, relay)
	if err != nil {
		t.Fatal(err)
	}
	defer uc.Close()
	_ = uc.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := uc.Write(pkt); err != nil {
		t.Fatal(err)
	}

	buf := make([]byte, 2048)
	n, err := uc.Read(buf)
	if err != nil {
		t.Fatalf("没收到回程: %v", err)
	}
	addr, got, err := parseSocks5UDP(buf[:n])
	if err != nil {
		t.Fatalf("回程头非法: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("回程内容不对: %q", got)
	}
	if addr != echoAddr.String() {
		t.Fatalf("回程来源地址不对: %s != %s", addr, echoAddr)
	}

	// 5. 关掉控制连接应结束关联（这里只验证不 panic 且连接可关）
	_ = c.Close()
	time.Sleep(100 * time.Millisecond)
}

func readFull(c net.Conn, b []byte) (int, error) {
	total := 0
	for total < len(b) {
		n, err := c.Read(b[total:])
		if err != nil {
			return total, err
		}
		total += n
	}
	return total, nil
}
