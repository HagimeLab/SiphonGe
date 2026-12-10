package outbound

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/HagimeLab/SiphonGe/internal/config"
)

// ---- 测试用的最小 SOCKS5 服务端（只实现测试需要的路径）----

type testSocks struct {
	ln          net.Listener
	user, pass  string
	requireAuth bool
}

func newTestSocks(t *testing.T, user, pass string) *testSocks {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &testSocks{ln: ln, user: user, pass: pass, requireAuth: user != ""}
	go s.acceptLoop()
	t.Cleanup(func() { ln.Close() })
	return s
}

func (s *testSocks) addr() string { return s.ln.Addr().String() }

func (s *testSocks) acceptLoop() {
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		go s.handle(c)
	}
}

func (s *testSocks) handle(c net.Conn) {
	defer c.Close()
	var head [2]byte
	if _, err := io.ReadFull(c, head[:]); err != nil || head[0] != 5 {
		return
	}
	methods := make([]byte, head[1])
	if _, err := io.ReadFull(c, methods); err != nil {
		return
	}
	method := byte(0x00)
	if s.requireAuth {
		method = 0x02
	}
	c.Write([]byte{5, method})

	if method == 0x02 {
		var v [2]byte
		io.ReadFull(c, v[:])
		u := make([]byte, v[1])
		io.ReadFull(c, u)
		var pl [1]byte
		io.ReadFull(c, pl[:])
		p := make([]byte, pl[0])
		io.ReadFull(c, p)
		if string(u) != s.user || string(p) != s.pass {
			c.Write([]byte{1, 1})
			return
		}
		c.Write([]byte{1, 0})
	}

	var hdr [4]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		return
	}
	host, err := readTestAddr(c, hdr[3])
	if err != nil {
		return
	}
	port := host[strings.LastIndex(host, ":")+1:]
	hostOnly := host[:strings.LastIndex(host, ":")]
	portN, _ := strconv.Atoi(port)
	target := net.JoinHostPort(hostOnly, strconv.Itoa(portN))

	switch hdr[1] {
	case 0x01: // CONNECT
		up, err := net.DialTimeout("tcp", target, 5*time.Second)
		if err != nil {
			c.Write([]byte{5, 0x05, 0, 1, 0, 0, 0, 0, 0, 0})
			return
		}
		defer up.Close()
		c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
		go func() { io.Copy(up, c); up.(*net.TCPConn).CloseWrite() }()
		io.Copy(c, up)
	case 0x03: // UDP ASSOCIATE
		s.serveUDP(c)
	}
}

func readTestAddr(c net.Conn, atyp byte) (string, error) {
	var host string
	switch atyp {
	case 1:
		var b [4]byte
		io.ReadFull(c, b[:])
		host = net.IP(b[:]).String()
	case 3:
		var l [1]byte
		io.ReadFull(c, l[:])
		b := make([]byte, l[0])
		io.ReadFull(c, b)
		host = string(b)
	case 4:
		var b [16]byte
		io.ReadFull(c, b[:])
		host = net.IP(b[:]).String()
	}
	var p [2]byte
	io.ReadFull(c, p[:])
	return net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(p[:])))), nil
}

// serveUDP 起一个最小的 UDP 中继：客户端包 → 目标，目标回包 → 包一层 SOCKS 头 → 客户端。
func (s *testSocks) serveUDP(c net.Conn) {
	relay, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return
	}
	defer relay.Close()

	port := relay.LocalAddr().(*net.UDPAddr).Port
	// 回一个 127.0.0.1:<relay port>
	c.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, byte(port >> 8), byte(port)})

	var (
		mu       sync.Mutex
		client   *net.UDPAddr
		outgoing = map[string]*net.UDPConn{}
	)
	defer func() {
		mu.Lock()
		for _, oc := range outgoing {
			oc.Close()
		}
		mu.Unlock()
	}()

	buf := make([]byte, 65535)
	for {
		n, from, err := relay.ReadFromUDP(buf)
		if err != nil {
			return
		}
		mu.Lock()
		if client == nil {
			client = from
		}
		isClient := from.IP.Equal(client.IP) && from.Port == client.Port
		mu.Unlock()

		// 目标回包：from 不是客户端 → 套上 SOCKS UDP 头转给客户端
		if !isClient {
			if client == nil {
				continue
			}
			hdr := make([]byte, 0, 3+1+16+2+n)
			hdr = append(hdr, 0, 0, 0)
			ip := from.IP.To4()
			if ip != nil {
				hdr = append(hdr, 1)
				hdr = append(hdr, ip...)
			} else {
				hdr = append(hdr, 4)
				hdr = append(hdr, from.IP.To16()...)
			}
			hdr = binary.BigEndian.AppendUint16(hdr, uint16(from.Port))
			hdr = append(hdr, buf[:n]...)
			relay.WriteToUDP(hdr, client)
			continue
		}

		if n < 4 || buf[2] != 0 {
			continue
		}
		atyp := buf[3]
		hlen, target, perr := parseSocksUDPAddr(buf[4:n], atyp)
		if perr != nil {
			continue
		}
		payload := buf[4+hlen : n]
		mu.Lock()
		oc := outgoing[target]
		if oc == nil {
			oc, err = net.DialUDP("udp4", nil, mustUDPAddr(target))
			if err != nil {
				mu.Unlock()
				continue
			}
			outgoing[target] = oc
			go func(oc *net.UDPConn) {
				rb := make([]byte, 65535)
				for {
					m, from2, rerr := oc.ReadFromUDP(rb)
					if rerr != nil {
						return
					}
					mu.Lock()
					cl := client
					mu.Unlock()
					if cl == nil {
						continue
					}
					hdr := make([]byte, 0, 3+1+4+2+m)
					hdr = append(hdr, 0, 0, 0, 1)
					ip4 := from2.IP.To4()
					if ip4 == nil {
						ip4 = net.IPv4zero.To4()
					}
					hdr = append(hdr, ip4...)
					hdr = binary.BigEndian.AppendUint16(hdr, uint16(from2.Port))
					hdr = append(hdr, rb[:m]...)
					relay.WriteToUDP(hdr, cl)
				}
			}(oc)
		}
		mu.Unlock()
		oc.Write(payload)
	}
}

func mustUDPAddr(s string) *net.UDPAddr {
	a, err := net.ResolveUDPAddr("udp4", s)
	if err != nil {
		return &net.UDPAddr{}
	}
	return a
}

// ---- 测试目标服务端：连上先发 HELLO，之后原样回显 ----

func startHelloEcho(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				c.Write([]byte("HELLO\n"))
				io.Copy(c, c)
			}(c)
		}
	}()
	return ln.Addr().String()
}

func startUDPEcho(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			pc.WriteTo(buf[:n], addr)
		}
	}()
	return pc.LocalAddr().String()
}

// ---- 用例 ----

func TestSOCKS5ConnectNoAuth(t *testing.T) {
	srv := newTestSocks(t, "", "")
	echo := startHelloEcho(t)

	ob, err := NewSOCKS5(config.Proxy{Name: "s", Server: "127.0.0.1", Port: portOf(t, srv.addr())})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := ob.Dial(context.Background(), "tcp", echo)
	if err != nil {
		t.Fatalf("CONNECT 失败: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))

	br := bufio.NewReader(conn)
	line, err := br.ReadString('\n')
	if err != nil || line != "HELLO\n" {
		t.Fatalf("隧道首批数据丢了: %q %v", line, err)
	}
	if _, err := conn.Write([]byte("PING\n")); err != nil {
		t.Fatal(err)
	}
	line, err = br.ReadString('\n')
	if err != nil || line != "PING\n" {
		t.Fatalf("回显不对: %q %v", line, err)
	}
}

func TestSOCKS5UserPassAuth(t *testing.T) {
	srv := newTestSocks(t, "u1", "p1")
	echo := startHelloEcho(t)

	ok, err := NewSOCKS5(config.Proxy{Name: "s", Server: "127.0.0.1", Port: portOf(t, srv.addr()), Username: "u1", Password: "p1"})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := ok.Dial(context.Background(), "tcp", echo)
	if err != nil {
		t.Fatalf("带认证的 CONNECT 失败: %v", err)
	}
	conn.Close()

	bad, err := NewSOCKS5(config.Proxy{Name: "s", Server: "127.0.0.1", Port: portOf(t, srv.addr()), Username: "u1", Password: "wrong"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bad.Dial(context.Background(), "tcp", echo); err == nil {
		t.Fatalf("错误密码必须失败")
	}
}

func TestSOCKS5UDPAssociate(t *testing.T) {
	srv := newTestSocks(t, "", "")
	uecho := startUDPEcho(t)

	ob, err := NewSOCKS5(config.Proxy{Name: "s", Server: "127.0.0.1", Port: portOf(t, srv.addr())})
	if err != nil {
		t.Fatal(err)
	}
	sess, err := ob.OpenUDP(context.Background())
	if err != nil {
		t.Fatalf("UDP ASSOCIATE 失败: %v", err)
	}
	defer sess.Close()

	// TUN 下 addr 是域名，这里用 IP；两种都由 socksAddr 覆盖
	if err := sess.WriteTo([]byte("udp-hello"), uecho); err != nil {
		t.Fatalf("WriteTo 失败: %v", err)
	}
	sess.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 512)
	n, from, err := sess.ReadFrom(buf)
	if err != nil {
		t.Fatalf("ReadFrom 失败: %v", err)
	}
	if string(buf[:n]) != "udp-hello" || from != uecho {
		t.Fatalf("回包不对: %q from %s", buf[:n], from)
	}
}

func TestSOCKS5RejectsNonTCP(t *testing.T) {
	srv := newTestSocks(t, "", "")
	ob, _ := NewSOCKS5(config.Proxy{Name: "s", Server: "127.0.0.1", Port: portOf(t, srv.addr())})
	if _, err := ob.Dial(context.Background(), "udp", "1.1.1.1:53"); err == nil {
		t.Fatal("socks5 Dial 必须拒绝 udp network")
	}
}

func portOf(t *testing.T, addr string) int {
	t.Helper()
	_, p, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	n, _ := strconv.Atoi(p)
	return n
}

var _ = fmt.Sprintf
