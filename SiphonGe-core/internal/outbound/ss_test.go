package outbound

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"
)

// readAddr 从 SS 流中解析目标地址头（ATYP + 地址 + 端口）。
func readAddr(r io.Reader) (string, error) {
	var atyp [1]byte
	if _, err := io.ReadFull(r, atyp[:]); err != nil {
		return "", err
	}
	host := ""
	switch atyp[0] {
	case 0x01:
		b := make([]byte, 4)
		if _, err := io.ReadFull(r, b); err != nil {
			return "", err
		}
		host = net.IP(b).String()
	case 0x03:
		var l [1]byte
		if _, err := io.ReadFull(r, l[:]); err != nil {
			return "", err
		}
		b := make([]byte, int(l[0]))
		if _, err := io.ReadFull(r, b); err != nil {
			return "", err
		}
		host = string(b)
	case 0x04:
		b := make([]byte, 16)
		if _, err := io.ReadFull(r, b); err != nil {
			return "", err
		}
		host = net.IP(b).String()
	default:
		return "", io.ErrUnexpectedEOF
	}
	var pb [2]byte
	if _, err := io.ReadFull(r, pb[:]); err != nil {
		return "", err
	}
	port := binary.BigEndian.Uint16(pb[:])
	return net.JoinHostPort(host, itoa(int(port))), nil
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

// startEcho 启动一个回显服务器。
func startEcho(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()
	return ln
}

// startSSServer 启动一个最小 SS 服务端，用于验证封装正确性。
func startSSServer(t *testing.T, cipherName, password string) net.Listener {
	t.Helper()
	spec, err := ssSpecOf(cipherName)
	if err != nil {
		t.Fatal(err)
	}
	key := evpBytesToKey(password, spec.keyLen)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				sc := newSSConn(c, spec, key)
				target, err := readAddr(sc)
				if err != nil {
					return
				}
				rc, err := net.DialTimeout("tcp", target, 3*time.Second)
				if err != nil {
					return
				}
				defer rc.Close()
				go func() { _, _ = io.Copy(rc, sc) }()
				_, _ = io.Copy(sc, rc)
			}(c)
		}
	}()
	return ln
}

func TestSSRoundTrip(t *testing.T) {
	echo := startEcho(t)
	defer echo.Close()

	for _, cipherName := range []string{"aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305"} {
		t.Run(cipherName, func(t *testing.T) {
			srv := startSSServer(t, cipherName, "test-password-123")
			defer srv.Close()

			ob, err := NewSS("t", srv.Addr().String(), cipherName, "test-password-123")
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			conn, err := ob.Dial(ctx, "tcp", echo.Addr().String())
			if err != nil {
				t.Fatalf("拨号失败: %v", err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

			payload := []byte("hello shadowsocks aead 你好")
			if _, err := conn.Write(payload); err != nil {
				t.Fatalf("写失败: %v", err)
			}
			got := make([]byte, len(payload))
			if _, err := io.ReadFull(conn, got); err != nil {
				t.Fatalf("读失败: %v", err)
			}
			if string(got) != string(payload) {
				t.Fatalf("回显不一致: %q != %q", got, payload)
			}
		})
	}
}

func TestSSLargePayload(t *testing.T) {
	echo := startEcho(t)
	defer echo.Close()
	srv := startSSServer(t, "aes-256-gcm", "pw")
	defer srv.Close()

	ob, _ := NewSS("t", srv.Addr().String(), "aes-256-gcm", "pw")
	conn, err := ob.Dial(context.Background(), "tcp", echo.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	// 跨多个分片，验证分片长度与序号推进
	payload := make([]byte, 200*1024)
	for i := range payload {
		payload[i] = byte(i % 251)
	}
	go func() { _, _ = conn.Write(payload) }()

	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("读失败: %v", err)
	}
	for i := range got {
		if got[i] != payload[i] {
			t.Fatalf("第 %d 字节不一致", i)
		}
	}
}

func TestSSUnsupportedCipher(t *testing.T) {
	if _, err := NewSS("t", "127.0.0.1:1", "2022-blake3-aes-128-gcm", "pw"); err == nil {
		t.Fatal("SS-2022 未实现时应当返回错误而不是静默通过")
	}
}

func TestAddrHeader(t *testing.T) {
	cases := map[string]byte{
		"1.2.3.4:443":        0x01,
		"example.com:80":     0x03,
		"[2001:db8::1]:8080": 0x04,
	}
	for addr, want := range cases {
		h, err := addrHeader(addr)
		if err != nil {
			t.Fatalf("%s: %v", addr, err)
		}
		if h[0] != want {
			t.Fatalf("%s: ATYP 期望 %#x，实际 %#x", addr, want, h[0])
		}
	}
}
