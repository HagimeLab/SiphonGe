package outbound

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"net"
	"strconv"
	"testing"
	"time"
)

// startSSUDPServer 起一个假的 ss UDP 服务端：按 AEAD UDP 线格式解开客户端的包，
// 再用**新的 salt** 把「地址头 + 原载荷」原路封回去（等价于目标把包原样弹回来）。
// salts 非 nil 时把收到的每个 salt 抄送出来，用来断言"每包换新 salt"。
func startSSUDPServer(t *testing.T, cipherName, password string, salts chan<- []byte) *net.UDPConn {
	t.Helper()
	spec, err := ssSpecOf(cipherName)
	if err != nil {
		t.Fatalf("ssSpecOf: %v", err)
	}
	key := evpBytesToKey(password, spec.keyLen)
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })

	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := pc.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if n <= spec.keyLen {
				continue
			}
			salt, ct := buf[:spec.keyLen], buf[spec.keyLen:n]
			sub, err := ssSubkey(key, salt, spec.keyLen)
			if err != nil {
				continue
			}
			aead, err := spec.newAEAD(sub)
			if err != nil {
				continue
			}
			plain, err := aead.Open(nil, make([]byte, aead.NonceSize()), ct, nil)
			if err != nil {
				continue
			}
			if salts != nil {
				select {
				case salts <- append([]byte(nil), salt...):
				default:
				}
			}
			br := bytes.NewReader(plain)
			host, port, err := readTrojanAddr(br)
			if err != nil {
				continue
			}
			body := plain[len(plain)-br.Len():]

			hdr, err := addrHeader(net.JoinHostPort(host, strconv.Itoa(port)))
			if err != nil {
				continue
			}
			nsalt := make([]byte, spec.keyLen)
			if _, err := io.ReadFull(rand.Reader, nsalt); err != nil {
				return
			}
			nsub, err := ssSubkey(key, nsalt, spec.keyLen)
			if err != nil {
				continue
			}
			naead, err := spec.newAEAD(nsub)
			if err != nil {
				continue
			}
			outPlain := make([]byte, 0, len(hdr)+len(body))
			outPlain = append(outPlain, hdr...)
			outPlain = append(outPlain, body...)
			out := make([]byte, 0, spec.keyLen+len(outPlain)+naead.Overhead())
			out = append(out, nsalt...)
			out = naead.Seal(out, make([]byte, naead.NonceSize()), outPlain, nil)
			if _, err := pc.WriteToUDP(out, from); err != nil {
				return
			}
		}
	}()
	return pc
}

func TestSSUDPRoundTrip(t *testing.T) {
	salts := make(chan []byte, 8)
	srv := startSSUDPServer(t, "aes-256-gcm", "pw-udp", salts)

	ob, err := NewSS("ss-udp", srv.LocalAddr().String(), "aes-256-gcm", "pw-udp")
	if err != nil {
		t.Fatalf("NewSS: %v", err)
	}
	uo, ok := ob.(UDPOutbound)
	if !ok {
		t.Fatal("ss 必须实现 UDPOutbound")
	}
	sess, err := uo.OpenUDP(context.Background())
	if err != nil {
		t.Fatalf("OpenUDP: %v", err)
	}
	defer sess.Close()

	big := make([]byte, 9000)
	for i := range big {
		big[i] = byte(i)
	}
	small := make([]byte, 1200)
	for i := range small {
		small[i] = byte(255 - i%256)
	}

	for _, tc := range []struct {
		name    string
		addr    string
		payload []byte
	}{
		{"小包", "1.2.3.4:53", []byte("hello ss udp")},
		{"域名目标", "example.com:443", small},
		{"大包 9KB", "8.8.8.8:53", big},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := sess.WriteTo(tc.payload, tc.addr); err != nil {
				t.Fatalf("WriteTo: %v", err)
			}
			if err := sess.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
				t.Fatalf("SetReadDeadline: %v", err)
			}
			buf := make([]byte, 65535)
			n, addr, err := sess.ReadFrom(buf)
			if err != nil {
				t.Fatalf("ReadFrom: %v", err)
			}
			if addr != tc.addr {
				t.Fatalf("回包地址应为 %s，实际 %q", tc.addr, addr)
			}
			if !bytes.Equal(buf[:n], tc.payload) {
				t.Fatalf("载荷不一致：收到 %d 字节，期望 %d 字节", n, len(tc.payload))
			}
		})
	}

	var s1, s2 []byte
	select {
	case s1 = <-salts:
	case <-time.After(3 * time.Second):
		t.Fatal("没收到第一个 salt")
	}
	select {
	case s2 = <-salts:
	case <-time.After(3 * time.Second):
		t.Fatal("没收到第二个 salt")
	}
	if bytes.Equal(s1, s2) {
		t.Fatal("两个包的 salt 相同：ss UDP 每包必须换新 salt，复用会让密钥流可被还原")
	}
}

// SIP003 插件只作用于 TCP：UDP 必须仍是裸 ss，假的 ss 服务端能直接解开。
func TestSSUDPWithPluginStillPlain(t *testing.T) {
	srv := startSSUDPServer(t, "chacha20-ietf-poly1305", "pw-plugin", nil)

	ob, err := NewSSPlugin("ss-plugin-udp", srv.LocalAddr().String(), "chacha20-ietf-poly1305", "pw-plugin",
		"obfs", map[string]string{"obfs": "http", "obfs-host": "www.baidu.com"}, nil)
	if err != nil {
		t.Fatalf("NewSSPlugin: %v", err)
	}
	sess, err := ob.(UDPOutbound).OpenUDP(context.Background())
	if err != nil {
		t.Fatalf("OpenUDP: %v", err)
	}
	defer sess.Close()

	payload := []byte("plugin 不该影响 UDP")
	if err := sess.WriteTo(payload, "9.9.9.9:53"); err != nil {
		t.Fatalf("WriteTo: %v", err)
	}
	if err := sess.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}
	buf := make([]byte, 2048)
	n, addr, err := sess.ReadFrom(buf)
	if err != nil {
		t.Fatalf("ReadFrom: %v", err)
	}
	if addr != "9.9.9.9:53" || !bytes.Equal(buf[:n], payload) {
		t.Fatalf("回包不对：addr=%q n=%d", addr, n)
	}
}

// dialer-proxy 注入时，ss 的 UDP 要整包交给下一跳的 UDPSession（目标写成 ss 服务器），
// 而不是本机裸 UDP 直连 —— 否则真实出口 IP 就漏了。
func TestSSUDPDialerProxyUsesInjectedSession(t *testing.T) {
	ob, err := NewSS("ss-udp", "127.0.0.1:8388", "aes-256-gcm", "pw")
	if err != nil {
		t.Fatalf("NewSS: %v", err)
	}
	fake := &recUDPSession{}
	if err := SetUDPDialer(ob, func(ctx context.Context, addr string) (UDPSession, error) {
		fake.dialed = addr
		return fake, nil
	}); err != nil {
		t.Fatalf("SetUDPDialer: %v", err)
	}
	sess, err := ob.(UDPOutbound).OpenUDP(context.Background())
	if err != nil {
		t.Fatalf("注入后不该报错: %v", err)
	}
	if fake.dialed != "127.0.0.1:8388" {
		t.Fatalf("注入通道应拿到 ss 服务器地址，实际 %q", fake.dialed)
	}
	if err := sess.WriteTo([]byte("hello"), "1.2.3.4:53"); err != nil {
		t.Fatalf("WriteTo: %v", err)
	}
	if len(fake.sent) != 1 || fake.sent[0] != "127.0.0.1:8388" {
		t.Fatalf("每个包都必须打给 ss 服务器，实际 %v", fake.sent)
	}
	if err := sess.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if !fake.closed {
		t.Fatal("Close 必须传到注入会话")
	}
}

// recUDPSession 是记录型的假 UDPSession，用来断言 ss 的包确实走了注入通道。
type recUDPSession struct {
	dialed string
	sent   []string
	closed bool
}

func (r *recUDPSession) WriteTo(p []byte, addr string) error {
	r.sent = append(r.sent, addr)
	return nil
}
func (r *recUDPSession) ReadFrom(p []byte) (int, string, error) { return 0, "", io.EOF }
func (r *recUDPSession) SetReadDeadline(t time.Time) error      { return nil }
func (r *recUDPSession) Close() error                           { r.closed = true; return nil }
