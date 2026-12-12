package outbound

// SS-2022 的自洽测试：按 SIP022 在测试里实现一份服务端，检查客户端发出去的字节流。
// 子密钥/身份密钥的取值由参考实现（metacubex/sing-shadowsocks v0.2.13）算出的黄金向量锁定，
// 所以这里的服务端不是照客户端抄的，而是照规范 + 黄金向量写的。

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"github.com/metacubex/blake3"
	"golang.org/x/crypto/chacha20poly1305"
)

// ---- 参照规范的小工具 ----

func testAESGCMHelper(k []byte) (cipher.AEAD, error) { return testAESGCM(k) }

func testChachaAEAD(k []byte) (cipher.AEAD, error) { return chacha20poly1305.New(k) }

func testAESGCM(k []byte) (cipher.AEAD, error) {
	b, err := aes.NewCipher(k)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

func incNonce(n []byte) {
	for i := 0; i < len(n); i++ {
		n[i]++
		if n[i] != 0 {
			return
		}
	}
}

// chunkReader 解 SS 2022 的 [seal(len)][seal(payload)] 分片。
type chunkReader struct {
	r     io.Reader
	aead  cipher.AEAD
	nonce []byte
}

func (r *chunkReader) readChunk() ([]byte, error) {
	lh := make([]byte, 2+r.aead.Overhead())
	if _, err := io.ReadFull(r.r, lh); err != nil {
		return nil, err
	}
	plainLen, err := r.aead.Open(lh[:0], r.nonce, lh, nil)
	if err != nil {
		return nil, err
	}
	incNonce(r.nonce)
	l := int(binary.BigEndian.Uint16(plainLen))
	buf := make([]byte, l+r.aead.Overhead())
	if _, err := io.ReadFull(r.r, buf); err != nil {
		return nil, err
	}
	plain, err := r.aead.Open(buf[:0], r.nonce, buf, nil)
	if err != nil {
		return nil, err
	}
	incNonce(r.nonce)
	return plain, nil
}

func writeChunks(w io.Writer, aead cipher.AEAD, nonce []byte, parts ...[]byte) error {
	var lb [2]byte
	for _, p := range parts {
		binary.BigEndian.PutUint16(lb[:], uint16(len(p)))
		out := aead.Seal(nil, nonce, lb[:], nil)
		incNonce(nonce)
		out = aead.Seal(out, nonce, p, nil)
		incNonce(nonce)
		if _, err := w.Write(out); err != nil {
			return err
		}
	}
	return nil
}

// ---- 黄金向量（参考实现 metacubex/sing-shadowsocks v0.2.13 产出）----

func TestSS2022GoldenVectors(t *testing.T) {
	psk := make([]byte, 32)
	salt := make([]byte, 32)
	for i := range psk {
		psk[i] = byte(i)
		salt[i] = byte(0xA0 + i)
	}

	m, err := newSS2022("2022-blake3-aes-256-gcm", base64.StdEncoding.EncodeToString(psk))
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprintf("%x", m.sessionKey(psk, salt)); got != "8a54bdc58e8c56998e5570a1903596333229fcba141429f380cceda6a647b700" {
		t.Fatalf("sessionKey(psk32) = %s", got)
	}
	m128, err := newSS2022("2022-blake3-aes-128-gcm", base64.StdEncoding.EncodeToString(psk[:16]))
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprintf("%x", m128.sessionKey(psk[:16], salt[:16])); got != "4d0d7016c8028969edf2d6ca7fc30b93" {
		t.Fatalf("sessionKey(psk16) = %s", got)
	}
	// 身份子密钥：DeriveKey(keyLen, "shadowsocks 2022 identity subkey", psk||salt)
	km := append(append([]byte{}, psk...), salt...)
	id := make([]byte, 32)
	blake3.DeriveKey(id, "shadowsocks 2022 identity subkey", km)
	if got := fmt.Sprintf("%x", id); got != "123305817ca120cb42a0b83f8705cf715126d77d5006a02260d6c1c68dbb7c32" {
		t.Fatalf("identitySubkey = %s", got)
	}
	// EIH 明文：sum512(下一个 psk)[:16]
	sum := blake3.Sum512(psk)
	if got := fmt.Sprintf("%x", sum[:16]); got != "e528e95798037df410543d9f31e396ec" {
		t.Fatalf("sum512(psk)[:16] = %s", got)
	}
}

// ---- TCP ----

func readAddrRaw(b []byte) (string, int, error) {
	switch b[0] {
	case 1:
		return net.JoinHostPort(net.IPv4(b[1], b[2], b[3], b[4]).String(), fmt.Sprint(binary.BigEndian.Uint16(b[5:7]))), 7, nil
	case 4:
		return net.JoinHostPort(net.IP(b[1:17]).String(), fmt.Sprint(binary.BigEndian.Uint16(b[17:19]))), 19, nil
	case 3:
		l := int(b[1])
		return net.JoinHostPort(string(b[2:2+l]), fmt.Sprint(binary.BigEndian.Uint16(b[2+l:4+l]))), 4 + l, nil
	}
	return "", 0, fmt.Errorf("未知地址类型 %d", b[0])
}

func appendAddrRaw(b []byte, addr string) []byte {
	host, portStr, _ := net.SplitHostPort(addr)
	var port int
	fmt.Sscan(portStr, &port)
	if ip := net.ParseIP(host).To4(); ip != nil {
		b = append(b, 1)
		b = append(b, ip...)
	} else {
		b = append(b, 3, byte(len(host)))
		b = append(b, host...)
	}
	return binary.BigEndian.AppendUint16(b, uint16(port))
}

// serve2022TCP 解一个请求（首包里有目标地址），回显载荷并追加一个普通分片。
func serve2022TCP(t *testing.T, c net.Conn, m *ss2022, firstLen chan<- int) {
	defer c.Close()
	salt := make([]byte, m.keyLen)
	if _, err := io.ReadFull(c, salt); err != nil {
		t.Errorf("读 salt: %v", err)
		return
	}
	aead, err := m.newAEAD(m.sessionKey(m.lastPSK(), salt))
	if err != nil {
		t.Errorf("派生密钥: %v", err)
		return
	}
	nonce := make([]byte, chacha20poly1305.NonceSize)
	r := &chunkReader{r: c, aead: aead, nonce: append([]byte{}, nonce...)}

	// 固定头块：type(1) + ts(8) + varLen(2)，不带 2 字节长度前缀。
	fh := make([]byte, 11+aead.Overhead())
	if _, err := io.ReadFull(c, fh); err != nil {
		t.Errorf("读固定头: %v", err)
		return
	}
	fp, err := aead.Open(fh[:0], r.nonce, fh, nil)
	if err != nil {
		t.Errorf("解固定头: %v", err)
		return
	}
	incNonce(r.nonce)
	if fp[0] != 0 {
		t.Errorf("头类型应为 0，实际 %d", fp[0])
	}
	if d := time.Since(time.Unix(int64(binary.BigEndian.Uint64(fp[1:9])), 0)); d < -35*time.Second || d > 35*time.Second {
		t.Errorf("时间戳偏差 %v", d)
	}
	varLen := int(binary.BigEndian.Uint16(fp[9:11]))

	vh := make([]byte, varLen+aead.Overhead())
	if _, err := io.ReadFull(c, vh); err != nil {
		t.Errorf("读变长头: %v", err)
		return
	}
	vp, err := aead.Open(vh[:0], r.nonce, vh, nil)
	if err != nil {
		t.Errorf("解变长头: %v", err)
		return
	}
	incNonce(r.nonce)

	dest, consumed, err := readAddrRaw(vp)
	if err != nil {
		t.Errorf("地址解析: %v", err)
		return
	}
	padLen := int(binary.BigEndian.Uint16(vp[consumed : consumed+2]))
	payload := vp[consumed+2+padLen:]
	t.Logf("服务端解出目标 %s，首段载荷 %d 字节", dest, len(payload))
	firstLen <- len(payload)

	// 回包：新 salt + 固定头块（回显本端 salt）+ 载荷块 + 一个普通分片。
	rsalt := make([]byte, m.keyLen)
	_, _ = io.ReadFull(rand.Reader, rsalt)
	raead, err := m.newAEAD(m.sessionKey(m.lastPSK(), rsalt))
	if err != nil {
		t.Errorf("响应密钥: %v", err)
		return
	}
	rn := make([]byte, chacha20poly1305.NonceSize)
	fixed := []byte{1}
	fixed = binary.BigEndian.AppendUint64(fixed, uint64(time.Now().Unix()))
	fixed = append(fixed, salt...)
	fixed = binary.BigEndian.AppendUint16(fixed, uint16(len(payload)))
	out := append([]byte{}, rsalt...)
	s := raead.Seal(out, rn, fixed, nil)
	incNonce(rn)
	s = raead.Seal(s, rn, payload, nil)
	incNonce(rn)
	if _, err := c.Write(s); err != nil {
		t.Errorf("写回包: %v", err)
		return
	}
	if err := writeChunks(c, raead, rn, []byte("TAIL")); err != nil {
		t.Errorf("写追加分片: %v", err)
	}
	// 回头把客户端后续分片原样回送。
	for {
		chunk, err := r.readChunk()
		if len(chunk) > 0 {
			if werr := writeChunks(c, raead, rn, chunk); werr != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

func TestSS2022TCPRoundTrip(t *testing.T) {
	for _, name := range []string{"2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305"} {
		t.Run(name, func(t *testing.T) {
			probe, err := newSS2022(name, base64.StdEncoding.EncodeToString(make([]byte, 32)))
			if err != nil {
				t.Skip(err)
			}
			psks := make([]byte, probe.keyLen)
			_, _ = io.ReadFull(rand.Reader, psks)
			m, err := newSS2022(name, base64.StdEncoding.EncodeToString(psks))
			if err != nil {
				t.Fatal(err)
			}

			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			firstLen := make(chan int, 1)
			go func() {
				c, err := ln.Accept()
				if err != nil {
					firstLen <- 0
					return
				}
				serve2022TCP(t, c, m, firstLen)
			}()

			ob, err := NewSS("t", ln.Addr().String(), name, base64.StdEncoding.EncodeToString(psks))
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			conn, err := ob.Dial(ctx, "tcp", "www.example.com:443")
			if err != nil {
				t.Fatalf("拨号: %v", err)
			}
			defer conn.Close()

			want := make([]byte, 40*1024)
			for i := range want {
				want[i] = byte(i * 7)
			}
			if _, err := conn.Write(want); err != nil {
				t.Fatalf("写: %v", err)
			}
			first := <-firstLen
			if first <= 0 {
				t.Fatalf("服务端没解出首段")
			}
			hdr := make([]byte, first+4)
			_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
			if _, err := io.ReadFull(conn, hdr); err != nil {
				t.Fatalf("读首段: %v", err)
			}
			if !bytes.Equal(hdr[:first], want[:first]) || string(hdr[first:]) != "TAIL" {
				t.Fatalf("首段回显不对")
			}
			rest := make([]byte, len(want)-first)
			if _, err := io.ReadFull(conn, rest); err != nil {
				t.Fatalf("读后续: %v", err)
			}
			if !bytes.Equal(rest, want[first:]) {
				t.Fatalf("后续回显不对")
			}
		})
	}
}

// ---- UDP ----

func TestSS2022UDPRoundTrip(t *testing.T) {
	cases := []struct {
		name string
		udpX bool
	}{
		{"2022-blake3-aes-128-gcm", false},
		{"2022-blake3-aes-256-gcm", false},
		{"2022-blake3-chacha20-poly1305", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			probe, err := newSS2022(tc.name, base64.StdEncoding.EncodeToString(make([]byte, 32)))
			if err != nil {
				t.Skip(err)
			}
			psk := make([]byte, probe.keyLen)
			_, _ = io.ReadFull(rand.Reader, psk)

			uc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer uc.Close()

			// 服务端：按规范解包 → 回一个 [1][ts][客户端 sid][pad][addr][PONG:payload]。
			// 连收 3 个包，顺带验证「预建的 AEAD + 递增 packetId」多包连续可用。
			go func() {
				buf := make([]byte, 65535)
				for i := 0; i < 3; i++ {
					n, from, err := uc.ReadFromUDP(buf)
					if err != nil {
						return
					}
					var plain []byte
					var clientSid uint64
					var off int
					if tc.udpX {
						a, _ := chacha20poly1305.NewX(psk)
						plain, err = a.Open(nil, buf[:24], buf[24:n], nil)
						if err != nil {
							t.Errorf("chacha 解包: %v", err)
							return
						}
						clientSid = binary.BigEndian.Uint64(plain[0:8])
						off = 16
					} else {
						blk, _ := aes.NewCipher(psk)
						head := make([]byte, 16)
						blk.Decrypt(head, buf[:16])
						clientSid = binary.BigEndian.Uint64(head[0:8])
						a, _ := testAESGCM(probe.sessionKey(psk, head[:8]))
						plain, err = a.Open(nil, head[4:16], buf[16:n], nil)
						if err != nil {
							t.Errorf("AES 解包: %v", err)
							return
						}
					}
					if plain[off] != 0 {
						t.Errorf("头类型应为 0，实际 %d", plain[off])
					}
					padLen := int(binary.BigEndian.Uint16(plain[off+9 : off+11]))
					dst, consumed, err := readAddrRaw(plain[off+11+padLen:])
					if err != nil {
						t.Errorf("地址解析: %v", err)
						return
					}
					payload := plain[off+11+padLen+consumed:]
					t.Logf("UDP 服务端解出目标 %s，填充 %d，载荷 %d", dst, padLen, len(payload))

					body := []byte{1}
					body = binary.BigEndian.AppendUint64(body, uint64(time.Now().Unix()))
					body = binary.BigEndian.AppendUint64(body, clientSid)
					body = binary.BigEndian.AppendUint16(body, 0)
					body = appendAddrRaw(body, dst)
					body = append(body, append([]byte("PONG:"), payload...)...)

					var rsid [8]byte
					_, _ = io.ReadFull(rand.Reader, rsid[:])
					if tc.udpX {
						prefix := make([]byte, 24)
						_, _ = io.ReadFull(rand.Reader, prefix)
						inner := append(append([]byte{}, rsid[:]...), 0, 0, 0, 0, 0, 0, 0, 1)
						inner = append(inner, body...)
						a, _ := chacha20poly1305.NewX(psk)
						_, _ = uc.WriteToUDP(append(prefix, a.Seal(nil, prefix, inner, nil)...), from)
						continue
					}
					head := make([]byte, 16)
					copy(head, rsid[:])
					binary.BigEndian.PutUint64(head[8:], 1)
					a, _ := testAESGCM(probe.sessionKey(psk, head[:8]))
					out := a.Seal(head, head[4:16], body, nil)
					blk, _ := aes.NewCipher(psk)
					blk.Encrypt(out[:16], out[:16])
					_, _ = uc.WriteToUDP(out, from)
				}
			}()

			ob, err := NewSS("u", uc.LocalAddr().String(), tc.name, base64.StdEncoding.EncodeToString(psk))
			if err != nil {
				t.Fatal(err)
			}
			uo, ok := ob.(UDPOutbound)
			if !ok {
				t.Fatal("出站不支持 UDP")
			}
			sess, err := uo.OpenUDP(context.Background())
			if err != nil {
				t.Fatalf("OpenUDP: %v", err)
			}
			defer sess.Close()

			got := make([]byte, 1500)
			for i := 0; i < 3; i++ {
				want := []byte(fmt.Sprintf("hello-udp-%d", i))
				if err := sess.WriteTo(want, "1.2.3.4:53"); err != nil {
					t.Fatalf("WriteTo: %v", err)
				}
				_ = sess.SetReadDeadline(time.Now().Add(3 * time.Second))
				n, from, err := sess.ReadFrom(got)
				if err != nil {
					t.Fatalf("第 %d 个 ReadFrom: %v", i, err)
				}
				if !bytes.Equal(got[:n], append([]byte("PONG:"), want...)) {
					t.Fatalf("第 %d 个回包内容不对: %q", i, got[:n])
				}
				if from != "1.2.3.4:53" {
					t.Fatalf("回包地址不对: %s", from)
				}
			}
		})
	}
}

// ---- 多用户（EIH）----

func TestSS2022MultiUserEIH(t *testing.T) {
	k0 := make([]byte, 32)
	k1 := make([]byte, 32)
	_, _ = io.ReadFull(rand.Reader, k0)
	_, _ = io.ReadFull(rand.Reader, k1)
	password := base64.StdEncoding.EncodeToString(k0) + ":" + base64.StdEncoding.EncodeToString(k1)

	m, err := newSS2022("2022-blake3-aes-256-gcm", password)
	if err != nil {
		t.Fatal(err)
	}
	if len(m.psks) != 2 || !bytes.Equal(m.lastPSK(), k1) {
		t.Fatalf("PSK 列表解析不对")
	}
	// pskHash 应是 k1 的摘要前 16 字节。
	sum := blake3.Sum512(k1)
	if !bytes.Equal(m.pskHash, sum[:16]) {
		t.Fatalf("pskHash 不是下一个 psk 的摘要")
	}
	// EIH 块用 k0 的身份子密钥解开后应得到上面这段摘要。
	salt := make([]byte, 32)
	_, _ = io.ReadFull(rand.Reader, salt)
	c := &ss2022Conn{m: m}
	eih := c.extendedIdentityHeaders(salt)
	if len(eih) != 16 {
		t.Fatalf("EIH 长度 %d", len(eih))
	}
	km := append(append([]byte{}, k0...), salt...)
	idk := make([]byte, 32)
	blake3.DeriveKey(idk, "shadowsocks 2022 identity subkey", km)
	blk, _ := aes.NewCipher(idk)
	dec := make([]byte, 16)
	blk.Decrypt(dec, eih)
	if !bytes.Equal(dec, sum[:16]) {
		t.Fatalf("EIH 内容不对: %x", dec)
	}
	// chacha 方法没有 EIH，多用户配置应被拒绝。
	if _, err := newSS2022("2022-blake3-chacha20-poly1305", password); err == nil {
		t.Fatalf("chacha 多用户应当报错")
	}
}

// ---- SS-2017 分片长度前缀必须是大端 ----

func TestSS2017ChunkLengthBigEndian(t *testing.T) {
	pw := "test-password-123"
	spec, err := ssSpecOf("aes-256-gcm")
	if err != nil {
		t.Fatal(err)
	}
	master := evpBytesToKey(pw, spec.keyLen)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	got := make(chan []byte, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		salt := make([]byte, spec.keyLen)
		if _, err := io.ReadFull(c, salt); err != nil {
			got <- nil
			return
		}
		sub, err := ssSubkey(master, salt, spec.keyLen)
		if err != nil {
			got <- nil
			return
		}
		aead, err := spec.newAEAD(sub)
		if err != nil {
			got <- nil
			return
		}
		// 分片的 2 字节长度自身也是一块密文（2 字节明文 + 16 字节 tag）。
		sealedLen := make([]byte, 2+aead.Overhead())
		if _, err := io.ReadFull(c, sealedLen); err != nil {
			got <- nil
			return
		}
		plainLen, err := aead.Open(sealedLen[:0], make([]byte, aead.NonceSize()), sealedLen, nil)
		if err != nil {
			got <- nil
			return
		}
		got <- append([]byte{}, plainLen...)
	}()

	ob, err := NewSS("t", ln.Addr().String(), "aes-256-gcm", pw)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := ob.Dial(ctx, "tcp", "www.example.com:443")
	if err != nil {
		t.Fatalf("拨号: %v", err)
	}
	defer conn.Close()

	select {
	case prefix := <-got:
		if prefix == nil {
			t.Fatal("没读到分片长度")
		}
		// 地址块 "www.example.com:443" = 1 + 1 + 15 + 2 = 19 字节，大端应是 0x00 0x13。
		if prefix[0] != 0x00 || prefix[1] != 19 {
			t.Fatalf("长度前缀不是大端: %x", prefix)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("超时")
	}
}

// buildAESUDPResponse 按规范拼一个 AES 方法的 UDP 回包（供会话校验测试用）。
func buildAESUDPResponse(t *testing.T, m *ss2022, psk []byte, rsid, clientSid uint64, payload []byte) []byte {
	t.Helper()
	body := []byte{1}
	body = binary.BigEndian.AppendUint64(body, uint64(time.Now().Unix()))
	body = binary.BigEndian.AppendUint64(body, clientSid)
	body = binary.BigEndian.AppendUint16(body, 0)
	body = appendAddrRaw(body, "1.2.3.4:53")
	body = append(body, payload...)

	head := make([]byte, 16)
	binary.BigEndian.PutUint64(head[:8], rsid)
	binary.BigEndian.PutUint64(head[8:], 1)
	var sidBytes [8]byte
	binary.BigEndian.PutUint64(sidBytes[:], rsid)
	aead, err := testAESGCM(m.sessionKey(psk, sidBytes[:]))
	if err != nil {
		t.Fatal(err)
	}
	out := aead.Seal(head, head[4:16], body, nil)
	blk, err := aes.NewCipher(psk)
	if err != nil {
		t.Fatal(err)
	}
	blk.Encrypt(out[:16], out[:16])
	return out
}

func TestSS2022UDPRejectsWrongClientSession(t *testing.T) {
	psk := make([]byte, 16)
	_, _ = io.ReadFull(rand.Reader, psk)
	m, err := newSS2022("2022-blake3-aes-128-gcm", base64.StdEncoding.EncodeToString(psk))
	if err != nil {
		t.Fatal(err)
	}
	uc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer uc.Close()
	u, err := newSS2022UDP(m, &directSSPacket{c: uc, server: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9}})
	if err != nil {
		t.Fatal(err)
	}
	if u.wBlock == nil || u.wAEAD == nil {
		t.Fatalf("AES 会话没预建块加密器/AEAD")
	}

	bad := buildAESUDPResponse(t, m, psk, 0x1111, u.sessID+1, []byte("x"))
	if _, _, err := u.open(bad); err == nil {
		t.Fatalf("clientSessionId 不匹配却解析成功")
	}

	good := buildAESUDPResponse(t, m, psk, 0x1111, u.sessID, []byte("hello"))
	payload, addr, err := u.open(good)
	if err != nil {
		t.Fatalf("正常回包解析失败: %v", err)
	}
	if string(payload) != "hello" || addr != "1.2.3.4:53" {
		t.Fatalf("解析结果不对: %q %s", payload, addr)
	}

	// 换一个服务端 sessionId：应重新派生并缓存，而不是复用旧的 AEAD。
	good2 := buildAESUDPResponse(t, m, psk, 0x2222, u.sessID, []byte("again"))
	if _, _, err := u.open(good2); err != nil {
		t.Fatalf("换服务端会话后解析失败: %v", err)
	}
	if u.rSid != 0x2222 {
		t.Fatalf("收包侧缓存没更新: %x", u.rSid)
	}
}

// nullConn 只用于压测写路径：Write 直接丢弃，Read 阻塞到 Close。
type nullConn struct{ closed chan struct{} }

func (c *nullConn) Read(p []byte) (int, error)  { <-c.closed; return 0, io.EOF }
func (c *nullConn) Write(p []byte) (int, error) { return len(p), nil }
func (c *nullConn) Close() error {
	select {
	case <-c.closed:
	default:
		close(c.closed)
	}
	return nil
}
func (c *nullConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (c *nullConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (c *nullConn) SetDeadline(time.Time) error      { return nil }
func (c *nullConn) SetReadDeadline(time.Time) error  { return nil }
func (c *nullConn) SetWriteDeadline(time.Time) error { return nil }

// BenchmarkSS2022ConnWrite 测小包写的分配：缓冲复用后应做到 0 allocs/op。
func BenchmarkSS2022ConnWrite(b *testing.B) {
	psk := make([]byte, 16)
	_, _ = io.ReadFull(rand.Reader, psk)
	m, err := newSS2022("2022-blake3-aes-128-gcm", base64.StdEncoding.EncodeToString(psk))
	if err != nil {
		b.Fatal(err)
	}
	conn := &nullConn{closed: make(chan struct{})}
	defer conn.Close()
	c, _, err := newSS2022Conn(conn, m, "www.example.com:443")
	if err != nil {
		b.Fatal(err)
	}
	payload := make([]byte, 300)
	// 先写一次把 salt / 首段缓冲这些一次性分配挪出计时区间，测到的是稳态。
	if _, err := c.Write(payload); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.SetBytes(int64(len(payload)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := c.Write(payload); err != nil {
			b.Fatal(err)
		}
	}
}
