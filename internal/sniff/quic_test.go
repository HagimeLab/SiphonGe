package sniff

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/hex"
	"testing"
)

// RFC 9001 附录 A.1 的密钥派生向量：DCID 固定时，v1 Initial 的密钥是确定的。
// 这一条能独立验证 hkdfExtract / hkdfExpandLabel 的实现（不依赖我们自己写的加密器）。
func TestQUICKeyDerivation(t *testing.T) {
	dcid, _ := hex.DecodeString("8394c8f03e515708")
	want := map[string]string{
		"client in": "c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea",
		"quic key":  "1f369613dd76d5467730efcbe3b1a22d",
		"quic iv":   "fa044b2f42a3fd3b46fb255c",
		"quic hp":   "9f50449e04a0e810283a1e9933adedd2",
	}
	initial := hkdfExtract(quicSaltV1, dcid)
	cs := hkdfExpandLabel(initial, "client in", 32)
	for label, hexWant := range want {
		length := 32
		if label == "quic key" || label == "quic hp" {
			length = 16
		} else if label == "quic iv" {
			length = 12
		}
		got := hkdfExpandLabel(cs, label, length)
		if label == "client in" {
			// client_initial_secret 直接从 initial_secret 展开，不再经过 client secret
			got = cs
		}
		if hex.EncodeToString(got) != hexWant {
			t.Fatalf("%s = %x，期望 %s", label, got, hexWant)
		}
	}
}

// 端到端：自己按 RFC 9001 造一个带 SNI 的 v1 Initial，HostQUIC 必须解出域名。
func TestQUICInitialSNI(t *testing.T) {
	dcid, _ := hex.DecodeString("8394c8f03e515708")
	hello := clientHelloBody(t, "quic.example.com")
	pkt := buildQUICInitial(t, dcid, hello)

	r, ok := HostQUIC(pkt)
	if !ok || r.Host != "quic.example.com" || r.Proto != "quic" {
		t.Fatalf("QUIC 嗅探失败: %+v ok=%v", r, ok)
	}
}

// 短头 / 非 QUIC / 版本协商包都不该命中，更不能 panic。
func TestQUICRejectsNonInitial(t *testing.T) {
	dcid, _ := hex.DecodeString("8394c8f03e515708")
	good := buildQUICInitial(t, dcid, clientHelloBody(t, "a.quic.example"))

	cases := map[string][]byte{
		"空":      nil,
		"短头":     append([]byte{0x41}, make([]byte, 1300)...),
		"版本 0":   func() []byte { b := append([]byte(nil), good...); b[1], b[2], b[3], b[4] = 0, 0, 0, 0; return b }(),
		"截断一半":   good[:len(good)/2],
		"明文 TCP": []byte("GET / HTTP/1.1\r\nHost: a.example\r\n\r\n"),
	}
	for name, b := range cases {
		if r, ok := HostQUIC(b); ok {
			t.Fatalf("%s 不该嗅探成功，得到 %+v", name, r)
		}
	}
	// 每个前缀都不能 panic
	for i := 0; i < len(good); i += 37 {
		_ = mustNotPanic(func() { HostQUIC(good[:i]) })
	}
}

func mustNotPanic(f func()) (ok bool) {
	defer func() {
		if r := recover(); r != nil {
			panic(r)
		}
	}()
	f()
	return true
}

// clientHelloBody 取出 buildClientHello 的 ClientHello 消息体（去掉 record 与 handshake 头）。
func clientHelloBody(t *testing.T, sni string) []byte {
	t.Helper()
	rec := buildClientHello(sni)
	// record: type(1) version(2) len(2) → body: handshake type(1) len(3) + hs
	if len(rec) < 9 {
		t.Fatal("构造的 ClientHello 太短")
	}
	hs := rec[9:]
	return hs
}

// buildQUICInitial 按 RFC 9001 §5.2/§5.3 造一个 v1 Initial（pnLen=1，带 PADDING）。
func buildQUICInitial(t *testing.T, dcid, helloBody []byte) []byte {
	t.Helper()
	ch := []byte{handshakeClientHello}
	ch = append(ch, byte(len(helloBody)>>16), byte(len(helloBody)>>8), byte(len(helloBody)))
	ch = append(ch, helloBody...)

	// CRYPTO 帧：type=0x06, offset=0, length, data
	frame := []byte{0x06, 0x00}
	frame = append(frame, appendQUICVarint(nil, uint64(len(ch)))...)
	frame = append(frame, ch...)
	payload := append(frame, make([]byte, 1200)...) // 余量，后面按需截断

	initial := hkdfExtract(quicSaltV1, dcid)
	secret := hkdfExpandLabel(initial, "client in", 32)
	key := hkdfExpandLabel(secret, "quic key", 16)
	iv := hkdfExpandLabel(secret, "quic iv", 12)
	hpKey := hkdfExpandLabel(secret, "quic hp", 16)

	// 头部（pn 明文，稍后做头部保护）
	pn := uint64(1)
	hdr := []byte{0xC0} // 长头 + 固定位 + type=0(Initial) + pnLen=1
	hdr = append(hdr, 0, 0, 0, 1)
	hdr = append(hdr, byte(len(dcid)))
	hdr = append(hdr, dcid...)
	hdr = append(hdr, 0) // SCID 长度 0
	hdr = append(hdr, 0) // token 长度 0
	// Length 字段 = packet number + 密文（含 16 字节 AEAD tag），不是明文字节数。
	hdr = append(hdr, appendQUICVarint(nil, uint64(1+len(payload)+16))...)
	pnOffset := len(hdr)
	hdr = append(hdr, byte(pn))

	nonce := make([]byte, 12)
	copy(nonce, iv)
	nonce[11] ^= byte(pn)

	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	ct := aead.Seal(nil, nonce, payload, hdr)

	pkt := append(append([]byte(nil), hdr...), ct...)
	// 头部保护
	hp, err := aes.NewCipher(hpKey)
	if err != nil {
		t.Fatal(err)
	}
	if pnOffset+20 > len(pkt) {
		t.Fatalf("包太短，无法取 sample: %d", len(pkt))
	}
	mask := make([]byte, 16)
	hp.Encrypt(mask, pkt[pnOffset+4:pnOffset+20])
	pkt[0] ^= mask[0] & 0x0f
	pkt[pnOffset] ^= mask[1]
	return pkt
}

func appendQUICVarint(dst []byte, v uint64) []byte {
	switch {
	case v < 1<<6:
		return append(dst, byte(v))
	case v < 1<<14:
		return append(dst, 0x40|byte(v>>8), byte(v))
	case v < 1<<30:
		return append(dst, 0x80|byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
	default:
		b := make([]byte, 8)
		for i := 0; i < 8; i++ {
			b[7-i] = byte(v >> (8 * uint(i)))
		}
		b[0] |= 0xc0
		return append(dst, b...)
	}
}
