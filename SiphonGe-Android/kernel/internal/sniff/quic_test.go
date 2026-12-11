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
	return buildQUICInitialFrames(t, dcid, cryptoFrameOf(helloBody))
}

// cryptoFrameOf 把 ClientHello 消息体包成 CRYPTO 帧（offset=0，尾部留 1200 字节 PADDING
// 在 buildQUICInitialFrames 里统一加）。
func cryptoFrameOf(helloBody []byte) []byte {
	ch := []byte{handshakeClientHello}
	ch = append(ch, byte(len(helloBody)>>16), byte(len(helloBody)>>8), byte(len(helloBody)))
	ch = append(ch, helloBody...)

	// CRYPTO 帧：type=0x06, offset=0, length, data
	frame := []byte{frameCrypto, 0x00}
	frame = append(frame, appendQUICVarint(nil, uint64(len(ch)))...)
	return append(frame, ch...)
}

// buildQUICInitialFrames 用给定的明文帧序列造 v1 Initial，尾部补 1200 字节 PADDING
// （真实 Initial 会被填充到 1200，也保证 hp 采样够 16 字节）。
func buildQUICInitialFrames(t *testing.T, dcid, frames []byte) []byte {
	t.Helper()
	return buildQUICInitialRaw(t, dcid, append(append([]byte(nil), frames...), make([]byte, 1200)...))
}

// buildQUICInitialRaw 用完全给定的明文 payload 造包，不再追加 PADDING。
//
// 构造"帧在包尾被截断"的用例必须用它：尾部补 0x00 会被 ACK 的 varint 读成字段，
// 把截断填成合法值（测试就成了假的）。
func buildQUICInitialRaw(t *testing.T, dcid, payload []byte) []byte {
	t.Helper()
	return buildQUICInitialRawVer(t, quicVersion1, dcid, payload)
}

// buildQUICInitialRawVer 用指定版本造 Initial。
// v2（RFC 9369）与 v1 的差别：initial salt 换成 quicSaltV2、Initial 的类型位
// 从 0x00 挪到 0x01（首字节 0xC0 → 0xD0），HKDF 标签加 "quicv2" 前缀。
func buildQUICInitialRawVer(t *testing.T, version uint32, dcid, payload []byte) []byte {
	t.Helper()
	return buildQUICInitialVer(t, version, dcid, payload, false)
}

// buildQUICInitialVer 的 legacyLabels 只给负向用例用：用 v1 的标签造 v2 包，
// 必须解不出来（防止哪天又退回去而不自知）。
func buildQUICInitialVer(t *testing.T, version uint32, dcid, payload []byte, legacyLabels bool) []byte {
	t.Helper()

	salt := quicSaltV1
	firstByte := byte(0xC0) // 长头 + 固定位 + type=0(Initial) + pnLen=1
	keyLabel, ivLabel, hpLabel := "quic key", "quic iv", "quic hp"
	switch version {
	case quicVersion1:
	case quicVersion2:
		salt, firstByte = quicSaltV2, 0xD0
		if !legacyLabels {
			keyLabel, ivLabel, hpLabel = "quicv2 key", "quicv2 iv", "quicv2 hp"
		}
	default:
		t.Fatalf("不支持的版本 0x%08x", version)
	}

	initial := hkdfExtract(salt, dcid)
	secret := hkdfExpandLabel(initial, "client in", 32)
	key := hkdfExpandLabel(secret, keyLabel, 16)
	iv := hkdfExpandLabel(secret, ivLabel, 12)
	hpKey := hkdfExpandLabel(secret, hpLabel, 16)

	// 头部（pn 明文，稍后做头部保护）
	pn := uint64(1)
	hdr := []byte{firstByte}
	hdr = append(hdr, byte(version>>24), byte(version>>16), byte(version>>8), byte(version))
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

// quicACKFrame 按 RFC 9000 §19.3 构造 ACK / ACK_ECN 帧。
// ranges 每项是 (Gap, ACK Range Length)。
func quicACKFrame(typ byte, largest, delay, first uint64, ranges [][2]uint64) []byte {
	b := []byte{typ}
	b = appendQUICVarint(b, largest)
	b = appendQUICVarint(b, delay)
	b = appendQUICVarint(b, uint64(len(ranges)))
	b = appendQUICVarint(b, first)
	for _, r := range ranges {
		b = appendQUICVarint(b, r[0])
		b = appendQUICVarint(b, r[1])
	}
	if typ == frameACKECN {
		b = appendQUICVarint(b, 3) // ECT(0)
		b = appendQUICVarint(b, 7) // ECT(1)
		b = appendQUICVarint(b, 1) // CE
	}
	return b
}

// 客户端重传 Initial 时 ACK 常排在 CRYPTO 之前：以前遇到 ACK 就放弃整包，
// 重传 Initial 全部采不到 SNI。
func TestQUICSniffACKBeforeCrypto(t *testing.T) {
	dcid := []byte{0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08}
	hello := clientHelloBody(t, "ack-before.quic.example")
	frames := append(quicACKFrame(frameACK, 9, 1234, 7, nil), cryptoFrameOf(hello)...)
	pkt := buildQUICInitialFrames(t, dcid, frames)

	r, ok := HostQUIC(pkt)
	if !ok || r.Host != "ack-before.quic.example" {
		t.Fatalf("ACK 在前时嗅探失败: %+v ok=%v", r, ok)
	}
}

// ACK 排在 CRYPTO 之后（首包被对端确认后再重传）同样要能解出 SNI。
func TestQUICSniffACKAfterCrypto(t *testing.T) {
	dcid := []byte{0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08}
	hello := clientHelloBody(t, "ack-after.quic.example")
	frames := append(cryptoFrameOf(hello), quicACKFrame(frameACK, 5, 0, 2, nil)...)
	pkt := buildQUICInitialFrames(t, dcid, frames)

	r, ok := HostQUIC(pkt)
	if !ok || r.Host != "ack-after.quic.example" {
		t.Fatalf("ACK 在后时嗅探失败: %+v ok=%v", r, ok)
	}
}

// ACK_ECN 比 ACK 多三个 ECN 计数，长度不同；跳过长度算错会解到错位字节。
func TestQUICSniffACKECNBeforeCrypto(t *testing.T) {
	dcid := []byte{0x1a, 0x2b, 0x3c, 0x4d, 0x5e, 0x6f, 0x70, 0x81}
	hello := clientHelloBody(t, "ecn.quic.example")
	frames := append(quicACKFrame(frameACKECN, 300, 25, 0, nil), cryptoFrameOf(hello)...)
	pkt := buildQUICInitialFrames(t, dcid, frames)

	r, ok := HostQUIC(pkt)
	if !ok || r.Host != "ecn.quic.example" {
		t.Fatalf("ACK_ECN 在前时嗅探失败: %+v ok=%v", r, ok)
	}
}

// 多段 ACK：每个 range 是两个 varint，混用 1/2 字节长度，必须逐段算对。
func TestQUICSniffACKMultiRange(t *testing.T) {
	dcid := []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11}
	hello := clientHelloBody(t, "ranges.quic.example")
	ranges := [][2]uint64{{1, 2}, {3, 100}, {5, 6}}
	frames := append(quicACKFrame(frameACK, 9000, 700, 120, ranges), cryptoFrameOf(hello)...)
	pkt := buildQUICInitialFrames(t, dcid, frames)

	r, ok := HostQUIC(pkt)
	if !ok || r.Host != "ranges.quic.example" {
		t.Fatalf("多段 ACK 时嗅探失败: %+v ok=%v", r, ok)
	}
}

// 畸形 ACK 必须安全失败：不能 panic，也不能"猜个长度"跳过去继续解出垃圾 SNI。
// 坏帧放在 payload 末尾，前面用 PADDING 把包撑到 >=60 字节（不追加尾部 PADDING，
// 否则截断会被 0x00 填成合法字段）。
func TestQUICSniffMalformedACK(t *testing.T) {
	dcid := []byte{0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0}
	pad := make([]byte, 40)
	// rangeCount 超上限
	bigCount := append([]byte{frameACK}, appendQUICVarint(nil, 10)...)
	bigCount = append(bigCount, appendQUICVarint(nil, 0)...)
	bigCount = append(bigCount, appendQUICVarint(nil, maxACKRanges+1)...)
	bigCount = append(bigCount, appendQUICVarint(nil, 5)...)

	// count=1，只给了 Gap，缺 Range Length
	missingRangeLen := append([]byte{frameACK}, appendQUICVarint(nil, 9)...)
	missingRangeLen = append(missingRangeLen, appendQUICVarint(nil, 0)...)
	missingRangeLen = append(missingRangeLen, appendQUICVarint(nil, 1)...)
	missingRangeLen = append(missingRangeLen, appendQUICVarint(nil, 3)...)
	missingRangeLen = append(missingRangeLen, appendQUICVarint(nil, 0)...)

	cases := map[string][]byte{
		// ACK: largest, delay 之后没了（Range Count 缺失）
		"ACK 截断": {frameACK, 0x05, 0x00},
		// ACK_ECN: count=0, first=3，缺三个 ECN 计数
		"ACK_ECN 截断": {frameACKECN, 0x05, 0x00, 0x00, 0x03},
		// largest 用 8 字节 varint 前缀 0xC0，但后面没有字节
		"非法 VarInt": {frameACK, 0xc0},
		// Range Count 超上限，且后面没有对应数据
		"Range Count 超限": bigCount,
		"Range 缺字段":      missingRangeLen,
	}
	for name, bad := range cases {
		payload := append(append([]byte(nil), pad...), bad...)
		pkt := buildQUICInitialRaw(t, dcid, payload)
		if len(pkt) < 60 {
			t.Fatalf("%s: 构造的包太短（%d），过不了入口长度门槛", name, len(pkt))
		}
		r, ok := mustNotPanicResult(t, func() (Result, bool) { return HostQUIC(pkt) })
		if ok {
			t.Fatalf("%s 不该嗅探成功，得到 %+v", name, r)
		}
	}
}

// mustNotPanicResult 断言 f 不 panic 并返回其结果。
func mustNotPanicResult(t *testing.T, f func() (Result, bool)) (r Result, ok bool) {
	t.Helper()
	defer func() {
		if rec := recover(); rec != nil {
			t.Fatalf("解析畸形帧时 panic: %v", rec)
		}
	}()
	return f()
}
