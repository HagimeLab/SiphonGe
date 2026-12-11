package sniff

import (
	"math/rand"
	"testing"
)

// buildQUICLongHeaderPacket 造一个结构合法的长头包（内容不解密）。
// typ 是首字节里的类型位：v1 下 0x00=Initial、0x01=0-RTT、0x02=Handshake、0x03=Retry。
// Initial 会带 token 长度字段，Retry 不带 Length（用 span 的停止分支覆盖）。
func buildQUICLongHeaderPacket(typ byte, version uint32, dcid []byte, payloadLen int) []byte {
	hdr := []byte{0xC0 | (typ << 4)} // 长头 + 固定位 + type + pnLen=1
	hdr = append(hdr, byte(version>>24), byte(version>>16), byte(version>>8), byte(version))
	hdr = append(hdr, byte(len(dcid)))
	hdr = append(hdr, dcid...)
	hdr = append(hdr, 0)            // SCID 长度 0
	if typ == 0x00 || typ == 0x01 { // Initial（v1 / v2）带 token
		hdr = append(hdr, 0)
	}
	// Length 覆盖 packet number + 载荷 + 16 字节 AEAD tag（与真实包一致）
	hdr = append(hdr, appendQUICVarint(nil, uint64(1+payloadLen+16))...)
	return append(hdr, make([]byte, 1+payloadLen+16)...) // pn + 密文 + tag
}

// 第一个包只有 PADDING、第二个 Initial 才带 ClientHello：
// 只解析 datagram 开头那个包会漏掉它。
func TestQUICSniffCoalescedSecondInitial(t *testing.T) {
	dcid := []byte{0x0a, 0x1b, 0x2c, 0x3d, 0x4e, 0x5f, 0x60, 0x71}
	first := buildQUICInitialRaw(t, dcid, make([]byte, 1200))
	second := buildQUICInitial(t, dcid, clientHelloBody(t, "second.quic.example"))
	datagram := append(append([]byte(nil), first...), second...)

	r, ok := HostQUIC(datagram)
	if !ok || r.Host != "second.quic.example" {
		t.Fatalf("两个 Initial 合并时没取到第二个包的 SNI: %+v ok=%v", r, ok)
	}
}

// 第一个包自带 ClientHello：命中后不必看后面的包。
func TestQUICSniffCoalescedFirstInitial(t *testing.T) {
	dcid := []byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}
	first := buildQUICInitial(t, dcid, clientHelloBody(t, "first.quic.example"))
	second := buildQUICInitial(t, dcid, clientHelloBody(t, "second.quic.example"))
	datagram := append(append([]byte(nil), first...), second...)

	r, ok := HostQUIC(datagram)
	if !ok || r.Host != "first.quic.example" {
		t.Fatalf("应命中第一个包的 SNI: %+v ok=%v", r, ok)
	}
}

// Initial → Handshake → Initial：中间的 Handshake 包没有 Initial 密钥，
// 但必须按自己的 Length 精确跳过去，不能把 datagram 剩余长度当包长。
func TestQUICSniffCoalescedSkipHandshake(t *testing.T) {
	dcid := []byte{0x91, 0x82, 0x73, 0x64, 0x55, 0x46, 0x37, 0x28}
	first := buildQUICInitialRaw(t, dcid, make([]byte, 1200))
	hs := buildQUICLongHeaderPacket(0x02, quicVersion1, dcid, 64) // Handshake
	last := buildQUICInitial(t, dcid, clientHelloBody(t, "after-handshake.quic.example"))
	datagram := append(append(append([]byte(nil), first...), hs...), last...)

	r, ok := HostQUIC(datagram)
	if !ok || r.Host != "after-handshake.quic.example" {
		t.Fatalf("跳过 Handshake 后没解出后续 Initial 的 SNI: %+v ok=%v", r, ok)
	}
}

// 第一个包 Length 声明超出 datagram：边界不可信，整体只能判未命中。
func TestQUICSniffCoalescedFirstPacketBadLength(t *testing.T) {
	dcid := []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08}
	bad := buildQUICLongHeaderPacket(0x00, quicVersion1, dcid, 60)
	good := buildQUICInitial(t, dcid, clientHelloBody(t, "never.quic.example"))
	// 把 Length 改大到超出整个 datagram（改长度字段会让 tag 失效，但这里先卡在边界检查）。
	bad = bad[:len(bad)-40]
	datagram := append(append([]byte(nil), bad...), good...)

	if r, ok := mustNotPanicResult(t, func() (Result, bool) { return HostQUIC(datagram) }); ok {
		t.Fatalf("首包 Length 畸形时不该命中: %+v", r)
	}
}

// 第二个包畸形：第一个包里没有 ClientHello，只能判未命中，且不能 panic。
func TestQUICSniffCoalescedSecondPacketMalformed(t *testing.T) {
	dcid := []byte{0xf0, 0xe1, 0xd2, 0xc3, 0xb4, 0xa5, 0x96, 0x87}
	first := buildQUICInitialRaw(t, dcid, make([]byte, 1200))
	bad := buildQUICLongHeaderPacket(0x00, quicVersion1, dcid, 40)
	bad = bad[:len(bad)-30]
	datagram := append(append([]byte(nil), first...), bad...)

	if r, ok := mustNotPanicResult(t, func() (Result, bool) { return HostQUIC(datagram) }); ok {
		t.Fatalf("第二个包畸形时不该命中: %+v", r)
	}
}

// 短头包放在最后：前面都不含 ClientHello 时，遍历到短头必须停止而不是乱读。
func TestQUICSniffCoalescedShortHeaderTail(t *testing.T) {
	dcid := []byte{0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80}
	first := buildQUICInitialRaw(t, dcid, make([]byte, 1200))
	short := append([]byte{0x40}, make([]byte, 120)...) // 1-RTT 短头
	datagram := append(append([]byte(nil), first...), short...)

	if r, ok := mustNotPanicResult(t, func() (Result, bool) { return HostQUIC(datagram) }); ok {
		t.Fatalf("短头结尾不该命中: %+v", r)
	}
}

// 包之后还有尾部垃圾：已经解出 SNI 的包不受影响。
func TestQUICSniffTrailingGarbageAfterInitial(t *testing.T) {
	dcid := []byte{0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7}
	pkt := buildQUICInitial(t, dcid, clientHelloBody(t, "tail.quic.example"))
	datagram := append(append([]byte(nil), pkt...), []byte("garbage-tail")...)

	r, ok := HostQUIC(datagram)
	if !ok || r.Host != "tail.quic.example" {
		t.Fatalf("尾部垃圾不应影响已解出的 SNI: %+v ok=%v", r, ok)
	}
}

// 随机字节 + "真包后接随机垃圾"都不能 panic：嗅探在数据面首包路径上，
// 任何 panic 都会带走整个转发。
func TestQUICRandomDatagramNoPanic(t *testing.T) {
	rnd := rand.New(rand.NewSource(20261211))
	base := buildQUICInitial(t, []byte{1, 2, 3, 4, 5, 6, 7, 8}, clientHelloBody(t, "fuzz.quic.example"))
	for i := 0; i < 2000; i++ {
		b := make([]byte, rnd.Intn(1400))
		_, _ = rnd.Read(b)
		mustNotPanicResult(t, func() (Result, bool) { return HostQUIC(b) })

		mix := append(append([]byte(nil), base...), b...)
		mustNotPanicResult(t, func() (Result, bool) { return HostQUIC(mix) })
	}
}

// quicPacketSpan 的边界：Retry 与版本协商包没有 Length，不能给出跨度。
func TestQUICPacketSpan(t *testing.T) {
	dcid := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	hs := buildQUICLongHeaderPacket(0x02, quicVersion1, dcid, 32)
	if end, ok := quicPacketSpan(hs); !ok || end != len(hs) {
		t.Fatalf("Handshake 跨度算错: end=%d len=%d ok=%v", end, len(hs), ok)
	}
	if _, ok := quicPacketSpan(buildQUICLongHeaderPacket(0x03, quicVersion1, dcid, 32)); ok {
		t.Fatal("Retry 包不该算出跨度")
	}
	// 版本协商：version=0，占满剩余 datagram
	vn := []byte{0xC0, 0, 0, 0, 0, byte(len(dcid))}
	vn = append(vn, dcid...)
	vn = append(vn, 0, 0, 0)
	if end, ok := quicPacketSpan(vn); !ok || end != len(vn) {
		t.Fatalf("版本协商包应占满剩余 datagram: end=%d len=%d ok=%v", end, len(vn), ok)
	}
	if _, ok := quicPacketSpan([]byte{0x40, 1, 2, 3}); ok {
		t.Fatal("短头不该算出跨度")
	}
}
