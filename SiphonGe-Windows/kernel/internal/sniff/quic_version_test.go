package sniff

import (
	"net/netip"
	"testing"
)

// 版本透传：HostQUIC 的 Result.QUICVersion 必须等于实际解密的那个 Initial 的
// 版本号。这条是"命中日志能证明解了 v2 包"的前提——没有它，v2 的命中只是猜测。

func TestHostQUICVersionV1(t *testing.T) {
	dcid := []byte{0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38}
	pkt := buildQUICInitialRaw(t, dcid, append(cryptoFrameOf(clientHelloBody(t, "v1.quic.example")), make([]byte, 1200)...))

	r, ok := HostQUIC(pkt)
	if !ok || r.Host != "v1.quic.example" {
		t.Fatalf("v1 单包未命中: %+v ok=%v", r, ok)
	}
	if r.QUICVersion != quicVersion1 {
		t.Fatalf("v1 命中但版本号是 0x%08x", r.QUICVersion)
	}
}

func TestHostQUICVersionV2(t *testing.T) {
	dcid := []byte{0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48}
	payload := append(cryptoFrameOf(clientHelloBody(t, "v2.quic.example")), make([]byte, 1100)...)
	pkt := buildQUICInitialRawVer(t, quicVersion2, dcid, payload)

	r, ok := HostQUIC(pkt)
	if !ok || r.Host != "v2.quic.example" {
		t.Fatalf("v2 单包未命中: %+v ok=%v", r, ok)
	}
	if r.QUICVersion != quicVersion2 {
		t.Fatalf("v2 命中但版本号是 0x%08x", r.QUICVersion)
	}
}

// v2 的 coalesced：首包只有 PADDING，第二个 Initial 才带 ClientHello。
// 版本号必须来自真正解出 SNI 的那个包。
func TestHostQUICVersionV2CoalescedSecond(t *testing.T) {
	dcid := []byte{0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58}
	first := buildQUICInitialRawVer(t, quicVersion2, dcid, make([]byte, 1200))
	second := buildQUICInitialRawVer(t, quicVersion2, dcid,
		append(cryptoFrameOf(clientHelloBody(t, "second.v2.quic.example")), make([]byte, 1100)...))
	datagram := append(append([]byte(nil), first...), second...)

	r, ok := HostQUIC(datagram)
	if !ok || r.Host != "second.v2.quic.example" {
		t.Fatalf("v2 coalesced 未命中第二个包: %+v ok=%v", r, ok)
	}
	if r.QUICVersion != quicVersion2 {
		t.Fatalf("v2 coalesced 版本号是 0x%08x", r.QUICVersion)
	}
}

// v2 的 Initial 类型位是 1：把 v2 包当 v1 解必须失败，不能误判成 v1 命中。
func TestHostQUICV2TypeBitNotTreatedAsV1(t *testing.T) {
	dcid := []byte{0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68}
	pkt := buildQUICInitialRawVer(t, quicVersion2, dcid,
		append(cryptoFrameOf(clientHelloBody(t, "not-v1.quic.example")), make([]byte, 1100)...))
	// 改版本号字段为 v1，但保留 v2 的类型位与 v2 的密钥：任何一条不匹配都不能命中。
	pkt[1], pkt[2], pkt[3], pkt[4] = 0, 0, 0, 1
	if r, ok := mustNotPanicResult(t, func() (Result, bool) { return HostQUIC(pkt) }); ok {
		t.Fatalf("版本号被改成 v1 后不该命中: %+v", r)
	}
}

// 用 v1 的 HKDF 标签造出来的 v2 包必须解不出来。
// 这条锁的是真实 v2 流量不命中的那个 bug：salt / 类型位都对、只有标签错，
// 单包"能解出点东西"，但 AEAD 校验一定失败。
func TestHostQUICV2LegacyLabelsRejected(t *testing.T) {
	dcid := []byte{0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88}
	pkt := buildQUICInitialVer(t, quicVersion2, dcid,
		append(cryptoFrameOf(clientHelloBody(t, "legacy.quic.example")), make([]byte, 1100)...), true)
	if r, ok := mustNotPanicResult(t, func() (Result, bool) { return HostQUIC(pkt) }); ok {
		t.Fatalf("v1 标签的 v2 包不该命中: %+v", r)
	}
}

// 重组路径也要带版本：跨 datagram 拼完整后命中，QUICVersion 取自上下文键里的版本。
func TestQUICReasmVersionV2(t *testing.T) {
	dcid := []byte{0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78}
	hello := clientHelloBody(t, "reasm.v2.quic.example")
	ch := handshakeMsg(hello)
	half := len(ch) / 2

	f1 := append([]byte{frameCrypto}, appendQUICVarint(nil, 0)...)
	f1 = append(f1, appendQUICVarint(nil, uint64(half))...)
	f1 = append(f1, ch[:half]...)

	f2 := append([]byte{frameCrypto}, appendQUICVarint(nil, uint64(half))...)
	f2 = append(f2, appendQUICVarint(nil, uint64(len(ch)-half))...)
	f2 = append(f2, ch[half:]...)

	r := NewQUICReassembler()
	key := QUICConnKey{
		Src: netip.MustParseAddrPort("198.18.0.1:50000"),
		Dst: netip.MustParseAddrPort("1.1.1.1:443"),
	}

	p1 := buildQUICInitialRawVer(t, quicVersion2, dcid, append(f1, make([]byte, 1100)...))
	p2 := buildQUICInitialRawVer(t, quicVersion2, dcid, append(f2, make([]byte, 1100)...))

	if res, ok := r.Sniff(key, p1); ok {
		t.Fatalf("第一半不该命中: %+v", res)
	}
	res, ok := r.Sniff(key, p2)
	if !ok || res.Host != "reasm.v2.quic.example" {
		t.Fatalf("第二半拼完后未命中: %+v ok=%v", res, ok)
	}
	if res.QUICVersion != quicVersion2 {
		t.Fatalf("重组命中版本号是 0x%08x", res.QUICVersion)
	}
	if !res.Reassembled {
		t.Fatal("跨 datagram 命中必须标记 Reassembled")
	}
}

// 单 datagram 就完整的包走 fast path，不能被标成重组——否则实机日志里
// "(reasm)" 这个标记就失去意义了。
func TestHostQUICSinglePacketNotReassembled(t *testing.T) {
	dcid := []byte{0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98}
	pkt := buildQUICInitialRawVer(t, quicVersion2, dcid,
		append(cryptoFrameOf(clientHelloBody(t, "fast.v2.quic.example")), make([]byte, 1100)...))

	r := NewQUICReassembler()
	key := QUICConnKey{
		Src: netip.MustParseAddrPort("198.18.0.1:50001"),
		Dst: netip.MustParseAddrPort("1.1.1.1:443"),
	}
	res, ok := r.Sniff(key, pkt)
	if !ok {
		t.Fatal("单包完整时应当命中")
	}
	if res.Reassembled {
		t.Fatal("单包命中不该标 Reassembled")
	}
}
