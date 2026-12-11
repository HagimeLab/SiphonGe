package sniff

import (
	"fmt"
	"net/netip"
	"sync"
	"testing"
	"time"
)

func testConnKey(port uint16) QUICConnKey {
	return QUICConnKey{
		Src: netip.MustParseAddrPort(fmt.Sprintf("10.0.0.2:%d", port)),
		Dst: netip.MustParseAddrPort("93.184.216.34:443"),
	}
}

// handshakeMsg 把 ClientHello 消息体包成 TLS handshake 记录（type + 3 字节长度）。
func handshakeMsg(body []byte) []byte {
	m := []byte{handshakeClientHello}
	m = append(m, byte(len(body)>>16), byte(len(body)>>8), byte(len(body)))
	return append(m, body...)
}

// buildQUICSegment 造一个只携带 CRYPTO[off:end] 的 Initial。
func buildQUICSegment(t *testing.T, dcid, msg []byte, off, end int) []byte {
	t.Helper()
	frame := []byte{frameCrypto}
	frame = appendQUICVarint(frame, uint64(off))
	frame = appendQUICVarint(frame, uint64(end-off))
	frame = append(frame, msg[off:end]...)
	// 尾部补一点 PADDING，保证 hp 采样与入口长度门槛都过
	payload := append(frame, make([]byte, 40)...)
	return buildQUICInitialRaw(t, dcid, payload)
}

// 同一个 ClientHello 被拆到两个 UDP 包：前半段不命中、后半段到达后命中。
func TestQUICReasmSplitAcrossDatagrams(t *testing.T) {
	r := NewQUICReassembler()
	key := testConnKey(50000)
	dcid := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	msg := handshakeMsg(clientHelloBody(t, "split.quic.example"))
	half := len(msg) / 2

	if res, ok := r.Sniff(key, buildQUICSegment(t, dcid, msg, 0, half)); ok {
		t.Fatalf("只有前半段不该命中: %+v", res)
	}
	if n := r.Len(); n != 1 {
		t.Fatalf("前半段后应有 1 个上下文，得到 %d", n)
	}
	res, ok := r.Sniff(key, buildQUICSegment(t, dcid, msg, half, len(msg)))
	if !ok || res.Host != "split.quic.example" {
		t.Fatalf("后半段到达后应命中: %+v ok=%v", res, ok)
	}
	if n := r.Len(); n != 0 {
		t.Fatalf("命中后应释放上下文，剩下 %d", n)
	}
}

// 后段先到、前段后到：offset 乱序也要能拼。
func TestQUICReasmOutOfOrder(t *testing.T) {
	r := NewQUICReassembler()
	key := testConnKey(50001)
	dcid := []byte{8, 7, 6, 5, 4, 3, 2, 1}
	msg := handshakeMsg(clientHelloBody(t, "ooo.quic.example"))
	cut := len(msg) / 3

	if _, ok := r.Sniff(key, buildQUICSegment(t, dcid, msg, cut, len(msg))); ok {
		t.Fatal("只有后段不该命中")
	}
	res, ok := r.Sniff(key, buildQUICSegment(t, dcid, msg, 0, cut))
	if !ok || res.Host != "ooo.quic.example" {
		t.Fatalf("前段补上后应命中: %+v ok=%v", res, ok)
	}
}

// 完全相同的一段重复到达：允许（重传），不能因此判定冲突。
func TestQUICReasmDuplicateSegment(t *testing.T) {
	r := NewQUICReassembler()
	key := testConnKey(50002)
	dcid := []byte{9, 9, 9, 9, 9, 9, 9, 9}
	msg := handshakeMsg(clientHelloBody(t, "dup.quic.example"))
	cut := len(msg) / 2

	seg := buildQUICSegment(t, dcid, msg, 0, cut)
	if _, ok := r.Sniff(key, seg); ok {
		t.Fatal("前半段不该命中")
	}
	if _, ok := r.Sniff(key, seg); ok {
		t.Fatal("重复前半段仍不该命中")
	}
	if n := r.Len(); n != 1 {
		t.Fatalf("重复片段应合并为 1 个上下文，得到 %d", n)
	}
	res, ok := r.Sniff(key, buildQUICSegment(t, dcid, msg, cut, len(msg)))
	if !ok || res.Host != "dup.quic.example" {
		t.Fatalf("补齐后应命中: %+v ok=%v", res, ok)
	}
}

// 片段重叠但内容一致（客户端重发时切分点变了）：允许并合并。
func TestQUICReasmOverlapIdentical(t *testing.T) {
	r := NewQUICReassembler()
	key := testConnKey(50003)
	dcid := []byte{7, 7, 7, 7, 7, 7, 7, 7}
	msg := handshakeMsg(clientHelloBody(t, "overlap.quic.example"))
	cut := len(msg) / 2

	if _, ok := r.Sniff(key, buildQUICSegment(t, dcid, msg, 0, cut)); ok {
		t.Fatal("前半段不该命中")
	}
	res, ok := r.Sniff(key, buildQUICSegment(t, dcid, msg, cut-5, len(msg)))
	if !ok || res.Host != "overlap.quic.example" {
		t.Fatalf("重叠片段应合并后命中: %+v ok=%v", res, ok)
	}
}

// 同一 offset 出现不同内容：整条连接作废，绝不拼出错位的 ClientHello。
// 这里直接测状态机，避免构造出的两个 ClientHello 在重叠区恰好相同。
func TestQUICReasmConflictDetected(t *testing.T) {
	st := &quicReasmState{}
	if !st.insert(cryptoChunk{off: 0, data: []byte("hello world, this is crypto")}) {
		t.Fatal("第一段应被接受")
	}
	if st.insert(cryptoChunk{off: 6, data: []byte("WORLD, different bytes")}) {
		t.Fatal("重叠区内容不同应被拒绝")
	}
	// 同一内容的重叠仍然允许
	if !st.insert(cryptoChunk{off: 6, data: []byte("world, this")}) {
		t.Fatal("内容一致的重叠应被接受")
	}
	if st.total != len("hello world, this is crypto") {
		t.Fatalf("合并后长度算错: %d", st.total)
	}
}

// 中间有空洞：即使有 offset 0 的前缀也不能命中，空洞补上后才命中。
func TestQUICReasmGap(t *testing.T) {
	r := NewQUICReassembler()
	key := testConnKey(50004)
	dcid := []byte{6, 6, 6, 6, 6, 6, 6, 6}
	msg := handshakeMsg(clientHelloBody(t, "gap.quic.example"))
	if len(msg) < 60 {
		t.Fatalf("ClientHello 太短，构造不出中间空洞: %d", len(msg))
	}

	if _, ok := r.Sniff(key, buildQUICSegment(t, dcid, msg, 0, 10)); ok {
		t.Fatal("只有开头 10 字节不该命中")
	}
	if _, ok := r.Sniff(key, buildQUICSegment(t, dcid, msg, 30, len(msg))); ok {
		t.Fatal("跳过中间段不该命中")
	}
	res, ok := r.Sniff(key, buildQUICSegment(t, dcid, msg, 10, 30))
	if !ok || res.Host != "gap.quic.example" {
		t.Fatalf("空洞补上后应命中: %+v ok=%v", res, ok)
	}
}

// 两个连接并发重组：各自拼各自的，不能串线。
func TestQUICReasmTwoConnectionsIsolated(t *testing.T) {
	r := NewQUICReassembler()
	keyA := testConnKey(50005)
	keyB := testConnKey(50006)
	dcidA := []byte{0xa1, 0xa1, 0xa1, 0xa1, 0xa1, 0xa1, 0xa1, 0xa1}
	dcidB := []byte{0xb2, 0xb2, 0xb2, 0xb2, 0xb2, 0xb2, 0xb2, 0xb2}
	msgA := handshakeMsg(clientHelloBody(t, "a.isolated.example"))
	msgB := handshakeMsg(clientHelloBody(t, "b.isolated.example"))
	if len(msgA) != len(msgB) {
		t.Fatalf("长度不一致: %d vs %d", len(msgA), len(msgB))
	}
	cut := len(msgA) / 2

	r.Sniff(keyA, buildQUICSegment(t, dcidA, msgA, 0, cut))
	r.Sniff(keyB, buildQUICSegment(t, dcidB, msgB, 0, cut))
	if n := r.Len(); n != 2 {
		t.Fatalf("应有 2 个上下文，得到 %d", n)
	}

	resA, okA := r.Sniff(keyA, buildQUICSegment(t, dcidA, msgA, cut, len(msgA)))
	resB, okB := r.Sniff(keyB, buildQUICSegment(t, dcidB, msgB, cut, len(msgB)))
	if !okA || resA.Host != "a.isolated.example" {
		t.Fatalf("连接 A 应命中自己的域名: %+v ok=%v", resA, okA)
	}
	if !okB || resB.Host != "b.isolated.example" {
		t.Fatalf("连接 B 应命中自己的域名: %+v ok=%v", resB, okB)
	}
}

// 同一四元组、不同 DCID：视为不同上下文（Retry 前后就是这种形态），
// 不能把两个密钥上下文的数据拼在一起。
func TestQUICReasmSameConnDifferentDCID(t *testing.T) {
	r := NewQUICReassembler()
	key := testConnKey(50007)
	dcidA := []byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}
	dcidB := []byte{0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11}
	msg := handshakeMsg(clientHelloBody(t, "dcid.quic.example"))
	cut := len(msg) / 2

	if _, ok := r.Sniff(key, buildQUICSegment(t, dcidA, msg, 0, cut)); ok {
		t.Fatal("A 段不该命中")
	}
	if n := r.Len(); n != 1 {
		t.Fatalf("A 段后应有 1 个上下文，得到 %d", n)
	}
	// Retry 后客户端换 DCID，剩下的一半不会和旧上下文拼在一起。
	if _, ok := r.Sniff(key, buildQUICSegment(t, dcidB, msg, cut, len(msg))); ok {
		t.Fatal("不同 DCID 的半段不该拼上")
	}
	if n := r.Len(); n != 2 {
		t.Fatalf("两个 DCID 应各占一个上下文，得到 %d", n)
	}
}

// 不同四元组、相同 DCID：也不合并。
func TestQUICReasmSameDCIDDifferentConn(t *testing.T) {
	r := NewQUICReassembler()
	keyA := testConnKey(50008)
	keyB := testConnKey(50009)
	dcid := []byte{0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42}
	msg := handshakeMsg(clientHelloBody(t, "conn.quic.example"))
	cut := len(msg) / 2

	r.Sniff(keyA, buildQUICSegment(t, dcid, msg, 0, cut))
	if res, ok := r.Sniff(keyB, buildQUICSegment(t, dcid, msg, cut, len(msg))); ok {
		t.Fatalf("不同四元组不该拼到一起: %+v", res)
	}
	if n := r.Len(); n != 2 {
		t.Fatalf("应有 2 个上下文，得到 %d", n)
	}
}

// 空闲与总生命周期回收，以及 Close 清空。
func TestQUICReasmLifecycle(t *testing.T) {
	r := NewQUICReassembler()
	cur := time.Now()
	r.now = func() time.Time { return cur }
	key := testConnKey(50010)
	dcid := []byte{5, 5, 5, 5, 5, 5, 5, 5}
	msg := handshakeMsg(clientHelloBody(t, "ttl.quic.example"))
	cut := len(msg) / 2

	if _, ok := r.Sniff(key, buildQUICSegment(t, dcid, msg, 0, cut)); ok {
		t.Fatal("前半段不该命中")
	}
	if n := r.Len(); n != 1 {
		t.Fatalf("应有 1 个上下文，得到 %d", n)
	}
	// 空闲超时：下一次 Sniff 入口惰性清理。
	cur = cur.Add(quicReasmIdle + time.Second)
	r.Sniff(key, []byte{0x40}) // 垃圾包，只为了让入口跑一次 sweep
	if n := r.Len(); n != 0 {
		t.Fatalf("空闲超时后应被回收，剩下 %d", n)
	}

	// 总生命周期：即使一直有活动，也必须在 10s 后回收。
	if _, ok := r.Sniff(key, buildQUICSegment(t, dcid, msg, 0, cut)); ok {
		t.Fatal("前半段不该命中")
	}
	cur = cur.Add(quicReasmLife + time.Second)
	r.Sniff(key, []byte{0x40})
	if n := r.Len(); n != 0 {
		t.Fatalf("超过总生命周期后应被回收，剩下 %d", n)
	}

	if _, ok := r.Sniff(key, buildQUICSegment(t, dcid, msg, 0, cut)); ok {
		t.Fatal("前半段不该命中")
	}
	r.Close()
	if n := r.Len(); n != 0 {
		t.Fatalf("Close 后应为空，剩下 %d", n)
	}
}

// 上下文数上限：达到上限后新连接放弃嗅探，已有上下文不受影响。
func TestQUICReasmContextLimit(t *testing.T) {
	r := NewQUICReassembler()
	dcid := []byte{3, 3, 3, 3, 3, 3, 3, 3}
	msg := handshakeMsg(clientHelloBody(t, "limit.quic.example"))
	cut := len(msg) / 2

	for i := 0; i < quicReasmMaxContexts; i++ {
		key := testConnKey(uint16(51000 + i))
		if _, ok := r.Sniff(key, buildQUICSegment(t, dcid, msg, 0, cut)); ok {
			t.Fatalf("第 %d 个连接的前半段不该命中", i)
		}
	}
	if n := r.Len(); n != quicReasmMaxContexts {
		t.Fatalf("应正好占满 %d 个上下文，得到 %d", quicReasmMaxContexts, n)
	}
	extra := testConnKey(52000)
	if _, ok := r.Sniff(extra, buildQUICSegment(t, dcid, msg, 0, cut)); ok {
		t.Fatal("超上限的连接不该命中")
	}
	if n := r.Len(); n != quicReasmMaxContexts {
		t.Fatalf("超上限时不应增加上下文，得到 %d", n)
	}
}

// 单连接字节上限：单个片段与累计总量都必须被挡住。
func TestQUICReasmByteLimit(t *testing.T) {
	st := &quicReasmState{}
	if st.insert(cryptoChunk{off: 0, data: make([]byte, quicReasmMaxBytes+1)}) {
		t.Fatal("单个超大片段应被拒绝")
	}
	if n := len(st.ranges); n != 0 {
		t.Fatalf("被拒绝的片段不该留下痕迹，段数 %d", n)
	}
	// 两段各 40 KiB，累计超过 64 KiB。
	if !st.insert(cryptoChunk{off: 0, data: make([]byte, 40<<10)}) {
		t.Fatal("第一段 40 KiB 应被接受")
	}
	if st.insert(cryptoChunk{off: uint64(40 << 10), data: make([]byte, 40<<10)}) {
		t.Fatal("累计超过上限应被拒绝")
	}
}

// 全新的重组器直接吃单包 ClientHello 也要命中（不依赖跨包状态）。
func TestQUICReasmSinglePacketFastPath(t *testing.T) {
	r := NewQUICReassembler()
	key := testConnKey(50011)
	dcid := []byte{0xde, 0xad, 0xbe, 0xef, 0xde, 0xad, 0xbe, 0xef}
	pkt := buildQUICInitial(t, dcid, clientHelloBody(t, "fast.quic.example"))
	res, ok := r.Sniff(key, pkt)
	if !ok || res.Host != "fast.quic.example" {
		t.Fatalf("单包快路径应命中: %+v ok=%v", res, ok)
	}
	if n := r.Len(); n != 0 {
		t.Fatalf("快路径命中后不该留状态，剩下 %d", n)
	}
}

// 并发插入、读取、删除：交给 -race 检查。
func TestQUICReasmConcurrent(t *testing.T) {
	r := NewQUICReassembler()
	msg := handshakeMsg(clientHelloBody(t, "concurrent.quic.example"))
	cut := len(msg) / 2

	var wg sync.WaitGroup
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			key := testConnKey(uint16(53000 + i))
			dcid := []byte{byte(i), byte(i + 1), byte(i + 2), byte(i + 3), 1, 2, 3, 4}
			r.Sniff(key, buildQUICSegment(t, dcid, msg, 0, cut))
			r.Sniff(key, buildQUICSegment(t, dcid, msg, cut, len(msg)))
			_ = r.Len()
		}(i)
	}
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r.Close()
		}()
	}
	wg.Wait()
}

// coalesced Datagram 里混了另一个 DCID 的 Initial：两套密钥的片段不能拼在一起。
// 同一 datagram 只说明"可以合并传输"，不说明"共用 Initial 密钥"。
func TestQUICReasmCoalescedMixedDCIDNotMerged(t *testing.T) {
	r := NewQUICReassembler()
	key := testConnKey(50010)
	dcidA := []byte{1, 1, 1, 1, 1, 1, 1, 1}
	dcidB := []byte{2, 2, 2, 2, 2, 2, 2, 2}
	msg := handshakeMsg(clientHelloBody(t, "mixed.quic.example"))
	half := len(msg) / 2

	pktA := buildQUICSegment(t, dcidA, msg, 0, half)
	pktB := buildQUICSegment(t, dcidB, msg, half, len(msg))
	dg := append(append([]byte(nil), pktA...), pktB...)

	if res, ok := r.Sniff(key, dg); ok {
		t.Fatalf("不同 DCID 的片段不该拼在一起: %+v", res)
	}
	if n := r.Len(); n != 1 {
		t.Fatalf("应只保留首个上下文，得到 %d", n)
	}
	// A 的后半段仍能拼完：说明 B 的片段确实没被写进 A 的状态
	res, ok := r.Sniff(key, buildQUICSegment(t, dcidA, msg, half, len(msg)))
	if !ok || res.Host != "mixed.quic.example" {
		t.Fatalf("同 DCID 的后半段应命中: %+v ok=%v", res, ok)
	}
}

// 单包命中时只清当前密钥上下文：同四元组上另一条连接的未完成状态要留下。
func TestQUICReasmHitKeepsOtherCtx(t *testing.T) {
	r := NewQUICReassembler()
	key := testConnKey(50011)
	dcidA := []byte{9, 9, 9, 9, 9, 9, 9, 9}
	dcidB := []byte{7, 7, 7, 7, 7, 7, 7, 7}

	msgB := handshakeMsg(clientHelloBody(t, "other.quic.example"))
	if _, ok := r.Sniff(key, buildQUICSegment(t, dcidB, msgB, 0, len(msgB)/2)); ok {
		t.Fatal("半截 ClientHello 不该命中")
	}
	if n := r.Len(); n != 1 {
		t.Fatalf("应建起 1 个上下文，得到 %d", n)
	}

	msgA := handshakeMsg(clientHelloBody(t, "hit.quic.example"))
	res, ok := r.Sniff(key, buildQUICSegment(t, dcidA, msgA, 0, len(msgA)))
	if !ok || res.Host != "hit.quic.example" {
		t.Fatalf("完整单包应命中: %+v ok=%v", res, ok)
	}
	if n := r.Len(); n != 1 {
		t.Fatalf("命中只该清当前上下文，另一个应保留，实际剩 %d", n)
	}
}

// 区间数上限：64 KiB 挡不住"1 字节一段"的 CPU 放大，段数必须单独封顶。
func TestQUICReasmRangeLimit(t *testing.T) {
	st := &quicReasmState{created: time.Now(), last: time.Now()}
	for i := 0; i <= quicReasmMaxRanges; i++ {
		// 奇数 offset、1 字节内容：互不相邻，合并后段数逐条增长
		c := cryptoChunk{off: uint64(i*2 + 1), data: []byte{byte(i)}}
		ok := st.insert(c)
		if !ok {
			if i < quicReasmMaxRanges {
				t.Fatalf("第 %d 段不该被拒（上限 %d）", i, quicReasmMaxRanges)
			}
			return
		}
	}
	t.Fatalf("段数超过 %d 应被拒绝", quicReasmMaxRanges)
}

// 单个 datagram 的 CRYPTO 帧数上限：几十个碎帧必然是畸形或恶意输入。
func TestQUICReasmFrameLimit(t *testing.T) {
	r := NewQUICReassembler()
	key := testConnKey(50012)
	dcid := []byte{3, 3, 3, 3, 3, 3, 3, 3}

	frames := make([]byte, 0, (quicReasmMaxFrames+8)*4)
	for i := 0; i < quicReasmMaxFrames+8; i++ {
		frames = append(frames, frameCrypto)
		frames = appendQUICVarint(frames, uint64(i))
		frames = appendQUICVarint(frames, 1)
		frames = append(frames, byte(i))
	}
	payload := append(frames, make([]byte, 40)...)
	pkt := buildQUICInitialRaw(t, dcid, payload)

	if _, ok := r.Sniff(key, pkt); ok {
		t.Fatal("帧数超限应放弃嗅探")
	}
	if n := r.Len(); n != 0 {
		t.Fatalf("超限后不该留下状态，实际 %d", n)
	}
}
