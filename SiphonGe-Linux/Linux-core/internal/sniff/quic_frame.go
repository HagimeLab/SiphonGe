package sniff

// QUIC 帧类型（RFC 9000 §19）。Initial 包里只允许 PADDING / PING / ACK / ACK_ECN /
// CRYPTO / CONNECTION_CLOSE；其它帧出现在 Initial 里基本说明解析已经错位。
const (
	framePadding = 0x00
	framePing    = 0x01
	frameACK     = 0x02
	frameACKECN  = 0x03
	frameCrypto  = 0x06
)

// maxACKRanges 是 ACK Range Count 的上限。
//
// 真实实现很少在一个 ACK 里塞超过 8 段（Chrome 一般 1–4 段），而嗅探跑在
// 每个 QUIC 首包的路径上：不能让一个畸形包用 count=2^60 让循环空转，
// 也不能因为 count 很大就去分配内存。
const maxACKRanges = 128

// skipACKFrame 解析一个 ACK / ACK_ECN 帧的字段部分（type 字节已消费），
// 返回消耗的字节数。
//
// 结构（RFC 9000 §19.3）：
//
//	Largest Acknowledged, ACK Delay, ACK Range Count, First ACK Range,
//	(ACK Range Gap, ACK Range Length) × Count,
//	[ECT0, ECT1, ECT-CE]（仅 ACK_ECN）
//
// 这段必须按字段真解，不能按固定长度跳过：ACK 的 varint 长度是数据相关的，
// 猜一个长度去跳过，后面的 CRYPTO 就会从错位的字节开始读——那比解析失败更糟，
// 因为可能解出"看起来合法"的垃圾 ClientHello。
//
// 任何字段截断、非法 VarInt、超出上限的 Range Count 都返回 false，
// 调用方据此放弃本包（而不是继续往后猜）。
func skipACKFrame(b []byte, withECN bool) (int, bool) {
	n := 0
	// next 消费一个 VarInt，失败返回 false。
	next := func() bool {
		_, k := quicVarint(b[n:])
		if k == 0 {
			return false
		}
		n += k
		return true
	}
	// Largest Acknowledged, ACK Delay
	if !next() || !next() {
		return 0, false
	}
	cnt, k := quicVarint(b[n:])
	if k == 0 || cnt > maxACKRanges {
		return 0, false
	}
	n += k
	// First ACK Range
	if !next() {
		return 0, false
	}
	// 每个 ACK Range 是 (Gap, Range Length) 两个 VarInt
	for i := uint64(0); i < cnt; i++ {
		if !next() || !next() {
			return 0, false
		}
	}
	if withECN {
		for i := 0; i < 3; i++ {
			if !next() {
				return 0, false
			}
		}
	}
	return n, true
}
