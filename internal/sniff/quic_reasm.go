package sniff

import (
	"bytes"
	"net/netip"
	"sort"
	"sync"
	"time"
)

// 第一版的工程上限，不是 QUIC 协议规定值。按 ChatGPT 给的初值取，
// 具体数值要靠压测和运行数据再调（README §51 记了依据）。
const (
	// quicReasmMaxContexts 是同时存在的重组上下文上限。QUIC 首包速率有限，
	// 256 足以覆盖正常并发；超出后新连接直接放弃嗅探（不影响转发）。
	quicReasmMaxContexts = 256
	// quicReasmMaxBytes 是单个上下文的 CRYPTO 流上限。ClientHello 一般 300–1500 字节，
	// 64 KiB 已经远超正常值，只用来挡住畸形/恶意 offset。
	quicReasmMaxBytes = 64 << 10
	// quicReasmIdle 是空闲回收时间：QUIC 握手在毫秒级完成，3 秒没有新片段就没有意义了。
	quicReasmIdle = 3 * time.Second
	// quicReasmLife 是总生命周期上限：防止"持续有片段但永远拼不完整"占着上下文。
	quicReasmLife = 10 * time.Second
	// quicReasmSweepEvery 是惰性回收的最小间隔。Sniff 在生产路径上，
	// 每个包都遍历 256 项没必要；500ms 一次足够跟上 3s 的空闲窗口。
	quicReasmSweepEvery = 500 * time.Millisecond
	// quicReasmMaxRanges 是单个上下文的区间数上限。64 KiB 只挡住总字节，
	// 挡不住"1 字节一段"：每次 insert 都要全量排序 + 重建切片，段数一多就是
	// 平方级 CPU。超过上限直接作废该上下文。
	quicReasmMaxRanges = 256
	// quicReasmMaxFrames 是单个 datagram 允许并入的 CRYPTO 帧数上限。
	// 正常 ClientHello 最多拆几段，几十段必然是畸形或恶意输入。
	quicReasmMaxFrames = 32
)

// QUICConnKey 是调用方能提供的连接维度：四元组，方向由 Src/Dst 的顺序表达
// （TUN 里 Src 是本机侧、Dst 是远端）。
//
// 不把 DCID 放进公开键：DCID 只有解开包头才知道，让调用方去解析等于把嗅探逻辑
// 漏到数据面。DCID 由 QUICReassembler 自己从 Initial 头里取，和四元组、Version
// 一起构成内部分组键。
type QUICConnKey struct {
	Src netip.AddrPort
	Dst netip.AddrPort
}

// quicReasmID 是内部重组键：四元组 + QUIC 版本 + Initial 的 DCID。
//
// 为什么不用纯 DCID：DCID 不是全局唯一（不同连接可能撞），且会轮换。
// 为什么不用纯四元组：NAT rebinding、换网会改地址，且旧连接结束后四元组会被复用。
// 两者相加才能既区分并行连接，又不把不同 Initial 密钥上下文的数据拼在一起
// （Retry 前后的 DCID 不同，必须分开）。
type quicReasmID struct {
	conn    QUICConnKey
	version uint32
	dcidLen uint8
	dcid    [20]byte
}

// quicReasmState 是一条连接的 CRYPTO 收集状态。
type quicReasmState struct {
	created time.Time
	last    time.Time
	ranges  []cryptoChunk // 按 off 升序、互不重叠、已尽量合并
	total   int
}

// QUICReassembler 按连接重组 QUIC Initial 的 CRYPTO 流，解决 ClientHello 被拆到
// 多个 UDP 包时的嗅探漏判。
//
// 设计约束（与上一阶段一致）：
//   - 只保存重组状态，不做完整 QUIC 连接跟踪，不碰转发路径；
//   - 任何失败都返回"未命中"，调用方照常转发；
//   - 有界：上下文数、单连接字节数、空闲/总生命周期都有上限，惰性清理不起后台 goroutine。
type QUICReassembler struct {
	mu        sync.Mutex
	states    map[quicReasmID]*quicReasmState
	lastSweep time.Time
	now       func() time.Time // 测试注入，正常为 time.Now
}

// NewQUICReassembler 创建重组器。
func NewQUICReassembler() *QUICReassembler {
	return &QUICReassembler{states: make(map[quicReasmID]*quicReasmState), now: time.Now}
}

// Len 返回当前上下文数（测试与诊断用）。
func (r *QUICReassembler) Len() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.states)
}

// Close 丢弃全部重组状态。换网 / 停 TUN 时调用，避免旧连接的半截 CRYPTO 被复用。
func (r *QUICReassembler) Close() {
	r.mu.Lock()
	r.states = make(map[quicReasmID]*quicReasmState)
	r.mu.Unlock()
}

// Sniff 先按"单包/coalesced 直读"尝试，未命中再把本 datagram 里的 CRYPTO 片段
// 并入该连接的重组状态，凑齐 ClientHello 后返回 SNI。
//
// 返回 false 时调用方必须照常转发——本方法不改变任何数据面状态。
func (r *QUICReassembler) Sniff(key QUICConnKey, b []byte) (Result, bool) {
	if len(b) == 0 {
		return Result{}, false
	}
	now := r.now()
	r.sweep(now)

	chunks := make([]cryptoChunk, 0, 4)
	var id quicReasmID // 首个带 CRYPTO 的 Initial 的密钥上下文
	haveID := false

	for off := 0; off < len(b); {
		rest := b[off:]
		if rest[0]&0x80 == 0 {
			break // 短头：无通用长度，后面的内容定位不了
		}
		q, ok := parseQUICInitial(rest)
		if !ok {
			end, ok := quicPacketSpan(rest)
			if !ok {
				break
			}
			off += end
			continue
		}
		if plain, ok := q.decrypt(); ok {
			fr, ok := cryptoFrames(plain)
			if !ok {
				// 本包帧结构不可信：不把它并入重组状态，但继续看后面的包
				// （后续包有自己的边界，和这一包的帧内容无关）。
				fr = nil
			}
			if body, ok := assembleHandshake(fr); ok {
				// 单包就完整：直接命中。只清当前密钥上下文——同四元组上
				// 并行 DCID 的未完成上下文不能被连带删掉。
				r.dropID(quicCtxOf(key, q))
				if sni, ok := clientHelloServerName(body); ok {
					return Result{Host: sni, Proto: "quic", QUICVersion: q.version}, true
				}
			}
			if len(fr) > 0 {
				if !haveID {
					id = quicCtxOf(key, q)
					haveID = true
				} else if !sameKeyCtx(id, q) {
					// 同一 datagram 里混了别的 Initial 密钥上下文：跳过这一包。
					off += q.end
					continue
				}
				chunks = append(chunks, fr...)
				if len(chunks) > quicReasmMaxFrames {
					return Result{}, false // 帧数超限：畸形或恶意输入，放弃
				}
			}
		}
		off += q.end
	}

	if !haveID || len(chunks) == 0 {
		return Result{}, false
	}

	r.mu.Lock()
	st := r.states[id]
	if st == nil {
		if len(r.states) >= quicReasmMaxContexts {
			r.mu.Unlock()
			return Result{}, false // 到上限：放弃这条连接的嗅探
		}
		st = &quicReasmState{created: now}
		r.states[id] = st
	}
	st.last = now
	ok := true
	for _, c := range chunks {
		if !st.insert(c) {
			ok = false
			break
		}
	}
	if !ok {
		delete(r.states, id) // 内容冲突 / 超上限：整个上下文作废
		r.mu.Unlock()
		return Result{}, false
	}
	body, done := st.assemble()
	if !done {
		r.mu.Unlock()
		return Result{}, false
	}
	delete(r.states, id) // 拼完整了，状态不再需要
	r.mu.Unlock()

	sni, ok := clientHelloServerName(body)
	if !ok {
		return Result{}, false
	}
	return Result{Host: sni, Proto: "quic", QUICVersion: id.version, Reassembled: true}, true
}

// sweep 惰性回收过期上下文，最多每 quicReasmSweepEvery 跑一次：
// Sniff 在每家 TUN 的首包路径上，不能每个包都遍历整张表。
func (r *QUICReassembler) sweep(now time.Time) {
	r.mu.Lock()
	if now.Sub(r.lastSweep) >= quicReasmSweepEvery {
		r.sweepLocked(now)
		r.lastSweep = now
	}
	r.mu.Unlock()
}

// sweepLocked 惰性回收过期上下文，调用方持有 r.mu。
func (r *QUICReassembler) sweepLocked(now time.Time) {
	for id, st := range r.states {
		if now.Sub(st.last) > quicReasmIdle || now.Sub(st.created) > quicReasmLife {
			delete(r.states, id)
		}
	}
}

// dropID 删掉一个密钥上下文的重组状态（已经命中，旧状态没有价值了）。
//
// 只删当前 (四元组, Version, DCID)：同一四元组上可能同时有另一条连接的
// 未完成上下文，按四元组整体清理会把它的片段一起带走，白白丢一次嗅探。
func (r *QUICReassembler) dropID(id quicReasmID) {
	r.mu.Lock()
	delete(r.states, id)
	r.mu.Unlock()
}

// quicCtxOf 从一个 Initial 提取重组键。
func quicCtxOf(key QUICConnKey, q *quicInitial) quicReasmID {
	id := quicReasmID{conn: key, version: q.version, dcidLen: uint8(len(q.dcid))}
	copy(id.dcid[:], q.dcid)
	return id
}

// sameKeyCtx 判断一个 Initial 与本重组上下文是否属于同一套 Initial 密钥。
//
// coalescing 只保证"同一个 UDP datagram 里可以放多个 Long Header Packet"，
// 不保证它们共用密钥。不同 DCID / 版本必须分开，否则两套密钥的明文会被
// 拼进同一条流，解出来的 SNI 是错的。
func sameKeyCtx(id quicReasmID, q *quicInitial) bool {
	if id.version != q.version || int(id.dcidLen) != len(q.dcid) {
		return false
	}
	return bytes.Equal(id.dcid[:id.dcidLen], q.dcid)
}

// insert 把一个 CRYPTO 片段并入状态。
//
// 与已有片段重叠时逐字节比对：内容相同视为重传（允许），不同则整条连接作废——
// 同一 offset 出现两种内容，说明密钥上下文或分组键猜错了，继续拼只会解出错位的 SNI。
func (s *quicReasmState) insert(c cryptoChunk) bool {
	if len(c.data) == 0 {
		return true
	}
	if len(c.data) > quicReasmMaxBytes {
		return false
	}
	for _, e := range s.ranges {
		lo := c.off
		if e.off > lo {
			lo = e.off
		}
		cEnd := c.off + uint64(len(c.data))
		eEnd := e.off + uint64(len(e.data))
		hi := cEnd
		if eEnd < hi {
			hi = eEnd
		}
		if lo >= hi {
			continue
		}
		if !bytes.Equal(c.data[lo-c.off:hi-c.off], e.data[lo-e.off:hi-e.off]) {
			return false
		}
	}
	s.merge(c)
	if len(s.ranges) > quicReasmMaxRanges {
		return false // 段数超限：64 KiB 挡不住"1 字节一段"的 CPU 放大
	}
	return s.total <= quicReasmMaxBytes
}

// merge 插入片段并做区间合并：相接或重叠的段合成一段，total 按合并后重算。
//
// 实现是"append + 按 offset 排序 + 一趟线性合并"，每次插入 O(n log n)。
// 段数由 quicReasmMaxRanges 挡住，因此不需要更复杂的结构：正常 ClientHello
// 只会拆出个位数片段。用有序区间而不是 map[offset][]byte，是为了让"已连续
// 的部分"始终只有一个元素，重复片段不会在表里堆键。
func (s *quicReasmState) merge(c cryptoChunk) {
	s.ranges = append(s.ranges, cryptoChunk{off: c.off, data: append([]byte(nil), c.data...)})
	sort.Slice(s.ranges, func(i, j int) bool { return s.ranges[i].off < s.ranges[j].off })

	out := make([]cryptoChunk, 0, len(s.ranges))
	for _, cur := range s.ranges {
		if n := len(out); n > 0 {
			last := &out[n-1]
			lastEnd := last.off + uint64(len(last.data))
			if cur.off <= lastEnd {
				// 重叠部分已在 insert 里验证一致；只补 last 还没有的后缀。
				if end := cur.off + uint64(len(cur.data)); end > lastEnd {
					last.data = append(last.data, cur.data[lastEnd-cur.off:]...)
				}
				continue
			}
		}
		out = append(out, cur)
	}
	s.ranges = out
	s.total = 0
	for _, r := range s.ranges {
		s.total += len(r.data)
	}
}

// assemble 尝试从 offset 0 起拼出完整 ClientHello 消息体。
//
// 空洞时返回 done=false：不能把后面的片段当成开头，否则会解出错误 SNI。
func (s *quicReasmState) assemble() ([]byte, bool) {
	if len(s.ranges) == 0 || s.ranges[0].off != 0 {
		return nil, false
	}
	stream := append([]byte(nil), s.ranges[0].data...)
	for i := 1; i < len(s.ranges); i++ {
		r := s.ranges[i]
		if r.off != uint64(len(stream)) {
			break
		}
		stream = append(stream, r.data...)
	}
	if len(stream) < 4 || stream[0] != handshakeClientHello {
		return nil, false
	}
	n := int(stream[1])<<16 | int(stream[2])<<8 | int(stream[3])
	if len(stream) < 4+n {
		return nil, false // 还没收齐
	}
	body := stream[4 : 4+n]
	if len(body) < 34 {
		return nil, false
	}
	return body, true
}
