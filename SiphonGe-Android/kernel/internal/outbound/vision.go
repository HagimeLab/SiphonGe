package outbound

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"log"
	"math/rand/v2"
	"os"
	"sync"
	"sync/atomic"
)

// 帧级跟踪：PV_VISION_TRACE=1 时打印每个 Vision 帧的头（方向/命令/长度）。
// 排查"为什么某种流量走不动"时比看代码猜快得多，平时不开。
var visionTrace = os.Getenv("PV_VISION_TRACE") == "1"

// peelMode 调试开关：up=只上行 peel、down=只下行 peel、both=都 peel、none=都不 peel。
// REALITY 服务端会剥掉外层 TLS 走 splice，客户端必须同步剥；这是排查时的临时旋钮。
var peelMode = os.Getenv("PV_VISION_PEEL")

// noStop 调试开关：永远不发终止命令（不收尾、不 peel 写侧），验证"纯分帧"路径。
var noStop = os.Getenv("PV_VISION_NOSTOP") == "1"
var forceEnd = os.Getenv("PV_VISION_CMD") == "end"

const traceLimit = 40

var vSeq atomic.Int64

func head6(b []byte) []byte {
	if len(b) > 6 {
		return b[:6]
	}
	return b
}

func vTrace(dir string, format string, a ...any) {
	if !visionTrace {
		return
	}
	log.Printf("[vision %s] %s", dir, fmt.Sprintf(format, a...))
}

// XTLS Vision 的帧格式（来自 Xray proxy/proxy.go 的 XtlsPadding / XtlsUnpadding）：
//
//	[UUID 16B，仅第一块][command 1B][contentLen 2B BE][paddingLen 2B BE][content][padding 0x00]
//
// command: 0=后面还有块  1=padding 结束  2=padding 结束且对端可 splice
//
// 关键性质 1：接收端在初始态先看前 16 字节是否等于自己的 UUID，不等就直接当裸流放行。
// 关键性质 2：收到 command != 0 的块后，接收端把状态复位成初始态，此后整条流都是裸流。
// 所以发送端的最后一块必须和"此后改发裸流"严格对齐，否则对端会把帧头当业务数据。
const (
	vCmdContinue byte = 0
	vCmdEnd      byte = 1
	vCmdDirect   byte = 2

	vMaxBlock = 16384 // 单块上限，避免 contentLen 溢出 2 字节并契合 16K 缓冲
	vUUIDLen  = 16

	// TLS 记录类型
	tlsChangeCipherSpec byte = 0x14
	tlsHandshake        byte = 0x16
	tlsAppData          byte = 0x17
)

var tlsAppDataStart = []byte{tlsAppData, 0x03, 0x03}

// visionWriter 上行封装。生命周期与 Xray 的 VisionWriter 一致：
//
//	首块带 UUID + VLESS 头并做长 padding → 握手期间每块继续 padding →
//	看到内层 TLS 应用数据（0x17 03 03）就发 Direct(0x02) 收尾，之后整条上行裸流。
//
// 非 TLS 流量（明文 HTTP）在第二块直接发 End(0x01) 收尾，省掉每块 900+ 字节的假流量。
type visionWriter struct {
	w           io.Writer
	raw         io.Writer     // 外层 TLS 之下的裸 TCP；外层是 TLS/REALITY 且走 tcp 时非 nil
	ready       *atomic.Bool  // 对端已经发过 Direct（服务端已 peel），此后写侧才能改裸 TCP
	readyCh     chan struct{} // 与 ready 配套：对端 Direct 一到就关闭，写侧据此阻塞等待
	splice      bool          // 对端支持 XTLS 直接转发（外层 TLS/REALITY + 内层 TLS1.3）
	allowDirect func() bool   // 内层是否已确认 TLS1.3（只有这时服务端才会 splice）
	uuid        []byte
	prefix      []byte // VLESS 头，必须和首块一起发出
	phase       int    // 0=首块 1=padding 中 2=裸流
	sawTLS      bool
	peelUp      bool // 本连接已发 Direct，此后写侧改裸 TCP
	appSeen     int  // 已发出的完整应用数据记录数：TLS1.3 第一块是 Finished，第二块才是真正的请求
	padBlocks   int
	id          int
	traced      int
	mu          sync.Mutex // Read 路径的 emitEmpty 与 Write 是不同 goroutine，必须串行
}

// setPrefix 挂上 VLESS 头。它与首块必须落在同一次 Write 里：
// 服务端的 VisionReader 在初始态要求首个缓冲 >=21 字节才能认出 UUID，
// 头单独成包会导致首块只剩 1 字节、被判成裸流，把 UUID 当业务数据发出去。
func (v *visionWriter) setPrefix(p []byte) {
	if v.phase == 0 {
		v.prefix = p
	}
}

// emitEmpty 在没有业务数据可发时，先发一个纯 padding 首块，掩盖 VLESS 头。
func (v *visionWriter) emitEmpty() error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.phase != 0 {
		return nil
	}
	pad := 900 + rand.IntN(500)
	if limit := vMaxBlock - 21; pad > limit {
		pad = limit
	}
	buf := make([]byte, 0, len(v.prefix)+vUUIDLen+5+pad)
	buf = append(buf, v.prefix...)
	buf = append(buf, v.uuid...)
	buf = append(buf, vCmdContinue, 0, 0, byte(pad>>8), byte(pad))
	buf = append(buf, make([]byte, pad)...)
	if visionTrace && len(buf) > 0 {
		w := buf
		if len(w) > 48 {
			w = w[:48]
		}
		log.Printf("[vision up] id=%d 首块(空) wire=%x", v.id, w)
	}
	v.prefix = nil
	v.phase = 1
	v.padBlocks++
	_, err := v.w.Write(buf)
	return err
}

func newVisionWriter(w io.Writer, uuid []byte) *visionWriter {
	vw := &visionWriter{w: w, uuid: uuid, id: int(vSeq.Add(1))}
	if visionTrace {
		log.Printf("[vision] 新建 writer id=%d", vw.id)
	}
	return vw
}

func (v *visionWriter) Write(p []byte) (int, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	total := 0
	for len(p) > 0 {
		n := len(p)
		if n > vMaxBlock {
			n = vMaxBlock
		}
		chunk := p[:n]
		head, tail := splitAtAppData(chunk)
		if err := v.writeBlock(head); err != nil {
			return total, err
		}
		if tail != nil {
			if err := v.writeBlock(tail); err != nil {
				return total, err
			}
		}
		total += n
		p = p[n:]
	}
	return total, nil
}

// splitAtAppData 对齐 Xray 的 ReshapeMultiBuffer：把"记录起点之前"和
// "从应用数据记录起点开始"切成两段，这样 Direct 收尾正好落在记录边界上。
func splitAtAppData(p []byte) (head, tail []byte) {
	if len(p) < 6 || p[0] == tlsAppData {
		return p, nil
	}
	i := bytes.LastIndex(p, tlsAppDataStart)
	if i <= 0 || i+5 > len(p) {
		return p, nil
	}
	rl := int(p[i+3])<<8 | int(p[i+4])
	if i+5+rl > len(p) {
		return p, nil
	}
	return p[:i], p[i:]
}

func isTLSRecordStart(p []byte) bool {
	if len(p) < 3 || p[1] != 0x03 || p[2] > 0x04 {
		return false
	}
	switch p[0] {
	case tlsChangeCipherSpec, tlsHandshake, tlsAppData:
		return true
	}
	return false
}

func (v *visionWriter) writeBlock(p []byte) error {
	if len(p) == 0 {
		return nil
	}
	if v.phase == 2 {
		w := v.w
		if v.peelUp && v.raw != nil {
			// 发了 Direct 之后立刻改裸写，跟 Xray / mihomo 一致：
			// 请求本身就在 Direct 那一块里已送达，对端一定已经见过终结点，不存在抢跑。
			w = v.raw
		}
		if v.traced < traceLimit {
			v.traced++
			vTrace("up-raw", "id=%d %d 字节 data=%x", v.id, len(p), head6(p))
		}
		_, err := w.Write(p)
		return err
	}

	first := v.phase == 0
	if isTLSRecordStart(p) {
		v.sawTLS = true
	}
	appData := len(p) >= 6 && p[0] == tlsAppData && p[1] == 0x03 && p[2] == 0x03
	// 完整记录：记录头声明的长度刚好等于本块长度。Xray 的 IsCompleteRecord 就要求这个，
	// 否则会把半个记录当成收尾点，对端解析必然错位。
	complete := appData && int(p[3])<<8|int(p[4]) == len(p)-5
	if complete {
		v.appSeen++
	}

	// 收尾决策。Xray 的规则：内层 TLS1.3 出现“完整应用数据记录”时发 Direct，
	// 且收尾命令必须挂在这一块的服务端解析边界上（内容随之一起送达），
	// 之后写侧立刻改裸 TCP。TLS1.3 里客户端发两块应用数据：Finished 和真正的请求，
	// Direct 必须挂在第二块——挂在 Finished 上时服务端还没 peel，裸包会被帧解析器吃掉。
	cmd := vCmdContinue
	longPad := first || v.sawTLS
	tlsApp := appData && complete
	terminal := tlsApp && v.splice && v.appSeen >= 2
	switch {
	case terminal && !forceEnd && (v.allowDirect == nil || v.allowDirect()):
		cmd = vCmdDirect
		v.peelUp = true
		longPad = false
	case terminal:
		// 强制 End：服务端不 peel，两端继续走外层 TLS，最保守也最兼容
		cmd = vCmdEnd
		longPad = false
	case appData && !first && !v.sawTLS:
		cmd = vCmdEnd
		longPad = false
	case !first && !v.sawTLS:
		// 明文流量（HTTP）：第二块就收尾
		cmd = vCmdEnd
		longPad = true
	}
	if noStop {
		cmd = vCmdContinue
	}
	v.padBlocks++
	if !noStop && cmd == vCmdContinue && v.padBlocks > 32 {
		// 兜底：TLS 流里长时间没踩到记录边界，别再无限 padding。
		// 只有确认两端都能 splice（外层是 TLS/REALITY 且内层已确认 TLS1.3）才发 Direct；
		// 否则一律发 End —— 无条件发 Direct 会让服务端 peel、客户端还在写外层 TLS，
		// 两端状态错位，连接必断（实测 VLESS+TLS+Vision 上传 0.5s 就断）。
		if v.splice && v.raw != nil && (v.allowDirect == nil || v.allowDirect()) {
			cmd = vCmdDirect
			v.peelUp = true
		} else {
			cmd = vCmdEnd
		}
	}

	var pad int
	switch {
	case cmd != vCmdContinue:
		pad = rand.IntN(64)
	case longPad && len(p) < 900:
		pad = 900 + rand.IntN(500) - len(p)
	case longPad:
		pad = rand.IntN(128)
	default:
		pad = rand.IntN(256)
	}
	if limit := vMaxBlock - 21 - len(p); pad > limit {
		pad = limit
	}
	if pad < 0 {
		pad = 0
	}

	buf := make([]byte, 0, len(v.prefix)+vUUIDLen+5+len(p)+pad)
	if first {
		buf = append(buf, v.prefix...)
		buf = append(buf, v.uuid...)
		v.prefix = nil
	}
	buf = append(buf, cmd, byte(len(p)>>8), byte(len(p)), byte(pad>>8), byte(pad))
	buf = append(buf, p...)
	if pad > 0 {
		buf = append(buf, make([]byte, pad)...)
	}
	if v.traced < traceLimit {
		v.traced++
		wire := buf
		if len(wire) > 32 {
			wire = wire[:32]
		}
		vTrace("up", "id=%d 帧 cmd=0x%02x clen=%d plen=%d first=%v phase=%d data=%x wire=%x", v.id, cmd, len(p), pad, first, v.phase, head6(p), wire)
	}
	if _, err := v.w.Write(buf); err != nil {
		return err
	}
	if first {
		v.phase = 1
	}
	if cmd != vCmdContinue {
		v.phase = 2
	}
	return nil
}

const (
	vPhaseDetect = iota
	vPhaseHeader
	vPhaseContent
	vPhasePad
	vPhaseRaw
)

// visionReader 负责下行解封装，同时兼容服务端不发 framing 的裸流。
type visionReader struct {
	br         *bufio.Reader
	uuid       []byte
	phase      int
	remain     int
	padRemain  int
	stopAfter  bool      // 当前块处理完转裸流
	direct     bool      // 对端发过 Direct：它已 peel 外层 TLS，此后要读裸 TCP
	raw        io.Reader // 外层 TLS 之下的裸 TCP（REALITY 才有）
	onDirect   func()    // 第一次看到 Direct 时回调，用来通知写侧可以改裸 TCP
	traced     int
	tracedData int
	id         int
}

func newVisionReader(r io.Reader, uuid []byte) *visionReader {
	vr := &visionReader{br: bufio.NewReaderSize(r, 32<<10), uuid: uuid, phase: vPhaseDetect, id: int(vSeq.Add(1))}
	if visionTrace {
		log.Printf("[vision] 新建 reader id=%d", vr.id)
	}
	return vr
}

func (r *visionReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for {
		switch r.phase {
		case vPhaseDetect:
			head, err := r.br.Peek(vUUIDLen)
			if err != nil {
				return 0, err
			}
			if bytes.Equal(head, r.uuid) {
				_, _ = r.br.Discard(vUUIDLen)
				r.phase = vPhaseHeader
				vTrace("down", "id=%d 首块认出 UUID", r.id)
			} else {
				vTrace("down", "首块不含 UUID，按裸流处理 prefix=%x", head[:4])
				// 服务端没做 Vision 封装，直接当裸流
				r.phase = vPhaseRaw
			}

		case vPhaseHeader:
			h, err := r.br.Peek(5)
			if err != nil {
				return 0, err
			}
			cmd := h[0]
			cl := int(h[1])<<8 | int(h[2])
			pl := int(h[3])<<8 | int(h[4])
			if r.traced < traceLimit {
				r.traced++
				vTrace("down", "id=%d 帧 cmd=0x%02x clen=%d plen=%d", r.id, cmd, cl, pl)
			}
			_, _ = r.br.Discard(5)
			r.remain = cl
			r.padRemain = pl
			r.stopAfter = cmd != vCmdContinue
			if cmd == vCmdDirect && !r.direct && r.onDirect != nil {
				r.onDirect()
			}
			r.direct = cmd == vCmdDirect
			r.phase = vPhaseContent

		case vPhaseContent:
			if r.remain == 0 {
				r.phase = vPhasePad
				continue
			}
			n := len(p)
			if n > r.remain {
				n = r.remain
			}
			n, err := r.br.Read(p[:n])
			r.remain -= n
			if n > 0 {
				if r.tracedData < 12 {
					r.tracedData++
					vTrace("down", "id=%d 内容 %d 字节 data=%x", r.id, n, head6(p[:n]))
				}
				return n, nil
			}
			if err != nil {
				return 0, err
			}

		case vPhasePad:
			if r.padRemain > 0 {
				n := r.padRemain
				if n > 8192 {
					n = 8192
				}
				if _, err := r.br.Discard(n); err != nil {
					return 0, err
				}
				r.padRemain -= n
				continue
			}
			if r.stopAfter {
				if r.tracedData < 12 {
					r.tracedData++
					vTrace("down", "id=%d 转裸流，缓冲剩余 %d", r.id, r.br.Buffered())
				}
				r.phase = vPhaseRaw
			} else {
				r.phase = vPhaseHeader
			}

		case vPhaseRaw:
			if r.direct && r.raw != nil && peelMode != "none" && peelMode != "up" {
				// 先把 TLS 层已经解出来的明文吐干净，再切到裸 TCP
				if r.br.Buffered() == 0 {
					n, err := r.raw.Read(p)
					if n > 0 && r.traced < traceLimit {
						r.traced++
						vTrace("down-raw", "id=%d %d 字节 data=%x", r.id, n, head6(p[:n]))
					}
					return n, err
				}
			}
			n, err := r.br.Read(p)
			if n > 0 && r.traced < traceLimit {
				r.traced++
				vTrace("down-raw", "id=%d %d 字节 data=%x", r.id, n, head6(p[:n]))
			}
			return n, err
		}
	}
}
