package sniff

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"sort"
)

// HostQUIC 从 QUIC Initial 包里取 SNI（TLS ClientHello 的 server_name）。
//
// 为什么能做：RFC 9001 §5.2 规定 Initial 包的密钥只由客户端第一个包的 DCID 派生，
// 任何在链路上的观察者都能解——"QUIC 全加密"并不隐藏 SNI。这和 TCP 侧嗅 TLS
// ClientHello 是同一件事，只是多了一层 Initial 解密。
//
// 只处理 v1 / v2 的 Initial（长头 type=0/1）。0-RTT、Handshake 包没有可用的固定密钥，跳过。
func HostQUIC(b []byte) (Result, bool) {
	if h, ver, ok := quicServerName(b); ok {
		return Result{Host: h, Proto: "quic", QUICVersion: ver}, true
	}
	return Result{}, false
}

var (
	// RFC 9001 §5.2（v1）与 RFC 9369（v2）的 initial salt。
	quicSaltV1 = []byte{
		0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3,
		0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
		0xcc, 0xbb, 0x7f, 0x0a,
	}
	quicSaltV2 = []byte{
		0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb,
		0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb,
		0xf9, 0xbd, 0x2e, 0xd9,
	}
)

const (
	quicVersion1 = 0x00000001
	quicVersion2 = 0x6b3343cf
)

// quicServerName 与 datagram 内的包遍历见 quic_packet.go。

type quicInitial struct {
	pkt      []byte
	version  uint32
	dcid     []byte
	pnOffset int
	length   int // 受保护的 packet number + payload 长度
	end      int // 本包的结束偏移（pnOffset + length），后续 packet 从这里开始
	salt     []byte
}

// parseQUICInitial 只读明文头部（length 字段本身不受头部保护）。
func parseQUICInitial(b []byte) (*quicInitial, bool) {
	// Initial 通常被填充到 1200 字节；小于 60 一定不是我们要的包。
	if len(b) < 60 {
		return nil, false
	}
	if b[0]&0x80 == 0 {
		return nil, false // 短头
	}
	if b[0]&0x40 == 0 {
		return nil, false // 固定位必须为 1
	}
	ver := binary.BigEndian.Uint32(b[1:5])
	typ := (b[0] >> 4) & 0x03
	var salt []byte
	switch ver {
	case quicVersion1:
		if typ != 0x00 {
			return nil, false
		}
		salt = quicSaltV1
	case quicVersion2:
		if typ != 0x01 {
			return nil, false
		}
		salt = quicSaltV2
	default:
		return nil, false // 版本协商包（ver=0）或未知版本
	}

	p := 5
	dl := int(b[p])
	p++
	if dl < 8 || dl > 20 || p+dl > len(b) {
		return nil, false
	}
	dcid := b[p : p+dl]
	p += dl
	sl := int(b[p])
	p++
	if sl > 20 || p+sl > len(b) {
		return nil, false
	}
	p += sl

	tok, n := quicVarint(b[p:])
	if n == 0 {
		return nil, false
	}
	p += n
	if int(tok) > len(b)-p {
		return nil, false
	}
	p += int(tok)

	length, n := quicVarint(b[p:])
	if n == 0 {
		return nil, false
	}
	p += n
	// Length 超出 datagram 是畸形包：必须显式失败，不能把 datagram 尾当成包尾
	// ——那是 iterator 阶段"跨包边界读密文"的来源。
	if length < 20 || p+int(length) > len(b) {
		return nil, false
	}
	return &quicInitial{
		pkt:      b,
		version:  ver,
		dcid:     append([]byte(nil), dcid...),
		pnOffset: p,
		length:   int(length),
		end:      p + int(length),
		salt:     salt,
	}, true
}

// decrypt 去头部保护 + AES-GCM 解包，返回明文帧。
//
// 所有切片都以 q.end（本包自己的结尾）为界，不用 len(q.pkt)：
// coalesced datagram 里 q.pkt 会越过后面的包，按 datagram 长度取样本或密文
// 会把下一个包的字节读进来。
func (q *quicInitial) decrypt() ([]byte, bool) {
	initialSecret := hkdfExtract(q.salt, q.dcid)
	clientSecret := hkdfExpandLabel(initialSecret, "client in", 32)
	// RFC 9369 §3.3.3：v2 只把 HKDF 标签加了 "quicv2" 前缀，salt 之外这是
	// 唯一区别。用 v1 标签去解 v2 包会"解出"随机明文，AEAD 校验直接失败——
	// 表现就是真实 v2 流量永远不命中。
	keyLabel, ivLabel, hpLabel := "quic key", "quic iv", "quic hp"
	if q.version == quicVersion2 {
		keyLabel, ivLabel, hpLabel = "quicv2 key", "quicv2 iv", "quicv2 hp"
	}
	key := hkdfExpandLabel(clientSecret, keyLabel, 16)
	iv := hkdfExpandLabel(clientSecret, ivLabel, 12)
	hpKey := hkdfExpandLabel(clientSecret, hpLabel, 16)

	hp, err := aes.NewCipher(hpKey)
	if err != nil {
		return nil, false
	}
	sampleOff := q.pnOffset + 4
	if sampleOff+16 > q.end {
		return nil, false
	}
	mask := make([]byte, 16)
	hp.Encrypt(mask, q.pkt[sampleOff:sampleOff+16])

	first := q.pkt[0] ^ (mask[0] & 0x0f)
	pnLen := int(first&0x03) + 1
	if q.pnOffset+pnLen > q.end {
		return nil, false
	}

	header := make([]byte, q.pnOffset+pnLen)
	copy(header, q.pkt[:q.pnOffset+pnLen])
	header[0] = first
	var pn uint64
	for i := 0; i < pnLen; i++ {
		header[q.pnOffset+i] ^= mask[1+i]
		pn = pn<<8 | uint64(header[q.pnOffset+i])
	}

	nonce := make([]byte, 12)
	copy(nonce, iv)
	for i := 0; i < 8; i++ {
		nonce[11-i] ^= byte(pn >> (8 * uint(i)))
	}

	end := q.end
	body := q.pkt[q.pnOffset+pnLen : end]

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, false
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, false
	}
	plain, err := aead.Open(nil, nonce, body, header)
	if err != nil {
		return nil, false
	}
	return plain, true
}

// cryptoChunk 是一段 CRYPTO 流数据（offset 来自 CRYPTO 帧头）。
type cryptoChunk struct {
	off  uint64
	data []byte
}

// cryptoFrames 解析明文帧里的 CRYPTO 片段：一个包里可能有多段、offset 也可能非 0。
//
// 帧顺序不固定：客户端重传时 ACK 常排在 CRYPTO 前面，所以 ACK / ACK_ECN 必须按
// 结构真解并跳过（见 quic_frame.go），不能像以前那样"遇到未知帧就放弃整包"。
//
// 返回的片段不保证连续、有序，交给 assembleHandshake 拼。
// 只有结构被破坏（位置不可信）才返回 ok=false；"本包没有 CRYPTO"是 (nil, true)。
func cryptoFrames(b []byte) ([]cryptoChunk, bool) {
	var chunks []cryptoChunk
	for len(b) > 0 {
		typ, n := quicVarint(b)
		if n == 0 {
			break // 帧类型本身不完整：本包到此为止
		}
		b = b[n:]
		switch typ {
		case framePadding, framePing:
			// PADDING 是单字节 0x00，PING 无字段；逐字节 continue 即可。
			continue
		case frameACK, frameACKECN:
			used, ok := skipACKFrame(b, typ == frameACKECN)
			if !ok {
				// 畸形 ACK：位置已经不可信，放弃本包，绝不再往后读。
				return nil, false
			}
			b = b[used:]
		case frameCrypto:
			off, n1 := quicVarint(b)
			if n1 == 0 {
				return nil, false
			}
			b = b[n1:]
			ln, n2 := quicVarint(b)
			if n2 == 0 {
				return nil, false
			}
			b = b[n2:]
			if int(ln) > len(b) {
				return nil, false
			}
			chunks = append(chunks, cryptoChunk{off: off, data: b[:ln]})
			b = b[ln:]
		default:
			// 其它帧（STREAM / CONNECTION_CLOSE 等）在 Initial 里不该出现：
			// 停止解析本包，但已经收集到的 CRYPTO 仍然可用。
			b = nil
		}
	}
	return chunks, true
}

// assembleHandshake 把 CRYPTO 片段按 offset 拼成 TLS ClientHello 消息体。
//
// offset 0 必须存在且连续：中间有空洞时不能把后面的数据当作 ClientHello 的开头，
// 否则会把半截内容当成完整的握手消息（解出错误 SNI 比不嗅探更糟）。
// 重叠部分保留已有的前缀（单包路径里同一 offset 只出现一次；跨包路径由
// QUICReassembler 在插入前验证重叠内容一致）。
func assembleHandshake(chunks []cryptoChunk) ([]byte, bool) {
	if len(chunks) == 0 {
		return nil, false
	}
	sort.Slice(chunks, func(i, j int) bool { return chunks[i].off < chunks[j].off })
	var raw []byte
	for _, c := range chunks {
		if int(c.off) > len(raw) {
			break // 空洞：只能拼到这儿
		}
		if int(c.off) < len(raw) {
			skip := len(raw) - int(c.off)
			if skip >= len(c.data) {
				continue
			}
			c.data = c.data[skip:]
		}
		raw = append(raw, c.data...)
	}
	// raw 是 TLS handshake：type(1) + length(3) + body。
	if len(raw) < 4 || raw[0] != handshakeClientHello {
		return nil, false
	}
	l := int(raw[1])<<16 | int(raw[2])<<8 | int(raw[3])
	body := raw[4:]
	if l < len(body) {
		body = body[:l]
	}
	if len(body) < 34 {
		return nil, false
	}
	return body, true
}

// cryptoTLSHandshake 从单个包的明文帧里取出完整的 ClientHello 消息体。
func cryptoTLSHandshake(b []byte) ([]byte, bool) {
	chunks, ok := cryptoFrames(b)
	if !ok {
		return nil, false
	}
	return assembleHandshake(chunks)
}

// quicVarint 解 QUIC 变长整数（RFC 9000 §16）。
func quicVarint(b []byte) (uint64, int) {
	if len(b) == 0 {
		return 0, 0
	}
	switch b[0] >> 6 {
	case 0:
		return uint64(b[0] & 0x3f), 1
	case 1:
		if len(b) < 2 {
			return 0, 0
		}
		return uint64(b[0]&0x3f)<<8 | uint64(b[1]), 2
	case 2:
		if len(b) < 4 {
			return 0, 0
		}
		return uint64(b[0]&0x3f)<<24 | uint64(b[1])<<16 | uint64(b[2])<<8 | uint64(b[3]), 4
	default:
		if len(b) < 8 {
			return 0, 0
		}
		return binary.BigEndian.Uint64(b[:8]) & 0x3fffffffffffffff, 8
	}
}

// hkdfExtract 是 RFC 5869 的 HKDF-Extract（SHA-256）。
func hkdfExtract(salt, ikm []byte) []byte {
	m := hmac.New(sha256.New, salt)
	m.Write(ikm)
	return m.Sum(nil)
}

// hkdfExpandLabel 是 TLS 1.3 的 HKDF-Expand-Label（空 context，SHA-256）。
func hkdfExpandLabel(secret []byte, label string, length int) []byte {
	full := "tls13 " + label
	info := make([]byte, 0, 4+len(full)+1)
	info = append(info, byte(length>>8), byte(length))
	info = append(info, byte(len(full)))
	info = append(info, full...)
	info = append(info, 0)

	out := make([]byte, 0, length)
	var t []byte
	for i := byte(1); len(out) < length; i++ {
		m := hmac.New(sha256.New, secret)
		m.Write(t)
		m.Write(info)
		m.Write([]byte{i})
		t = m.Sum(nil)
		out = append(out, t...)
	}
	return out[:length]
}
