package sniff

import "encoding/binary"

// quicServerName 遍历一个 UDP datagram 里的所有长头包，返回第一个可解出的 SNI
// 及它的 QUIC 版本（0x00000001 / 0x6b3343cf）。
//
// 为什么需要遍历：QUIC 客户端会把 Initial + Handshake（甚至 0-RTT）coalesce 进
// 同一个 datagram，而"首包不带 ClientHello、后续 Initial 带"是真实存在的形态
// （客户端在首包里塞满 PADDING，第二个包里才是 CRYPTO）。只解析 datagram 开头
// 那个包会漏掉它。
//
// 边界规则：
//   - 每个包的长度只来自它自己的 Length 字段，绝不用 datagram 剩余长度代替；
//   - 短头包（首字节 0x80 位为 0）没有 Length 字段，长度不可推断，停止；
//   - Retry / 版本协商包同样没有可用的 Length，停止；
//   - 任何一次解析失败都不影响调用方继续转发 —— 本函数只返回"未命中"。
func quicServerName(b []byte) (string, uint32, bool) {
	for off := 0; off < len(b); {
		rest := b[off:]
		if rest[0]&0x80 == 0 {
			return "", 0, false // 短头：没有通用长度，后面的内容无法定位
		}
		if q, ok := parseQUICInitial(rest); ok {
			if plain, ok := q.decrypt(); ok {
				if hs, ok := cryptoTLSHandshake(plain); ok {
					if sni, ok := clientHelloServerName(hs); ok {
						return sni, q.version, true
					}
				}
			}
			off += q.end // 本包没有 ClientHello，下一个包从它的结尾开始
			continue
		}
		// 不是可解的 Initial（Handshake / 0-RTT / 支持的版本之外的包 / 畸形）：
		// 能算出边界就跳过去，算不出就停 —— 不猜。
		end, ok := quicPacketSpan(rest)
		if !ok {
			return "", 0, false
		}
		off += end
	}
	return "", 0, false
}

// quicPacketSpan 计算 b 开头那个长头包的结束偏移，用于跳过不需要解密的包。
//
// 长头包（除 Retry 与版本协商）都带 Length 字段，可以精确切出边界：
//
//	first(1) version(4) dcidLen(1) dcid scidLen(1) scid [token（仅 Initial）] Length
//
// Retry 只有 token + 16 字节 integrity tag、没有 Length；版本协商包结构止于
// 版本号之后。这两种都返回 false，让调用方停止，而不是把剩余 datagram 当包。
func quicPacketSpan(b []byte) (int, bool) {
	if len(b) < 8 || b[0]&0x80 == 0 {
		return 0, false
	}
	version := binary.BigEndian.Uint32(b[1:5])
	typ := (b[0] >> 4) & 0x03
	p := 5
	dl := int(b[p])
	p++
	if dl > 20 || p+dl > len(b) {
		return 0, false
	}
	p += dl
	if p >= len(b) {
		return 0, false
	}
	sl := int(b[p])
	p++
	if sl > 20 || p+sl > len(b) {
		return 0, false
	}
	p += sl
	if version == 0 {
		return len(b), true // 版本协商包占满剩余 datagram
	}

	var initialTyp, retryTyp byte
	switch version {
	case quicVersion1:
		initialTyp, retryTyp = 0x00, 0x03
	case quicVersion2:
		initialTyp, retryTyp = 0x01, 0x00
	default:
		return 0, false // 未知版本：type 位语义不确定，不猜
	}
	if typ == retryTyp {
		return 0, false
	}
	if typ == initialTyp {
		tl, n := quicVarint(b[p:])
		if n == 0 || p+n+int(tl) > len(b) {
			return 0, false
		}
		p += n + int(tl)
	}
	length, n := quicVarint(b[p:])
	if n == 0 || length < 1 {
		return 0, false
	}
	p += n
	if p+int(length) > len(b) {
		return 0, false
	}
	return p + int(length), true
}
