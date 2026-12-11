// Package sniff 从连接首包里还原域名。
//
// 为什么需要：TUN 路径上应用直连 IP（自建 DoH、硬编码 IP、没开 fake-ip），
// 到我们这儿只剩 "93.184.216.34:443"，DOMAIN-SUFFIX / GEOSITE 这些规则全部落空，
// 只能靠 IP 规则硬扛。嗅探出 SNI / Host 之后，选路就能按真实域名走。
//
// 只做两件事，不碰 QUIC：TLS ClientHello 的 server_name、HTTP 请求头的 Host。
// 解析全程只读，不修改字节；调用方负责把已经读掉的字节回放给下游。
package sniff

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"strings"
)

// Result 是一次成功嗅探的结果。
type Result struct {
	Host  string // 域名，不含端口
	Proto string // "tls" / "http" / "quic"

	// QUICVersion 仅在 Proto=="quic" 时有意义：实际读到并解密成功的
	// Initial 的版本号（0x00000001 / 0x6b3343cf）。只用于诊断日志，
	// 数据面决策不依赖它。
	QUICVersion uint32

	// Reassembled 表示 SNI 不是从单个 datagram 解出来的，而是跨 datagram
	// 拼完 CRYPTO 流之后才拿到。只用于诊断。
	Reassembled bool
}

// Host 尝试从首包还原域名；认不出就返回 ok=false，调用方按原计划（IP）走。
func Host(b []byte) (Result, bool) {
	if h, ok := tlsServerName(b); ok {
		return Result{Host: h, Proto: "tls"}, true
	}
	if h, ok := httpHost(b); ok {
		return Result{Host: h, Proto: "http"}, true
	}
	return Result{}, false
}

// ---------- TLS ----------

const (
	recordTypeHandshake   = 0x16
	handshakeClientHello  = 0x01
	extServerName         = 0x0000
	nameTypeHostName      = 0x00
	tlsRecordHeaderLen    = 5
	handshakeHeaderLen    = 4
	minClientHelloVersion = 0x0301
)

// tlsServerName 从 ClientHello 里取 SNI。
//
// 段结构（RFC 8446 / 5246）：
//
//	record:  type(1) version(2) length(2)
//	hello:   type(1)=1 length(3)
//	         version(2) random(32) sessionID(1+n) cipherSuites(2+n)
//	         compression(1+n) extensions(2+n)
//	ext:     type(2) length(2) body
//	server_name: listLen(2) nameType(1) nameLen(2) name
func tlsServerName(b []byte) (string, bool) {
	if len(b) < tlsRecordHeaderLen+handshakeHeaderLen {
		return "", false
	}
	if b[0] != recordTypeHandshake {
		return "", false
	}
	// 只认 TLS 1.0~1.3 的记录层版本（0x0301~0x0303），0x0300 是 SSLv3，忽略
	if b[1] != 0x03 || b[2] < 0x01 || b[2] > 0x04 {
		return "", false
	}
	recLen := int(binary.BigEndian.Uint16(b[3:5]))
	body := b[tlsRecordHeaderLen:]
	if recLen > len(body) {
		recLen = len(body) // 首包可能只截到一部分，能解多少解多少
	}
	body = body[:recLen]
	if len(body) < handshakeHeaderLen || body[0] != handshakeClientHello {
		return "", false
	}
	hsLen := int(body[1])<<16 | int(body[2])<<8 | int(body[3])
	hs := body[handshakeHeaderLen:]
	if hsLen > len(hs) {
		hsLen = len(hs)
	}
	hs = hs[:hsLen]
	return clientHelloServerName(hs)
}

// clientHelloServerName 从 ClientHello 的消息体（version 起到 extensions 末）里取 SNI。
//
// 单独抽出来是因为 QUIC 的 CRYPTO 帧里是裸 TLS handshake 消息（没有 TLS record 层），
// 走不到上面的 record 解析，但 ClientHello 本体完全一样。
func clientHelloServerName(hs []byte) (string, bool) {
	// version(2) + random(32)
	if len(hs) < 34 || binary.BigEndian.Uint16(hs[0:2]) < minClientHelloVersion {
		return "", false
	}
	p := 34
	// sessionID
	if p >= len(hs) {
		return "", false
	}
	p += 1 + int(hs[p])
	// cipherSuites
	if p+2 > len(hs) {
		return "", false
	}
	p += 2 + int(binary.BigEndian.Uint16(hs[p:p+2]))
	// compressionMethods
	if p >= len(hs) {
		return "", false
	}
	p += 1 + int(hs[p])
	// extensions
	if p+2 > len(hs) {
		return "", false
	}
	extLen := int(binary.BigEndian.Uint16(hs[p : p+2]))
	p += 2
	end := p + extLen
	if end > len(hs) {
		end = len(hs)
	}
	for p+4 <= end {
		typ := binary.BigEndian.Uint16(hs[p : p+2])
		l := int(binary.BigEndian.Uint16(hs[p+2 : p+4]))
		p += 4
		if p+l > end {
			break
		}
		if typ == extServerName {
			return parseServerNameList(hs[p : p+l])
		}
		p += l
	}
	return "", false
}

func parseServerNameList(b []byte) (string, bool) {
	if len(b) < 2 {
		return "", false
	}
	listLen := int(binary.BigEndian.Uint16(b[0:2]))
	b = b[2:]
	if listLen > len(b) {
		listLen = len(b)
	}
	b = b[:listLen]
	for len(b) >= 3 {
		typ := b[0]
		l := int(binary.BigEndian.Uint16(b[1:3]))
		b = b[3:]
		if l > len(b) {
			return "", false
		}
		if typ == nameTypeHostName {
			h := string(b[:l])
			if validHost(h) {
				return h, true
			}
			return "", false
		}
		b = b[l:]
	}
	return "", false
}

// ---------- HTTP ----------

var httpMethods = [][]byte{
	[]byte("GET "), []byte("POST "), []byte("HEAD "), []byte("PUT "),
	[]byte("DELETE "), []byte("OPTIONS "), []byte("PATCH "), []byte("TRACE "),
	[]byte("CONNECT "),
}

// httpHost 从明文 HTTP 请求头里取 Host。
func httpHost(b []byte) (string, bool) {
	isReq := false
	for _, m := range httpMethods {
		if bytes.HasPrefix(b, m) {
			isReq = true
			break
		}
	}
	if !isReq {
		return "", false
	}
	// 只在请求头范围内找：首行 + 头部，最多看到第一个空行
	end := bytes.Index(b, []byte("\r\n\r\n"))
	if end < 0 {
		end = len(b)
	}
	head := b[:end]

	// CONNECT host:port HTTP/1.1 —— 首行里就有目标
	if bytes.HasPrefix(b, []byte("CONNECT ")) {
		line := head
		if i := bytes.Index(line, []byte("\r\n")); i >= 0 {
			line = line[:i]
		}
		f := strings.Fields(string(line))
		if len(f) >= 2 {
			if h, ok := splitHostPort(f[1]); ok {
				return h, true
			}
		}
	}

	for _, ln := range bytes.Split(head, []byte("\r\n")) {
		if len(ln) < 5 {
			continue
		}
		if !bytes.EqualFold(ln[:5], []byte("host:")) {
			continue
		}
		v := strings.TrimSpace(string(ln[5:]))
		if h, ok := splitHostPort(v); ok {
			return h, true
		}
	}
	return "", false
}

func splitHostPort(v string) (string, bool) {
	v = strings.TrimSpace(v)
	if v == "" {
		return "", false
	}
	if i := strings.LastIndexByte(v, ':'); i > 0 && !strings.Contains(v[i:], "]") {
		v = v[:i]
	}
	if !validHost(v) {
		return "", false
	}
	return v, true
}

// validHost 只放行"像域名"的东西：字母数字、`-`、`_`、`.`，
// 至少一个点，单段不超过 63，总长不超过 253。
//
// 不放行 IP 字面量：嗅探的目的是拿到"比 IP 更有信息量的域名"，
// 拿到 IP 等于没嗅探，直接返回 false 让调用方按原计划走。
func validHost(h string) bool {
	if h == "" || len(h) > 253 || !strings.Contains(h, ".") {
		return false
	}
	// IP 字面量等于没嗅探到东西，直接放弃
	if _, err := netip.ParseAddr(h); err == nil {
		return false
	}
	if strings.HasPrefix(h, ".") || strings.HasSuffix(h, ".") {
		// FQDN 末尾的点是合法的，但去掉更稳
		h = strings.TrimSuffix(h, ".")
		if h == "" {
			return false
		}
	}
	seg := 0
	for i := 0; i < len(h); i++ {
		c := h[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
			seg++
		case c == '-' || c == '_':
			seg++
		case c == '.':
			if seg == 0 || seg > 63 {
				return false
			}
			seg = 0
		default:
			return false
		}
	}
	return seg > 0 && seg <= 63
}
