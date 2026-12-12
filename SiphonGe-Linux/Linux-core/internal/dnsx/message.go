// Package dnsx 是 SiphonGe 的 DNS 解析引擎：上游传输（UDP/TCP/DoT/DoH/tunnel）、
// hosts、nameserver-policy、fallback 竞速与污染判定、TTL 缓存与 single-flight。
//
// 它刻意不依赖 internal/tun 与 internal/router：
//   - 走隧道要出站能力 → 用 Deps.Tunnel 回调注入（TUN 侧包一层 Handler.OpenUDP）；
//   - 判断"IP 是不是 CN" → 用 Deps.IsCountry 注入（复用已加载的 geoip.dat，不重复读 MMDB）；
//   - fake-ip 池留在 tun：Lookup 跑在 handleTCP 热路径、/cache/fakeip/flush 也挂在那。
//
// 这样 600~1000 行解析逻辑可以靠本地假服务器 + httptest 100% 离线单测，
// 也方便以后给混合入站的 dns.listen 复用。
package dnsx

import (
	"encoding/binary"
	"net/netip"
	"strings"
)

// Question 是一条查询的 question 段。
type Question struct {
	Name   string // 已小写、已去尾点
	QType  uint16
	QClass uint16
	End    int // question 段结束位置（构造应答时从这里往后写）
}

// qtype 常量（只列用得到的）。
const (
	TypeA     uint16 = 1
	TypeCNAME uint16 = 5
	TypeAAAA  uint16 = 28
)

// ParseQuestion 解析查询里的第一个 question。
//
// 长度下限 17 是有讲究的：12 字节头 + 1 字节根标签 + 4 字节 type/class。
// 低于它一定是碎片或非 DNS 报文，直接判定失败，调用方退回"裸转发/报错"。
func ParseQuestion(q []byte) (Question, bool) {
	if len(q) < 17 || binary.BigEndian.Uint16(q[4:6]) == 0 {
		return Question{}, false
	}
	var sb strings.Builder
	i := 12
	for i < len(q) {
		l := int(q[i])
		i++
		if l == 0 {
			break
		}
		if l > 63 || i+l > len(q) {
			return Question{}, false
		}
		sb.Write(q[i : i+l])
		sb.WriteByte('.')
		i += l
	}
	if i+4 > len(q) {
		return Question{}, false
	}
	// 末尾的 "." 一定要去掉：域名要直接拿去匹配 DOMAIN-SUFFIX 规则与 hosts，
	// 带点的 "github.com." 一条都匹配不上。
	name := strings.TrimSuffix(strings.ToLower(sb.String()), ".")
	return Question{
		Name:   name,
		QType:  binary.BigEndian.Uint16(q[i : i+2]),
		QClass: binary.BigEndian.Uint16(q[i+2 : i+4]),
		End:    i + 4,
	}, true
}

// CacheKey 生成缓存键；解析不出 question 时返回空串（调用方退回不缓存）。
func CacheKey(q []byte) string {
	qq, ok := ParseQuestion(q)
	if !ok {
		return ""
	}
	return qq.Name + "|" + itoa(int(qq.QType)) + "|" + itoa(int(qq.QClass))
}

// WithTxID 把应答报文的 transaction ID 改成当前查询的 ID。
//
// 缓存命中与 single-flight 等待者拿到的都是"第一个查询"的应答，ID 是别人的。
// 原样回过去解析器会因 ID 不匹配直接丢包、换源端口重试——又是一轮会话风暴。
// 必须拷贝：缓存里那份是所有查询共享的，不能就地改。
func WithTxID(resp, q []byte) []byte {
	if len(resp) < 2 || len(q) < 2 {
		return resp
	}
	out := make([]byte, len(resp))
	copy(out, resp)
	out[0], out[1] = q[0], q[1]
	return out
}

// ServFail 用查询报文造一个 SERVFAIL 应答，让应用立刻重试而不是干等超时。
func ServFail(q []byte) []byte {
	if len(q) < 12 {
		return nil
	}
	resp := make([]byte, len(q))
	copy(resp, q)
	resp[2] = 0x80 | (q[2] & 0x01)
	resp[3] = 0x82 // RA=1, RCODE=2
	binary.BigEndian.PutUint16(resp[4:6], 1)
	binary.BigEndian.PutUint16(resp[6:8], 0)
	binary.BigEndian.PutUint16(resp[8:10], 0)
	binary.BigEndian.PutUint16(resp[10:12], 0)
	return resp
}

// FakeAAnswer 用查询报文造一个"A 记录 = 假 IP"的应答。
func FakeAAnswer(q []byte, qend int, ip netip.Addr, ttl uint32) []byte {
	if qend <= 0 || qend > len(q) || !ip.Is4() {
		return nil
	}
	resp := make([]byte, qend+16)
	copy(resp, q[:qend])
	resp[2] = 0x80 | (q[2] & 0x01)
	resp[3] = 0x80
	binary.BigEndian.PutUint16(resp[4:6], 1)
	binary.BigEndian.PutUint16(resp[6:8], 1)
	binary.BigEndian.PutUint16(resp[8:10], 0)
	binary.BigEndian.PutUint16(resp[10:12], 0)
	a := resp[qend:]
	a[0], a[1] = 0xc0, 0x0c // 压缩指针指向 question 的名字
	binary.BigEndian.PutUint16(a[2:4], TypeA)
	binary.BigEndian.PutUint16(a[4:6], 1) // CLASS IN
	binary.BigEndian.PutUint32(a[6:10], ttl)
	binary.BigEndian.PutUint16(a[10:12], 4)
	b := ip.As4()
	copy(a[12:16], b[:])
	return resp
}

// EmptyAnswer 造一个"没有记录但成功"的应答（AAAA 常用，逼应用走 IPv4）。
func EmptyAnswer(q []byte, qend int) []byte {
	if qend <= 0 || qend > len(q) {
		return nil
	}
	resp := make([]byte, qend)
	copy(resp, q[:qend])
	resp[2] = 0x80 | (q[2] & 0x01)
	resp[3] = 0x80
	binary.BigEndian.PutUint16(resp[4:6], 1)
	binary.BigEndian.PutUint16(resp[6:8], 0)
	binary.BigEndian.PutUint16(resp[8:10], 0)
	binary.BigEndian.PutUint16(resp[10:12], 0)
	return resp
}

// BuildAnswer 用给定 IP 列表造 A/AAAA 应答（hosts 命中、/dns/query 都用它）。
// IP 族与 qtype 不匹配的条目会被跳过；一条都不剩就返回空应答。
func BuildAnswer(q []byte, qq Question, ips []netip.Addr, ttl uint32) []byte {
	want4 := qq.QType == TypeA
	want6 := qq.QType == TypeAAAA
	var use []netip.Addr
	for _, ip := range ips {
		ip = ip.Unmap()
		if want4 && ip.Is4() {
			use = append(use, ip)
		}
		if want6 && ip.Is6() {
			use = append(use, ip)
		}
	}
	if len(use) == 0 {
		return EmptyAnswer(q, qq.End)
	}
	var extra int
	for _, ip := range use {
		extra += 16 // 名字指针 2 + type 2 + class 2 + ttl 4 + rdlen 2 + rdata 4
		if ip.Is6() {
			extra += 12
		}
	}
	resp := make([]byte, qq.End+extra)
	copy(resp, q[:qq.End])
	resp[2] = 0x80 | (q[2] & 0x01)
	resp[3] = 0x80
	binary.BigEndian.PutUint16(resp[4:6], 1)
	binary.BigEndian.PutUint16(resp[6:8], uint16(len(use)))
	binary.BigEndian.PutUint16(resp[8:10], 0)
	binary.BigEndian.PutUint16(resp[10:12], 0)
	off := qq.End
	for _, ip := range use {
		a := resp[off:]
		a[0], a[1] = 0xc0, 0x0c
		if ip.Is4() {
			binary.BigEndian.PutUint16(a[2:4], TypeA)
		} else {
			binary.BigEndian.PutUint16(a[2:4], TypeAAAA)
		}
		binary.BigEndian.PutUint16(a[4:6], 1)
		binary.BigEndian.PutUint32(a[6:10], ttl)
		raw := ip.AsSlice()
		binary.BigEndian.PutUint16(a[10:12], uint16(len(raw)))
		copy(a[12:], raw)
		off += 12 + len(raw)
	}
	return resp
}

// Answer 是一条应答记录里我们关心的部分。
type Answer struct {
	Name  string
	Type  uint16
	TTL   uint32
	IP    netip.Addr // A/AAAA 才有
	CNAME string
}

// RCode 取应答的 RCODE。
func RCode(resp []byte) int {
	if len(resp) < 4 {
		return -1
	}
	return int(resp[3] & 0x0f)
}

// Answers 解析应答里的 answer 段。
//
// 只处理"名字是指针或标签序列"的常规报文：真实上游的应答里会有 CNAME 链与
// 压缩指针混排，这里按规范逐条走，压缩指针只在 answer 段内回跳（最多一次）。
// 解析不了的记录直接跳过——它只用于污染判定与面板展示，不该因为一条怪记录整体失败。
func Answers(resp []byte) []Answer {
	if len(resp) < 12 {
		return nil
	}
	qd := int(binary.BigEndian.Uint16(resp[4:6]))
	an := int(binary.BigEndian.Uint16(resp[6:8]))
	if an == 0 {
		return nil
	}
	off := 12
	for i := 0; i < qd; i++ {
		_, next, ok := readName(resp, off)
		if !ok || next+4 > len(resp) {
			return nil
		}
		off = next + 4
	}
	out := make([]Answer, 0, an)
	for i := 0; i < an; i++ {
		name, next, ok := readName(resp, off)
		if !ok || next+10 > len(resp) {
			return out
		}
		typ := binary.BigEndian.Uint16(resp[next : next+2])
		ttl := binary.BigEndian.Uint32(resp[next+4 : next+8])
		rdlen := int(binary.BigEndian.Uint16(resp[next+8 : next+10]))
		rdata := next + 10
		if rdata+rdlen > len(resp) {
			return out
		}
		a := Answer{Name: name, Type: typ, TTL: ttl}
		switch typ {
		case TypeA:
			if rdlen == 4 {
				if ip, ok := netip.AddrFromSlice(resp[rdata : rdata+4]); ok {
					a.IP = ip
				}
			}
		case TypeAAAA:
			if rdlen == 16 {
				if ip, ok := netip.AddrFromSlice(resp[rdata : rdata+16]); ok {
					a.IP = ip
				}
			}
		case TypeCNAME:
			if cn, _, ok := readName(resp, rdata); ok {
				a.CNAME = cn
			}
		}
		out = append(out, a)
		off = rdata + rdlen
	}
	return out
}

// MinTTL 返回 answer 段里最小的 TTL（没有记录返回 0）。
// 0 的语义是"没得参考"，调用方用默认上限。
func MinTTL(resp []byte) uint32 {
	ans := Answers(resp)
	if len(ans) == 0 {
		return 0
	}
	min := ans[0].TTL
	for _, a := range ans[1:] {
		if a.TTL < min {
			min = a.TTL
		}
	}
	return min
}

// readName 读一个域名（支持压缩指针），返回名字与"名字之后"的偏移。
func readName(b []byte, off int) (string, int, bool) {
	var sb strings.Builder
	next := -1
	hops := 0
	for {
		if off < 0 || off >= len(b) {
			return "", 0, false
		}
		l := int(b[off])
		if l == 0 {
			off++
			if next < 0 {
				next = off
			}
			break
		}
		if l&0xc0 == 0xc0 {
			if off+1 >= len(b) {
				return "", 0, false
			}
			ptr := int(binary.BigEndian.Uint16(b[off:off+2]) & 0x3fff)
			if next < 0 {
				next = off + 2
			}
			hops++
			if hops > 8 {
				return "", 0, false // 防环
			}
			off = ptr
			continue
		}
		if l > 63 || off+1+l > len(b) {
			return "", 0, false
		}
		sb.Write(b[off+1 : off+1+l])
		sb.WriteByte('.')
		off += 1 + l
	}
	return strings.TrimSuffix(strings.ToLower(sb.String()), "."), next, true
}

// NewQuery 造一条标准 A/AAAA 查询（bootstrap 与 /dns/query 用）。
func NewQuery(name string, qtype uint16) []byte {
	name = strings.TrimSuffix(strings.TrimSpace(name), ".")
	if name == "" || len(name) > 253 {
		return nil
	}
	var body []byte
	for _, label := range strings.Split(name, ".") {
		if label == "" || len(label) > 63 {
			return nil
		}
		body = append(body, byte(len(label)))
		body = append(body, label...)
	}
	body = append(body, 0)
	q := make([]byte, 12, 12+len(body)+4)
	binary.BigEndian.PutUint16(q[0:2], 0x1234) // 固定 ID：调用方自己改写
	binary.BigEndian.PutUint16(q[2:4], 0x0100) // RD=1
	binary.BigEndian.PutUint16(q[4:6], 1)
	q = append(q, body...)
	q = append(q, byte(qtype>>8), byte(qtype), 0, 1)
	return q
}

func itoa(v int) string {
	if v == 0 {
		return "0"
	}
	var b [8]byte
	i := len(b)
	for v > 0 {
		i--
		b[i] = byte('0' + v%10)
		v /= 10
	}
	return string(b[i:])
}
