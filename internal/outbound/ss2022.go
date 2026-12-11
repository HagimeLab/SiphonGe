package outbound

// Shadowsocks 2022（SIP022）客户端实现。
//
// 和 2017 AEAD 的区别（照 spec 与 sing-shadowsocks 的实现写的）：
//   - 子密钥不是 HKDF-SHA1，而是 BLAKE3 derive-key，context 固定为
//     "shadowsocks 2022 session subkey"，材料是 psk || salt；
//   - TCP 请求开头是"固定长度头"（type + 时间戳 + 变长部分长度），
//     这一块和它后面的变长块都不带 2 字节长度前缀（长度藏在固定头里）；
//     之后的普通数据块才回到 [长度][载荷] 的 AEAD 2017 风格；
//   - TCP 响应同理：固定头里带着服务端看到的本端 salt 与后续载荷长度；
//   - UDP 用 sessionId/packetId 组成的 16 字节头（AES 方法直接用 psk 做一次块加密），
//     AEAD 的 nonce 取这个头里最后 12 字节；chacha 方法则用 24 字节随机 nonce 前缀
//     加 XChaCha20-Poly1305，头上两个 id 放进明文；
//   - 请求/响应都带 8 字节 Unix 时间戳，服务端会拒绝偏移超过 30s 的包。
//
// 多用户（password 形如 "psk1:psk2"）通过 EIH（扩展身份头）支持：每个非末位 psk
// 额外塞一个 16 字节块，服务端能从中认出是哪个用户。

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/metacubex/blake3"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	ss2022MaxChunk    = 0x3FFF // 单个分片上限，和 2017 一致
	ss2022MaxPadding  = 900
	ss2022FixedReqLen = 1 + 8 + 2 // type + 时间戳 + 变长部分长度
	ss2022UDPNonce24  = 24        // chacha 方法的 UDP nonce 前缀
	ss2022UDPHead16   = 16        // AES 方法的 UDP 头（sessionId + packetId）
	ss2022MaxSkew     = 30        // 时间戳容差（秒）
)

var errSS2022BadTimestamp = errors.New("ss2022: 时间戳偏差过大")

type ss2022 struct {
	name string

	keyLen   int
	psks     [][]byte
	pskHash  []byte // (n-1) * 16，EIH 用
	newAEAD  func([]byte) (cipher.AEAD, error)
	newBlock func([]byte) (cipher.Block, error) // chacha 方法用不到，nil
	udpX     bool                               // UDP 是否走 XChaCha20-Poly1305
}

func aesGCM(key []byte) (cipher.AEAD, error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

func newSS2022(method, password string) (*ss2022, error) {
	m := &ss2022{name: strings.ToLower(method)}
	switch m.name {
	case "2022-blake3-aes-128-gcm":
		m.keyLen, m.newAEAD, m.newBlock = 16, aesGCM, aes.NewCipher
	case "2022-blake3-aes-256-gcm":
		m.keyLen, m.newAEAD, m.newBlock = 32, aesGCM, aes.NewCipher
	case "2022-blake3-chacha20-poly1305":
		m.keyLen, m.newAEAD, m.udpX = 32, chacha20poly1305.New, true
	default:
		return nil, fmt.Errorf("不支持的 SS-2022 加密方式 %q", method)
	}

	strs := strings.Split(password, ":")
	for _, s := range strs {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		b, err := base64.StdEncoding.DecodeString(s)
		if err != nil {
			return nil, fmt.Errorf("ss2022: PSK 不是合法 base64: %w", err)
		}
		if len(b) < m.keyLen {
			return nil, fmt.Errorf("ss2022: PSK 长度 %d 字节，短于 %d", len(b), m.keyLen)
		}
		if len(b) > m.keyLen {
			sum := sha256.Sum256(b)
			b = sum[:m.keyLen]
		}
		m.psks = append(m.psks, b)
	}
	if len(m.psks) == 0 {
		return nil, errors.New("ss2022: 缺少 PSK")
	}
	if len(m.psks) > 1 {
		if m.udpX {
			return nil, errors.New("ss2022: chacha20 方法不支持多用户（没有 EIH）")
		}
		m.pskHash = make([]byte, (len(m.psks)-1)*16)
		for i, psk := range m.psks {
			if i == 0 {
				continue
			}
			h := blake3.Sum512(psk)
			copy(m.pskHash[(i-1)*16:i*16], h[:16])
		}
	}
	return m, nil
}

// sessionKey 派生本次会话的子密钥：BLAKE3-derive-key("shadowsocks 2022 session subkey", psk||salt)。
func (m *ss2022) sessionKey(psk, salt []byte) []byte {
	km := make([]byte, 0, len(psk)+len(salt))
	km = append(km, psk...)
	km = append(km, salt...)
	out := make([]byte, m.keyLen)
	blake3.DeriveKey(out, "shadowsocks 2022 session subkey", km)
	return out
}

func (m *ss2022) lastPSK() []byte { return m.psks[len(m.psks)-1] }

func ss2022Now() uint64 { return uint64(time.Now().Unix()) }

func ss2022CheckTime(epoch uint64) error {
	d := int64(epoch) - time.Now().Unix()
	if d < 0 {
		d = -d
	}
	if d > ss2022MaxSkew {
		return errSS2022BadTimestamp
	}
	return nil
}

// ---- TCP ----

type ss2022Conn struct {
	net.Conn
	m      *ss2022
	addr   []byte // addrport 头，建连时就生成好
	wMu    sync.Mutex
	wAEAD  cipher.AEAD
	wNonce []byte
	wInit  bool
	reqHex []byte  // 本端 salt，用于校验响应
	wbuf   []byte  // 写侧复用缓冲（只在 wMu 内使用）
	wLen   [2]byte // 分片长度前缀，挂字段上避免经接口 Seal 逃逸

	rMu    sync.Mutex
	rAEAD  cipher.AEAD
	rNonce []byte
	rInit  bool
	rBuf   []byte
}

func newSS2022Conn(c net.Conn, m *ss2022, addr string) (*ss2022Conn, []byte, error) {
	hdr, err := addrHeader(addr)
	if err != nil {
		return nil, nil, err
	}
	return &ss2022Conn{Conn: c, m: m, addr: hdr}, hdr, nil
}

func (c *ss2022Conn) Write(p []byte) (int, error) {
	c.wMu.Lock()
	defer c.wMu.Unlock()

	total := 0
	if !c.wInit {
		// 首包能塞进变长块的部分跟地址头一起发；剩下的按普通分片续发。
		room := ss2022MaxChunk - len(c.addr) - 2
		if room > len(p) {
			room = len(p)
		}
		if err := c.writeRequest(p[:room]); err != nil {
			return 0, err
		}
		total += room
		p = p[room:]
	}
	// 一个分片的「加密长度 + 加密载荷」攒进同一块缓冲，一次 writeFull 发出：
	// 少一半系统调用，也避免 Seal(nil) 逐次逃逸。缓冲挂在 conn 上复用（wMu 保证串行），
	// 容量按本次数据量算，小包（TLS 记录、HTTP 头）不再每次申请 16KB。
	for len(p) > 0 {
		n := len(p)
		if n > ss2022MaxChunk {
			n = ss2022MaxChunk
		}
		if need := 2 + c.wAEAD.Overhead()*2 + n; cap(c.wbuf) < need {
			c.wbuf = make([]byte, 0, need)
		}
		binary.BigEndian.PutUint16(c.wLen[:], uint16(n))
		buf := c.wbuf[:0]
		buf = c.wAEAD.Seal(buf, c.wNonce, c.wLen[:], nil)
		increment(c.wNonce)
		buf = c.wAEAD.Seal(buf, c.wNonce, p[:n], nil)
		increment(c.wNonce)
		if err := writeFull(c.Conn, buf); err != nil {
			return total, err
		}
		total += n
		p = p[n:]
	}
	return total, nil
}

// writeRequest 发第一段：salt [+ EIH] + 固定头块 + 变长块（地址 + 首段载荷）。
func (c *ss2022Conn) writeRequest(payload []byte) error {
	salt := make([]byte, c.m.keyLen)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return err
	}
	aead, err := c.m.newAEAD(c.m.sessionKey(c.m.lastPSK(), salt))
	if err != nil {
		return err
	}
	c.wAEAD = aead
	c.wNonce = make([]byte, aead.NonceSize())
	c.wInit = true
	c.reqHex = salt

	pad := 0
	if len(payload) < ss2022MaxPadding {
		// 前 900 字节里带随机填充，抹掉长度特征（spec 允许 padding 为 0，这里按参考实现随机）。
		if n, err := rand.Int(rand.Reader, big.NewInt(ss2022MaxPadding)); err == nil {
			pad = int(n.Int64())
		}
	}
	fixed := make([]byte, ss2022FixedReqLen)
	fixed[0] = 0 // HeaderTypeClient
	binary.BigEndian.PutUint64(fixed[1:9], ss2022Now())
	varHead := len(c.addr) + 2 + pad
	binary.BigEndian.PutUint16(fixed[9:11], uint16(varHead+len(payload)))

	// 先攒到一起再写，避免三次小包 syscall。
	var out []byte
	out = append(out, salt...)
	out = append(out, c.extendedIdentityHeaders(salt)...)
	out = append(out, c.wAEAD.Seal(nil, c.wNonce, fixed, nil)...)
	increment(c.wNonce)

	varPlain := make([]byte, 0, varHead+len(payload))
	varPlain = append(varPlain, c.addr...)
	varPlain = append(varPlain, byte(pad>>8), byte(pad))
	for i := 0; i < pad; i++ {
		varPlain = append(varPlain, 0)
	}
	varPlain = append(varPlain, payload...)
	out = append(out, c.wAEAD.Seal(nil, c.wNonce, varPlain, nil)...)
	increment(c.wNonce)
	return writeFull(c.Conn, out)
}

// extendedIdentityHeaders 多用户时才写：每个非末位 psk 一块 16 字节，
// 用 identity 子密钥做一次 AES 块加密，明文是"下一个 psk 的 BLAKE3 摘要前 16 字节"。
func (c *ss2022Conn) extendedIdentityHeaders(salt []byte) []byte {
	if len(c.m.psks) < 2 {
		return nil
	}
	out := make([]byte, 0, (len(c.m.psks)-1)*16)
	for i := 0; i < len(c.m.psks)-1; i++ {
		km := make([]byte, 0, c.m.keyLen*2)
		km = append(km, c.m.psks[i]...)
		km = append(km, salt...)
		sub := make([]byte, c.m.keyLen)
		blake3.DeriveKey(sub, "shadowsocks 2022 identity subkey", km)
		blk, err := aes.NewCipher(sub)
		if err != nil {
			return out
		}
		var block [16]byte
		blk.Encrypt(block[:], c.m.pskHash[i*16:(i+1)*16])
		out = append(out, block[:]...)
	}
	return out
}

func (c *ss2022Conn) Read(p []byte) (int, error) {
	c.rMu.Lock()
	defer c.rMu.Unlock()
	if err := c.readResponse(); err != nil {
		return 0, err
	}
	if len(c.rBuf) > 0 {
		n := copy(p, c.rBuf)
		c.rBuf = c.rBuf[n:]
		return n, nil
	}
	chunk, err := c.readChunk()
	if err != nil {
		return 0, err
	}
	n := copy(p, chunk)
	c.rBuf = chunk[n:]
	return n, nil
}

func (c *ss2022Conn) readResponse() error {
	if c.rInit {
		return nil
	}
	salt := make([]byte, c.m.keyLen)
	if _, err := io.ReadFull(c.Conn, salt); err != nil {
		return err
	}
	aead, err := c.m.newAEAD(c.m.sessionKey(c.m.lastPSK(), salt))
	if err != nil {
		return err
	}
	c.rAEAD = aead
	c.rNonce = make([]byte, aead.NonceSize())
	c.rInit = true

	// 响应固定头：type + 时间戳 + 本端 salt + 载荷长度，不带长度前缀。
	fixedLen := 1 + 8 + c.m.keyLen + 2
	plain, err := c.openFixed(fixedLen)
	if err != nil {
		return fmt.Errorf("ss2022: 响应固定头解密失败: %w", err)
	}
	if plain[0] != 1 {
		return fmt.Errorf("ss2022: 响应头类型异常 %d", plain[0])
	}
	if err := ss2022CheckTime(binary.BigEndian.Uint64(plain[1:9])); err != nil {
		return err
	}
	echoed := plain[9 : 9+c.m.keyLen]
	if len(c.reqHex) == c.m.keyLen && !saltLE(echoed, c.reqHex) {
		return errors.New("ss2022: 响应回显的 salt 与本端不一致")
	}
	c.reqHex = nil
	n := int(binary.BigEndian.Uint16(plain[9+c.m.keyLen:]))
	if n == 0 {
		return nil
	}
	body, err := c.openFixed(n)
	if err != nil {
		return fmt.Errorf("ss2022: 响应载荷解密失败: %w", err)
	}
	c.rBuf = body
	return nil
}

// openFixed 读并解密一个"没有长度前缀"的块。
func (c *ss2022Conn) openFixed(n int) ([]byte, error) {
	buf := make([]byte, n+c.rAEAD.Overhead())
	if _, err := io.ReadFull(c.Conn, buf); err != nil {
		return nil, err
	}
	out, err := c.rAEAD.Open(buf[:0], c.rNonce, buf, nil)
	if err != nil {
		return nil, err
	}
	increment(c.rNonce)
	return out, nil
}

func (c *ss2022Conn) readChunk() ([]byte, error) {
	overhead := c.rAEAD.Overhead()
	hdr := make([]byte, 2+overhead)
	if _, err := io.ReadFull(c.Conn, hdr); err != nil {
		return nil, err
	}
	plain, err := c.rAEAD.Open(hdr[:0], c.rNonce, hdr, nil)
	if err != nil {
		return nil, fmt.Errorf("ss2022: 长度解密失败: %w", err)
	}
	increment(c.rNonce)
	n := int(binary.BigEndian.Uint16(plain))
	if n == 0 || n > ss2022MaxChunk {
		return nil, fmt.Errorf("ss2022: 非法分片长度 %d", n)
	}
	body := make([]byte, n+overhead)
	if _, err := io.ReadFull(c.Conn, body); err != nil {
		return nil, err
	}
	out, err := c.rAEAD.Open(body[:0], c.rNonce, body, nil)
	if err != nil {
		return nil, fmt.Errorf("ss2022: 载荷解密失败: %w", err)
	}
	increment(c.rNonce)
	return out, nil
}

func saltLE(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// ---- UDP ----

type ss2022UDP struct {
	m      *ss2022
	c      *net.UDPConn
	server *net.UDPAddr

	sessMu   sync.Mutex
	sessID   uint64
	packetID uint64
	udpAEAD  cipher.AEAD // chacha 方法的 XChaCha 实例
	rbuf     []byte

	// AES 方法的头部块加密器和会话 AEAD 在会话生命周期内不变，建会话时预建，
	// 避免每个 UDP 包都重跑一次 NewCipher / blake3 DeriveKey / NewGCM。
	wBlock cipher.Block
	wAEAD  cipher.AEAD

	// 收包侧按服务端 sessionId 缓存最近一次的 AEAD。
	rMu   sync.Mutex
	rSid  uint64
	rAEAD cipher.AEAD
}

func newSS2022UDP(m *ss2022, c *net.UDPConn, server *net.UDPAddr) (*ss2022UDP, error) {
	u := &ss2022UDP{m: m, c: c, server: server, rbuf: make([]byte, ssMaxUDPDatagram)}
	var b [8]byte
	if _, err := io.ReadFull(rand.Reader, b[:]); err != nil {
		return nil, err
	}
	u.sessID = binary.BigEndian.Uint64(b[:])
	if m.udpX {
		a, err := chacha20poly1305.NewX(m.lastPSK())
		if err != nil {
			return nil, err
		}
		u.udpAEAD = a
	} else {
		// AES 方法的块加密器与发送 AEAD 只依赖本端 sid 和 psk，会话期不变。
		blk, err := aes.NewCipher(m.lastPSK())
		if err != nil {
			return nil, err
		}
		var sidBytes [8]byte
		binary.BigEndian.PutUint64(sidBytes[:], u.sessID)
		aead, err := m.newAEAD(m.sessionKey(m.lastPSK(), sidBytes[:]))
		if err != nil {
			return nil, err
		}
		u.wBlock, u.wAEAD = blk, aead
	}
	return u, nil
}

func (u *ss2022UDP) WriteTo(p []byte, addr string) error {
	hdr, err := addrHeader(addr)
	if err != nil {
		return err
	}
	pad := 0
	// DNS 走 UDP 时填充到随机长度，避免按包长做流量特征。
	if strings.HasSuffix(addr, ":53") && len(p) < ss2022MaxPadding {
		if n, err := rand.Int(rand.Reader, big.NewInt(int64(ss2022MaxPadding-len(p))+1)); err == nil {
			pad = int(n.Int64())
		}
	}

	u.sessMu.Lock()
	u.packetID++
	pid := u.packetID
	sid := u.sessID
	u.sessMu.Unlock()

	plain := make([]byte, 0, 16+1+8+2+pad+len(hdr)+len(p))
	if u.m.udpX {
		// 24 字节 nonce 前缀直接写进目标缓冲，Seal 往后接，省掉中间的 sealed 切片。
		out := make([]byte, ss2022UDPNonce24, ss2022UDPNonce24+cap(plain)+u.udpAEAD.Overhead())
		if _, err := io.ReadFull(rand.Reader, out); err != nil {
			return err
		}
		plain = binary.BigEndian.AppendUint64(plain, sid)
		plain = binary.BigEndian.AppendUint64(plain, pid)
		plain = append(plain, 0) // HeaderTypeClient
		plain = binary.BigEndian.AppendUint64(plain, ss2022Now())
		plain = binary.BigEndian.AppendUint16(plain, uint16(pad))
		plain = append(plain, make([]byte, pad)...)
		plain = append(plain, hdr...)
		plain = append(plain, p...)
		out = u.udpAEAD.Seal(out, out[:ss2022UDPNonce24], plain, nil)
		_, err = u.c.WriteToUDP(out, u.server)
		return err
	}

	// AES：头部 16 字节（sessionId + packetId）用 psk 直接做块加密，
	// AEAD 的 nonce 取头部最后 12 字节。
	var head [ss2022UDPHead16]byte
	binary.BigEndian.PutUint64(head[0:8], sid)
	binary.BigEndian.PutUint64(head[8:16], pid)
	// nonce 取"明文头"的最后 12 字节，块加密在这之后再套（和参考实现一致）。
	var nonce [12]byte
	copy(nonce[:], head[4:16])

	u.wBlock.Encrypt(head[:], head[:])

	plain = append(plain, 0) // HeaderTypeClient
	plain = binary.BigEndian.AppendUint64(plain, ss2022Now())
	plain = binary.BigEndian.AppendUint16(plain, uint16(pad))
	plain = append(plain, make([]byte, pad)...)
	plain = append(plain, hdr...)
	plain = append(plain, p...)
	// 已加密的 16 字节头放进目标缓冲，密文直接接在它后面。
	out := make([]byte, ss2022UDPHead16, ss2022UDPHead16+cap(plain)+u.wAEAD.Overhead())
	copy(out, head[:])
	out = u.wAEAD.Seal(out, nonce[:], plain, nil)
	_, err = u.c.WriteToUDP(out, u.server)
	return err
}

func (u *ss2022UDP) ReadFrom(p []byte) (int, string, error) {
	n, _, err := u.c.ReadFromUDP(u.rbuf)
	if err != nil {
		return 0, "", err
	}
	payload, addr, err := u.open(u.rbuf[:n])
	if err != nil {
		return 0, "", err
	}
	return copy(p, payload), addr, nil
}

func (u *ss2022UDP) open(datagram []byte) ([]byte, string, error) {
	if u.m.udpX {
		if len(datagram) < ss2022UDPNonce24+32 {
			return nil, "", errors.New("ss2022: UDP 包过短")
		}
		plain, err := u.udpAEAD.Open(nil, datagram[:ss2022UDPNonce24], datagram[ss2022UDPNonce24:], nil)
		if err != nil {
			return nil, "", fmt.Errorf("ss2022: UDP 解密失败: %w", err)
		}
		return ss2022ParseUDP(plain, 16, u.sessID)
	}

	if len(datagram) < ss2022UDPHead16+17 {
		return nil, "", errors.New("ss2022: UDP 包过短")
	}
	var head [ss2022UDPHead16]byte
	u.wBlock.Decrypt(head[:], datagram[:ss2022UDPHead16])
	sid := binary.BigEndian.Uint64(head[0:8])

	u.rMu.Lock()
	if u.rAEAD == nil || u.rSid != sid {
		var keySalt [8]byte
		binary.BigEndian.PutUint64(keySalt[:], sid)
		aead, err := u.m.newAEAD(u.m.sessionKey(u.m.lastPSK(), keySalt[:]))
		if err != nil {
			u.rMu.Unlock()
			return nil, "", err
		}
		u.rSid, u.rAEAD = sid, aead
	}
	aead := u.rAEAD
	u.rMu.Unlock()

	plain, err := aead.Open(nil, head[4:16], datagram[ss2022UDPHead16:], nil)
	if err != nil {
		return nil, "", fmt.Errorf("ss2022: UDP 解密失败: %w", err)
	}
	return ss2022ParseUDP(plain, 0, u.sessID)
}

// ss2022ParseUDP 解析服务端回包的明文部分。chacha 的明文自带服务端 sessionId +
// packetId（off=16），AES 的这两项在已剥掉的 16 字节头里（off=0）。
// wantSid 是本端 sessionId，回包必须原样回显，否则说明是别的会话（或异常）的包。
func ss2022ParseUDP(plain []byte, off int, wantSid uint64) ([]byte, string, error) {
	need := off + 1 + 8 + 8 + 2 // (sid/pid) + type + ts + clientSessionId + padLen
	if len(plain) < need {
		return nil, "", errors.New("ss2022: UDP 明文过短")
	}
	if plain[off] != 1 {
		return nil, "", fmt.Errorf("ss2022: UDP 头类型异常 %d", plain[off])
	}
	if err := ss2022CheckTime(binary.BigEndian.Uint64(plain[off+1 : off+9])); err != nil {
		return nil, "", err
	}
	if got := binary.BigEndian.Uint64(plain[off+9 : off+17]); got != wantSid {
		return nil, "", fmt.Errorf("ss2022: UDP 回包 clientSessionId 不匹配 (got %x, want %x)", got, wantSid)
	}
	pad := int(binary.BigEndian.Uint16(plain[off+17 : off+19]))
	off = need + pad
	addr, n, err := parseAddrHeader(plain[off:])
	if err != nil {
		return nil, "", err
	}
	return plain[off+n:], addr, nil
}

func (u *ss2022UDP) SetReadDeadline(t time.Time) error { return u.c.SetReadDeadline(t) }
func (u *ss2022UDP) Close() error                      { return u.c.Close() }

// parseAddrHeader 是 addrHeader 的逆过程：解析 [type][addr][port]，返回地址串与消耗的字节数。
func parseAddrHeader(b []byte) (string, int, error) {
	if len(b) < 1 {
		return "", 0, errors.New("ss: 地址头为空")
	}
	switch b[0] {
	case 1:
		if len(b) < 7 {
			return "", 0, errors.New("ss: 地址头截断(IPv4)")
		}
		var a [4]byte
		copy(a[:], b[1:5])
		return netip.AddrPortFrom(netip.AddrFrom4(a), binary.BigEndian.Uint16(b[5:7])).String(), 7, nil
	case 4:
		if len(b) < 19 {
			return "", 0, errors.New("ss: 地址头截断(IPv6)")
		}
		var a [16]byte
		copy(a[:], b[1:17])
		return netip.AddrPortFrom(netip.AddrFrom16(a), binary.BigEndian.Uint16(b[17:19])).String(), 19, nil
	case 3:
		if len(b) < 2 {
			return "", 0, errors.New("ss: 地址头截断(域名)")
		}
		l := int(b[1])
		if len(b) < 2+l+2 {
			return "", 0, errors.New("ss: 地址头截断(域名)")
		}
		host := string(b[2 : 2+l])
		return net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(b[2+l:2+l+2])))), 2 + l + 2, nil
	default:
		return "", 0, fmt.Errorf("ss: 未知地址类型 %d", b[0])
	}
}
