package outbound

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"hash"
	"hash/crc32"
	"hash/fnv"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20poly1305"

	"github.com/HagimeLab/SiphonGe/internal/config"
	"github.com/HagimeLab/SiphonGe/internal/netx"
)

// VMess (AEAD) 出站。
//
// 选型说明：Xray 服务端完全按**客户端声明的 option 位**构造解码器
// （encoding/server.go：ChunkMasking / GlobalPadding / AuthenticatedLength 都是
// "if request.Option.Has(...)"），所以客户端可以只声明 ChunkStream，
// 走"2 字节明文长度 + AEAD 密文块"，与官方客户端互操作而省掉 SHAKE128 掩码与
// auth_len 的二次 AEAD。安全边界不变：头部是 AEAD 封装的，authID 带防重放。
//
//	请求 = SealAEADHeader(cmdKey, 明文头)
//	明文头 = 版本 | bodyIV(16) | bodyKey(16) | respV(1) | option(1) | paddingLen<<4|security | 0 | cmd | 地址 | 填充 | fnv1a32
//	请求体 = 每块 [len(2)][AESGCM(块)]，nonce = 计数器(2) || bodyIV[2:12]
//	响应 = [len(2)+tag][len+tag] 的 AEAD 头（含回显 respV）+ 同构的响应体
type VMess struct {
	tag        string
	server     string
	cmdKey     [16]byte
	security   byte // 3=AES128-GCM 4=ChaCha20-Poly1305 5=none
	tls        bool
	sni        string
	fp         string
	skipVerify bool
	network    string
	wsPath     string
	wsHost     string
	grpcName   string
	grpcUA     string
	h2Host     []string
	h2Path     string
	alpn       []string
	xhttp      *XHTTP
	dialer     net.Dialer
	dialOverride

	// MUX.Cool（Xray 的多路复用）。nil 表示不启用。
	mux        *vmessMuxPool
	muxOnlyTCP bool
}

// SetDialer 注入 dialer-proxy 的拨号函数。XHTTP 自己管连接池，必须一起转过去。
func (v *VMess) SetDialer(fn DialFunc) {
	v.dialOverride.SetDialer(fn)
	if v.xhttp != nil {
		v.xhttp.SetDialer(fn)
	}
}

func NewVMess(p config.Proxy) (*VMess, error) {
	if p.Server == "" || p.Port == 0 {
		return nil, fmt.Errorf("%s: 缺少 server/port", p.Name)
	}
	uuid := strings.TrimSpace(p.UUID)
	if uuid == "" {
		uuid = p.Password
	}
	if uuid == "" {
		return nil, fmt.Errorf("%s: vmess 缺少 uuid", p.Name)
	}
	raw, err := hex.DecodeString(strings.ReplaceAll(uuid, "-", ""))
	if err != nil || len(raw) != 16 {
		return nil, fmt.Errorf("%s: vmess uuid 非法: %q", p.Name, uuid)
	}

	v := &VMess{
		tag:        p.Name,
		server:     net.JoinHostPort(p.Server, strconv.Itoa(p.Port)),
		tls:        p.TLS,
		sni:        p.SNI,
		fp:         p.Fingerprint,
		skipVerify: p.SkipCertVerify,
		network:    strings.ToLower(p.Network),
		alpn:       p.ALPN,
		dialer:     netx.Dialer(10 * time.Second),
	}
	if v.network == "" {
		v.network = "tcp"
	}
	if v.network != "tcp" && v.network != "ws" && v.network != "grpc" && v.network != "h2" && v.network != "xhttp" {
		return nil, fmt.Errorf("%s: vmess 传输 %q 未实现（当前支持 tcp / ws / grpc / h2 / xhttp）", p.Name, p.Network)
	}
	if v.sni == "" {
		v.sni = p.Server
	}
	if p.WS != nil {
		v.wsPath = p.WS.Path
		v.wsHost = p.WS.Headers["Host"]
	}
	if v.network == "grpc" && p.Grpc != nil {
		v.grpcName = p.Grpc.ServiceName
		v.grpcUA = p.Grpc.UserAgent
	}
	if v.network == "h2" {
		v.h2Path = "/"
		if p.H2 != nil {
			if p.H2.Path != "" {
				v.h2Path = p.H2.Path
			}
			v.h2Host = p.H2.Host
		}
		if len(v.h2Host) == 0 {
			v.h2Host = []string{v.sni}
		}
	}
	if v.network == "xhttp" {
		x, xerr := newXHTTP(p, v.sni, v.fp, nil, v.dialer)
		if xerr != nil {
			return nil, xerr
		}
		v.xhttp = x
	}

	// cmdKey = MD5(uuid || "c48619fe-8f02-49e0-b9e9-edf763e17e21")
	h := md5.New()
	h.Write(raw)
	h.Write([]byte("c48619fe-8f02-49e0-b9e9-edf763e17e21"))
	copy(v.cmdKey[:], h.Sum(nil))

	switch strings.ToLower(p.Cipher) {
	case "", "auto", "aes-128-gcm":
		v.security = 3
	case "chacha20-poly1305", "chacha20":
		v.security = 4
	case "none", "zero":
		v.security = 5
	default:
		v.security = 3
	}

	// MUX.Cool：只认 Xray 的协议。smux / h2mux / yamux 打给 Xray 服务端会被直接拒绝，
	// 所以这里明确告警并退回"不启用"，而不是静默用一个连不通的协议。
	if p.Mux != nil && p.Mux.Enabled {
		proto := strings.ToLower(strings.TrimSpace(p.Mux.Protocol))
		switch proto {
		case "", "mux", "mux-cool", "muxcool":
			v.mux = &vmessMuxPool{
				v:          v,
				maxConns:   p.Mux.MaxConnections,
				maxStreams: p.Mux.MaxStreams,
			}
			v.muxOnlyTCP = p.Mux.OnlyTCP
		default:
			log.Printf("[vmess] %s: mux protocol=%q 不支持（SiphonGe 只实现 Xray 的 MUX.Cool），该节点按不启用 mux 处理", p.Name, p.Mux.Protocol)
		}
	}
	return v, nil
}

func (v *VMess) Tag() string  { return v.tag }
func (v *VMess) Kind() string { return "vmess" }
func (v *VMess) Close() error {
	if v.mux != nil {
		v.mux.closeAll()
	}
	if v.xhttp != nil {
		return v.xhttp.Close()
	}
	return nil
}

// dialStream 建立到服务端的传输层：TCP → 可选 TLS → ws / grpc / h2 / xhttp。
// 返回的 raw 用于出错时兜底关闭，stream 是真正跑 VMess 协议的流。
func (v *VMess) dialStream(ctx context.Context) (raw net.Conn, stream net.Conn, err error) {
	// XHTTP 自己管理连接（要按实际 ALPN 选 HTTP 版本，packet-up 还要开多条连接）
	if v.network == "xhttp" {
		c, terr := v.xhttp.Dial(ctx)
		if terr != nil {
			return nil, nil, fmt.Errorf("%s: %w", v.tag, terr)
		}
		return c, c, nil
	}

	raw, err = v.dial(ctx, &v.dialer, "tcp", v.server)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: 连接 %s 失败: %w", v.tag, v.server, err)
	}
	stream = raw
	alpn := []string{"http/1.1"}
	if v.network == "grpc" || v.network == "h2" {
		alpn = []string{"h2"}
	}
	alpn = alpnOr(v.alpn, alpn)
	if v.tls {
		stream, err = handshakeTLSALPN(ctx, raw, v.sni, v.fp, v.skipVerify, alpn)
		if err != nil {
			raw.Close()
			return nil, nil, fmt.Errorf("%s: TLS 握手失败: %w", v.tag, err)
		}
	}
	switch v.network {
	case "ws":
		stream, err = dialWSOver(ctx, stream, v.wsHost, v.sni, v.wsPath)
		if err != nil {
			raw.Close()
			return nil, nil, fmt.Errorf("%s: %w", v.tag, err)
		}
	case "grpc":
		stream, err = dialGRPCStream(ctx, stream, v.sni, v.grpcName, v.grpcUA)
		if err != nil {
			raw.Close()
			return nil, nil, fmt.Errorf("%s: %w", v.tag, err)
		}
	case "h2":
		host := v.h2Host[randIntn(len(v.h2Host))]
		stream, err = dialH2Stream(ctx, stream, http.MethodPut, host, v.h2Path, http.Header{
			"Accept-Encoding": []string{"identity"},
		})
		if err != nil {
			raw.Close()
			return nil, nil, fmt.Errorf("%s: %w", v.tag, err)
		}
	}
	// gRPC / h2 的流已经持有底层连接：把它当作 raw，后续错误路径与 Close 都只关它，
	// 否则请求体的管道和 HTTP/2 传输层会漏着不关。
	if v.network == "grpc" || v.network == "h2" {
		raw = stream
	}
	return raw, stream, nil
}

func (v *VMess) Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	if network != "tcp" {
		return nil, fmt.Errorf("%s: vmess 的 %s 通道请走 OpenUDP", v.tag, network)
	}
	if v.mux != nil {
		m, err := v.mux.pick(ctx)
		if err != nil {
			return nil, err
		}
		s, err := m.newSession(false, addr)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", v.tag, err)
		}
		dbg("%s: mux 子连接 #%d → %s", v.tag, s.id, addr)
		return s, nil
	}
	return v.dialCmd(ctx, addr, vmessCmdTCP, false)
}

// vmessCmdTCP / vmessCmdUDP 是请求头里的命令字。UDP 用 2，Xray 的服务端按
// `request.Command.TransferType()` 决定请求体是流（chunk 流）还是**包**（一帧一个包）。
const (
	vmessCmdTCP = 0x01
	vmessCmdUDP = 0x02
)

// dialCmd 建立一条 VMess 连接并发出请求头。cmd=2 时请求体按包分帧（每个 Write 恰好一帧），
// 不能像流那样把一次 Write 拆成多个 chunk——拆了服务端就会当成多个 UDP 包发出去。
func (v *VMess) dialCmd(ctx context.Context, addr string, cmd byte, packet bool) (*vmessConn, error) {
	raw, stream, err := v.dialStream(ctx)
	if err != nil {
		return nil, err
	}

	// 每连接随机 material
	var bodyIV, bodyKey [16]byte
	if _, err := io.ReadFull(rand.Reader, bodyIV[:]); err != nil {
		raw.Close()
		return nil, err
	}
	if _, err := io.ReadFull(rand.Reader, bodyKey[:]); err != nil {
		raw.Close()
		return nil, err
	}
	var respV [1]byte
	if _, err := io.ReadFull(rand.Reader, respV[:]); err != nil {
		raw.Close()
		return nil, err
	}

	// 明文头
	padLen := int(bodyKey[0] & 0x0f) // 0..15，随机即可
	head := make([]byte, 0, 64+len(addr)+16)
	head = append(head, 1) // 版本
	head = append(head, bodyIV[:]...)
	head = append(head, bodyKey[:]...)
	head = append(head, respV[0])
	head = append(head, 0x01) // option: ChunkStream
	head = append(head, byte(padLen)<<4|v.security, 0x00, cmd)
	if cmd != vmessCmdMux {
		// Mux 请求头**不写地址**：xray 的服务端对命令 3 直接把目标当 v1.mux.cool，
		// 并且根本不去读地址字段；写了反而会让后面的填充与校验和整体错位。
		head = appendAddrPortVMess(head, addr)
	}
	for i := 0; i < padLen; i++ {
		head = append(head, 0)
	}
	f := fnv.New32a()
	f.Write(head)
	head = f.Sum(head)

	sealed, err := vmessSealHeader(v.cmdKey, head)
	vtrace("dial target=%s cmd=%d sec=%d pad=%d iv=%x key=%x hdrkey=%x headlen=%d", addr, cmd, v.security, padLen, bodyIV[:], bodyKey[:], head[17:33], len(head))
	if err != nil {
		raw.Close()
		return nil, fmt.Errorf("%s: 封装请求头失败: %w", v.tag, err)
	}
	if _, err := stream.Write(sealed); err != nil {
		raw.Close()
		return nil, fmt.Errorf("%s: 写请求头失败: %w", v.tag, err)
	}

	c := &vmessConn{Conn: stream, raw: raw, tag: v.tag, sec: v.security, respV: respV[0], packet: packet}
	c.reqIV = bodyIV
	c.reqKey = bodyKey
	// 响应头：respBodyKey/IV = SHA256(请求 bodyKey/IV)[:16]
	rbKey := sha256.Sum256(bodyKey[:])
	rbIV := sha256.Sum256(bodyIV[:])
	copy(c.respKey[:], rbKey[:16])
	copy(c.respIV[:], rbIV[:16])
	// 注意：**不能在这里读响应头**。Xray 的响应头写在缓冲 writer 里，
	// 要等第一块响应体数据才 flush；客户端如果先等响应头、服务端在等客户端数据，
	// 就是死锁（表现为握手后静默 15s 超时）。所以改为首次 Read 时惰性读取。
	return c, nil
}

// appendAddrPortVMess 是 vmess 自己的地址编码，和 SOCKS5 有两处不同：
//  1. **端口在前，地址在后**（xray 用 PortThenAddress 解析，写反必被判定"校验和不符"）
//  2. 类型号 1=IPv4 2=域名 3=IPv6（SOCKS5 是 1/3/4）
func appendAddrPortVMess(b []byte, addr string) []byte {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		host, portStr = addr, "0"
	}
	port, _ := strconv.Atoi(portStr)
	b = append(b, byte(port>>8), byte(port))
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			b = append(b, 0x01)
			b = append(b, v4...)
		} else {
			b = append(b, 0x03)
			b = append(b, ip.To16()...)
		}
	} else {
		if len(host) > 255 {
			host = host[:255]
		}
		b = append(b, 0x02, byte(len(host)))
		b = append(b, host...)
	}
	return b
}

// ---------- 头部 AEAD ----------

// vmessKDF 与 Xray 的 aead.KDF 逐行一致（嵌套 HMAC-SHA256，salt 固定）。
type kdfHash struct{ hash.Hash }

func vmessKDF(key []byte, path ...string) []byte {
	mac := hmac.New(sha256.New, []byte("VMess AEAD KDF"))
	for _, p := range path {
		first := true
		mac = hmac.New(func() hash.Hash {
			if first {
				first = false
				return kdfHash{mac}
			}
			return mac
		}, []byte(p))
	}
	mac.Write(key)
	return mac.Sum(nil)
}

func vmessKDF16(key []byte, path ...string) []byte { return vmessKDF(key, path...)[:16] }

func vmessAuthID(cmdKey []byte, ts int64) [16]byte {
	buf := make([]byte, 16)
	binary.BigEndian.PutUint64(buf[0:8], uint64(ts))
	rand.Read(buf[8:12])
	binary.BigEndian.PutUint32(buf[12:16], crc32.ChecksumIEEE(buf[0:12]))
	block, _ := aes.NewCipher(vmessKDF16(cmdKey, "AES Auth ID Encryption"))
	var out [16]byte
	block.Encrypt(out[:], buf)
	return out
}

func vmessSealHeader(cmdKey [16]byte, data []byte) ([]byte, error) {
	authID := vmessAuthID(cmdKey[:], time.Now().Unix())
	nonce := make([]byte, 8)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	lenKey := vmessKDF16(cmdKey[:], "VMess Header AEAD Key_Length", string(authID[:]), string(nonce))
	lenIV := vmessKDF(cmdKey[:], "VMess Header AEAD Nonce_Length", string(authID[:]), string(nonce))[:12]
	lenAEAD, err := aes.NewCipher(lenKey)
	if err != nil {
		return nil, err
	}
	gcmLen, err := cipher.NewGCM(lenAEAD)
	if err != nil {
		return nil, err
	}
	var lenBuf [2]byte
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(data)))
	encLen := gcmLen.Seal(nil, lenIV, lenBuf[:], authID[:])

	key := vmessKDF16(cmdKey[:], "VMess Header AEAD Key", string(authID[:]), string(nonce))
	iv := vmessKDF(cmdKey[:], "VMess Header AEAD Nonce", string(authID[:]), string(nonce))[:12]
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	encHead := gcm.Seal(nil, iv, data, authID[:])

	out := make([]byte, 0, 16+len(encLen)+8+len(encHead))
	out = append(out, authID[:]...)
	out = append(out, encLen...)
	out = append(out, nonce...)
	out = append(out, encHead...)
	return out, nil
}

// ---------- 连接 ----------

type vmessConn struct {
	net.Conn
	raw      net.Conn
	tag      string
	sec      byte
	respV    byte
	packet   bool // UDP：一次 Write 恰好一帧（一帧 = 一个 UDP 包），不允许拆块
	hdrDone  bool
	respKey  [16]byte
	respIV   [16]byte
	reqIV    [16]byte
	reqKey   [16]byte
	readBuf  []byte
	wmu      sync.Mutex
	rmu      sync.Mutex
	writeCnt uint16
	readCnt  uint16
}

const vmessChunkMax = 16384

// vmessPacketMax 是包模式下单个包的最大明文长度。Xray 的 AuthenticationWriter.seal()
// 要求 `2 + 密文 + padding <= buf.Size(2048)`，超了直接丢包（writePacket 里是 continue，不报错）。
// 所以这里必须自己拦下来：超限的包宁可报错，也不能悄悄拆成两帧（那会变成两个 UDP 包）。
func vmessPacketMax(sec byte) int {
	if sec == 5 {
		return 2048 - 2
	}
	return 2048 - 2 - 16
}

var vmessTrace = os.Getenv("PV_VMESS_TRACE") == "1"

func vtrace(format string, a ...any) {
	if vmessTrace {
		fmt.Fprintf(os.Stderr, "[vmess] "+format+"\n", a...)
	}
}

// readResponseHeader 吃掉服务端的 AEAD 响应头（长度 → 载荷），并校验随机回显字节。
func (c *vmessConn) readResponseHeader(want byte) error {
	lenKey := vmessKDF16(c.respKey[:], "AEAD Resp Header Len Key")
	lenIV := vmessKDF(c.respIV[:], "AEAD Resp Header Len IV")[:12]
	encLen := make([]byte, 18)
	if _, err := io.ReadFull(c.Conn, encLen); err != nil {
		return fmt.Errorf("读响应头长度失败: %w", err)
	}
	block, err := aes.NewCipher(lenKey)
	if err != nil {
		return err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	lenPlain, err := gcm.Open(nil, lenIV, encLen, nil)
	if err != nil {
		return fmt.Errorf("解密响应头长度失败: %w", err)
	}
	n := int(binary.BigEndian.Uint16(lenPlain))

	key := vmessKDF16(c.respKey[:], "AEAD Resp Header Key")
	iv := vmessKDF(c.respIV[:], "AEAD Resp Header IV")[:12]
	b2, err := aes.NewCipher(key)
	if err != nil {
		return err
	}
	g2, err := cipher.NewGCM(b2)
	if err != nil {
		return err
	}
	encHead := make([]byte, n+16)
	if _, err := io.ReadFull(c.Conn, encHead); err != nil {
		return fmt.Errorf("读响应头失败: %w", err)
	}
	head, err := g2.Open(nil, iv, encHead, nil)
	if err != nil {
		return fmt.Errorf("解密响应头失败: %w", err)
	}
	if len(head) < 1 {
		return fmt.Errorf("响应头过短")
	}
	if head[0] != want {
		return fmt.Errorf("响应头回显不匹配（期望 %d 实际 %d），密码/uuid 可能不对", want, head[0])
	}
	return nil
}

func (c *vmessConn) chunkNonce(iv []byte, counter uint16) []byte {
	n := make([]byte, 12)
	binary.BigEndian.PutUint16(n, counter)
	copy(n[2:], iv[2:12])
	return n
}

func (c *vmessConn) bodyAEAD(key []byte) (cipher.AEAD, error) {
	switch c.sec {
	case 4:
		return chacha20poly1305.New(md5Key32(key))
	default:
		block, err := aes.NewCipher(key)
		if err != nil {
			return nil, err
		}
		return cipher.NewGCM(block)
	}
}

func md5Key32(b []byte) []byte {
	s := md5.Sum(b)
	k := make([]byte, 32)
	copy(k, s[:])
	return k
}

func (c *vmessConn) Write(p []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()

	aead, err := c.bodyAEAD(c.reqKey[:])
	if err != nil {
		return 0, err
	}
	written := 0
	buf := make([]byte, 2+vmessChunkMax+16)
	// 包模式：一次 Write 就是一帧，绝不拆块
	if c.packet {
		if len(p) > vmessPacketMax(c.sec) {
			return 0, fmt.Errorf("%s: UDP 包 %d 字节超过 VMess 包模式上限 %d（服务端会直接丢）", c.tag, len(p), vmessPacketMax(c.sec))
		}
		buf = buf[:2+len(p)+16]
	}
	for len(p) > 0 {
		n := len(p)
		if n > vmessChunkMax {
			n = vmessChunkMax
		}
		// 长度字段是**密文长度**（明文 + 16 字节 tag），不是明文长度：
		// xray 的 AuthenticationWriter.seal() 里 Encode(uint16(encryptedSize))。
		if c.sec == 5 {
			binary.BigEndian.PutUint16(buf, uint16(n))
			copy(buf[2:], p[:n])
			if _, err := c.Conn.Write(buf[:2+n]); err != nil {
				return written, err
			}
		} else {
			binary.BigEndian.PutUint16(buf, uint16(n+16))
			nonce := c.chunkNonce(c.reqIV[:], c.writeCnt)
			c.writeCnt++
			ct := aead.Seal(buf[2:2], nonce, p[:n], nil)
			vtrace("write n=%d cnt=%d nonce=%x key=%x ct=%x", n, c.writeCnt-1, nonce, c.reqKey, ct[:min(24, len(ct))])
			if _, err := c.Conn.Write(buf[:2+len(ct)]); err != nil {
				return written, err
			}
		}
		written += n
		p = p[n:]
	}
	return written, nil
}

func (c *vmessConn) Read(p []byte) (int, error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()

	if !c.hdrDone {
		if err := c.readResponseHeader(c.respV); err != nil {
			return 0, err
		}
		c.hdrDone = true
	}

	for len(c.readBuf) == 0 {
		var hdr [2]byte
		if _, err := io.ReadFull(c.Conn, hdr[:]); err != nil {
			return 0, err
		}
		n := int(binary.BigEndian.Uint16(hdr[:]))
		if c.sec == 5 {
			if n == 0 {
				continue
			}
			chunk := make([]byte, n)
			if _, err := io.ReadFull(c.Conn, chunk); err != nil {
				return 0, err
			}
			c.readBuf = chunk
			continue
		}
		// 长度里已经是"明文 + 16 tag"，n == 16 是服务端发来的空块，等价 EOF。
		if n <= 16 {
			return 0, io.EOF
		}
		aead, err := c.bodyAEAD(c.respKey[:])
		if err != nil {
			return 0, err
		}
		ct := make([]byte, n)
		if _, err := io.ReadFull(c.Conn, ct); err != nil {
			return 0, err
		}
		nonce := c.chunkNonce(c.respIV[:], c.readCnt)
		c.readCnt++
		plain, err := aead.Open(ct[:0], nonce, ct, nil)
		if err != nil {
			return 0, fmt.Errorf("%s: 响应块解密失败: %w", c.tag, err)
		}
		c.readBuf = plain
	}
	n := copy(p, c.readBuf)
	c.readBuf = c.readBuf[n:]
	return n, nil
}

func (c *vmessConn) Close() error { return c.Conn.Close() }

// readFrame 读**恰好一帧**（包模式用）。流模式的 Read 会把一帧拆给多次调用，
// UDP 必须按帧边界交付，否则一个包会被拆成两半发不出去。
func (c *vmessConn) readFrame() ([]byte, error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()

	if !c.hdrDone {
		if err := c.readResponseHeader(c.respV); err != nil {
			return nil, err
		}
		c.hdrDone = true
	}
	var hdr [2]byte
	if _, err := io.ReadFull(c.Conn, hdr[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(hdr[:]))
	if c.sec == 5 {
		if n == 0 {
			return nil, nil
		}
		chunk := make([]byte, n)
		if _, err := io.ReadFull(c.Conn, chunk); err != nil {
			return nil, err
		}
		return chunk, nil
	}
	if n <= 16 {
		return nil, io.EOF // 空块 = 服务端收尾
	}
	aead, err := c.bodyAEAD(c.respKey[:])
	if err != nil {
		return nil, err
	}
	ct := make([]byte, n)
	if _, err := io.ReadFull(c.Conn, ct); err != nil {
		return nil, err
	}
	nonce := c.chunkNonce(c.respIV[:], c.readCnt)
	c.readCnt++
	plain, err := aead.Open(ct[:0], nonce, ct, nil)
	if err != nil {
		return nil, fmt.Errorf("%s: 响应帧解密失败: %w", c.tag, err)
	}
	return plain, nil
}
