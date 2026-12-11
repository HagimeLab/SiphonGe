package outbound

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"

	"github.com/HagimeLab/SiphonGe/internal/netx"
)

const ssMaxPayload = 0x3FFF

type ssSpec struct {
	keyLen  int
	newAEAD func(key []byte) (cipher.AEAD, error)
}

func ssSpecOf(name string) (ssSpec, error) {
	block := func(bits int) func([]byte) (cipher.AEAD, error) {
		return func(key []byte) (cipher.AEAD, error) {
			c, err := aes.NewCipher(key)
			if err != nil {
				return nil, err
			}
			return cipher.NewGCM(c)
		}
	}
	switch strings.ToLower(name) {
	case "aes-128-gcm":
		return ssSpec{16, block(128)}, nil
	case "aes-192-gcm":
		return ssSpec{24, block(192)}, nil
	case "aes-256-gcm":
		return ssSpec{32, block(256)}, nil
	case "chacha20-ietf-poly1305":
		return ssSpec{32, chacha20poly1305.New}, nil
	default:
		return ssSpec{}, fmt.Errorf("不支持的加密方式 %q（SS-2022 系列暂未实现）", name)
	}
}

// SS 是 Shadowsocks AEAD（2017）客户端。
type SS struct {
	tag    string
	server string
	spec   ssSpec
	m22    *ss2022 // 非 nil 表示 SS-2022（SIP022），走完全不同的封装
	key    []byte
	plugin ssPlugin // SIP003 插件层，nil 表示裸 ss

	dialer net.Dialer
	dialOverride

	// udpDial 是 dialer-proxy 注入的 UDP 通道：ss 的 UDP 套不了 TCP 跳板，
	// 但可以整包交给下一跳的 UDPSession，把真实出口留在下一跳那侧。
	udpDial UDPDialFunc
}

// SetUDPDialer 满足 UDPOutbound 的 UDP 通道替换（dialer-proxy）。
func (s *SS) SetUDPDialer(f UDPDialFunc) { s.udpDial = f }

func NewSS(tag, server, cipherName, password string) (Outbound, error) {
	return NewSSPlugin(tag, server, cipherName, password, "", nil, nil)
}

// NewSSPlugin 构造带 SIP003 插件的 ss 出站；plugin 为空等价于裸 ss。
// headers 是 plugin-opts.headers（mihomo 扩展），只对 v2ray-plugin 的 WS 升级有意义。
// 插件名或参数不认时直接报错：按裸 ss 拨号必然连不上，而且看不出原因。
func NewSSPlugin(tag, server, cipherName, password, plugin string, opts, headers map[string]string) (Outbound, error) {
	var m22 *ss2022
	var spec ssSpec
	var err error
	if strings.HasPrefix(strings.ToLower(cipherName), "2022-") {
		if m22, err = newSS2022(cipherName, password); err != nil {
			return nil, fmt.Errorf("%s: %w", tag, err)
		}
	} else if spec, err = ssSpecOf(cipherName); err != nil {
		return nil, err
	}
	host, port, err := net.SplitHostPort(server)
	if err != nil {
		host, port = server, ""
	}
	pl, err := newSSPlugin(plugin, opts, host, port, headers)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", tag, err)
	}
	s := &SS{
		tag:    tag,
		server: server,
		spec:   spec,
		m22:    m22,
		plugin: pl,
		dialer: netx.Dialer(10 * time.Second),
	}
	if m22 == nil {
		s.key = evpBytesToKey(password, spec.keyLen)
	}
	return s, nil
}

func (s *SS) Tag() string  { return s.tag }
func (s *SS) Kind() string { return "ss" }
func (s *SS) Close() error { return nil }

func (s *SS) Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	if network != "tcp" {
		return nil, fmt.Errorf("ss: 暂只支持 tcp")
	}
	raw, err := s.dial(ctx, &s.dialer, "tcp", s.server)
	if err != nil {
		return nil, err
	}
	if s.plugin != nil {
		stream, perr := s.plugin.wrap(ctx, raw)
		if perr != nil {
			raw.Close()
			return nil, fmt.Errorf("%s: ss 插件握手失败: %w", s.tag, perr)
		}
		raw = stream // 之后的读写与关闭都走插件层
	}
	if s.m22 != nil {
		c, _, cerr := newSS2022Conn(raw, s.m22, addr)
		if cerr != nil {
			raw.Close()
			return nil, cerr
		}
		return c, nil
	}
	c := newSSConn(raw, s.spec, s.key)
	hdr, err := addrHeader(addr)
	if err != nil {
		raw.Close()
		return nil, err
	}
	if _, err := c.Write(hdr); err != nil {
		raw.Close()
		return nil, err
	}
	return c, nil
}

// ---- 加密封装 ----

type ssConn struct {
	net.Conn
	spec ssSpec
	key  []byte

	wMu    sync.Mutex
	wAEAD  cipher.AEAD
	wNonce []byte
	wInit  bool

	rMu    sync.Mutex
	rAEAD  cipher.AEAD
	rNonce []byte
	rInit  bool
	rBuf   []byte
}

func newSSConn(c net.Conn, spec ssSpec, key []byte) *ssConn {
	return &ssConn{Conn: c, spec: spec, key: key}
}

func (c *ssConn) initAEAD() (cipher.AEAD, []byte, error) {
	salt := make([]byte, c.spec.keyLen)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return nil, nil, err
	}
	sub, err := ssSubkey(c.key, salt, c.spec.keyLen)
	if err != nil {
		return nil, nil, err
	}
	aead, err := c.spec.newAEAD(sub)
	if err != nil {
		return nil, nil, err
	}
	return aead, salt, nil
}

func (c *ssConn) Write(p []byte) (int, error) {
	c.wMu.Lock()
	defer c.wMu.Unlock()

	if !c.wInit {
		aead, salt, err := c.initAEAD()
		if err != nil {
			return 0, err
		}
		if err := writeFull(c.Conn, salt); err != nil {
			return 0, err
		}
		c.wAEAD = aead
		c.wNonce = make([]byte, c.wAEAD.NonceSize())
		c.wInit = true
	}

	total := 0
	var lenBuf [2]byte
	sealed := make([]byte, 0, ssMaxPayload+c.wAEAD.Overhead())
	for len(p) > 0 {
		n := len(p)
		if n > ssMaxPayload {
			n = ssMaxPayload
		}
		binary.BigEndian.PutUint16(lenBuf[:], uint16(n))
		out := c.wAEAD.Seal(nil, c.wNonce, lenBuf[:], nil)
		increment(c.wNonce)
		if err := writeFull(c.Conn, out); err != nil {
			return total, err
		}
		sealed = c.wAEAD.Seal(sealed[:0], c.wNonce, p[:n], nil)
		increment(c.wNonce)
		if err := writeFull(c.Conn, sealed); err != nil {
			return total, err
		}
		total += n
		p = p[n:]
	}
	return total, nil
}

func (c *ssConn) Read(p []byte) (int, error) {
	c.rMu.Lock()
	defer c.rMu.Unlock()

	if !c.rInit {
		salt := make([]byte, c.spec.keyLen)
		if _, err := io.ReadFull(c.Conn, salt); err != nil {
			return 0, err
		}
		sub, err := ssSubkey(c.key, salt, c.spec.keyLen)
		if err != nil {
			return 0, err
		}
		aead, err := c.spec.newAEAD(sub)
		if err != nil {
			return 0, err
		}
		c.rAEAD = aead
		c.rNonce = make([]byte, aead.NonceSize())
		c.rInit = true
	}

	if len(c.rBuf) == 0 {
		payload, err := c.readChunk()
		if err != nil {
			return 0, err
		}
		c.rBuf = payload
	}
	n := copy(p, c.rBuf)
	c.rBuf = c.rBuf[n:]
	return n, nil
}

func (c *ssConn) readChunk() ([]byte, error) {
	overhead := c.rAEAD.Overhead()

	hdr := make([]byte, 2+overhead)
	if _, err := io.ReadFull(c.Conn, hdr); err != nil {
		return nil, err
	}
	plain, err := c.rAEAD.Open(hdr[:0], c.rNonce, hdr, nil)
	if err != nil {
		return nil, fmt.Errorf("ss: 长度解密失败: %w", err)
	}
	increment(c.rNonce)
	n := int(binary.BigEndian.Uint16(plain))
	if n == 0 || n > ssMaxPayload {
		return nil, fmt.Errorf("ss: 非法分片长度 %d", n)
	}

	body := make([]byte, n+overhead)
	if _, err := io.ReadFull(c.Conn, body); err != nil {
		return nil, err
	}
	out, err := c.rAEAD.Open(body[:0], c.rNonce, body, nil)
	if err != nil {
		return nil, fmt.Errorf("ss: 载荷解密失败: %w", err)
	}
	increment(c.rNonce)
	return out, nil
}

func ssSubkey(master, salt []byte, n int) ([]byte, error) {
	r := hkdf.New(sha1.New, master, salt, []byte("ss-subkey"))
	sub := make([]byte, n)
	if _, err := io.ReadFull(r, sub); err != nil {
		return nil, err
	}
	return sub, nil
}

// evpBytesToKey 是 OpenSSL 的 EVP_BytesToKey(MD5) 变体，SS AEAD 用它从口令派生主密钥。
func evpBytesToKey(password string, keyLen int) []byte {
	var out, prev []byte
	for len(out) < keyLen {
		h := md5.New()
		h.Write(prev)
		h.Write([]byte(password))
		prev = h.Sum(nil)
		out = append(out, prev...)
	}
	return out[:keyLen]
}

func increment(b []byte) {
	for i := range b {
		b[i]++
		if b[i] != 0 {
			return
		}
	}
}

func writeFull(w io.Writer, p []byte) error {
	for len(p) > 0 {
		n, err := w.Write(p)
		if err != nil {
			return err
		}
		p = p[n:]
	}
	return nil
}

func addrHeader(addr string) ([]byte, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return nil, fmt.Errorf("非法端口 %q", portStr)
	}
	b := make([]byte, 0, 1+1+len(host)+2)
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			b = append(b, 0x01)
			b = append(b, v4...)
		} else {
			b = append(b, 0x04)
			b = append(b, ip.To16()...)
		}
	} else {
		if len(host) == 0 || len(host) > 255 {
			return nil, fmt.Errorf("非法域名 %q", host)
		}
		b = append(b, 0x03, byte(len(host)))
		b = append(b, host...)
	}
	b = append(b, byte(port>>8), byte(port))
	return b, nil
}
