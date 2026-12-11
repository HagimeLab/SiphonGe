package outbound

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	utls "github.com/refraction-networking/utls"
	"golang.org/x/crypto/hkdf"
)

// fingerprintID 把订阅里的 client-fingerprint 映射到 uTLS 指纹。
// 订阅里出现的取值：chrome / ios / safari / firefox / edge / android / random。
func fingerprintID(fp string) utls.ClientHelloID {
	switch strings.ToLower(strings.TrimSpace(fp)) {
	case "", "chrome":
		return utls.HelloChrome_Auto
	case "ios":
		return utls.HelloIOS_Auto
	case "safari":
		return utls.HelloSafari_Auto
	case "firefox":
		return utls.HelloFirefox_Auto
	case "edge":
		return utls.HelloEdge_Auto
	case "android":
		return utls.HelloAndroid_11_OkHttp
	case "360":
		return utls.Hello360_Auto
	case "qq":
		return utls.HelloQQ_Auto
	case "random", "randomized":
		return utls.HelloRandomizedALPN
	default:
		// 未知指纹退到 chrome：宁可伪装不精确，也不要握手失败
		return utls.HelloChrome_Auto
	}
}

// realityOpts 是 REALITY 客户端参数。
type realityOpts struct {
	pubKey     []byte // 服务端 X25519 公钥（base64 解出的 32 字节）
	shortID    []byte // 任意长度，通常 8 字节以内
	serverName string // 借用的 SNI（伪装目标域名）
	fp         string // ClientHello 指纹
}

var errRealityMITM = errors.New("reality: 服务端未证明持有 REALITY 私钥（可能是真证书 MITM 或流量被重定向）")

// handshakeReality 按 Xray 的 REALITY 客户端算法完成握手：
//
//  1. 用 uTLS 生成指定指纹的 ClientHello
//  2. SessionId 前 16 字节塞入 [版本 3B][保留 1B][unix 时间 4B][shortId]
//  3. 用 ClientHello 里的 X25519 临时私钥与服务端公钥做 ECDH，得到 shared secret
//  4. HKDF-SHA256(secret, salt=ClientHello.Random[:20], info="REALITY") → 32 字节
//  5. AES-256-GCM 加密 SessionId[:16]，nonce=Random[20:]，AAD=整个 ClientHello
//
// 服务端解密成功才认这条连接是 REALITY，否则会把流量转发到真实网站（看起来就是普通 TLS）。
func handshakeReality(ctx context.Context, raw net.Conn, o realityOpts) (net.Conn, error) {
	if len(o.pubKey) != 32 {
		return nil, fmt.Errorf("reality: public-key 长度 %d，需要 32 字节 X25519 公钥", len(o.pubKey))
	}
	cfg := &utls.Config{
		ServerName:             o.serverName,
		InsecureSkipVerify:     true, // REALITY 的证书校验走下面的 HMAC，不用 CA 链
		SessionTicketsDisabled: true, // 复用 ticket 会破坏 REALITY 认证
		MinVersion:             utls.VersionTLS13,
	}
	u := utls.UClient(raw, cfg, fingerprintID(o.fp))
	if err := u.BuildHandshakeState(); err != nil {
		return nil, fmt.Errorf("reality: 构建 ClientHello 失败: %w", err)
	}

	hello := u.HandshakeState.Hello
	if len(hello.Raw) < 71 {
		return nil, fmt.Errorf("reality: ClientHello 只有 %d 字节，无法写入 SessionId", len(hello.Raw))
	}
	if hello.Raw[38] != 32 {
		dbg("reality: 警告 ClientHello 的 sessionId 长度字节是 %d 而不是 32", hello.Raw[38])
	}
	hello.SessionId = make([]byte, 32)
	copy(hello.Raw[39:], hello.SessionId) // 39 = TLS 记录头(5) + 版本(2) + random(32) + sidLen(1)
	hello.SessionId[0], hello.SessionId[1], hello.SessionId[2] = 1, 0, 0
	binary.BigEndian.PutUint32(hello.SessionId[4:], uint32(time.Now().Unix()))
	copy(hello.SessionId[8:], o.shortID)

	pub, err := ecdh.X25519().NewPublicKey(o.pubKey)
	if err != nil {
		return nil, fmt.Errorf("reality: public-key 非法: %w", err)
	}
	var ecdhe *ecdh.PrivateKey
	if ks := u.HandshakeState.State13.KeyShareKeys; ks != nil {
		ecdhe = ks.Ecdhe
		if ecdhe == nil {
			ecdhe = ks.MlkemEcdhe
		}
	}
	if ecdhe == nil {
		return nil, errors.New("reality: 该指纹没有 X25519 key share，握手无法完成（用 chrome / ios / safari）")
	}
	secret, err := ecdhe.ECDH(pub)
	if err != nil {
		return nil, fmt.Errorf("reality: ECDH 失败: %w", err)
	}

	authKey := make([]byte, 32)
	if _, err := io.ReadFull(hkdf.New(sha256.New, secret, hello.Random[:20], []byte("REALITY")), authKey); err != nil {
		return nil, fmt.Errorf("reality: 派生密钥失败: %w", err)
	}
	blk, err := aes.NewCipher(authKey)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	// 就地加密：dst 与明文共用 SessionId 底层数组（完全重叠，crypto/cipher 允许）
	sealed := aead.Seal(hello.SessionId[:0], hello.Random[20:], hello.SessionId[:16], hello.Raw)
	copy(hello.Raw[39:], sealed)

	if err := u.HandshakeContext(ctx); err != nil {
		return nil, fmt.Errorf("reality: TLS 握手失败: %w", err)
	}
	st := u.ConnectionState()
	dbg("reality: 握手完成 TLS=%#04x ALPN=%q sni=%s 服务端证书链=%d", st.Version, st.NegotiatedProtocol, o.serverName, len(st.PeerCertificates))
	if !verifyRealityServer(u, authKey) {
		return nil, errRealityMITM
	}
	return u, nil
}

// verifyRealityServer 校验服务端确实持有 REALITY 私钥：
// 真 REALITY 服务端会把证书签名替换成 HMAC-SHA512(authKey, 证书公钥)。
func verifyRealityServer(u *utls.UConn, authKey []byte) bool {
	st := u.ConnectionState()
	if len(st.PeerCertificates) == 0 {
		return false
	}
	c := st.PeerCertificates[0]
	pub, ok := c.PublicKey.(ed25519.PublicKey)
	if !ok {
		return false
	}
	h := hmac.New(sha512.New, authKey)
	h.Write(pub)
	return hmac.Equal(h.Sum(nil), c.Signature)
}

// handshakeTLS 用于普通 TLS（VLESS over WS+TLS、Trojan 等）。
func handshakeTLS(ctx context.Context, raw net.Conn, serverName, fp string, skipVerify bool) (net.Conn, error) {
	return handshakeTLSALPN(ctx, raw, serverName, fp, skipVerify, []string{"http/1.1"})
}

// alpnOr 返回节点配置的 ALPN；没配就用传输层的默认值。
// grpc / h2 默认必须 h2（服务端按 HTTP/1.1 处理时表现是"连上了但一个字节都收不到"），
// 其它传输默认 http/1.1。节点显式写了 alpn 就以节点为准。
func alpnOr(cfg, def []string) []string {
	if len(cfg) > 0 {
		return cfg
	}
	return def
}

// handshakeTLSALPN 允许指定 ALPN：h2 / gRPC 必须协商出 "h2"，
// 否则服务端会按 HTTP/1.1 处理，表现是"连接建立但一个字节都收不到"。
func handshakeTLSALPN(ctx context.Context, raw net.Conn, serverName, fp string, skipVerify bool, alpn []string) (net.Conn, error) {
	cfg := &utls.Config{
		ServerName:         serverName,
		InsecureSkipVerify: skipVerify,
		NextProtos:         alpn,
		MinVersion:         utls.VersionTLS12,
	}
	u := utls.UClient(raw, cfg, fingerprintID(fp))
	if err := u.HandshakeContext(ctx); err != nil {
		return nil, fmt.Errorf("tls: 握手失败: %w", err)
	}
	if len(alpn) > 0 {
		if got := u.ConnectionState().NegotiatedProtocol; got != "" && got != alpn[0] {
			dbg("tls: ALPN 协商结果 %q（期望 %q）", got, alpn[0])
		}
	}
	return u, nil
}

// negotiatedALPN 读出握手实际协商到的 ALPN。REALITY 的 ALPN 由指纹决定，
// 握手完才知道是 h2 还是 http/1.1，XHTTP 这类"按 ALPN 选 HTTP 版本"的传输必须按实际结果走。
func negotiatedALPN(c net.Conn) string {
	if u, ok := c.(*utls.UConn); ok {
		return u.ConnectionState().NegotiatedProtocol
	}
	return ""
}

// b64DecodeKey 兼容标准/URL-safe、有无 padding 四种 base64 写法（机场四种都出现过）。
func b64DecodeKey(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, nil
	}
	if b, err := base64.RawURLEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	if b, err := base64.URLEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	if b, err := base64.RawStdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.StdEncoding.DecodeString(s)
}

// hexDecodeShortID 解析 short-id；空串表示全零（Xray 允许）。
func hexDecodeShortID(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, nil
	}
	b := make([]byte, 0, len(s)/2)
	for i := 0; i+1 < len(s); i += 2 {
		hi, err1 := hexVal(s[i])
		lo, err2 := hexVal(s[i+1])
		if err1 != nil || err2 != nil {
			return nil, fmt.Errorf("short-id 含非十六进制字符: %q", s)
		}
		b = append(b, hi<<4|lo)
	}
	return b, nil
}

func hexVal(c byte) (byte, error) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', nil
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, nil
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, nil
	}
	return 0, errors.New("bad hex")
}
