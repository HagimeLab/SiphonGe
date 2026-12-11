package inbound

import (
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strings"
)

// Proto 是入站端口接受哪种代理协议。
//
// mihomo 里 `port:` 只接 HTTP、`socks-port:` 只接 SOCKS5、`mixed-port:` 两者都接。
// 我们把三种形态收敛到同一个 Mixed 实现上，只靠 proto 做首字节闸门，
// 好处是统计、限额、跟踪、Rebind 全部共用一份，不会出现"三个端口三套计数"。
type Proto int

const (
	// ProtoMixed 同时接 SOCKS5 与 HTTP（mixed-port，历史默认）。
	ProtoMixed Proto = iota
	// ProtoHTTP 只接 HTTP 代理（port），收到 SOCKS5 首字节直接关。
	ProtoHTTP
	// ProtoSOCKS5 只接 SOCKS5（socks-port），非 0x05 首字节直接关。
	ProtoSOCKS5
)

func (p Proto) String() string {
	switch p {
	case ProtoHTTP:
		return "http"
	case ProtoSOCKS5:
		return "socks5"
	default:
		return "mixed"
	}
}

// SetProto 设置这个端口只接受哪种协议（构建期调用，之后只读）。
func (m *Mixed) SetProto(p Proto) { m.proto = p }

// SetAuth 设置入站鉴权用户表。list 为 "user:pass" 形式的列表（config.Authentication）。
//
// 传空表示不开鉴权。任何一项格式非法都会让整个调用报错：宁可启动失败，
// 也不要让用户以为开了鉴权、实际却是开放代理。
func (m *Mixed) SetAuth(list []string) error {
	users, err := ParseAuth(list)
	if err != nil {
		return err
	}
	m.users = users
	return nil
}

// ParseAuth 把 "user:pass" 列表解析成 map[user]pass。
func ParseAuth(list []string) (map[string]string, error) {
	if len(list) == 0 {
		return nil, nil
	}
	users := make(map[string]string, len(list))
	for _, raw := range list {
		s := strings.TrimSpace(raw)
		user, pass, ok := strings.Cut(s, ":")
		user = strings.TrimSpace(user)
		if !ok || user == "" {
			return nil, fmt.Errorf("authentication 项格式非法（需要 user:pass）: %q", s)
		}
		users[user] = pass
	}
	return users, nil
}

// AuthEnabled 报告这个端口是否开了鉴权（给日志/面板用）。
func (m *Mixed) AuthEnabled() bool { return len(m.users) > 0 }

// Users 返回用户名列表（已排序），只用于日志与面板展示，不含密码。
func (m *Mixed) Users() []string {
	out := make([]string, 0, len(m.users))
	for u := range m.users {
		out = append(out, u)
	}
	sort.Strings(out)
	return out
}

// checkSOCKS5User 是 RFC 1929 的"用户名/密码"子协商。调用方已完成方法选择（选了 0x02）。
//
// r 必须是握手用的那个 bufio.Reader：客户端常常把"方法选择 + 鉴权"打包一次发出，
// 从裸 conn 读会漏掉已经进缓冲区的字节。
func (m *Mixed) checkSOCKS5User(r io.Reader, c net.Conn) error {
	buf := make([]byte, 2)
	if _, err := io.ReadFull(r, buf); err != nil {
		return err
	}
	if buf[0] != 0x01 {
		return fmt.Errorf("socks5 鉴权版本非法 %d", buf[0])
	}
	u := make([]byte, int(buf[1]))
	if _, err := io.ReadFull(r, u); err != nil {
		return err
	}
	if _, err := io.ReadFull(r, buf[:1]); err != nil {
		return err
	}
	p := make([]byte, int(buf[0]))
	if _, err := io.ReadFull(r, p); err != nil {
		return err
	}
	if m.validUser(string(u), string(p)) {
		_, err := c.Write([]byte{0x01, 0x00})
		return err
	}
	_, _ = c.Write([]byte{0x01, 0x01})
	return fmt.Errorf("socks5 鉴权失败（用户 %q）", string(u))
}

// validUser 用常量时间比较，避免按字节提前返回泄漏密码长度/前缀。
func (m *Mixed) validUser(user, pass string) bool {
	want, ok := m.users[user]
	if !ok {
		// 用户不存在也走一次比较，让耗时与"密码错"接近。
		_ = subtle.ConstantTimeCompare([]byte(pass), []byte(pass))
		return false
	}
	return subtle.ConstantTimeCompare([]byte(pass), []byte(want)) == 1
}

// hasMethod 判断客户端给出的方法列表里有没有我们要的那个。
func hasMethod(methods []byte, want byte) bool {
	for _, m := range methods {
		if m == want {
			return true
		}
	}
	return false
}

// checkHTTPAuth 校验 Proxy-Authorization: Basic。不通过时调用方回 407 让客户端带凭据重试。
func (m *Mixed) checkHTTPAuth(r *http.Request) bool {
	const prefix = "Basic "
	h := r.Header.Get("Proxy-Authorization")
	if !strings.HasPrefix(h, prefix) {
		return false
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(h[len(prefix):]))
	if err != nil {
		return false
	}
	user, pass, ok := strings.Cut(string(raw), ":")
	if !ok {
		return false
	}
	return m.validUser(user, pass)
}
