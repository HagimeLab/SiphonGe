package config

import (
	"encoding/base64"
	"fmt"
	"net/netip"
	"strings"
)

// WireGuardOpts 是 wireguard 出站的协议专属参数（字段名对齐 mihomo）。
type WireGuardOpts struct {
	PrivateKey   string
	PublicKey    string // 对端公钥
	PresharedKey string

	// IPs 是本端在隧道里的地址（mihomo 的 ip / ipv6），至少一个。
	IPs []netip.Prefix
	// AllowedIPs 是走隧道的目标网段，缺省 0.0.0.0/0 + ::/0。
	AllowedIPs []netip.Prefix

	// Reserved 是 WARP 的 3 字节 client id：协议头就是 [Type(1B)][Reserved(3B)]，
	// 出站时原地覆写 pkt[1:4]，入站时归零后交给 wireguard-go。
	Reserved []byte

	MTU     int
	UDP     bool
	Workers int

	RemoteDNSResolve bool     // 域名在隧道内解析（节点 dns 字段）
	DNS              []string // remote-dns-resolve 用的上游，缺省 1.1.1.1
}

// parseWireGuard 解析 wireguard 节点的协议专属字段。
// 校验放得比较靠前：密钥格式错了在构建期就是 Unsupported，别等到第一次拨号。
func parseWireGuard(m map[string]any) (*WireGuardOpts, error) {
	o := &WireGuardOpts{
		PrivateKey:       firstNonEmpty(str(m, "private-key"), str(m, "private_key")),
		PublicKey:        firstNonEmpty(str(m, "public-key"), str(m, "public_key"), str(m, "peer-public-key")),
		PresharedKey:     firstNonEmpty(str(m, "pre-shared-key"), str(m, "pre_shared_key"), str(m, "preshared-key")),
		MTU:              num(m, "mtu"),
		UDP:              boolean(m, "udp"),
		Workers:          num(m, "workers"),
		RemoteDNSResolve: boolean(m, "remote-dns-resolve"),
		DNS:              strList(m["dns"]),
	}

	if o.PrivateKey == "" {
		return nil, fmt.Errorf("wireguard 缺少 private-key")
	}
	if o.PublicKey == "" {
		return nil, fmt.Errorf("wireguard 缺少 public-key")
	}
	if _, err := DecodeWGKey(o.PrivateKey); err != nil {
		return nil, fmt.Errorf("private-key 不是 32 字节 base64: %w", err)
	}
	if _, err := DecodeWGKey(o.PublicKey); err != nil {
		return nil, fmt.Errorf("public-key 不是 32 字节 base64: %w", err)
	}
	if o.PresharedKey != "" {
		if _, err := DecodeWGKey(o.PresharedKey); err != nil {
			return nil, fmt.Errorf("pre-shared-key 不是 32 字节 base64: %w", err)
		}
	}

	var ips []netip.Prefix
	for _, s := range append(strList(m["ip"]), strList(m["ipv6"])...) {
		p, err := parsePrefixOrAddr(s)
		if err != nil {
			return nil, fmt.Errorf("ip %q 非法: %w", s, err)
		}
		ips = append(ips, p)
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("wireguard 缺少 ip / ipv6（隧道内本端地址）")
	}
	o.IPs = ips

	for _, s := range strList(m["allowed-ips"]) {
		p, err := parsePrefixOrAddr(s)
		if err != nil {
			return nil, fmt.Errorf("allowed-ips %q 非法: %w", s, err)
		}
		o.AllowedIPs = append(o.AllowedIPs, p)
	}
	if len(o.AllowedIPs) == 0 {
		// 与 mihomo 一致：不写就是全走隧道。
		o.AllowedIPs = []netip.Prefix{
			netip.MustParsePrefix("0.0.0.0/0"),
			netip.MustParsePrefix("::/0"),
		}
	}

	reserved, err := parseReserved(m["reserved"])
	if err != nil {
		return nil, err
	}
	o.Reserved = reserved

	if o.MTU == 0 {
		o.MTU = 1408
	}
	if o.MTU < 576 || o.MTU > 9000 {
		return nil, fmt.Errorf("mtu %d 超出范围 576-9000", o.MTU)
	}
	if o.RemoteDNSResolve && len(o.DNS) == 0 {
		// 明确补默认值：写 true 却没给上游时，静默退回本地 DNS 会造成 DNS 泄漏。
		o.DNS = []string{"1.1.1.1"}
	}
	return o, nil
}

// DecodeWGKey 还原 32 字节密钥（配置里是标准 base64，UAPI 要 hex）。
func DecodeWGKey(s string) ([]byte, error) {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil {
		return nil, err
	}
	if len(b) != 32 {
		return nil, fmt.Errorf("长度为 %d 字节，期望 32", len(b))
	}
	return b, nil
}

// parsePrefixOrAddr 接受 "10.0.0.2/32" 或裸 "10.0.0.2"（按单主机网段处理）。
func parsePrefixOrAddr(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return netip.Prefix{}, fmt.Errorf("空值")
	}
	if strings.Contains(s, "/") {
		return netip.ParsePrefix(s)
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	bits := 32
	if a.Is6() {
		bits = 128
	}
	return netip.PrefixFrom(a, bits), nil
}

// parseReserved 支持两种写法：[1,2,3] 与 "AQID"（base64），长度必须是 3。
func parseReserved(v any) ([]byte, error) {
	if v == nil {
		return nil, nil
	}
	var out []byte
	switch t := v.(type) {
	case string:
		if t == "" {
			return nil, nil
		}
		b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(t))
		if err != nil {
			// 也容忍 "0,0,0" 这种写法
			var nums []byte
			for _, part := range strings.Split(t, ",") {
				var n int
				if _, err := fmt.Sscanf(strings.TrimSpace(part), "%d", &n); err != nil {
					return nil, fmt.Errorf("reserved %q 解析失败", t)
				}
				nums = append(nums, byte(n))
			}
			out = nums
		} else {
			out = b
		}
	case []any:
		for _, e := range t {
			n := 0
			if _, err := fmt.Sscanf(fmt.Sprint(e), "%d", &n); err != nil || n < 0 || n > 255 {
				return nil, fmt.Errorf("reserved 元素 %v 非法（0-255）", e)
			}
			out = append(out, byte(n))
		}
	default:
		return nil, fmt.Errorf("reserved 类型不支持: %T", v)
	}
	if len(out) != 3 {
		return nil, fmt.Errorf("reserved 必须是 3 字节，实际 %d", len(out))
	}
	return out, nil
}
