package outbound

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/HagimeLab/SiphonGe/internal/config"
	"github.com/HagimeLab/SiphonGe/internal/netx"
)

// Outbound 是一个可拨号的出站。
type Outbound interface {
	Tag() string
	Kind() string
	Dial(ctx context.Context, network, addr string) (net.Conn, error)
	Close() error
}

// Direct 直连。
type Direct struct {
	tag string
	d   net.Dialer
}

func NewDirect(tag string) *Direct {
	return &Direct{tag: tag, d: netx.Dialer(10 * time.Second)}
}

func (d *Direct) Tag() string  { return d.tag }
func (d *Direct) Kind() string { return "direct" }
func (d *Direct) Close() error { return nil }

func (d *Direct) Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	// 域名先走 netx.Lookup：注入 DNS 引擎时 DoH / fallback-filter / nameserver-policy
	// 对真实建连生效；解析失败原样退回按域名拨（系统解析器），不让连接硬失败。
	// 代理出站不走这一套：域名要留给落地机解析（CDN/GeoDNS + 按 Host 分流）。
	if host, port, err := net.SplitHostPort(addr); err == nil && net.ParseIP(host) == nil {
		if addrs, lerr := netx.Lookup(ctx, host); lerr == nil {
			if ip, ok := netx.PreferIPv4(addrs, network); ok {
				addr = net.JoinHostPort(ip.String(), port)
			}
		}
	}
	return d.d.DialContext(ctx, network, addr)
}

// Unsupported 表示协议已识别但尚未实现，拨号时返回明确错误而不是静默失败。
type Unsupported struct {
	tag    string
	reason string
}

// NewUnsupported 造一个"识别得到但不可用"的出站：配置照样能加载，拨号时给出明确原因。
func NewUnsupported(tag, reason string) *Unsupported {
	return &Unsupported{tag: tag, reason: reason}
}

func (u *Unsupported) Tag() string  { return u.tag }
func (u *Unsupported) Kind() string { return "unsupported" }
func (u *Unsupported) Close() error { return nil }

// Reason 给出不可用的原因，供 API / 测试读取。
func (u *Unsupported) Reason() string { return u.reason }

func (u *Unsupported) Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	return nil, fmt.Errorf("节点 %q 暂不支持：%s", u.tag, u.reason)
}

// Reject 用于 REJECT 策略：直接拒绝连接。
type Reject struct{ tag string }

func NewReject(tag string) *Reject { return &Reject{tag: tag} }
func (r *Reject) Tag() string      { return r.tag }
func (r *Reject) Kind() string     { return "reject" }
func (r *Reject) Close() error     { return nil }
func (r *Reject) Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	return nil, fmt.Errorf("连接被规则拒绝（REJECT）: %s", addr)
}

var ErrUnknownType = errors.New("未知代理类型")

// New 根据配置构建出站。未实现的协议返回 Unsupported，保证配置可加载、问题可见。
func New(p config.Proxy) (Outbound, error) {
	// 节点服务端域名登记成"内核自己的域名"：TUN 的 fake-ip 必须绕开它。
	// 否则 TUN 模式下解析节点域名会拿到假 IP，拨号必然 i/o timeout（自环）。
	netx.NoteSelfHost(p.Server)
	addr := net.JoinHostPort(p.Server, fmt.Sprint(p.Port))
	switch p.Type {
	case "ss":
		if p.Cipher == "" {
			return nil, fmt.Errorf("%s: ss 缺少 cipher", p.Name)
		}
		return NewSSPlugin(p.Name, addr, p.Cipher, p.Password, p.Plugin, p.PluginOpts, p.PluginHeaders)

	case "vless":
		v, err := NewVLESS(p)
		if err != nil {
			return &Unsupported{tag: p.Name, reason: err.Error()}, nil
		}
		return v, nil

	case "vmess":
		vm, err := NewVMess(p)
		if err != nil {
			return &Unsupported{tag: p.Name, reason: err.Error()}, nil
		}
		return vm, nil

	case "trojan":
		t, err := NewTrojan(p)
		if err != nil {
			return &Unsupported{tag: p.Name, reason: err.Error()}, nil
		}
		return t, nil

	case "hysteria2", "hy2":
		hy, err := NewHysteria2(p)
		if err != nil {
			return &Unsupported{tag: p.Name, reason: err.Error()}, nil
		}
		return hy, nil

	case "tuic":
		t, err := NewTUIC(p)
		if err != nil {
			return &Unsupported{tag: p.Name, reason: err.Error()}, nil
		}
		return t, nil

	case "socks5":
		s, err := NewSOCKS5(p)
		if err != nil {
			return &Unsupported{tag: p.Name, reason: err.Error()}, nil
		}
		return s, nil

	case "http":
		h, err := NewHTTP(p)
		if err != nil {
			return &Unsupported{tag: p.Name, reason: err.Error()}, nil
		}
		return h, nil

	case "wireguard", "wg":
		w, err := NewWireGuard(p)
		if err != nil {
			return &Unsupported{tag: p.Name, reason: err.Error()}, nil
		}
		return w, nil

	default:
		return &Unsupported{tag: p.Name, reason: "类型 " + p.Type + " 未实现"}, ErrUnknownType
	}
}
