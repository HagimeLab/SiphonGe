package outbound

import (
	"context"
	"fmt"
	"net"
)

// DialFunc 是被 dialer-proxy 接管后的底层拨号函数，签名与 net.Dialer.DialContext 一致。
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// dialerAware 由"底层 TCP 拨号可以被替换"的出站实现。
//
// QUIC 承载的出站（hysteria2 / tuic）故意不实现它：它们的连接建在 UDP 上，
// 套不了一层 TCP 拨号。dialer-proxy 指向这类节点时必须报错，而不是静默直连。
type dialerAware interface {
	SetDialer(d DialFunc)
}

// SetDialer 给出站注入 dialer-proxy 的拨号函数。
// 不支持的出站返回明确错误 —— 静默直连会让流量悄悄绕过前置节点。
func SetDialer(ob Outbound, d DialFunc) error {
	if ob == nil {
		return fmt.Errorf("出站为空")
	}
	if a, ok := ob.(dialerAware); ok {
		a.SetDialer(d)
		return nil
	}
	return fmt.Errorf("节点 %q（%s）不支持 dialer-proxy", ob.Tag(), ob.Kind())
}

// UDPDialFunc 是 dialer-proxy 接管后的底层 UDP 通道：
// 给一个目标地址，返回一条"目标随包携带"的会话。
// 纯 UDP 协议（wireguard）的握手也得走这里，否则前置节点形同虚设。
type UDPDialFunc func(ctx context.Context, addr string) (UDPSession, error)

// udpDialerAware 由"底层 UDP 通道可以被替换"的出站实现。
type udpDialerAware interface {
	SetUDPDialer(f UDPDialFunc)
}

// SetUDPDialer 给纯 UDP 出站注入 dialer-proxy 的下一跳通道。
func SetUDPDialer(ob Outbound, f UDPDialFunc) error {
	if ob == nil {
		return fmt.Errorf("出站为空")
	}
	if a, ok := ob.(udpDialerAware); ok {
		a.SetUDPDialer(f)
		return nil
	}
	return fmt.Errorf("节点 %q（%s）不支持 dialer-proxy", ob.Tag(), ob.Kind())
}

// dialOverride 嵌在出站里，提供 SetDialer 与"优先用注入函数"的拨号。
type dialOverride struct {
	fn DialFunc
}

func (d *dialOverride) SetDialer(fn DialFunc) { d.fn = fn }

// dial 用注入的函数拨号；没有注入就走默认 dialer。
func (d *dialOverride) dial(ctx context.Context, def *net.Dialer, network, addr string) (net.Conn, error) {
	if d.fn != nil {
		return d.fn(ctx, network, addr)
	}
	return def.DialContext(ctx, network, addr)
}
