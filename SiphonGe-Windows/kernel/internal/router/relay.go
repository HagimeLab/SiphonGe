package router

// relay 组：把多个节点串成一条链，最后一段才连目标。
//
// 与 dialer-proxy 的关系：两者都靠 outbound.SetDialer 注入底层拨号，区别在
//   - dialer-proxy 作用在单个节点上，改的是这个节点"怎么到达自己的服务器"；
//   - relay 是一整个组，成员按顺序串成 A → B → C，流量走 A 的隧道到 B 的服务器，
//     在 B 的隧道里再到 C，最后 C 出网。
//
// 三个实现取舍：
//  1. 每个成员都复制一份独立实例（outbound.New 同一个 config.Proxy）。relay 会改成员的
//     拨号函数，直接改共享节点会让"同名节点在别处"也悄悄走上游，串味且难排查。
//  2. TCP 走最后跳的 Dial；UDP 只对"最后跳的 UDP 承载在自己到服务器的 TCP 流上"的出站
//     开放（outbound.StreamUDPOutbound：trojan / vless / vmess），因为只有它们的 UDP
//     会跟着注入的拨号走。ss 的裸 UDP、hy2/tuic 的 QUIC、wireguard 的隧道都不走注入的
//     拨号，放进链里就是绕过前置节点直连（静默泄漏），必须明确拒绝。
//  3. 构建失败（成员是分组、成员是 QUIC 类出站、成员构建失败）一律留一个 Unsupported，
//     拨号时报明确原因，绝不静默退化成直连或单跳。

import (
	"context"
	"fmt"
	"net"
	"sync"

	"github.com/HagimeLab/SiphonGe/internal/config"
	"github.com/HagimeLab/SiphonGe/internal/outbound"
)

// relayChain 是一条已经串好的链。并发安全：拨号只读，Close 只跑一次。
type relayChain struct {
	tag  string
	hops []outbound.Outbound

	// setErr 记录"被当作 dialer-proxy 下一跳时"注入失败的原因。
	setErr error

	once sync.Once
}

func (r *relayChain) Tag() string  { return r.tag }
func (r *relayChain) Kind() string { return "relay" }

func (r *relayChain) Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	if r.setErr != nil {
		return nil, r.setErr
	}
	if len(r.hops) == 0 {
		return nil, fmt.Errorf("relay 组 %q 没有可用成员", r.tag)
	}
	if network != "tcp" {
		return nil, fmt.Errorf("relay 组 %q 的 Dial 只接受 tcp（UDP 走 OpenUDP）", r.tag)
	}
	return r.hops[len(r.hops)-1].Dial(ctx, network, addr)
}

// OpenUDP 让 relay 组支持 UDP：只有最后跳的 UDP 走"自己到服务器的 TCP 流"时才放行。
//
// 为什么只放行这一类：链的串联是把前一跳的 Dial 注入到后一跳，注入点只作用在 TCP 拨号上。
// trojan / vless / vmess 的 UDP 帧正是发在各自那条（被注入过的）TCP 流上，所以真穿过了前置；
// ss 的裸 UDP、hy2/tuic 的 QUIC、wireguard 的隧道都直接冲自己的服务器去，放过去就是绕过前置直连。
func (r *relayChain) OpenUDP(ctx context.Context) (outbound.UDPSession, error) {
	if r.setErr != nil {
		return nil, r.setErr
	}
	if len(r.hops) == 0 {
		return nil, fmt.Errorf("relay 组 %q 没有可用成员", r.tag)
	}
	last := r.hops[len(r.hops)-1]
	su, ok := last.(outbound.StreamUDPOutbound)
	if !ok {
		if _, isUDP := last.(outbound.UDPOutbound); isUDP {
			return nil, fmt.Errorf("relay 组 %q 的最后跳 %s（%s）的 UDP 不走 TCP 流，无法穿过前置节点（放行等于直连泄漏）", r.tag, last.Tag(), last.Kind())
		}
		return nil, fmt.Errorf("relay 组 %q 的最后跳 %s（%s）不支持 UDP", r.tag, last.Tag(), last.Kind())
	}
	return su.OpenUDP(ctx)
}

// SetDialer 让 relay 组本身也能当 dialer-proxy 的下一跳：注入点在最前一跳。
func (r *relayChain) SetDialer(fn outbound.DialFunc) {
	if len(r.hops) == 0 {
		r.setErr = fmt.Errorf("relay 组 %q 没有可用成员", r.tag)
		return
	}
	if err := outbound.SetDialer(r.hops[0], fn); err != nil {
		r.setErr = fmt.Errorf("relay 组 %q 的前置节点不支持串联：%w", r.tag, err)
	}
}

func (r *relayChain) Close() error {
	r.once.Do(func() {
		for _, h := range r.hops {
			_ = h.Close()
		}
	})
	return nil
}

// newRelayChain 按顺序把 hops 串起来：hops[i] 的服务器地址由 hops[i-1] 的隧道到达。
//
// 任何一跳注入失败都直接报错：少一跳等于链断在半路，比不配置更危险。
func newRelayChain(tag string, hops []outbound.Outbound) (*relayChain, error) {
	if len(hops) == 0 {
		return nil, fmt.Errorf("relay 组 %q 没有成员", tag)
	}
	for i := 1; i < len(hops); i++ {
		prev := hops[i-1]
		if err := outbound.SetDialer(hops[i], func(ctx context.Context, network, addr string) (net.Conn, error) {
			return prev.Dial(ctx, network, addr)
		}); err != nil {
			for _, h := range hops {
				_ = h.Close()
			}
			return nil, fmt.Errorf("relay 组 %q 第 %d 跳 %s: %w", tag, i+1, hops[i].Tag(), err)
		}
	}
	return &relayChain{tag: tag, hops: hops}, nil
}

// buildRelay 为一个 relay 组造链。成员必须是本配置里的节点；分组嵌套直接报错。
func (s *Snapshot) buildRelay(name string, members []string, byName map[string]config.Proxy, groupNames map[string]bool) outbound.Outbound {
	if len(members) == 0 {
		return outbound.NewUnsupported(name, "relay 组没有成员")
	}
	hops := make([]outbound.Outbound, 0, len(members))
	for _, m := range members {
		if groupNames[m] {
			for _, h := range hops {
				_ = h.Close()
			}
			return outbound.NewUnsupported(name, fmt.Sprintf("relay 成员 %q 是策略组：relay 只接受节点", m))
		}
		p, ok := byName[m]
		if !ok {
			for _, h := range hops {
				_ = h.Close()
			}
			return outbound.NewUnsupported(name, fmt.Sprintf("relay 成员 %q 不存在", m))
		}
		ob, err := outbound.New(p)
		if ob == nil || err != nil {
			for _, h := range hops {
				_ = h.Close()
			}
			reason := "构建失败"
			if err != nil {
				reason = err.Error()
			}
			return outbound.NewUnsupported(name, fmt.Sprintf("relay 成员 %q %s", m, reason))
		}
		hops = append(hops, ob)
	}
	chain, err := newRelayChain(name, hops)
	if err != nil {
		return outbound.NewUnsupported(name, err.Error())
	}
	return chain
}
