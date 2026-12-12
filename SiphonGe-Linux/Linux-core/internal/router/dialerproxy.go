package router

import (
	"context"
	"fmt"
	"net"
	"strings"

	"github.com/HagimeLab/SiphonGe/internal/config"
	"github.com/HagimeLab/SiphonGe/internal/outbound"
)

// maxDialerDepth 是 dialer-proxy 链的运行时深度上限。
//
// 分组的选择会变，静态环检测覆盖不到"A → 组 G（成员含 A）"这种动态成环，
// 所以每次经下一跳拨号都把深度写进 ctx，超过上限直接报错。
const maxDialerDepth = 8

type dialDepthKey struct{}

func dialDepth(ctx context.Context) int {
	if v, ok := ctx.Value(dialDepthKey{}).(int); ok {
		return v
	}
	return 0
}

// wireDialerProxies 给所有带 dialer-proxy 的节点注入"经下一跳"的拨号。
//
// 三条硬规则：
//   - 下一跳解析必须严格：名字不存在就报错，绝不静默回落 DIRECT（那会让流量悄悄绕过前置）
//   - 成环必须在构建期或拨号期拦掉：A → B → A 会无限递归拨号
//   - 单个节点配置错只降级这个节点（变 Unsupported + 记告警），不拖垮整份配置
func (s *Snapshot) wireDialerProxies() {
	byName := make(map[string]config.Proxy, len(s.cfg.Proxies))
	for _, p := range s.cfg.Proxies {
		byName[p.Name] = p
	}
	for _, p := range s.cfg.Proxies {
		if p.DialerProxy == "" {
			continue
		}
		ob, ok := s.nodes[p.Name]
		if !ok {
			continue // 节点本身没构建出来，已经记过告警
		}
		if _, broken := ob.(*outbound.Unsupported); broken {
			continue // 保留它原本的失败原因，别被 dialer-proxy 的错误盖掉
		}
		if err := s.wireOneDialerProxy(p, ob, byName); err != nil {
			s.cfg.Stats.Warnings = append(s.cfg.Stats.Warnings, fmt.Sprintf("节点 %s: %v", p.Name, err))
			s.nodes[p.Name] = outbound.NewUnsupported(p.Name, err.Error())
		}
	}
}

func (s *Snapshot) wireOneDialerProxy(p config.Proxy, ob outbound.Outbound, byName map[string]config.Proxy) error {
	next := p.DialerProxy
	if next == p.Name {
		return fmt.Errorf("dialer-proxy 指向自己")
	}
	if err := s.checkDialerCycle(p.Name, next, byName); err != nil {
		return err
	}
	// 下一跳存在性在构建期先查一遍：查不到直接降级，不用等第一次拨号才炸。
	if _, err := s.resolveHop(next); err != nil {
		return fmt.Errorf("dialer-proxy: %w", err)
	}

	fn := func(ctx context.Context, network, addr string) (net.Conn, error) {
		depth := dialDepth(ctx)
		if depth >= maxDialerDepth {
			return nil, fmt.Errorf("dialer-proxy 链超过 %d 层（疑似成环）", maxDialerDepth)
		}
		// 每次拨号都重新解析：下一跳可能是分组，分组的选择会变。
		hop, err := s.resolveHop(next)
		if err != nil {
			return nil, fmt.Errorf("dialer-proxy %s: %w", next, err)
		}
		c, err := hop.Dial(context.WithValue(ctx, dialDepthKey{}, depth+1), network, addr)
		if err != nil {
			return nil, fmt.Errorf("dialer-proxy %s: %w", next, err)
		}
		return c, nil
	}
	// WireGuard 这类纯 UDP 出站没有 TCP 拨号，握手也得经下一跳，否则前置形同虚设。
	udpFn := func(ctx context.Context, addr string) (outbound.UDPSession, error) {
		depth := dialDepth(ctx)
		if depth >= maxDialerDepth {
			return nil, fmt.Errorf("dialer-proxy 链超过 %d 层（疑似成环）", maxDialerDepth)
		}
		hop, err := s.resolveHop(next)
		if err != nil {
			return nil, fmt.Errorf("dialer-proxy %s: %w", next, err)
		}
		uo, ok := hop.(outbound.UDPOutbound)
		if !ok {
			return nil, fmt.Errorf("dialer-proxy %s: 下一跳 %q（%s）不支持 UDP", next, hop.Tag(), hop.Kind())
		}
		sess, err := uo.OpenUDP(context.WithValue(ctx, dialDepthKey{}, depth+1))
		if err != nil {
			return nil, fmt.Errorf("dialer-proxy %s: %w", next, err)
		}
		return sess, nil
	}
	errTCP := outbound.SetDialer(ob, fn)
	errUDP := outbound.SetUDPDialer(ob, udpFn)
	// 两者都接不上才算这个节点不支持 dialer-proxy；接上一个就够用。
	if errTCP != nil && errUDP != nil {
		return errTCP
	}
	return nil
}

// checkDialerCycle 沿 dialer-proxy 链静态走一遍：节点 → 下一跳节点 → …
// 分组的选择是动态的，静态查不到环，交给运行时的深度上限兜底。
func (s *Snapshot) checkDialerCycle(self, next string, byName map[string]config.Proxy) error {
	seen := map[string]bool{self: true}
	cur := next
	for i := 0; i < 64; i++ {
		if seen[cur] {
			return fmt.Errorf("dialer-proxy 成环（%s → … → %s）", self, cur)
		}
		seen[cur] = true
		p, ok := byName[cur]
		if !ok || p.DialerProxy == "" {
			return nil // 到节点或分组就停
		}
		cur = p.DialerProxy
	}
	return fmt.Errorf("dialer-proxy 链超过 64 层（疑似成环）")
}

// resolveHop 严格解析 dialer-proxy 的下一跳：节点或分组，找不到就报错。
//
// 与 Snapshot.resolve 的区别：那个是热路径，解析不到会静默回落 DIRECT（保证"能上网"）；
// 这个是配置校验，解析不到必须报错（保证"不绕过前置"）。
func (s *Snapshot) resolveHop(name string) (outbound.Outbound, error) {
	return s.resolveHopDepth(name, 0)
}

func (s *Snapshot) resolveHopDepth(name string, depth int) (outbound.Outbound, error) {
	if depth > 32 {
		return nil, fmt.Errorf("分组嵌套超过 32 层（疑似成环）")
	}
	if ob, ok := s.nodes[name]; ok {
		return ob, nil
	}
	g, ok := s.groups[name]
	if !ok {
		return nil, fmt.Errorf("找不到节点或分组 %q", name)
	}
	if len(g.Members) == 0 {
		// 空组的 Pick() 会返回 DIRECT，那是静默回落，必须报错
		return nil, fmt.Errorf("分组 %q 没有成员", name)
	}
	if strings.EqualFold(g.Type, "relay") {
		ob, ok := s.relays[name]
		if !ok {
			return nil, fmt.Errorf("relay 组 %q 未能构建", name)
		}
		return ob, nil
	}
	return s.resolveHopDepth(g.Pick(), depth+1)
}
