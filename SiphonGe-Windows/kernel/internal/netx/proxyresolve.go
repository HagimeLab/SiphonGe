package netx

import (
	"context"
	"net"
	"sync"
)

// ResolverDial 是"内核自己解析域名"时连接 DNS 服务器的工厂。
//
// 为什么单独抽出来：net.Dialer 默认用系统解析器（Windows/Android 由 netx 注入
// 自己的上游地址），但用户配了 proxy-server-nameserver 之后，解析代理服务器域名
// 必须走那组上游——否则 respect-rules 一开就是"解析节点域名 → 走代理 → 代理要先连
// 节点"的死循环。这里留一个进程级钩子，由 DNS 引擎注入。
//
// 传 nil 恢复各平台的默认行为（系统 DNS / SetDNSServer 指定的上游）。
type ResolverDial func(ctx context.Context, network, address string) (net.Conn, error)

var (
	resolverMu sync.RWMutex
	resolverFn ResolverDial
)

// SetResolverDial 注入自定义解析连接工厂。
func SetResolverDial(fn ResolverDial) {
	resolverMu.Lock()
	resolverFn = fn
	resolverMu.Unlock()
}

// resolverDial 取当前钩子（可能为 nil）。
func resolverDial() ResolverDial {
	resolverMu.RLock()
	fn := resolverFn
	resolverMu.RUnlock()
	return fn
}
