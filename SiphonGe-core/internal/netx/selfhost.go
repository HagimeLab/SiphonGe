package netx

import (
	"net"
	"strings"
	"sync"
)

// selfHosts 记录"内核自己会去解析"的域名。
//
// 为什么需要它：TUN 的 fake-ip 会把进隧道的 A 查询合成为假 IP（默认 198.19.0.0/16）。
// 内核自己的出站（节点服务端域名、dialer-proxy 下一跳、订阅/规则集下载）如果也拿到假 IP，
// 就会去连一个只在隧道内部才有意义的地址 —— 实测 TUN + fake-ip 下 627 次拨号失败里有
// 600 次是 `dial tcp 198.19.x.x:443: i/o timeout`，表现是整机走 TUN 时全部超时。
// 所以这些域名必须排除在 fake-ip 之外，让 TUN 的 DNS 层返回真实解析结果。
//
// 登记点就是"内核自己解析/拨号"的地方：outbound.New（节点 server）与 netx.Resolve。
// 集合只增不减：热重载后旧域名留着也无害（多一条真实解析而已）。
var (
	selfMu    sync.RWMutex
	selfHosts = make(map[string]struct{}, 128)
)

// NoteSelfHost 登记一个内核自己会解析的域名；重复登记无副作用。
// 带端口的地址、方括号 IPv6、大小写混写、结尾带点都会归一化；IP 字面量直接忽略。
func NoteSelfHost(host string) {
	h := normalizeHost(host)
	if h == "" {
		return
	}
	selfMu.RLock()
	_, ok := selfHosts[h]
	selfMu.RUnlock()
	if ok {
		return
	}
	selfMu.Lock()
	selfHosts[h] = struct{}{}
	selfMu.Unlock()
}

// IsSelfHost 判断这个域名是不是内核自己要用的（fake-ip 必须绕开它）。
func IsSelfHost(host string) bool {
	h := normalizeHost(host)
	if h == "" {
		return false
	}
	selfMu.RLock()
	_, ok := selfHosts[h]
	selfMu.RUnlock()
	return ok
}

// SelfHosts 返回当前登记的域名（诊断/测试用）。
func SelfHosts() []string {
	selfMu.RLock()
	defer selfMu.RUnlock()
	out := make([]string, 0, len(selfHosts))
	for h := range selfHosts {
		out = append(out, h)
	}
	return out
}

// normalizeHost 归一化成"裸域名"：去端口、去方括号、去尾点、转小写。
// IP 字面量返回空串（不会有 DNS 查询，登记了也没用）。
func normalizeHost(host string) string {
	h := strings.TrimSpace(host)
	if h == "" {
		return ""
	}
	if strings.HasPrefix(h, "[") {
		if i := strings.LastIndex(h, "]"); i > 0 {
			h = h[1:i]
		}
	} else if i := strings.LastIndex(h, ":"); i > 0 && !strings.Contains(h[:i], ":") {
		// 只有"恰好一个冒号"才当端口处理，裸 IPv6（多个冒号）不能切
		h = h[:i]
	}
	h = strings.TrimSuffix(strings.ToLower(h), ".")
	if h == "" {
		return ""
	}
	if net.ParseIP(h) != nil {
		return ""
	}
	return h
}
