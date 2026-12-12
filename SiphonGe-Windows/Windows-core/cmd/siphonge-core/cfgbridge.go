package main

import (
	"fmt"
	"net"
	"strings"

	"github.com/HagimeLab/SiphonGe/internal/config"
)

// 配置文件（YAML）与命令行两套开关重叠时的优先序。
//
// 历史原因：TUN 的 ipv6 / fake-ip / fake-ip-range 最早只有命令行开关，
// 后来 YAML 也能写（mihomo 兼容），但装配代码一直只读 flag —— 于是
// `ipv6: true`、`dns.fake-ip-range`、`dns.enhanced-mode: redir-host` 这些
// 配置写了不生效，且没有任何提示。
//
// 本文件把这份契约收口成两条规则：
//  1. 命令行显式给了就以命令行为准（运维覆盖配置）；
//  2. 没给就按 YAML，最后才落到 flag 的默认值。
type tunOverrides struct {
	IPv6        bool
	FakeIP      bool
	FakeIPRange string
}

// resolveTunOverrides 计算 TUN 侧最终生效的开关。set 是"命令行里显式出现过的
// flag 名"集合（来自 flag.Visit），不能直接用 flag 的值判断是否显式——
// 默认值 true 与"用户写了 -tun-ipv6=true"在值上是同一种。
func resolveTunOverrides(cfg *config.Config, flagIPv6, flagFakeIP bool, flagFakeRange string, set map[string]bool) tunOverrides {
	o := tunOverrides{IPv6: flagIPv6, FakeIP: flagFakeIP, FakeIPRange: flagFakeRange}
	if cfg == nil {
		return o
	}
	if !set["tun-ipv6"] && cfg.IPv6 {
		o.IPv6 = true
	}
	if !set["tun-fakeip-range"] && cfg.DNSOpts.FakeIPRange != "" {
		o.FakeIPRange = cfg.DNSOpts.FakeIPRange
	}
	// enhanced-mode 是 TUN 侧要不要分配假 IP 的语义来源：
	// redir-host = 返回真实 IP（域名规则改由 sniffer 承担），fake-ip = 分配假 IP。
	// 只在命令行没显式指定 -tun-fakeip 时才跟它。
	if !set["tun-fakeip"] && cfg.DNSOpts.Enabled() {
		switch cfg.DNSOpts.EnhancedMode {
		case "redir-host":
			o.FakeIP = false
		case "fake-ip":
			o.FakeIP = true
		}
	}
	return o
}

// configAudit 列出"配置里写了、但当前内核不会照做"的字段。
//
// 这些不是解析错误：mihomo 的配置面很大，我们的实现只覆盖其中一部分。
// 但如果静默吞掉，用户会以为是内核坏了。所以启动时逐条打出来，
// 并且明确说清"实际行为"是什么。
func configAudit(cfg *config.Config, o tunOverrides) []string {
	if cfg == nil {
		return nil
	}
	var out []string
	if cfg.RedirPort > 0 {
		out = append(out, fmt.Sprintf("redir-port: %d 未生效：本内核不做 redir 入站（只支持 mixed / http / socks5），该字段仅出现在 /configs 回显里", cfg.RedirPort))
	}
	if lv := strings.ToLower(strings.TrimSpace(cfg.LogLevel)); lv != "" && lv != "info" {
		out = append(out, fmt.Sprintf("log-level: %q 未生效：内核日志不分级（全部输出），/logs 的级别是按关键字推断的，该字段仅用于面板显示", cfg.LogLevel))
	}
	if cfg.IPv6 && !o.IPv6 {
		out = append(out, "ipv6: true 被命令行 -tun-ipv6=false 覆盖，TUN 不会接管 IPv6")
	}
	if cfg.DNSOpts.Enabled() && cfg.DNSOpts.EnhancedMode == "redir-host" && o.FakeIP {
		out = append(out, "dns.enhanced-mode: redir-host 被命令行 -tun-fakeip 覆盖，仍按 fake-ip 运行")
	}
	if cfg.DNSOpts.Enabled() && cfg.DNSOpts.EnhancedMode == "redir-host" && !o.FakeIP {
		out = append(out, "dns.enhanced-mode: redir-host：TUN 不再分配假 IP，域名规则改由 sniffer 嗅探承担；未写 sniffer 段时请确认 -tun-sniff 为开")
	}
	switch strings.ToLower(strings.TrimSpace(cfg.Mode)) {
	case "", "rule", "global", "direct":
	default:
		out = append(out, fmt.Sprintf("mode: %q 不认识，运行时按 rule 处理（只支持 rule / global / direct）", cfg.Mode))
	}
	// 安全项：这两个不是"没实现"，是"配置成公开可用却没设任何凭据"。
	if cfg.AllowLan && cfg.Secret == "" && len(cfg.Authentication) == 0 {
		out = append(out, "allow-lan: true 且 secret / authentication 都为空：同网段任何人都能直接使用这个代理（开放代理），建议至少配置入站 authentication")
	}
	if publiclyBound(cfg.ExternalController) && cfg.Secret == "" {
		out = append(out, fmt.Sprintf("external-controller: %s 监听在非回环地址且没有 secret：控制面 API 对同网段完全开放", cfg.ExternalController))
	}
	return out
}

// resolveBindHost 决定代理入站的监听地址。
//
// mihomo 语义：allow-lan: true 且没写 bind-address 时听 0.0.0.0（局域网可连）；
// 没开 allow-lan 一律只听回环——配置写错也不该把代理暴露出去。
// "*" 是 mihomo 的另一种写法，等同 0.0.0.0。
func resolveBindHost(cfg *config.Config) string {
	if cfg == nil || !cfg.AllowLan {
		return "127.0.0.1"
	}
	h := strings.TrimSpace(cfg.BindAddress)
	if !cfg.BindAddressSet || h == "" || h == "*" {
		return "0.0.0.0"
	}
	return h
}

// publiclyBound 判断监听地址是否绑在非回环地址上。
// 空 host（":9090"）等于全网卡，也算公开。
func publiclyBound(addr string) bool {
	if strings.TrimSpace(addr) == "" {
		return false
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false // 交给 API 自己的监听错误去报，不在这里猜
	}
	switch host {
	case "127.0.0.1", "localhost", "::1":
		return false
	case "", "0.0.0.0", "::", "[::]":
		return true
	}
	if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil {
		return !ip.IsLoopback()
	}
	return false
}

// logConfigAudit 把审计结果打出来（前缀统一，便于面板过滤）。
func logConfigAudit(lines []string, printf func(string, ...any)) {
	for _, l := range lines {
		printf("[配置审计] %s", l)
	}
}
