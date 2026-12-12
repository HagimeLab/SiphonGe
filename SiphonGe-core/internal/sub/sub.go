package sub

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/HagimeLab/SiphonGe/internal/config"
)

// 订阅入口：用户给的东西可能是
//
//	1. 本地 clash 配置（yaml，含 proxies:）
//	2. 本地分享链接列表（每行一个 vless://…）
//	3. base64 编码的分享链接列表（机场最常见的订阅格式）
//	4. 上面任意一种的 http(s) 地址
//
// Load 把这四种统一成 *config.Config，调用方不用关心来源形态。

const maxBody = 32 << 20 // 32MB，够放几万条规则

// IsRemote 判断是不是 http(s) 地址。
func IsRemote(ref string) bool {
	return strings.HasPrefix(ref, "http://") || strings.HasPrefix(ref, "https://")
}

// Load 读取并解析订阅/配置。
func Load(ctx context.Context, ref string) (*config.Config, error) {
	b, err := read(ctx, ref)
	if err != nil {
		return nil, err
	}
	return ParseBytes(b, ref)
}

func read(ctx context.Context, ref string) ([]byte, error) {
	if !IsRemote(ref) {
		return os.ReadFile(ref)
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", ref, nil)
	if err != nil {
		return nil, err
	}
	// 机场普遍看 UA 决定给什么格式；要 clash 的 yaml 就老实报 mihomo
	req.Header.Set("User-Agent", "clash-verge/v2.0 pv-kernel")
	req.Header.Set("Accept", "*/*")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("拉取订阅失败: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("拉取订阅失败: HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, maxBody))
}

// ParseBytes 按内容猜格式。ref 只用于错误信息和日志。
func ParseBytes(b []byte, ref string) (*config.Config, error) {
	text := string(b)

	// 1) clash / mihomo yaml：找 proxies: 这个顶层键，别只靠扩展名
	if looksLikeYAML(text) {
		c, err := config.Parse(b)
		if err != nil {
			return nil, err
		}
		// 只看 Statistics.Proxies 会把"纯 provider 配置"判成非 yaml：
		// 现代订阅可以一个 proxies: 都不写，节点全在 proxy-providers 里。
		// 规则数也要算：纯 DIRECT/REJECT 的规则分流配置（测试、CI、临时排查）是
		// 合法 clash yaml，looksLikeYAML 认 rules:，这里不能把它又扔掉。
		if c.Stats.Proxies > 0 || c.Stats.ProxyProviders > 0 || len(c.ProxyGroups) > 0 || c.Stats.Rules > 0 {
			return c, nil
		}
	}

	// 2) 直接是分享链接
	if idx := strings.Index(text, "://"); idx >= 0 && hasScheme(text) {
		return buildFromURIs(text, ref)
	}

	// 3) base64 的分享链接列表
	if dec, err := b64Any(normalizeB64(text)); err == nil && strings.Contains(dec, "://") {
		return buildFromURIs(dec, ref)
	}

	return nil, fmt.Errorf("认不出订阅格式（既不是 clash yaml，也不是分享链接）: %s", ref)
}

// hasScheme 判断文本里是否真的出现了受支持的链接前缀。
func hasScheme(text string) bool {
	for _, s := range []string{"vless://", "vmess://", "trojan://", "ss://", "hysteria2://", "hy2://"} {
		if strings.Contains(text, s) {
			return true
		}
	}
	return false
}

func looksLikeYAML(t string) bool {
	// 订阅头部的 mixed-port / port / dns 等键出现在 proxies 之前是常态，
	// 所以这里在全文里找"顶格"的 proxies:，而不是要求它是第一个键。
	// proxy-providers / proxy-groups 同样算信号：纯 provider 型配置没有 proxies:。
	n := 0
	for _, line := range strings.Split(t, "\n") {
		if n++; n > 4000 {
			break
		}
		if line == "" || line[0] == ' ' || line[0] == '\t' || line[0] == '#' {
			continue
		}
		for _, k := range []string{"proxies:", "proxy-providers:", "proxy-groups:", "rules:"} {
			if strings.HasPrefix(line, k) {
				return true
			}
		}
	}
	return false
}

// normalizeB64 去掉 base64 文本里的换行和空白。
func normalizeB64(t string) string {
	var sb strings.Builder
	for _, r := range t {
		switch r {
		case '\n', '\r', ' ', '\t':
			continue
		}
		sb.WriteRune(r)
	}
	return sb.String()
}

// buildFromURIs 把链接列表包装成一份可直接运行的 Config：
// 一个 selector + 一个 url-test + 一条 MATCH，保证"导进来就能用"。
func buildFromURIs(text, ref string) (*config.Config, error) {
	proxies, warns, err := ParseURIList(text)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(proxies))
	for _, p := range proxies {
		names = append(names, p.Name)
	}
	c := &config.Config{
		Mode:    "rule",
		Proxies: proxies,
		ProxyGroups: []config.ProxyGroup{
			{
				Name:     "🚀节点选择",
				Type:     "select",
				Proxies:  append([]string{"♻️自动选择", "DIRECT"}, names...),
				URL:      "http://cp.cloudflare.com/generate_204",
				Interval: 180,
			},
			{
				Name:     "♻️自动选择",
				Type:     "url-test",
				Proxies:  names,
				URL:      "http://cp.cloudflare.com/generate_204",
				Interval: 180,
				Timeout:  5000,
			},
		},
		Rules: []string{"MATCH,🚀节点选择"},
	}
	c.Stats.Proxies = len(proxies)
	c.Stats.Groups = len(c.ProxyGroups)
	c.Stats.Rules = 1
	c.Stats.Warnings = append(c.Stats.Warnings, warns...)
	return c, nil
}
