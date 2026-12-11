package config

import (
	"fmt"
	"strings"
)

// parseAuthentication 把 `authentication:` 列表规整成 "user:pass"。
//
// 输入是 []any 而不是 []string：YAML 里 `- alice:`（密码为空、没加引号）会被解析成
// map，这和用户本意一样（用户名 alice、空密码），不能因为类型不是 string 就让整份配置失败。
//
// 规则（对齐 mihomo）：
//   - 每项是 "user:pass"，用户名不能为空；密码可以为空但冒号必须在；
//   - 同一个用户名出现多次时后者覆盖前者（mihomo 里是 map 语义）；
//   - 任何一项不合规只记告警并跳过，不拖垮整份配置。
//
// 调用方要注意：**有告警不等于可以当没配**。用户写了 authentication 就是想要鉴权，
// 上层据此决定"任一项非法就拒绝启动入站"，不要静默退化成无鉴权开放代理。
func parseAuthentication(raw []any, st *ParseStats) []string {
	if len(raw) == 0 {
		return nil
	}
	seen := make(map[string]int, len(raw))
	out := make([]string, 0, len(raw))
	for _, v := range raw {
		s, ok := authEntry(v)
		if !ok {
			if st != nil && len(st.Warnings) < 20 {
				st.Warnings = append(st.Warnings, fmt.Sprintf("authentication 项格式非法（需要 user:pass）: %v", v))
			}
			continue
		}
		user, pass, hasColon := strings.Cut(s, ":")
		user = strings.TrimSpace(user)
		if !hasColon || user == "" {
			if st != nil && len(st.Warnings) < 20 {
				st.Warnings = append(st.Warnings, "authentication 项格式非法（需要 user:pass）: "+s)
			}
			continue
		}
		item := user + ":" + pass
		if i, dup := seen[user]; dup {
			out[i] = item
			continue
		}
		seen[user] = len(out)
		out = append(out, item)
	}
	return out
}

// authEntry 把一条 YAML 条目转成 "user:pass" 文本。
func authEntry(v any) (string, bool) {
	switch t := v.(type) {
	case string:
		return strings.TrimSpace(t), true
	case map[string]any:
		// `- alice:` → map{"alice": nil}（空密码）；`- alice: secret` → map{"alice": "secret"}
		if len(t) != 1 {
			return "", false
		}
		for user, pass := range t {
			s, _ := pass.(string)
			return strings.TrimSpace(user) + ":" + s, true
		}
	case map[any]any:
		if len(t) != 1 {
			return "", false
		}
		for k, pass := range t {
			user, _ := k.(string)
			s, _ := pass.(string)
			return strings.TrimSpace(user) + ":" + s, true
		}
	}
	return "", false
}
