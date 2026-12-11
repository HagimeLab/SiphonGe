package provider

import (
	"fmt"

	"github.com/HagimeLab/SiphonGe/internal/config"
)

// Apply 把 provider 里的节点注入配置，并展开 proxy-groups 的 use / include-all。
//
// 三条必须守住的行为：
//
//  1. 重名不丢节点。两个 provider 出现同名节点时，后来的加 " [provider]" 后缀；
//     仍然重名才跳过并记告警。静默丢弃会让用户"看着有 64 个节点，实际只有 40 个"。
//  2. 组不会变空。use 指向的 provider 没拉到节点时，组里原有成员保持不动。
//  3. 幂等。每次热重载都是新解析出的 Config，重复 Apply 不会累加。
func (m *Manager) Apply(c *config.Config) int {
	if c == nil || len(m.order) == 0 {
		return 0
	}

	// 幂等：这份配置如果已经被注入过（节点带 FromProvider 标记），先把注入过的剥掉
	// 再重新注入。否则第二次 Apply 会把每个节点都当成重名，改名后再加一遍。
	kept := c.Proxies[:0]
	for _, p := range c.Proxies {
		if p.FromProvider != "" {
			continue
		}
		kept = append(kept, p)
	}
	c.Proxies = kept

	used := make(map[string]bool, len(c.Proxies)+64)
	for _, p := range c.Proxies {
		used[p.Name] = true
	}

	names := make(map[string][]string, len(m.order))
	added := 0

	m.mu.Lock()
	for _, name := range m.order {
		it := m.items[name]
		list := make([]string, 0, len(it.Proxies))
		for _, p := range it.Proxies {
			p = applyOverride(p, it.Spec.Override)
			final := p.Name
			if used[final] {
				final = p.Name + " [" + name + "]"
			}
			if used[final] {
				c.Stats.Warnings = append(c.Stats.Warnings,
					fmt.Sprintf("provider %s 的节点 %q 与已有节点重名，已跳过", name, p.Name))
				continue
			}
			used[final] = true
			p.FromProvider = name
			if final != p.Name {
				p = rename(p, final)
			}
			c.Proxies = append(c.Proxies, p)
			list = append(list, final)
			added++
		}
		it.Names = list
		names[name] = list
	}
	m.mu.Unlock()

	m.lastNames = names
	c.Stats.Proxies = len(c.Proxies)

	// 展开策略组：use → 指定 provider 的节点；include-all → 全部节点。
	allNodes := make([]string, 0, len(c.Proxies))
	// nodeTypes 给组的 exclude-type 用：组的成员是名字，剔除要按类型就得有名字→类型表。
	nodeTypes := make(map[string]string, len(c.Proxies))
	for _, p := range c.Proxies {
		allNodes = append(allNodes, p.Name)
		nodeTypes[p.Name] = p.Type
	}

	for i := range c.ProxyGroups {
		g := &c.ProxyGroups[i]
		if len(g.Use) == 0 && !g.IncludeAll && !g.IncludeAllProviders {
			continue
		}
		inc := compile(g.Filter)
		exc := compile(g.ExcludeFilter)
		skipTypes := splitTypes(g.ExcludeType)
		have := make(map[string]bool, len(g.Proxies)+len(allNodes))
		for _, x := range g.Proxies {
			have[x] = true
		}
		add := func(list []string) {
			for _, n := range list {
				if have[n] {
					continue
				}
				if g.ExcludeFilter != "" && exc != nil && exc.MatchString(n) {
					continue
				}
				if g.Filter != "" && inc != nil && !inc.MatchString(n) {
					continue
				}
				if typeExcluded(nodeTypes[n], skipTypes) {
					continue
				}
				have[n] = true
				g.Proxies = append(g.Proxies, n)
			}
		}
		for _, prov := range g.Use {
			add(names[prov])
		}
		if g.IncludeAll {
			add(allNodes)
		} else if g.IncludeAllProviders {
			var plist []string
			for _, name := range m.order {
				plist = append(plist, names[name]...)
			}
			add(plist)
		}
	}
	return added
}

// Names 返回某 provider 注入后的节点名（供日志/诊断）。
func (m *Manager) Names(providerName string) []string { return m.lastNames[providerName] }

func rename(p config.Proxy, name string) config.Proxy {
	p.Name = name
	return p
}

// applyOverride 按 provider 的 override 块改写每个节点（注入时应用，不改 provider 原始列表，
// 这样热重载重复 Apply 不会叠加前缀）。
func applyOverride(p config.Proxy, o *config.ProviderOverride) config.Proxy {
	if o == nil {
		return p
	}
	if o.AdditionalPrefix != "" {
		p.Name = o.AdditionalPrefix + p.Name
	}
	if o.AdditionalSuffix != "" {
		p.Name += o.AdditionalSuffix
	}
	if o.DialerProxy != "" {
		p.DialerProxy = o.DialerProxy
	}
	if o.SkipCertVerify != nil {
		p.SkipCertVerify = *o.SkipCertVerify
	}
	return p
}
