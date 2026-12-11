package provider

import (
	"testing"

	"github.com/HagimeLab/SiphonGe/internal/config"
	"github.com/HagimeLab/SiphonGe/internal/rule"
)

// nameserver-policy 的 rule-set: 查询：命中判定 + 刷新后缓存失效。
func TestMatchRuleSetAndRefresh(t *testing.T) {
	m := NewRules(map[string]config.RuleProvider{}, t.TempDir(), nil)
	m.items["cn"] = &RuleItem{Name: "cn", Set: &rule.Set{Domains: []rule.Domain{{Kind: rule.DSuffix, Value: "qq.com"}}}}
	s := &Sources{Rules: m}

	if !s.MatchRuleSet("cn", "www.qq.com") {
		t.Fatal("后缀应命中")
	}
	if s.MatchRuleSet("cn", "www.baidu.com") {
		t.Fatal("不相关的域名不该命中")
	}
	if s.MatchRuleSet("missing", "www.qq.com") {
		t.Fatal("不存在的 rule-set 应返回 false")
	}
	if !s.HasRuleSet("cn") || s.HasRuleSet("missing") {
		t.Fatal("HasRuleSet 判断不对")
	}

	// 定时刷新会换一份新 Set：缓存必须按指针失效，不能继续用旧集合。
	m.items["cn"] = &RuleItem{Name: "cn", Set: &rule.Set{Domains: []rule.Domain{{Kind: rule.DSuffix, Value: "baidu.com"}}}}
	if !s.MatchRuleSet("cn", "www.baidu.com") {
		t.Fatal("刷新后应命中新集合")
	}
	if s.MatchRuleSet("cn", "www.qq.com") {
		t.Fatal("刷新后旧内容不该再命中")
	}
}
