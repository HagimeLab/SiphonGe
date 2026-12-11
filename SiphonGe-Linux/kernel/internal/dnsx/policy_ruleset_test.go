package dnsx

import "testing"

// rule-set: 前缀 + 取反 + 多项"或"语义，全走同一段 policy 匹配。
func TestRuleSetPolicy(t *testing.T) {
	var c1, c2 int32
	addr1 := startUDPUpstream(t, answerWith("1.1.1.1", 60), &c1) // 默认上游
	addr2 := startUDPUpstream(t, answerWith("2.2.2.2", 60), &c2) // policy 上游

	deps := Deps{
		RuleSetKnown: func(tag string) bool { return tag == "cn_domain" || tag == "apple" },
		RuleSetMatch: func(tag, domain string) bool {
			switch tag {
			case "cn_domain":
				return MatchDomain("+.qq.com", domain)
			case "apple":
				return MatchDomain("+.apple.com", domain)
			}
			return false
		},
	}

	t.Run("rule-set 命中走 policy 上游", func(t *testing.T) {
		e := New(Config{
			Nameservers: []string{addr1},
			Policy:      [][2]any{{"rule-set:cn_domain", []string{addr2}}},
		}, deps)
		resp, _ := resolveA(t, e, "www.qq.com")
		if got := answersIPs(resp); len(got) != 1 || got[0] != "2.2.2.2" {
			t.Fatalf("应走 policy 上游，得到 %v", got)
		}
		resp, _ = resolveA(t, e, "www.example.org")
		if got := answersIPs(resp); len(got) != 1 || got[0] != "1.1.1.1" {
			t.Fatalf("未命中应走默认上游，得到 %v", got)
		}
	})

	t.Run("取反：不属于该集合才命中", func(t *testing.T) {
		e := New(Config{
			Nameservers: []string{addr1},
			Policy:      [][2]any{{"!rule-set:cn_domain", []string{addr2}}},
		}, deps)
		resp, _ := resolveA(t, e, "www.example.org")
		if got := answersIPs(resp); len(got) != 1 || got[0] != "2.2.2.2" {
			t.Fatalf("不属于 cn_domain 应走 policy 上游，得到 %v", got)
		}
		resp, _ = resolveA(t, e, "www.qq.com")
		if got := answersIPs(resp); len(got) != 1 || got[0] != "1.1.1.1" {
			t.Fatalf("属于 cn_domain 应走默认上游，得到 %v", got)
		}
	})

	t.Run("多项按或聚合", func(t *testing.T) {
		e := New(Config{
			Nameservers: []string{addr1},
			Policy:      [][2]any{{"rule-set:cn_domain,+.apple.com", []string{addr2}}},
		}, deps)
		for _, host := range []string{"www.qq.com", "x.apple.com"} {
			resp, _ := resolveA(t, e, host)
			if got := answersIPs(resp); len(got) != 1 || got[0] != "2.2.2.2" {
				t.Fatalf("%s 应命中 policy 上游，得到 %v", host, got)
			}
		}
	})

	t.Run("rule-set 不存在时整条跳过", func(t *testing.T) {
		e := New(Config{
			Nameservers: []string{addr1},
			Policy:      [][2]any{{"rule-set:typo", []string{addr2}}},
		}, deps)
		resp, _ := resolveA(t, e, "www.qq.com")
		if got := answersIPs(resp); len(got) != 1 || got[0] != "1.1.1.1" {
			t.Fatalf("tag 写错应走默认上游，得到 %v", got)
		}
		if len(e.policy) != 0 {
			t.Fatalf("写错的规则不该留在 policy 里: %+v", e.policy)
		}
	})

	t.Run("没有数据源时跳过", func(t *testing.T) {
		e := New(Config{
			Nameservers: []string{addr1},
			Policy:      [][2]any{{"rule-set:cn_domain", []string{addr2}}},
		}, Deps{})
		resp, _ := resolveA(t, e, "www.qq.com")
		if got := answersIPs(resp); len(got) != 1 || got[0] != "1.1.1.1" {
			t.Fatalf("无 RuleSetMatch 时应走默认上游，得到 %v", got)
		}
	})
}
