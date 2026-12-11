package provider

// mrs 解码的回归测试。样本文件由 mihomo v1.19.30 的 convert-ruleset 生成
// （testdata/*.mrs），不是手搓的十六进制，确保解码器对的是真实产物。

import (
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/HagimeLab/SiphonGe/internal/config"
	"github.com/HagimeLab/SiphonGe/internal/rule"
)

func readFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatalf("读取样本 %s 失败: %v", name, err)
	}
	return b
}

func kinds(set *rule.Set) map[string]rule.DomainKind {
	out := make(map[string]rule.DomainKind, len(set.Domains))
	for _, d := range set.Domains {
		out[d.Value] = d.Kind
	}
	return out
}

func TestLooksLikeMRS(t *testing.T) {
	if !looksLikeMRS(readFixture(t, "domains.mrs")) {
		t.Fatal("domains.mrs 应被识别为 mrs")
	}
	if looksLikeMRS([]byte("payload:\n  - 'a.com'\n")) {
		t.Fatal("yaml 不应被识别为 mrs")
	}
	if looksLikeMRS(nil) || looksLikeMRS([]byte{0x28, 0xb5}) {
		t.Fatal("空/过短内容不应被识别为 mrs")
	}
}

func TestParseMRSDomain(t *testing.T) {
	set, err := parseRuleBody(readFixture(t, "domains.mrs"), config.RuleProvider{Behavior: "domain", Format: "mrs"}, "domains.mrs")
	if err != nil {
		t.Fatalf("解析失败: %v", err)
	}
	got := kinds(set)
	want := map[string]rule.DomainKind{
		"google.com":      rule.DExact,  // 精确
		"googleapis.com":  rule.DSuffix, // .googleapis.com
		"youtube.com":     rule.DSuffix, // +.youtube.com 含自身
		"example.org":     rule.DExact,
		"^[^.]+\\.example\\.net$": rule.DRegex, // *.example.net
	}
	for v, k := range want {
		if got[v] != k {
			t.Errorf("%q 期望 kind=%d，实际 kind=%d（全量: %v）", v, k, got[v], got)
		}
	}
	// "+.youtube.com" 会同时产生精确项与后缀项，后缀已含自身，精确项应被吸收。
	if len(set.Domains) != len(want) {
		t.Errorf("条目数期望 %d，实际 %d（%v）", len(want), len(set.Domains), set.Domains)
	}
}

func TestParseMRSDomainWildcard(t *testing.T) {
	set, err := parseRuleBody(readFixture(t, "wild.mrs"), config.RuleProvider{Format: "mrs"}, "wild.mrs")
	if err != nil {
		t.Fatalf("解析失败: %v", err)
	}
	got := kinds(set)
	if got["wild.example.com"] != rule.DSuffix {
		t.Errorf("+.wild.example.com 应为后缀，实际 %v", got)
	}
	if got["deep.sub.example.org"] != rule.DExact {
		t.Errorf("deep.sub.example.org 应为精确，实际 %v", got)
	}
	re, ok := "", false
	for v := range got {
		if strings.HasPrefix(v, "^") {
			re, ok = v, true
		}
	}
	if !ok {
		t.Fatalf("*.example.net 应转成正则，实际 %v", got)
	}
	t.Logf("通配转成的正则: %s", re)
}

func TestParseMRSDefaultsBehaviorFromFile(t *testing.T) {
	// 配置里不写 behavior 时以文件内为准，不能被当成 domain 硬解。
	set, err := parseRuleBody(readFixture(t, "cidrs.mrs"), config.RuleProvider{}, "cidrs.mrs")
	if err != nil {
		t.Fatalf("解析失败: %v", err)
	}
	if len(set.Prefixes) != 3 {
		t.Fatalf("期望 3 个网段，实际 %d（%v）", len(set.Prefixes), set.Prefixes)
	}
	want := map[string]bool{"1.1.1.0/24": false, "8.8.8.8/32": false, "2606:4700::/32": false}
	for _, p := range set.Prefixes {
		if _, ok := want[p.String()]; !ok {
			t.Errorf("多出的网段 %s", p)
			continue
		}
		want[p.String()] = true
	}
	for k, hit := range want {
		if !hit {
			t.Errorf("缺少网段 %s", k)
		}
	}
}

func TestParseMRSBehaviorMismatch(t *testing.T) {
	_, err := parseRuleBody(readFixture(t, "cidrs.mrs"), config.RuleProvider{Behavior: "domain"}, "cidrs.mrs")
	if err == nil || !strings.Contains(err.Error(), "不一致") {
		t.Fatalf("behavior 冲突应报错，实际 err=%v", err)
	}
}

func TestParseMRSClassicalRejected(t *testing.T) {
	_, err := parseMRS([]byte{0x28, 0xb5, 0x2f, 0xfd}, config.RuleProvider{Behavior: "classical"})
	if err == nil {
		t.Fatal("损坏的 mrs 应报错")
	}
}

func TestRangeToPrefixes(t *testing.T) {
	cases := []struct {
		from, to string
		want     []string
	}{
		{"1.1.1.0", "1.1.1.255", []string{"1.1.1.0/24"}},
		{"8.8.8.8", "8.8.8.8", []string{"8.8.8.8/32"}},
		{"10.0.0.0", "10.0.0.9", []string{"10.0.0.0/29", "10.0.0.8/31"}},
		{"0.0.0.0", "255.255.255.255", []string{"0.0.0.0/0"}},
		{"::1", "::1", []string{"::1/128"}},
	}
	for _, c := range cases {
		from := mustAddr(t, c.from)
		to := mustAddr(t, c.to)
		got, err := rangeToPrefixes(from, to)
		if err != nil {
			t.Fatalf("[%s,%s] 拆解失败: %v", c.from, c.to, err)
		}
		var ss []string
		for _, p := range got {
			ss = append(ss, p.String())
		}
		if strings.Join(ss, ",") != strings.Join(c.want, ",") {
			t.Errorf("[%s,%s] 期望 %v，实际 %v", c.from, c.to, c.want, ss)
		}
	}

	if _, err := rangeToPrefixes(mustAddr(t, "10.0.0.9"), mustAddr(t, "10.0.0.1")); err == nil {
		t.Error("终点小于起点应报错")
	}
	if _, err := rangeToPrefixes(mustAddr(t, "10.0.0.1"), mustAddr(t, "::1")); err == nil {
		t.Error("跨地址族应报错")
	}
}

func TestAlignBits(t *testing.T) {
	// 末尾连续 0 的个数：/24 的起点有 8 个，单播末位为 1 的地址是 0。
	if got := alignBits(mustAddr(t, "1.1.1.0"), 32); got != 8 {
		t.Errorf("1.1.1.0 末尾 0 位数应为 8，实际 %d", got)
	}
	if got := alignBits(mustAddr(t, "1.1.1.7"), 32); got != 0 {
		t.Errorf("1.1.1.7 末尾 0 位数应为 0，实际 %d", got)
	}
	if got := alignBits(mustAddr(t, "0.0.0.0"), 32); got != 32 {
		t.Errorf("0.0.0.0 末尾 0 位数应为 32，实际 %d", got)
	}
	if got := alignBits(mustAddr(t, "2606:4701::"), 128); got != 96 {
		t.Errorf("2606:4701:: 末尾 0 位数应为 96，实际 %d", got)
	}
}

// TestMRSLargeOptional 在设置了 PV_MRS_LARGE 时压一压真实体量的 mrs：
// 解码耗时、条目数、内存峰值。大文件不进仓库，只在本地按需跑。
func TestMRSLargeOptional(t *testing.T) {
	dir := os.Getenv("PV_MRS_LARGE")
	if dir == "" {
		t.Skip("未设置 PV_MRS_LARGE，跳过体量测试")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("读取目录失败: %v", err)
	}
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".mrs") {
			continue
		}
		b := readFixtureAbs(t, filepath.Join(dir, e.Name()))
		start := time.Now()
		set, err := parseMRS(b, config.RuleProvider{})
		if err != nil {
			t.Fatalf("%s 解析失败: %v", e.Name(), err)
		}
		cost := time.Since(start)
		t.Logf("%s: 文件 %.2f MB，解出 %d 域名 / %d 网段，耗时 %v",
			e.Name(), float64(len(b))/1e6, len(set.Domains), len(set.Prefixes), cost)
		runtime.GC()
		var ms runtime.MemStats
		runtime.ReadMemStats(&ms)
		t.Logf("  堆占用 %.1f MB", float64(ms.HeapAlloc)/1e6)
	}
}

func readFixtureAbs(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("读取 %s 失败: %v", p, err)
	}
	return b
}

func mustAddr(t *testing.T, s string) netip.Addr {
	t.Helper()
	a, err := netip.ParseAddr(s)
	if err != nil {
		t.Fatalf("地址 %q 解析失败: %v", s, err)
	}
	return a
}

