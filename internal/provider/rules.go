package provider

// rule-providers：现代订阅里"规则不写在主配置"的形态。
//
// 与 proxy-providers 一样的两条底线：
//   拉不到就用缓存，缓存也没有就记"未实现"（绝不能假装匹配不上还静默放过）；
//   同名 tag 只保留一份，重复加载不会翻倍。
//
// 支持 behavior：domain / ipcidr / classical，format：yaml / text / mrs。
// mrs（mihomo 私有二进制）按内容嗅探解码，见 mrs.go。

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/HagimeLab/SiphonGe/internal/config"
	"github.com/HagimeLab/SiphonGe/internal/rule"
)

type RuleItem struct {
	Name    string
	Spec    config.RuleProvider
	Set     *rule.Set
	Err     string
	Updated time.Time
	count   int
	lastTry time.Time
}

type RuleManager struct {
	mu    sync.Mutex
	items map[string]*RuleItem
	order []string
	dir   string
	httpc *http.Client
	logf  func(string, ...any)
}

func NewRules(specs map[string]config.RuleProvider, dir string, logf func(string, ...any)) *RuleManager {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	m := &RuleManager{
		items: make(map[string]*RuleItem, len(specs)),
		dir:   dir,
		logf:  logf,
	}
	for name, sp := range specs {
		m.items[name] = &RuleItem{Name: name, Spec: sp}
		m.order = append(m.order, name)
	}
	sort.Strings(m.order)

	m.httpc = &http.Client{
		Timeout: fetchTimeout,
		Transport: &http.Transport{
			Proxy:                 nil,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 20 * time.Second,
		},
	}
	return m
}

func (m *RuleManager) Len() int { return len(m.order) }

func (m *RuleManager) cachePath(it *RuleItem) string {
	if p := strings.TrimSpace(it.Spec.Path); p != "" {
		return absPath(m.dir, p)
	}
	ext := ".yaml"
	if strings.EqualFold(it.Spec.Format, "text") {
		ext = ".txt"
	} else if strings.EqualFold(it.Spec.Format, "mrs") {
		ext = ".mrs"
	}
	return filepath.Join(m.dir, "rules", sanitize(it.Name)+ext)
}

// Bootstrap 读缓存；缓存缺失的同步拉一次。返回成功加载的 provider 数量。
//
// 并发拉取：订阅里常有十几个 rule-provider，串行就是十几个 RTT 叠加，冷启动会被
// 拖到十几秒。这里限制 4 路并发——够快，又不至于同时开一堆 TLS 握手把首包挤掉。
// 缓存命中是纯本地读，走同一批 goroutine 也不会比顺序读慢。
func (m *RuleManager) Bootstrap(ctx context.Context) int {
	if len(m.order) == 0 {
		return 0
	}
	const parallel = 4
	sem := make(chan struct{}, parallel)
	var (
		wg sync.WaitGroup
		mu sync.Mutex
		n  int
	)
	for _, name := range m.order {
		it := m.items[name]
		wg.Add(1)
		go func(it *RuleItem) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				return
			}
			defer func() { <-sem }()
			ok := m.loadCache(it)
			if !ok {
				ok = m.refresh(ctx, it)
			}
			if ok {
				mu.Lock()
				n++
				mu.Unlock()
			}
		}(it)
	}
	wg.Wait()
	return n
}

func (m *RuleManager) loadCache(it *RuleItem) bool {
	p := m.cachePath(it)
	b, err := os.ReadFile(p)
	if err != nil {
		return false
	}
	set, err := parseRuleBody(b, it.Spec, p)
	if err != nil || set.Len() == 0 {
		if err != nil {
			m.logf("[rule-provider] %s 缓存解析失败: %v", it.Name, err)
		}
		return false
	}
	m.mu.Lock()
	it.Set = set
	it.count = set.Len()
	it.Updated = statTime(p)
	m.mu.Unlock()
	m.logf("[rule-provider] %s 已从缓存加载 %d 条（%s）", it.Name, set.Len(), p)
	m.warnSkipped(it.Name, set)
	return true
}

// warnSkipped 把"集合表达不了、被丢掉的条目"打成一条明确告警。
func (m *RuleManager) warnSkipped(name string, set *rule.Set) {
	if set == nil || set.Skipped == 0 {
		return
	}
	m.logf("[rule-provider] %s 有 %d 条规则本内核无法表达，已跳过（%s）——这些规则不会生效",
		name, set.Skipped, set.SkippedDetail)
}

func (m *RuleManager) refresh(ctx context.Context, it *RuleItem) bool {
	var (
		b   []byte
		src string
		err error
	)
	switch strings.ToLower(strings.TrimSpace(it.Spec.Type)) {
	case "file":
		src = absPath(m.dir, firstNonEmptyStr(it.Spec.Path, it.Spec.URL))
		b, err = os.ReadFile(src)
	default:
		if it.Spec.URL == "" {
			src = m.cachePath(it)
			b, err = os.ReadFile(src)
		} else {
			src = it.Spec.URL
			b, err = m.fetch(ctx, it.Spec.URL)
		}
	}
	m.mu.Lock()
	it.lastTry = time.Now()
	m.mu.Unlock()
	if err != nil {
		m.mu.Lock()
		it.Err = err.Error()
		m.mu.Unlock()
		m.logf("[rule-provider] %s 拉取失败: %v（保留旧集合 %d 条）", it.Name, err, it.count)
		return false
	}

	set, perr := parseRuleBody(b, it.Spec, src)
	m.mu.Lock()
	if perr != nil {
		it.Err = perr.Error()
		m.mu.Unlock()
		m.logf("[rule-provider] %s 内容解析失败: %v", it.Name, perr)
		return false
	}
	it.Set = set
	it.count = set.Len()
	it.Err = ""
	it.Updated = time.Now()
	m.mu.Unlock()

	if !strings.EqualFold(it.Spec.Type, "file") && it.Spec.URL != "" {
		m.writeCache(it, b)
	}
	m.logf("[rule-provider] %s 已更新 %d 条（behavior=%s）", it.Name, set.Len(), it.Spec.Behavior)
	m.warnSkipped(it.Name, set)
	return set.Len() > 0
}

func (m *RuleManager) fetch(ctx context.Context, url string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, fetchTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "clash-verge/v2.0 pv-kernel")
	resp, err := m.httpc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, maxBody))
}

func (m *RuleManager) writeCache(it *RuleItem, b []byte) {
	p := m.cachePath(it)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		m.logf("[rule-provider] %s 写缓存失败: %v", it.Name, err)
		return
	}
	if err := os.Rename(tmp, p); err != nil {
		_ = os.Remove(tmp)
	}
}

// RuleSet 实现 rule.Sources 接口。
func (m *RuleManager) RuleSet(tag string) *rule.Set {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	it, ok := m.items[tag]
	if !ok {
		return nil
	}
	return it.Set
}

// RefreshOne 手动刷新单个 rule-provider。
func (m *RuleManager) RefreshOne(ctx context.Context, name string) error {
	it, ok := m.items[name]
	if !ok {
		return fmt.Errorf("rule-provider %q 不存在", name)
	}
	if !m.refresh(ctx, it) {
		m.mu.Lock()
		e := it.Err
		m.mu.Unlock()
		if e == "" {
			e = "没有拿到任何规则"
		}
		return fmt.Errorf("%s", e)
	}
	return nil
}

// Status 供 API 展示。
func (m *RuleManager) Status() map[string]any {
	if m == nil {
		return map[string]any{}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[string]any, len(m.order))
	for _, name := range m.order {
		it := m.items[name]
		vehicle := "HTTP"
		if strings.EqualFold(it.Spec.Type, "file") {
			vehicle = "File"
		}
		entry := map[string]any{
			"name":        name,
			"type":        "Rule",
			"behavior":    it.Spec.Behavior,
			"vehicleType": vehicle,
			"format":      it.Spec.Format,
			"updatedAt":   it.Updated.Format(time.RFC3339),
			"count":       it.count,
			"lastError":   it.Err,
		}
		if it.Set != nil && it.Set.Skipped > 0 {
			entry["skipped"] = it.Set.Skipped
			entry["skippedDetail"] = it.Set.SkippedDetail
		}
		out[name] = entry
	}
	return out
}

func (m *RuleManager) Run(ctx context.Context, onChange func()) {
	if m == nil || len(m.order) == 0 {
		return
	}
	time.Sleep(3 * time.Second)
	if m.refreshStale(ctx, true) {
		onChange()
	}
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if m.refreshStale(ctx, false) {
				onChange()
			}
		}
	}
}

func (m *RuleManager) refreshStale(ctx context.Context, onlyFailed bool) bool {
	changed := false
	for _, name := range m.order {
		it := m.items[name]
		m.mu.Lock()
		interval := time.Duration(it.Spec.Interval) * time.Second
		if interval <= 0 {
			interval = defaultInterval
		}
		if interval < minInterval {
			interval = minInterval
		}
		due := it.lastTry.IsZero() || time.Since(it.lastTry) >= interval
		lastErr := it.Err
		m.mu.Unlock()

		if onlyFailed {
			if lastErr == "" && it.Set.Len() > 0 {
				continue
			}
		} else if !due && lastErr == "" {
			continue
		}
		if m.refresh(ctx, it) {
			changed = true
		}
	}
	return changed
}

// ---- 内容解析 ----

func parseRuleBody(b []byte, spec config.RuleProvider, src string) (*rule.Set, error) {
	// mrs 自带 behavior 和完整结构，不能按文本行解析；format 写没写都按内容嗅探。
	if strings.EqualFold(strings.TrimSpace(spec.Format), "mrs") || looksLikeMRS(b) {
		set, err := parseMRS(b, spec)
		if err == nil {
			return set, nil
		}
		if !errors.Is(err, errNotMRS) {
			return nil, err
		}
	}
	switch strings.ToLower(strings.TrimSpace(spec.Behavior)) {
	case "domain", "":
		return parseDomainProvider(b)
	case "ipcidr":
		return parseIPProvider(b)
	case "classical":
		return parseClassicalProvider(b)
	default:
		return nil, fmt.Errorf("behavior %q 暂不支持（支持 domain/ipcidr/classical）", spec.Behavior)
	}
}

// payloadLines 把 yaml（payload: / rules: 列表）或纯文本都拆成行。
func payloadLines(b []byte) []string {
	t := string(b)
	trimmed := strings.TrimSpace(t)
	if strings.HasPrefix(trimmed, "payload:") || strings.HasPrefix(trimmed, "rules:") || strings.HasPrefix(trimmed, "{") {
		var v struct {
			Payload []string `yaml:"payload"`
			Rules   []string `yaml:"rules"`
		}
		if err := yaml.Unmarshal(b, &v); err == nil {
			if len(v.Payload) > 0 {
				return v.Payload
			}
			if len(v.Rules) > 0 {
				return v.Rules
			}
		}
	}
	var out []string
	for _, line := range strings.Split(t, "\n") {
		line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") || line == "payload:" || line == "rules:" {
			continue
		}
		// yaml 列表项 "- x" 与纯文本 "x" 都支持
		line = strings.TrimSpace(strings.TrimPrefix(line, "-"))
		line = strings.Trim(line, `"'`)
		if line == "" {
			continue
		}
		out = append(out, line)
	}
	return out
}

// parseDomainProvider 的语义对齐 mihomo：
//
//	a.com     → 精确匹配 a.com
//	.a.com    → a.com 及其子域
//	+.a.com   → 同上（且显式包含 a.com 本身）
func parseDomainProvider(b []byte) (*rule.Set, error) {
	lines := payloadLines(b)
	if len(lines) == 0 {
		return nil, fmt.Errorf("没有解析出任何域名")
	}
	s := &rule.Set{Domains: make([]rule.Domain, 0, len(lines))}
	for _, line := range lines {
		if strings.ContainsRune(line, '/') {
			continue // 域名里不该有斜杠，mihomo 也是直接跳过
		}
		switch {
		case strings.HasPrefix(line, "+."):
			v := strings.ToLower(strings.TrimPrefix(line, "+."))
			if v != "" {
				s.Domains = append(s.Domains, rule.Domain{Kind: rule.DSuffix, Value: v})
			}
		case strings.HasPrefix(line, "."):
			v := strings.ToLower(strings.TrimPrefix(line, "."))
			if v != "" {
				s.Domains = append(s.Domains, rule.Domain{Kind: rule.DSuffix, Value: v})
			}
		default:
			s.Domains = append(s.Domains, rule.Domain{Kind: rule.DExact, Value: strings.ToLower(line)})
		}
	}
	return s, nil
}

func parseIPProvider(b []byte) (*rule.Set, error) {
	lines := payloadLines(b)
	if len(lines) == 0 {
		return nil, fmt.Errorf("没有解析出任何网段")
	}
	s := &rule.Set{Prefixes: make([]netip.Prefix, 0, len(lines))}
	bad := 0
	for _, line := range lines {
		if p, err := netip.ParsePrefix(line); err == nil {
			s.Prefixes = append(s.Prefixes, p.Masked())
			continue
		}
		// mihomo 的 ipcidr 行为也接受裸 IP（按 /32 或 /128 处理），很多规则集就这么写。
		if a, err := netip.ParseAddr(line); err == nil {
			bits := 32
			if a.Is6() {
				bits = 128
			}
			s.Prefixes = append(s.Prefixes, netip.PrefixFrom(a, bits))
			continue
		}
		bad++
	}
	if len(s.Prefixes) == 0 {
		return nil, fmt.Errorf("没有解析出任何合法网段（跳过 %d 行）", bad)
	}
	return s, nil
}

func parseClassicalProvider(b []byte) (*rule.Set, error) {
	lines := payloadLines(b)
	if len(lines) == 0 {
		return nil, fmt.Errorf("没有解析出任何规则")
	}
	s := &rule.Set{}
	skipped := 0
	kinds := map[string]int{} // 跳过的规则种类计数：静默丢规则比报错更危险
	for _, line := range lines {
		// classical 的行没有目标列（`DOMAIN-SUFFIX,google.com`），
		// 不能直接喂给 rule.Parse（它要求 KIND,PAYLOAD,TARGET 三段）。
		i := strings.IndexByte(line, ',')
		if i < 0 {
			skipped++
			kinds[strings.ToUpper(strings.TrimSpace(line))]++
			continue
		}
		kind := strings.ToUpper(strings.TrimSpace(line[:i]))
		rest := line[i+1:]
		payload := rest
		if j := strings.IndexByte(rest, ','); j >= 0 {
			payload = rest[:j]
		}
		payload = strings.TrimSpace(payload)

		switch kind {
		case "DOMAIN":
			s.Domains = append(s.Domains, rule.Domain{Kind: rule.DExact, Value: strings.ToLower(payload)})
		case "DOMAIN-SUFFIX":
			s.Domains = append(s.Domains, rule.Domain{Kind: rule.DSuffix, Value: strings.ToLower(strings.TrimPrefix(payload, "."))})
		case "DOMAIN-KEYWORD":
			s.Domains = append(s.Domains, rule.Domain{Kind: rule.DKeyword, Value: strings.ToLower(payload)})
		case "DOMAIN-REGEX":
			s.Domains = append(s.Domains, rule.Domain{Kind: rule.DRegex, Value: payload})
		case "IP-CIDR", "IP-CIDR6":
			if p, err := netip.ParsePrefix(payload); err == nil {
				s.Prefixes = append(s.Prefixes, p.Masked())
			} else if a, err := netip.ParseAddr(payload); err == nil {
				bits := 32
				if a.Is6() {
					bits = 128
				}
				s.Prefixes = append(s.Prefixes, netip.PrefixFrom(a, bits))
			} else {
				skipped++
				kinds[kind]++
			}
		default:
			// 端口/进程/AND-OR-NOT 这类规则 rule.Set 表达不了，只能跳过——
			// 但要把数量与种类报出来，别让用户以为规则集完整生效了。
			skipped++
			kinds[kind]++
		}
	}
	if s.Len() == 0 {
		return nil, fmt.Errorf("classical 规则里没有可用的域名/IP 条目（跳过 %d 条：%s）", skipped, summarizeKinds(kinds))
	}
	if skipped > 0 {
		s.Skipped = skipped
		s.SkippedDetail = summarizeKinds(kinds)
	}
	return s, nil
}

// summarizeKinds 把 "DST-PORT:3, PROCESS-NAME:2" 拼成一行人话。
func summarizeKinds(kinds map[string]int) string {
	if len(kinds) == 0 {
		return "无"
	}
	names := make([]string, 0, len(kinds))
	for k := range kinds {
		names = append(names, k)
	}
	sort.Strings(names)
	parts := make([]string, 0, len(names))
	for _, k := range names {
		parts = append(parts, fmt.Sprintf("%s×%d", k, kinds[k]))
	}
	return strings.Join(parts, ", ")
}

func firstNonEmptyStr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
