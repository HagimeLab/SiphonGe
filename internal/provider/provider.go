// Package provider 负责把配置里的 proxy-providers / rule-providers 真正落地。
//
// 为什么必须有这一层：机场订阅已经普遍从"一把 proxies 全写在主配置"演化成
// "主配置只写 proxy-providers + proxy-groups.use"。只把 proxy-providers 解析成
// 结构体而不下载、不注入，结果是节点表为空、规则全部落到 MATCH，
// 表面上"能上网"，其实一条代理都没走通——这种失败比报错更危险。
//
// 落地策略对齐 mihomo 的实际行为：
//
//	http  → 按 url 拉取，写入 path 缓存；path 为空时落 <dir>/providers/<name>.yaml
//	file  → 直接读 path（相对路径按配置目录解析）
//	启动  → 先读缓存立刻可用；缓存不存在时同步拉一次（否则没有节点，再快也没意义）
//	刷新  → 每个 provider 按 interval 独立定时；失败保留旧数据，绝不清空节点表
//	过滤  → filter / exclude-filter 正则按节点名生效
package provider

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/HagimeLab/SiphonGe/internal/config"
	"github.com/HagimeLab/SiphonGe/internal/netx"
	"github.com/HagimeLab/SiphonGe/internal/sub"
)

const (
	maxBody = 32 << 20

	// spec 没写 interval 时的兜底刷新周期。mihomo 的默认是"不自动刷新"，
	// 但那意味着机场换了节点、本地永远看不到；6 小时是够保守的折中。
	defaultInterval = 6 * time.Hour
	minInterval     = 60 * time.Second
	fetchTimeout    = 30 * time.Second
	bootstrapWait   = 20 * time.Second
)

// Item 是一个 provider 的运行时状态。
type Item struct {
	Name     string
	Spec     config.ProxyProvider
	Proxies  []config.Proxy
	Names    []string // 注入进节点表后的最终名字（重名时带 provider 后缀）
	Err      string
	Updated  time.Time
	Fetching bool
	lastTry  time.Time
}

type Manager struct {
	mu    sync.Mutex
	items map[string]*Item
	order []string
	dir   string // 配置目录：缓存相对路径与默认缓存位置都基于它

	httpc *http.Client
	logf  func(string, ...any)

	// 上次 Apply 得到的"provider → 节点名"映射，供 API 与日志复用
	lastNames map[string][]string
}

// New 创建管理器。dir 是配置文件所在目录（相对 path 按它解析）。
func New(specs map[string]config.ProxyProvider, dir string, logf func(string, ...any)) *Manager {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	m := &Manager{
		items:     make(map[string]*Item, len(specs)),
		dir:       dir,
		logf:      logf,
		lastNames: make(map[string][]string),
	}
	for name, sp := range specs {
		m.items[name] = &Item{Name: name, Spec: sp}
		m.order = append(m.order, name)
		if sp.Override != nil && sp.Override.UDP != nil {
			// UDP 能力由出站协议本身决定（ss/vmess/wg 各不相同），不能靠 override 翻转。
			logf("[provider] %s: override.udp=%v 已解析但忽略（UDP 能力由协议决定）", name, *sp.Override.UDP)
		}
		if sp.HealthCheck != nil && sp.HealthCheck.Enable {
			// provider 层的探测参数没有独立调度器：探测仍由引用它的策略组驱动。
			logf("[provider] %s: health-check 已解析，实际探测按策略组的 url/interval 执行", name)
		}
	}
	sort.Strings(m.order) // 固定顺序：注入结果不随 map 迭代抖动

	d := netx.Dialer(20 * time.Second)
	m.httpc = &http.Client{
		Timeout: fetchTimeout,
		Transport: &http.Transport{
			DialContext:           d.DialContext,
			Proxy:                 nil, // 订阅拉取不走系统代理，也不走 TUN 里的出站
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 20 * time.Second,
			MaxIdleConnsPerHost:   2,
		},
	}
	return m
}

func (m *Manager) Len() int { return len(m.order) }

// CachePath 返回 provider 的磁盘缓存位置。
func (m *Manager) CachePath(it *Item) string {
	if p := strings.TrimSpace(it.Spec.Path); p != "" {
		return m.abs(p)
	}
	name := sanitize(it.Name)
	if name == "" {
		name = "provider"
	}
	return filepath.Join(m.dir, "providers", name+".yaml")
}

func (m *Manager) abs(p string) string { return absPath(m.dir, p) }

// absPath 把相对路径按配置目录解析（Clash 配置里的 path 都是相对路径）。
func absPath(dir, p string) string {
	if filepath.IsAbs(p) {
		return p
	}
	if dir == "" {
		return p
	}
	return filepath.Join(dir, p)
}

func sanitize(s string) string {
	var sb strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_', r == '.':
			sb.WriteRune(r)
		default:
			sb.WriteByte('_')
		}
	}
	return sb.String()
}

// Bootstrap 让 provider 在启动阶段就可用：
// 先读磁盘缓存，缓存缺失的再同步拉一次（最多 20s）。返回成功加载到的节点数。
func (m *Manager) Bootstrap(ctx context.Context) int {
	n := 0
	for _, name := range m.order {
		it := m.items[name]
		if m.loadCache(it) {
			n += len(it.Proxies)
			continue
		}
		if m.refresh(ctx, it) {
			n += len(it.Proxies)
		}
	}
	return n
}

// loadCache 读磁盘缓存。成功返回 true。
func (m *Manager) loadCache(it *Item) bool {
	p := m.CachePath(it)
	b, err := os.ReadFile(p)
	if err != nil {
		return false
	}
	list, err := parseBody(b, p)
	if err != nil {
		m.logf("[provider] %s 缓存解析失败（%s）: %v", it.Name, p, err)
		return false
	}
	it.Proxies = it.filter(list)
	it.Updated = statTime(p)
	if len(it.Proxies) == 0 {
		m.logf("[provider] %s 缓存里 0 个节点（%s）", it.Name, p)
		return false
	}
	m.logf("[provider] %s 已从缓存加载 %d 个节点（%s）", it.Name, len(it.Proxies), p)
	return true
}

func statTime(p string) time.Time {
	if st, err := os.Stat(p); err == nil {
		return st.ModTime()
	}
	return time.Time{}
}

// refresh 拉取/读取一个 provider 并更新内存。成功返回 true。
func (m *Manager) refresh(ctx context.Context, it *Item) bool {
	m.mu.Lock()
	it.lastTry = time.Now()
	it.Fetching = true
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		it.Fetching = false
		m.mu.Unlock()
	}()

	var (
		b   []byte
		src string
		err error
	)
	switch strings.ToLower(strings.TrimSpace(it.Spec.Type)) {
	case "file":
		src = m.abs(it.Spec.Path)
		if src == "" || it.Spec.Path == "" {
			src = it.Spec.URL // 有些配置把本地路径写在 url 里
		}
		b, err = os.ReadFile(src)
	default: // http（含未写 type）
		if it.Spec.URL == "" {
			src = m.CachePath(it)
			b, err = os.ReadFile(src)
		} else {
			src = it.Spec.URL
			b, err = m.fetch(ctx, it.Spec.URL)
		}
	}
	if err != nil {
		m.mu.Lock()
		it.Err = err.Error()
		m.mu.Unlock()
		m.logf("[provider] %s 拉取失败: %v（保留旧节点 %d 个）", it.Name, err, len(it.Proxies))
		return false
	}

	list, perr := parseBody(b, src)
	if perr != nil {
		m.mu.Lock()
		it.Err = perr.Error()
		m.mu.Unlock()
		m.logf("[provider] %s 内容解析失败: %v（保留旧节点 %d 个）", it.Name, perr, len(it.Proxies))
		return false
	}
	if len(list) == 0 {
		m.mu.Lock()
		it.Err = "内容里没有任何节点"
		m.mu.Unlock()
		m.logf("[provider] %s 内容里没有任何节点，保留旧节点 %d 个", it.Name, len(it.Proxies))
		return false
	}

	filtered := it.filter(list)

	// 只在真正从远端拿到内容时写缓存：file 型 provider 的源文件就是缓存，
	// 回写会把它改坏。
	if !strings.EqualFold(it.Spec.Type, "file") && it.Spec.URL != "" {
		m.writeCache(it, b)
	}

	m.mu.Lock()
	it.Proxies = filtered
	it.Err = ""
	it.Updated = time.Now()
	// 记住源文件的修改时间，缓存型 provider 靠它判断是否"外部已更新"
	if p := m.CachePath(it); p != "" {
		if tm := statTime(p); !tm.IsZero() {
			it.Updated = tm
		}
	}
	m.mu.Unlock()
	m.logf("[provider] %s 已更新 %d 个节点（过滤前 %d）", it.Name, len(filtered), len(list))
	return len(filtered) > 0
}

func (m *Manager) fetch(ctx context.Context, url string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, fetchTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "clash-verge/v2.0 pv-kernel")
	req.Header.Set("Accept", "*/*")
	resp, err := m.httpc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("HTTP 请求失败: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, maxBody))
}

func (m *Manager) writeCache(it *Item, b []byte) {
	p := m.CachePath(it)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		m.logf("[provider] %s 建目录失败: %v", it.Name, err)
		return
	}
	// 先写临时文件再改名：读侧永远看不到半截内容
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		m.logf("[provider] %s 写缓存失败: %v", it.Name, err)
		return
	}
	if err := os.Rename(tmp, p); err != nil {
		m.logf("[provider] %s 替换缓存失败: %v", it.Name, err)
		_ = os.Remove(tmp)
	}
}

// parseBody 把一个 provider 的内容解析成节点列表。内容可能是
// clash yaml（proxies:）、也可能是 base64 的分享链接列表。
func parseBody(b []byte, src string) ([]config.Proxy, error) {
	c, err := sub.ParseBytes(b, src)
	if err != nil {
		return nil, err
	}
	if len(c.Proxies) == 0 {
		return nil, fmt.Errorf("解析出 0 个节点")
	}
	return c.Proxies, nil
}

// filter 应用 filter / exclude-filter 正则与 exclude-type 类型剔除。
func (it *Item) filter(list []config.Proxy) []config.Proxy {
	re := compile(it.Spec.Filter)
	ex := compile(it.Spec.ExcludeFilter)
	skippedTypes := splitTypes(it.Spec.ExcludeType)
	if re == nil && ex == nil && len(skippedTypes) == 0 {
		return list
	}
	out := make([]config.Proxy, 0, len(list))
	for _, p := range list {
		if re != nil && !re.MatchString(p.Name) {
			continue
		}
		if ex != nil && ex.MatchString(p.Name) {
			continue
		}
		if typeExcluded(p.Type, skippedTypes) {
			continue
		}
		out = append(out, p)
	}
	return out
}

// splitTypes 拆 "ss|http" 这种 exclude-type："无"与大小写都不敏感。
func splitTypes(s string) map[string]bool {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	out := make(map[string]bool, 4)
	for _, part := range strings.Split(s, "|") {
		part = strings.ToLower(strings.TrimSpace(part))
		if part != "" {
			out[part] = true
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// typeExcluded 判断节点类型是否在剔除名单里。
// mihomo 的写法是精确类型名（ss、vmess…），所以这里不做前缀匹配——
// 否则 exclude-type: "ss" 会把 ss 插件节点外的协议也误伤。
func typeExcluded(typ string, set map[string]bool) bool {
	if len(set) == 0 {
		return false
	}
	return set[strings.ToLower(strings.TrimSpace(typ))]
}

func compile(expr string) *regexp.Regexp {
	expr = strings.TrimSpace(expr)
	if expr == "" {
		return nil
	}
	re, err := regexp.Compile(expr)
	if err != nil {
		return nil
	}
	return re
}

// Run 在后台按 interval 刷新，任何一次成功刷新后调用 onChange
// （上层据此重新读配置、重建快照，新节点才会真正生效）。
func (m *Manager) Run(ctx context.Context, onChange func()) {
	if len(m.order) == 0 {
		return
	}
	// 启动时 Bootstrap 已经拉过一轮，这里只补"当时没拉成功的"，不必再等 20s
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

// refreshStale 刷新到期的 provider，返回是否至少一个成功。
func (m *Manager) refreshStale(ctx context.Context, onlyFailed bool) bool {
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
		due := time.Since(it.lastTry) >= interval
		never := it.lastTry.IsZero()
		lastErr := it.Err
		m.mu.Unlock()

		if onlyFailed {
			if lastErr == "" && len(it.Proxies) > 0 {
				continue
			}
		} else if !due && !never && lastErr == "" {
			continue
		}
		if m.refresh(ctx, it) {
			changed = true
		}
	}
	return changed
}

// RefreshOne 手动刷新单个 provider（API 用）。
func (m *Manager) RefreshOne(ctx context.Context, name string) error {
	it, ok := m.items[name]
	if !ok {
		return fmt.Errorf("provider %q 不存在", name)
	}
	if !m.refresh(ctx, it) {
		m.mu.Lock()
		e := it.Err
		m.mu.Unlock()
		if e == "" {
			e = "没有拿到任何节点"
		}
		return fmt.Errorf("%s", e)
	}
	return nil
}

// Status 返回给 API 用的快照。
func (m *Manager) Status() map[string]any {
	out := make(map[string]any, len(m.order))
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, name := range m.order {
		it := m.items[name]
		vehicle := "HTTP"
		if strings.EqualFold(it.Spec.Type, "file") {
			vehicle = "File"
		}
		names := it.Names
		if len(names) == 0 {
			// 还没注入过（例如 -stats 阶段）：退回原始名字
			names = namesOf(it.Proxies)
		}
		out[name] = map[string]any{
			"name":        name,
			"type":        "Proxy",
			"vehicleType": vehicle,
			"updatedAt":   it.Updated.Format(time.RFC3339),
			"count":       len(names),
			"proxies":     names,
			"lastError":   it.Err,
		}
	}
	return out
}

func namesOf(list []config.Proxy) []string {
	out := make([]string, 0, len(list))
	for _, p := range list {
		out = append(out, p.Name)
	}
	return out
}
