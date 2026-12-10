package router

// 健康检查：url-test / fallback / load-balance 三类组的成员必须真的被探过，
// 否则"自动选择"只是取列表第一个 —— 而列表第一个往往是机场默认推的 0.1 倍
// 节点，被链路层阻断时表现就是"内核在跑、但一上网就 502"。
//
// 约束：
//   - 探测是借租约做的，重载不会把正在探测的出站拔掉；
//   - 循环绑定在当前快照上，快照退休即退出，不会和下一代循环抢着打节点；
//   - 只维护"哪个能用、多快"，路由本身仍然走 Route()，不引入第二套选路逻辑。

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"log"
	"net"
	"net/url"
	"runtime/debug"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/HagimeLab/SiphonGe/internal/outbound"
)

const (
	defaultProbeURL      = "http://www.gstatic.com/generate_204"
	defaultProbeInterval = 300 * time.Second
	defaultProbeTimeout  = 5 * time.Second
	defaultTolerance     = 50 * time.Millisecond
	healthConcurrency    = 16
)

// nodeStat 是单个节点的最近一次探测结果。
type nodeStat struct {
	delay atomic.Int64 // 毫秒；-1 表示未知
	ok    atomic.Bool
	at    atomic.Int64 // unix nano
}

func (n *nodeStat) record(ok bool, d time.Duration) {
	if ok {
		n.delay.Store(d.Milliseconds())
	} else {
		n.delay.Store(-1)
	}
	n.ok.Store(ok)
	n.at.Store(time.Now().UnixNano())
}

// NodeStat 供控制面查询某节点最近一次探测结果。
// ok 为 false 时 delay 无意义；known 为 false 表示还没探过。
func (r *Router) NodeStat(name string) (delay time.Duration, ok bool, at time.Time, known bool) {
	v, found := r.stats.Load(name)
	if !found {
		return 0, false, time.Time{}, false
	}
	st := v.(*nodeStat)
	ms := st.delay.Load()
	if ms < 0 {
		return 0, false, time.Unix(0, st.at.Load()), true
	}
	return time.Duration(ms) * time.Millisecond, st.ok.Load(), time.Unix(0, st.at.Load()), true
}

func (r *Router) stat(name string) *nodeStat {
	if v, ok := r.stats.Load(name); ok {
		return v.(*nodeStat)
	}
	st := &nodeStat{}
	st.delay.Store(-1)
	v, _ := r.stats.LoadOrStore(name, st)
	return v.(*nodeStat)
}

// ClearPin 取消用户钉住，交回健康检查自动选择。
// 面板上"回到自动"就是调这个（也可以重新 SelectGroup 到某个成员再清）。
func (r *Router) ClearPin(group string) bool {
	s := r.cur.Load()
	if s == nil {
		return false
	}
	g, ok := s.groups[group]
	if !ok || g.Type == "select" {
		return false
	}
	g.clearPin()
	r.selMu.Lock()
	delete(r.sel, group)
	r.selMu.Unlock()
	return true
}

// SetHealth 打开/关闭健康检查；打开时立即为当前快照起一轮。
func (r *Router) SetHealth(on bool) {
	r.healthOn.Store(on)
	if on {
		r.startHealth(r.cur.Load())
	}
}

// HealthOn 查询健康检查是否开启。
func (r *Router) HealthOn() bool { return r.healthOn.Load() }

// startHealth 为一份快照启动健康检查循环。快照退休时自行退出。
func (r *Router) startHealth(s *Snapshot) {
	if s == nil || !r.healthOn.Load() {
		return
	}
	names := s.healthTargets()
	if len(names) == 0 {
		return
	}
	go r.healthLoop(s, names)
}

// healthTargets 要探测的节点：非 select 组的成员并集。
// select 组不自动选路，只按需（面板点延迟）探，不做周期扫描。
func (s *Snapshot) healthTargets() []string {
	seen := make(map[string]bool, len(s.nodes))
	var out []string
	for _, g := range s.groups {
		switch g.Type {
		case "url-test", "fallback", "load-balance":
		default:
			continue
		}
		for _, m := range g.Members {
			if seen[m] {
				continue
			}
			if _, ok := s.nodes[m]; ok {
				seen[m] = true
				out = append(out, m)
			}
		}
	}
	return out
}

// roundInterval 取所有自动组里最小的 interval（各自配了就用各自的，没配按 300s）。
func (s *Snapshot) roundInterval() time.Duration {
	iv := defaultProbeInterval
	for _, g := range s.groups {
		switch g.Type {
		case "url-test", "fallback", "load-balance":
			if g.Interval > 0 && time.Duration(g.Interval)*time.Second < iv {
				iv = time.Duration(g.Interval) * time.Second
			}
		}
	}
	return iv
}

func (s *Snapshot) probeSpec() (string, time.Duration, bool) {
	raw := defaultProbeURL
	timeout := defaultProbeTimeout
	for _, g := range s.groups {
		switch g.Type {
		case "url-test", "fallback", "load-balance":
			if g.URL != "" && raw == defaultProbeURL {
				raw = g.URL
			}
			if g.Timeout > 0 && time.Duration(g.Timeout)*time.Millisecond < timeout {
				timeout = time.Duration(g.Timeout) * time.Millisecond
			}
		}
	}
	return raw, timeout, strings.HasPrefix(strings.ToLower(raw), "https://")
}

func (r *Router) healthLoop(s *Snapshot, names []string) {
	// 首轮稍等一下：让入站、系统代理先立起来，别和启动抢网络。
	select {
	case <-time.After(1200 * time.Millisecond):
	case <-s.done:
		return
	}

	for {
		r.healthRound(s, names)

		iv := s.roundInterval()
		select {
		case <-time.After(iv):
		case <-s.done:
			return
		}
	}
}

// healthRound 并发探测一轮，然后按组类型刷新自动选择。
func (r *Router) healthRound(s *Snapshot, names []string) {
	rawURL, timeout, useTLS := s.probeSpec()
	target, path := splitProbeURL(rawURL)

	start := time.Now()
	sem := make(chan struct{}, healthConcurrency)
	var wg sync.WaitGroup
	for _, name := range names {
		select {
		case <-s.done:
			// 快照已退休，别再开新探测了。
			wg.Wait()
			return
		default:
		}
		wg.Add(1)
		go func(name string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			r.probeOne(s, name, target, path, timeout, useTLS)
		}(name)
	}
	wg.Wait()

	r.applyHealth(s)
	r.logRound(s, names, time.Since(start))

	// 一轮探测会临时撑大堆（并发拨号缓冲 + 把 hy2 节点的 QUIC 会话焐热），
	// Go 不会主动把余量还给系统。几秒后收一次，让常驻数字回到真实水位。
	// 探测间隔是分钟级，这点开销可以忽略。
	go func() {
		select {
		case <-time.After(2 * time.Second):
			debug.FreeOSMemory()
		case <-s.done:
		}
	}()
}

// probeOne 借一份租约探测单个节点：TCP 建连 + 一个 HTTP 请求，看是否 2xx/204。
func (r *Router) probeOne(s *Snapshot, name, target, path string, timeout time.Duration, useTLS bool) {
	ob, released := s.leaseOf(name)
	if ob == nil {
		released()
		return
	}
	defer released()

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	t0 := time.Now()
	conn, err := ob.Dial(ctx, "tcp", target)
	if err != nil {
		r.stat(name).record(false, 0)
		if outbound.Debug {
			log.Printf("[健康检查] %s 拨号失败: %v", name, err)
		}
		return
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	host := target
	if h, _, e := net.SplitHostPort(target); e == nil {
		host = h
	}
	var rw net.Conn = conn
	if useTLS {
		tc := tls.Client(conn, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})
		if err := tc.HandshakeContext(ctx); err != nil {
			r.stat(name).record(false, 0)
			if outbound.Debug {
				log.Printf("[健康检查] %s TLS 握手失败: %v", name, err)
			}
			return
		}
		rw = tc
	}
	req := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: pv-health\r\nAccept: */*\r\nConnection: close\r\n\r\n", path, host)
	if _, err := rw.Write([]byte(req)); err != nil {
		r.stat(name).record(false, 0)
		return
	}
	br := bufio.NewReaderSize(rw, 4<<10)
	line, err := br.ReadString('\n')
	if err != nil {
		r.stat(name).record(false, 0)
		return
	}
	ttfb := time.Since(t0)
	if !strings.Contains(line, "200") && !strings.Contains(line, "204") && !strings.Contains(line, "202") {
		r.stat(name).record(false, 0)
		if outbound.Debug {
			log.Printf("[健康检查] %s 返回异常: %s", name, strings.TrimSpace(line))
		}
		return
	}
	r.stat(name).record(true, ttfb)

	// 冷启动抢跑：整轮要 7 秒，这期间 url-test 会一直停在 Members[0]（可能是个死节点）。
	// 第一个探测成功的节点立刻刷新一次选择，让用户从第 1 秒起就走活节点。
	if s.promoteNode(r, name) {
		r.applyHealth(s)
	}
}

// promoteNode 记录"本快照第一个探活的节点"，返回是否是第一次。
func (s *Snapshot) promoteNode(r *Router, name string) bool {
	if s.promoted.Load() {
		return false
	}
	if s.promoted.CompareAndSwap(false, true) {
		log.Printf("[健康检查] 冷启动首个活节点 %s，立即提为当前选择", name)
		return true
	}
	return false
}

// leaseOf 用指定快照借一个出站，返回释放函数。
// 快照已退休时不借：此时出站可能已被关闭，探了也没意义。
func (s *Snapshot) leaseOf(name string) (outbound.Outbound, func()) {
	if s.retired.Load() {
		return nil, func() {}
	}
	s.refs.Add(1)
	if s.retired.Load() {
		// 加引用和退休撞上了，退回去，别把已关闭的快照借出去。
		s.refs.Add(-1)
		return nil, func() {}
	}
	return s.resolve(name, 0), func() { s.Release() }
}

// applyHealth 把探测结果落成分组选择。
func (r *Router) applyHealth(s *Snapshot) {
	r.applyMu.Lock()
	defer r.applyMu.Unlock()
	aliveOf := func(g *Group) []string {
		out := make([]string, 0, len(g.Members))
		for _, m := range g.Members {
			if v, ok := r.stats.Load(m); ok {
				if v.(*nodeStat).ok.Load() {
					out = append(out, m)
				}
			}
		}
		return out
	}
	delayOf := func(name string) time.Duration {
		if v, ok := r.stats.Load(name); ok {
			st := v.(*nodeStat)
			if d := st.delay.Load(); d >= 0 {
				return time.Duration(d) * time.Millisecond
			}
		}
		return time.Duration(1<<62 - 1)
	}

	for _, g := range s.groups {
		alive := aliveOf(g)
		switch g.Type {
		case "url-test":
			if len(alive) == 0 {
				continue // 全挂就保持上一次的选择，别把用户踢到黑窟窿里
			}
			sort.SliceStable(alive, func(i, j int) bool { return delayOf(alive[i]) < delayOf(alive[j]) })
			best := alive[0]
			// 迟滞：当前那个没比最优慢出 tolerance，就不抖。
			cur := g.Pick()
			tol := defaultTolerance
			if g.Tolerance > 0 {
				tol = time.Duration(g.Tolerance) * time.Millisecond
			}
			if cur != "" && cur != best && delayOf(cur) <= delayOf(best)+tol {
				best = cur
			}
			g.setAuto(best)

		case "fallback":
			if len(alive) == 0 {
				continue
			}
			// 保持成员顺序里的第一个活节点（fallback 的语义是优先级，不是速度）。
			aliveSet := make(map[string]bool, len(alive))
			for _, m := range alive {
				aliveSet[m] = true
			}
			for _, m := range g.Members {
				if aliveSet[m] {
					g.setAuto(m)
					break
				}
			}

		case "load-balance":
			if len(alive) == 0 {
				continue
			}
			g.setAlive(alive)
		}
	}
}

func (r *Router) logRound(s *Snapshot, names []string, took time.Duration) {
	var alive, dead int
	for _, n := range names {
		if v, ok := r.stats.Load(n); ok {
			if v.(*nodeStat).ok.Load() {
				alive++
			} else {
				dead++
			}
		}
	}
	var acts []string
	for _, g := range s.groups {
		if g.Type == "url-test" || g.Type == "fallback" {
			// 空组（proxies: [] 或 use: 的 provider 拉取失败）必须跳过：
			// g.Members[0] 会在 len==0 时 panic，把整个进程带走。
			if len(g.Members) == 0 {
				continue
			}
			if now := g.Current(); now != g.Members[0] || len(g.Members) == 1 {
				acts = append(acts, fmt.Sprintf("%s→%s", g.Name, now))
			}
		}
	}
	sort.Strings(acts)
	log.Printf("[健康检查] %d 个节点：活 %d / 死 %d，耗时 %s%s",
		len(names), alive, dead, took.Round(time.Millisecond), shortList(acts))
}

// shortList 把"每个组选了什么"压成一行，避免日志爆掉。
func shortList(items []string) string {
	if len(items) == 0 {
		return ""
	}
	const max = 4
	if len(items) > max {
		items = append(items[:max], fmt.Sprintf("…共 %d 组", len(items)))
	}
	return "；" + strings.Join(items, "，")
}

func splitProbeURL(raw string) (target, path string) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "www.gstatic.com:80", "/generate_204"
	}
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		if u.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	path = u.Path
	if path == "" {
		path = "/"
	}
	return net.JoinHostPort(host, port), path
}
