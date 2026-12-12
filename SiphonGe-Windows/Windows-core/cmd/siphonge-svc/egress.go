//go:build windows

package main

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"sync"
	"time"
)

// 出口连通性（egress）的语义边界：
//
//	proxy_path_ready  = 系统代理/TUN 已指向本服务，**没有**验证过任何真实出网
//	egress_verified   = 最近一次真实探测成功且未过期
//
// 这两个概念必须分开。上一版本把前者直接叫 egress_ready，界面就会在节点全挂时
// 依然显示"网络正常"——用户看到的是一台"看起来一切都好、但打不开网页"的机器。
//
// 硬约束：
//   - /status 永远不做网络探测，只回缓存；
//   - 探测失败不关代理、不动 TUN（用户可能只是这一个目标不通）；
//   - 没探测过就说"未验证"，不能伪造成功；
//   - 同一时刻只允许一个探测，ticker 与主动检测共用同一份逻辑。
const (
	egressProbeURL   = "https://www.gstatic.com/generate_204"
	egressTimeout    = 5 * time.Second
	egressInterval   = 60 * time.Second
	egressStaleAfter = 3 * egressInterval
)

// egressReport 是 GET /status 里 egress 字段，也是 POST /health/egress 的返回体。
type egressReport struct {
	Result      string `json:"result"` // unknown | ok | failed
	Checking    bool   `json:"checking"`
	LastCheckAt string `json:"last_check_at,omitempty"`
	LastOKAt    string `json:"last_ok_at,omitempty"`
	AgeSeconds  int    `json:"age_seconds"` // 距最近一次检测；未检测过为 -1
	LatencyMS   int64  `json:"latency_ms"`
	HTTPStatus  int    `json:"http_status,omitempty"`
	Error       string `json:"error,omitempty"`
	Checks      int    `json:"checks"`
	Fails       int    `json:"fails"`
	Target      string `json:"target"`
}

type egressMonitor struct {
	mu       sync.Mutex
	rep      egressReport
	busy     bool
	stopCh   chan struct{}
	stopOnce sync.Once
	// portFn 返回内核**真实**混合端口；返回 0 表示此刻不可探测。
	portFn func() int
}

func newEgressMonitor(portFn func() int) *egressMonitor {
	return &egressMonitor{
		rep:    egressReport{Result: "unknown", AgeSeconds: -1, Target: egressProbeURL},
		stopCh: make(chan struct{}),
		portFn: portFn,
	}
}

// snapshot 只读缓存，绝不触发探测。
func (m *egressMonitor) snapshot() egressReport {
	if m == nil {
		return egressReport{Result: "unknown", AgeSeconds: -1, Target: egressProbeURL}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	r := m.rep
	r.Checking = m.busy
	if r.LastCheckAt != "" {
		if t, err := time.Parse(time.RFC3339, r.LastCheckAt); err == nil {
			r.AgeSeconds = int(time.Since(t).Seconds())
		}
	}
	return r
}

// verified 判断"最近一次真实探测成功且未过期"。探测失败/过期都返回 false，
// 界面据此显示"未验证"，而不是把路径就绪当网络正常。
func (m *egressMonitor) verified() bool {
	r := m.snapshot()
	return r.Result == "ok" && r.AgeSeconds >= 0 && r.AgeSeconds <= int(egressStaleAfter.Seconds())
}

// check 执行一次真实探测。already=true 表示已有探测在跑，本次没有重复发起。
func (m *egressMonitor) check() (rep egressReport, already bool) {
	m.mu.Lock()
	if m.busy {
		r := m.rep
		r.Checking = true
		if r.LastCheckAt != "" {
			if t, err := time.Parse(time.RFC3339, r.LastCheckAt); err == nil {
				r.AgeSeconds = int(time.Since(t).Seconds())
			}
		}
		m.mu.Unlock()
		return r, true
	}
	m.busy = true
	m.mu.Unlock()

	started := time.Now()
	port := 0
	if m.portFn != nil {
		port = m.portFn()
	}
	var (
		code    int
		latency time.Duration
		err     error
	)
	if port <= 0 {
		err = fmt.Errorf("内核混合端口未知，无法探测出口（未验证，不代表网络故障）")
	} else if faultActive("egress-fail") {
		// 注入点：在真机上复现"出口不通"而不必真的把节点打死。
		// 正常路径下 fault.point 不存在，这里只多一次 os.ReadFile。
		err = fmt.Errorf("故障注入 egress-fail：模拟出口不可达")
	} else {
		latency, code, err = probe204(port, egressTimeout)
	}

	m.mu.Lock()
	m.busy = false
	m.rep.Checks++
	m.rep.LastCheckAt = started.Format(time.RFC3339)
	m.rep.LatencyMS = latency.Milliseconds()
	m.rep.HTTPStatus = code
	if err != nil {
		m.rep.Fails++
		m.rep.Result = "failed"
		m.rep.Error = err.Error()
	} else {
		m.rep.Result = "ok"
		m.rep.Error = ""
		m.rep.LastOKAt = m.rep.LastCheckAt
	}
	r := m.rep
	m.mu.Unlock()
	if err != nil {
		// 只记录，不碰代理/TUN：单目标失败不等于整条路径坏了。
		log.Printf("出口探测失败（不改变代理/TUN）: %v", err)
	}
	return r, false
}

// run 是后台探测循环：只有代理路径就绪时才探测，且与主动检测互斥。
func (m *egressMonitor) run(ready func() bool) {
	if m == nil {
		return
	}
	t := time.NewTicker(egressInterval)
	defer t.Stop()
	for {
		select {
		case <-m.stopCh:
			return
		case <-t.C:
			if !ready() {
				continue
			}
			m.check()
		}
	}
}

func (m *egressMonitor) stop() {
	if m == nil {
		return
	}
	m.stopOnce.Do(func() { close(m.stopCh) })
}

// probe204 通过指定本地混合端口请求 generate_204。
//
// 独立于任何调用方构造 client：超时、代理、DNS 全部固定，避免"某个调用忘了设超时，
// ticker 卡死"这类问题。成功只认 204——200 可能来自运营商劫持页。
func probe204(port int, timeout time.Duration) (time.Duration, int, error) {
	return probeVia(port, egressProbeURL, timeout)
}

// probeVia 是 probe204 的可测试内核：目标 URL 可替换，便于用本地 stub 覆盖
// "204 成功 / 200 劫持页 / 超时"三种情况，而不必真的连外网。
func probeVia(port int, target string, timeout time.Duration) (time.Duration, int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	proxyURL := &url.URL{Scheme: "http", Host: net.JoinHostPort("127.0.0.1", fmt.Sprint(port))}
	tr := &http.Transport{
		Proxy:                 http.ProxyURL(proxyURL),
		DialContext:           (&net.Dialer{Timeout: 3 * time.Second}).DialContext,
		TLSHandshakeTimeout:   3 * time.Second,
		ResponseHeaderTimeout: 3 * time.Second,
		DisableKeepAlives:     true,
	}
	cli := &http.Client{Transport: tr, Timeout: timeout}
	started := time.Now()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return 0, 0, err
	}
	resp, err := cli.Do(req)
	latency := time.Since(started)
	if err != nil {
		return latency, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		return latency, resp.StatusCode, fmt.Errorf("出口返回 HTTP %d（期望 204）", resp.StatusCode)
	}
	return latency, resp.StatusCode, nil
}
