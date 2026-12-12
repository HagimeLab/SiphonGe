//go:build windows

package main

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

// proxyStub 起一个"假装是 HTTP 代理"的本地服务：probe204 会向它发绝对 URI 请求，
// 它按给定状态码回应。这样能在没有真实节点的情况下覆盖成功/失败两条路径。
func proxyStub(t *testing.T, code int, delay time.Duration) (*httptest.Server, int) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if delay > 0 {
			time.Sleep(delay)
		}
		w.WriteHeader(code)
	}))
	t.Cleanup(srv.Close)
	u := strings.TrimPrefix(srv.URL, "http://")
	_, portStr, ok := strings.Cut(u, ":"); if !ok { t.Fatalf("解析 httptest 地址失败: %s", u) }
	port, _ := strconv.Atoi(portStr)
	return srv, port
}

func TestProbe204AcceptsOnly204(t *testing.T) {
	srv, port := proxyStub(t, http.StatusNoContent, 0)
	target := srv.URL
	lat, code, err := probeVia(port, target, 3*time.Second)
	if err != nil || code != 204 {
		t.Fatalf("204 应成功，实际 code=%d err=%v", code, err)
	}
	if lat <= 0 {
		t.Errorf("延迟应为正数，实际 %v", lat)
	}

	srv2, port2 := proxyStub(t, http.StatusOK, 0)
	_, code2, err2 := probeVia(port2, srv2.URL, 3*time.Second)
	if err2 == nil {
		t.Fatal("200 不能算成功（可能是劫持页），必须报错")
	}
	if !strings.Contains(err2.Error(), "期望 204") || code2 != 200 {
		t.Errorf("错误里要说明期望 204，实际 code=%d err=%v", code2, err2)
	}
}

func TestProbe204Timeout(t *testing.T) {
	srv3, port := proxyStub(t, http.StatusNoContent, 500*time.Millisecond)
	started := time.Now()
	_, _, err := probeVia(port, srv3.URL, 100*time.Millisecond)
	if err == nil {
		t.Fatal("超时必须返回错误")
	}
	if d := time.Since(started); d > 2*time.Second {
		t.Errorf("超时没有生效，耗时 %v", d)
	}
}

// TestEgressNeverFakesSuccess 钉住"没探测过就是未验证"：
// 新建的 monitor 必须 result=unknown、age=-1、verified=false。
func TestEgressNeverFakesSuccess(t *testing.T) {
	m := newEgressMonitor(func() int { return 0 })
	r := m.snapshot()
	if r.Result != "unknown" || r.AgeSeconds != -1 || r.Checks != 0 {
		t.Fatalf("未探测不得伪造成功，实际 %+v", r)
	}
	if m.verified() {
		t.Error("未探测不得判定为已验证")
	}
}

// TestSnapshotDoesNotProbe 是"/status 永不探测"的闸门：
// snapshot 不能调用 portFn（真实实现里那是 HTTP + 注册表查询）。
func TestSnapshotDoesNotProbe(t *testing.T) {
	calls := 0
	m := newEgressMonitor(func() int { calls++; return 1 })
	_ = m.snapshot()
	_ = m.verified()
	if calls != 0 {
		t.Fatalf("snapshot/verified 不应触发探测，portFn 被调用 %d 次", calls)
	}
}

func TestEgressFailureRecordedWithoutSideEffects(t *testing.T) {
	_, port := proxyStub(t, http.StatusBadGateway, 0)
	m := newEgressMonitor(func() int { return port })
	rep, already := m.check()
	if already {
		t.Fatal("首次检测不应被称为 already")
	}
	if rep.Result != "failed" || rep.Fails != 1 || rep.Checks != 1 {
		t.Fatalf("失败必须如实记录，实际 %+v", rep)
	}
	if rep.LastOKAt != "" {
		t.Error("失败时不能写 last_ok_at")
	}
	if m.verified() {
		t.Error("失败不得判定为已验证")
	}
}

func TestEgressPortUnknownIsFailedNotSuccess(t *testing.T) {
	m := newEgressMonitor(func() int { return 0 })
	rep, _ := m.check()
	if rep.Result != "failed" || !strings.Contains(rep.Error, "端口未知") {
		t.Fatalf("端口未知应记为未验证失败，实际 %+v", rep)
	}
}

// TestEgressAntiReentry：一个慢探测在跑时，第二次请求必须立刻返回 checking，
// 并且不能发起第二个网络请求（这里用请求计数证明）。
func TestEgressAntiReentry(t *testing.T) {
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		time.Sleep(400 * time.Millisecond)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	u := strings.TrimPrefix(srv.URL, "http://")
	_, portStr, _ := strings.Cut(u, ":")
	port, _ := strconv.Atoi(portStr)

	m := newEgressMonitor(func() int { return port })
	done := make(chan egressReport, 1)
	go func() { r, _ := m.check(); done <- r }()
	time.Sleep(80 * time.Millisecond)

	started := time.Now()
	rep2, already := m.check()
	if !already || !rep2.Checking {
		t.Fatalf("并发检测应返回 already/checking，实际 already=%v rep=%+v", already, rep2)
	}
	if d := time.Since(started); d > 150*time.Millisecond {
		t.Errorf("重入检测应立刻返回，实际耗时 %v", d)
	}
	<-done
	if hits != 1 {
		t.Fatalf("重入期间只能发一个网络请求，实际 %d", hits)
	}
}

func TestReadinessStateMapping(t *testing.T) {
	base := func() ipcStatus {
		var st ipcStatus
		st.Service.Running = true
		st.Readiness.ServiceUp = true
		st.Readiness.CoreReady = true
		st.Readiness.ProxyPathReady = true
		return st
	}

	cases := []struct {
		name   string
		mutate func(*ipcStatus)
		want   string
	}{
		{"stopped", func(s *ipcStatus) { s.Service.Running = false; s.Readiness.ServiceUp = false }, "stopped"},
		{"blocked", func(s *ipcStatus) { s.Recovery.Blocked = true }, "blocked"},
		{"starting", func(s *ipcStatus) { s.Readiness.CoreReady = false }, "starting"},
		{"degraded", func(s *ipcStatus) { s.Readiness.ProxyPathReady = false }, "degraded"},
		{"proxy_path_ready", func(s *ipcStatus) { s.Egress.Result = "unknown" }, "proxy_path_ready"},
		{"verifying", func(s *ipcStatus) { s.Egress.Checking = true }, "verifying"},
		{"egress_verified", func(s *ipcStatus) { s.Readiness.EgressVerified = true }, "egress_verified"},
		{"egress_failed", func(s *ipcStatus) { s.Egress.Result = "failed" }, "egress_failed"},
	}
	seen := map[string]bool{}
	for _, c := range cases {
		st := base()
		c.mutate(&st)
		got := readinessState(st)
		if got != c.want {
			t.Errorf("%s: 期望 %s，实际 %s", c.name, c.want, got)
		}
		seen[got] = true
	}
	if len(seen) != 8 {
		t.Errorf("八态应可全部到达，实际只覆盖 %d 种: %v", len(seen), seen)
	}
}


