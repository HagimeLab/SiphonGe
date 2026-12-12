//go:build windows

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// shortSock 造一个满足 AF_UNIX 长度上限（约 104 字符）的临时套接字路径。
// t.TempDir() 在长用户名/长 workspace 下会超限，所以自己挑短目录。
func shortSock(t *testing.T, name string) string {
	t.Helper()
	dir := filepath.Join(`C:\Windows\Temp`, "pvipc")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("建临时目录失败: %v", err)
	}
	p := filepath.Join(dir, fmt.Sprintf("%s-%d.sock", name, time.Now().UnixNano()))
	return p
}

// dialer 返回一个只认这个套接字的 HTTP 客户端。
func sockClient(p string) *http.Client {
	return &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", p)
			},
		},
	}
}

func newTestIPC(t *testing.T, h *handler) (string, *ipcServer) {
	t.Helper()
	p := shortSock(t, "t")
	s, err := newIPCServer(h, p, "")
	if err != nil {
		t.Fatalf("newIPCServer: %v", err)
	}
	go s.Run()
	t.Cleanup(s.Close)
	return p, s
}

// POST /service/stop 必须先回 202，再异步调用 stopSelf。
func TestServiceStopAcksThenStops(t *testing.T) {
	var called int32
	h := &handler{mode: "foreground", stopSelf: func() { atomic.StoreInt32(&called, 1) }}
	p, _ := newTestIPC(t, h)

	resp, err := sockClient(p).Post("http://pv/service/stop", "application/json", nil)
	if err != nil {
		t.Fatalf("请求失败: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("期望 202，实际 %d", resp.StatusCode)
	}
	var body map[string]string
	_ = json.NewDecoder(resp.Body).Decode(&body)
	if body["mode"] != "foreground" {
		t.Fatalf("mode 字段不对: %+v", body)
	}
	if body["message"] != "stopping" {
		t.Fatalf("message 字段不对: %+v", body)
	}

	// 响应里已经承诺"正在退出"，但调用本身必须是异步的
	if atomic.LoadInt32(&called) != 0 {
		t.Fatalf("stopSelf 不该在响应写出之前执行")
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if atomic.LoadInt32(&called) == 1 {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("3 秒内 stopSelf 没被调用")
}

// 没有注入 stopSelf 时（比如将来某个嵌入场景）必须明确拒绝，而不是回 202 后什么都不做。
func TestServiceStopWithoutHook(t *testing.T) {
	h := &handler{mode: "service"}
	p, _ := newTestIPC(t, h)

	resp, err := sockClient(p).Post("http://pv/service/stop", "application/json", nil)
	if err != nil {
		t.Fatalf("请求失败: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("期望 503，实际 %d", resp.StatusCode)
	}
	var body map[string]string
	_ = json.NewDecoder(resp.Body).Decode(&body)
	if !strings.Contains(body["message"], "不支持自停") {
		t.Fatalf("message 不对: %+v", body)
	}
}

// status 要能区分 SCM 服务与前台调试进程——GUI 的"退出"按钮含义不同。
func TestStatusReportsMode(t *testing.T) {
	h := &handler{mode: "service", startedAt: time.Now()}
	p, _ := newTestIPC(t, h)

	resp, err := sockClient(p).Get("http://pv/status")
	if err != nil {
		t.Fatalf("请求失败: %v", err)
	}
	defer resp.Body.Close()
	var st ipcStatus
	if err := json.NewDecoder(resp.Body).Decode(&st); err != nil {
		t.Fatalf("解析失败: %v", err)
	}
	if st.Service.Mode != "service" {
		t.Fatalf("mode 应为 service，实际 %q", st.Service.Mode)
	}
	if st.Service.PID != os.Getpid() {
		t.Fatalf("pid 应为 %d，实际 %d", os.Getpid(), st.Service.PID)
	}
}
