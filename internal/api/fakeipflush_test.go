package api

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/HagimeLab/SiphonGe/internal/config"
	"github.com/HagimeLab/SiphonGe/internal/router"
)

// stubFake 模拟 fake-ip 清理器：记录调用次数，可注入错误。
type stubFake struct {
	n     int
	err   error
	calls int
}

func (s *stubFake) FlushFakeIP() (int, error) {
	s.calls++
	if s.err != nil {
		return 0, s.err
	}
	return s.n, nil
}

func newFakeServer(t *testing.T, f FakeIPFlusher) *httptest.Server {
	t.Helper()
	cfg := &config.Config{
		Mode:        "rule",
		ProxyGroups: []config.ProxyGroup{{Name: "P", Type: "select", Proxies: []string{"DIRECT"}}},
	}
	r, err := router.New(cfg, nil)
	if err != nil {
		t.Fatalf("建路由失败: %v", err)
	}
	t.Cleanup(func() { _ = r.Close() })

	s := New("127.0.0.1:0", testSecret, r, cfg, stubTraffic{})
	if f != nil {
		s.SetFakeIP(f)
	}
	ts := httptest.NewServer(s.srv.Handler)
	t.Cleanup(ts.Close)
	return ts
}

func postFlush(t *testing.T, ts *httptest.Server) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, ts.URL+"/cache/fakeip/flush", nil)
	if err != nil {
		t.Fatalf("建请求失败: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+testSecret)
	return do(t, req)
}

// TestFlushFakeIPOK 正常清理：204 且清理器被调用一次。
func TestFlushFakeIPOK(t *testing.T) {
	st := &stubFake{n: 7}
	ts := newFakeServer(t, st)
	resp := postFlush(t, ts)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("状态码应为 204，实际 %d", resp.StatusCode)
	}
	if st.calls != 1 {
		t.Fatalf("清理器应被调用 1 次，实际 %d", st.calls)
	}
}

// TestFlushFakeIPNoController 没注入清理器时必须明确拒绝，不能假装成功。
func TestFlushFakeIPNoController(t *testing.T) {
	ts := newFakeServer(t, nil)
	resp := postFlush(t, ts)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("状态码应为 400，实际 %d", resp.StatusCode)
	}
}

// TestFlushFakeIPError 清理器报错（TUN 没跑 / fake-ip 没开）要原样暴露成 400。
func TestFlushFakeIPError(t *testing.T) {
	st := &stubFake{err: errors.New("fake-ip 未启用")}
	ts := newFakeServer(t, st)
	resp := postFlush(t, ts)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("状态码应为 400，实际 %d", resp.StatusCode)
	}
}
