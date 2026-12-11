package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/HagimeLab/SiphonGe/internal/config"
	"github.com/HagimeLab/SiphonGe/internal/router"
)

// stubNetReset 模拟壳里的换网清理，记录调用次数并返回固定统计。
type stubNetReset struct {
	calls  int
	closed int
	reset  int
}

func (s *stubNetReset) ResetNetwork() (int, int) {
	s.calls++
	return s.closed, s.reset
}

func newNetResetServer(t *testing.T, rn NetworkResetter) *httptest.Server {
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
	if rn != nil {
		s.SetNetworkReset(rn)
	}
	ts := httptest.NewServer(s.srv.Handler)
	t.Cleanup(ts.Close)
	return ts
}

func TestPostNetworkReset(t *testing.T) {
	st := &stubNetReset{closed: 7, reset: 3}
	ts := newNetResetServer(t, st)

	req, err := http.NewRequest(http.MethodPost, ts.URL+"/network/reset", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+testSecret)
	resp := do(t, req)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("状态码 %d，期望 200", resp.StatusCode)
	}
	var body struct {
		Closed int `json:"closed"`
		Reset  int `json:"reset"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("解析响应失败: %v", err)
	}
	if body.Closed != 7 || body.Reset != 3 {
		t.Errorf("统计不对: %+v", body)
	}
	if st.calls != 1 {
		t.Errorf("应调用一次，实际 %d", st.calls)
	}

	// 重复调用要能正常返回（壳可能在短时间内收到多次网络回调）。
	resp2 := do(t, newAuthedReq(t, http.MethodPost, ts.URL+"/network/reset"))
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK || st.calls != 2 {
		t.Errorf("重复调用应成功，status=%d calls=%d", resp2.StatusCode, st.calls)
	}
}

func TestPostNetworkResetNotInjected(t *testing.T) {
	ts := newNetResetServer(t, nil)
	resp := do(t, newAuthedReq(t, http.MethodPost, ts.URL+"/network/reset"))
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		t.Fatalf("没注入时应报错，实际 200")
	}
}

func TestPostNetworkResetNeedsAuth(t *testing.T) {
	st := &stubNetReset{}
	ts := newNetResetServer(t, st)
	req, err := http.NewRequest(http.MethodPost, ts.URL+"/network/reset", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp := do(t, req)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("缺 token 应 401，实际 %d", resp.StatusCode)
	}
	if st.calls != 0 {
		t.Error("未授权时不该执行清理")
	}
}

func newAuthedReq(t *testing.T, method, url string) *http.Request {
	t.Helper()
	req, err := http.NewRequest(method, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+testSecret)
	return req
}
