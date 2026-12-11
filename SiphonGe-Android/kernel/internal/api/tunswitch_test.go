package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/HagimeLab/SiphonGe/internal/config"
	"github.com/HagimeLab/SiphonGe/internal/router"
)

// errStub 用来验证"起 TUN 失败"时接口与状态机的行为。
var errStub = errors.New("模拟的启动失败")

// stubTUN 记录调用序列，模拟 TUN 的开关状态。
type stubTUN struct {
	on    bool
	calls []bool
	err   error
}

func (s *stubTUN) SetTUNEnable(on bool) error {
	s.calls = append(s.calls, on)
	if s.err != nil {
		return s.err
	}
	s.on = on
	return nil
}

func (s *stubTUN) TUNEnabled() bool  { return s.on }
func (s *stubTUN) TUNDevice() string { return "pv-tun" }

// newTUNServer 起一个带 TUN 控制器的 API（st 为 nil 表示没注入）。
func newTUNServer(t *testing.T, st TUNController) *httptest.Server {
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
	if st != nil {
		s.SetTUN(st)
	}
	ts := httptest.NewServer(s.srv.Handler)
	t.Cleanup(ts.Close)
	return ts
}

func patchTUN(t *testing.T, ts *httptest.Server, body string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodPatch, ts.URL+"/configs", strings.NewReader(body))
	if err != nil {
		t.Fatalf("建请求失败: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+testSecret)
	return do(t, req)
}

// TestPatchConfigsTUNEnable 覆盖"开 / 重复开 / 关 / 类型非法"。
func TestPatchConfigsTUNEnable(t *testing.T) {
	st := &stubTUN{}
	ts := newTUNServer(t, st)

	cases := []struct {
		body   string
		status int
		want   bool
		calls  int
	}{
		{`{"tun":{"enable":true}}`, http.StatusNoContent, true, 1},
		{`{"tun":{"enable":true}}`, http.StatusNoContent, true, 2}, // 幂等由 tunCtl 保证，接口照转
		{`{"tun":{"enable":false}}`, http.StatusNoContent, false, 3},
		{`{"tun":{"enable":"yes"}}`, http.StatusBadRequest, false, 3}, // 类型不对：不改状态
		{`{"tun":true}`, http.StatusBadRequest, false, 3},             // tun 必须是对象
		{`{"mode":"direct"}`, http.StatusNoContent, false, 3},         // 无关字段照旧生效
	}
	for i, c := range cases {
		resp := patchTUN(t, ts, c.body)
		resp.Body.Close()
		if resp.StatusCode != c.status {
			t.Errorf("用例 %d %s: got %d want %d", i, c.body, resp.StatusCode, c.status)
		}
		if st.on != c.want {
			t.Errorf("用例 %d: TUN 状态 = %v want %v", i, st.on, c.want)
		}
		if len(st.calls) != c.calls {
			t.Errorf("用例 %d: 调用次数 = %d want %d", i, len(st.calls), c.calls)
		}
	}
}

// TestPatchConfigsNoTUNController 没注入控制器时应明确拒绝，不能静默成功。
func TestPatchConfigsNoTUNController(t *testing.T) {
	ts := newTUNServer(t, nil)
	resp := patchTUN(t, ts, `{"tun":{"enable":true}}`)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("got %d want 400", resp.StatusCode)
	}
	var m map[string]string
	_ = json.NewDecoder(resp.Body).Decode(&m)
	if !strings.Contains(m["message"], "不支持") {
		t.Fatalf("message = %q", m["message"])
	}
}

// TestPatchConfigsTUNErrorKeepsState 起停失败要报错，且不能把状态改成已开。
func TestPatchConfigsTUNErrorKeepsState(t *testing.T) {
	st := &stubTUN{err: errStub}
	ts := newTUNServer(t, st)
	resp := patchTUN(t, ts, `{"tun":{"enable":true}}`)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("got %d want 400", resp.StatusCode)
	}
	if st.on {
		t.Fatal("起 TUN 失败时状态不该变成开")
	}
}

// TestGetConfigsReflectsTUN 确认 GET /configs 的 tun 字段跟实际状态一致。
func TestGetConfigsReflectsTUN(t *testing.T) {
	st := &stubTUN{}
	ts := newTUNServer(t, st)

	read := func() map[string]any {
		resp := do(t, authReq(t, "GET", ts.URL+"/configs"))
		defer resp.Body.Close()
		var m map[string]any
		if err := json.NewDecoder(resp.Body).Decode(&m); err != nil {
			t.Fatalf("解析失败: %v", err)
		}
		return m
	}

	if tun, _ := read()["tun"].(map[string]any); tun == nil || tun["enable"] != false {
		t.Fatalf("关闭时 tun 字段不对: %v", tun)
	}
	patchTUN(t, ts, `{"tun":{"enable":true}}`).Body.Close()
	tun, _ := read()["tun"].(map[string]any)
	if tun == nil || tun["enable"] != true || tun["device"] != "pv-tun" {
		t.Fatalf("开启时 tun 字段不对: %v", tun)
	}
}
