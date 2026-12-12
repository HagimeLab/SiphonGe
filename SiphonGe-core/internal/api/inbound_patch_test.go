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

// stubInc 模拟入站监听器：记下每次 Rebind 的目标地址。
type stubInc struct {
	addr  string
	calls []string
	fail  bool
}

func (s *stubInc) Rebind(addr string) error {
	s.calls = append(s.calls, addr)
	if s.fail {
		return errors.New("端口被占用")
	}
	s.addr = addr
	return nil
}

func (s *stubInc) Addr() string { return s.addr }

func newInboundServer(t *testing.T, inc InboundControl, cfg *config.Config) *httptest.Server {
	t.Helper()
	if cfg == nil {
		cfg = &config.Config{
			Mode:        "rule",
			MixedPort:   7890,
			ProxyGroups: []config.ProxyGroup{{Name: "P", Type: "select", Proxies: []string{"DIRECT"}}},
		}
	}
	r, err := router.New(cfg, nil)
	if err != nil {
		t.Fatalf("建路由失败: %v", err)
	}
	t.Cleanup(func() { _ = r.Close() })

	s := New("127.0.0.1:0", testSecret, r, cfg, stubTraffic{})
	if inc != nil {
		s.SetInbound(inc)
	}
	ts := httptest.NewServer(s.srv.Handler)
	t.Cleanup(ts.Close)
	return ts
}

func patchCfg(t *testing.T, ts *httptest.Server, body string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodPatch, ts.URL+"/configs", strings.NewReader(body))
	if err != nil {
		t.Fatalf("建请求失败: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+testSecret)
	return do(t, req)
}

func readConfigs(t *testing.T, ts *httptest.Server) map[string]any {
	t.Helper()
	resp := do(t, authReq(t, "GET", ts.URL+"/configs"))
	defer resp.Body.Close()
	var m map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&m); err != nil {
		t.Fatalf("解析 /configs 失败: %v", err)
	}
	return m
}

// TestSetInboundSyncsPort 启动时 `-mixed` 覆盖了配置文件端口，/configs 要报真实端口。
func TestSetInboundSyncsPort(t *testing.T) {
	// 配置文件写 7890，实际监听 7894（对应 -mixed 7894）
	inc := &stubInc{addr: "127.0.0.1:7894"}
	ts := newInboundServer(t, inc, nil)
	m := readConfigs(t, ts)
	if m["mixed-port"] != float64(7894) || m["port"] != float64(7894) {
		t.Fatalf("/configs 应报实际监听端口 7894，实际 %v/%v", m["mixed-port"], m["port"])
	}
}

// TestPatchMixedPort 覆盖改端口、改 allow-lan、以及"归一化后地址没变"。
func TestPatchMixedPort(t *testing.T) {
	inc := &stubInc{addr: "127.0.0.1:7890"}
	ts := newInboundServer(t, inc, nil)

	resp := patchCfg(t, ts, `{"mixed-port":7895}`)
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("改端口 got %d want 204", resp.StatusCode)
	}
	if len(inc.calls) != 1 || inc.calls[0] != "127.0.0.1:7895" {
		t.Fatalf("Rebind 调用 = %v", inc.calls)
	}
	if m := readConfigs(t, ts); m["mixed-port"] != float64(7895) || m["port"] != float64(7895) {
		t.Fatalf("/configs 端口 = %v/%v", m["mixed-port"], m["port"])
	}

	// 开 allow-lan：监听落到 0.0.0.0
	resp = patchCfg(t, ts, `{"allow-lan":true}`)
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("开 allow-lan got %d", resp.StatusCode)
	}
	if len(inc.calls) != 2 || inc.calls[1] != "0.0.0.0:7895" {
		t.Fatalf("Rebind 调用 = %v", inc.calls)
	}
	if m := readConfigs(t, ts); m["allow-lan"] != true {
		t.Fatalf("/configs allow-lan = %v", m["allow-lan"])
	}

	// 再发一次同样的 allow-lan：地址没变，不该重复 Rebind
	resp = patchCfg(t, ts, `{"allow-lan":true}`)
	resp.Body.Close()
	if len(inc.calls) != 2 {
		t.Fatalf("地址没变时不该重复 Rebind，调用 = %v", inc.calls)
	}

	// 关掉 allow-lan：回到回环
	resp = patchCfg(t, ts, `{"allow-lan":false}`)
	resp.Body.Close()
	if len(inc.calls) != 3 || inc.calls[2] != "127.0.0.1:7895" {
		t.Fatalf("关 allow-lan 后 Rebind 调用 = %v", inc.calls)
	}
}

// TestPatchMixedPortFailure 换端口失败：400，且 /configs 仍是旧值。
func TestPatchMixedPortFailure(t *testing.T) {
	inc := &stubInc{addr: "127.0.0.1:7890", fail: true}
	ts := newInboundServer(t, inc, nil)

	resp := patchCfg(t, ts, `{"mixed-port":7895}`)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("got %d want 400", resp.StatusCode)
	}
	var m map[string]string
	_ = json.NewDecoder(resp.Body).Decode(&m)
	if !strings.Contains(m["message"], "仍使用原地址") {
		t.Fatalf("message = %q", m["message"])
	}
	if got := readConfigs(t, ts)["mixed-port"]; got != float64(7890) {
		t.Fatalf("失败后端口应仍为 7890，实际 %v", got)
	}
}

// TestPatchMixedPortInvalid 非法取值必须拒绝，且不触发 Rebind。
func TestPatchMixedPortInvalid(t *testing.T) {
	inc := &stubInc{addr: "127.0.0.1:7890"}
	ts := newInboundServer(t, inc, nil)

	for _, body := range []string{
		`{"mixed-port":0}`,
		`{"mixed-port":70000}`,
		`{"mixed-port":"7895"}`,
		`{"mixed-port":7895.5}`,
		`{"allow-lan":"yes"}`,
		`{"bind-address":123}`,
	} {
		resp := patchCfg(t, ts, body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: got %d want 400", body, resp.StatusCode)
		}
	}
	if len(inc.calls) != 0 {
		t.Fatalf("非法请求不该触发 Rebind，调用 = %v", inc.calls)
	}
}

// TestPatchMixedPortNoController 没注入入站控制器时改端口要明确拒绝。
func TestPatchMixedPortNoController(t *testing.T) {
	ts := newInboundServer(t, nil, nil)
	resp := patchCfg(t, ts, `{"mixed-port":7895}`)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("got %d want 400", resp.StatusCode)
	}
}
