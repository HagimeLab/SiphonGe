package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/HagimeLab/SiphonGe/internal/config"
	"github.com/HagimeLab/SiphonGe/internal/router"
)

// stubFD 记录热替换调用，模拟"Android 换网拿到新 fd"。
type stubFD struct {
	gen     uint64
	last    int
	lastRst bool
	calls   int
	err     error
}

func (s *stubFD) ReplaceTunFD(fd int, reset bool) error {
	s.calls++
	s.last = fd
	s.lastRst = reset
	if s.err != nil {
		return s.err
	}
	s.gen++
	return nil
}

func (s *stubFD) TunFDGen() uint64 { return s.gen }

func newFDServer(t *testing.T, st TUNFDReplacer) *httptest.Server {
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
		s.SetTUNFD(st)
	}
	ts := httptest.NewServer(s.srv.Handler)
	t.Cleanup(ts.Close)
	return ts
}

func putTunFD(t *testing.T, ts *httptest.Server, body string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodPut, ts.URL+"/tun/fd", strings.NewReader(body))
	if err != nil {
		t.Fatalf("建请求失败: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+testSecret)
	return do(t, req)
}

// TestPutTunFD 覆盖"正常换 fd / 非法 fd / 坏 body"。
func TestPutTunFD(t *testing.T) {
	st := &stubFD{}
	ts := newFDServer(t, st)

	resp := putTunFD(t, ts, `{"fd":42}`)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("got %d want 200", resp.StatusCode)
	}
	var m map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&m)
	if m["gen"] != float64(1) {
		t.Fatalf("gen = %v，想要 1", m["gen"])
	}
	if st.last != 42 || st.calls != 1 {
		t.Fatalf("调用记录不对: last=%d calls=%d", st.last, st.calls)
	}
	if !st.lastRst {
		t.Fatal("省略 reset 时应按 true 处理（换网默认断开旧路径上的连接）")
	}

	// reset:false 必须原样传下去（同网重建 fd 时连接要无缝活过）
	r2 := putTunFD(t, ts, `{"fd":43,"reset":false}`)
	r2.Body.Close()
	if r2.StatusCode != http.StatusOK {
		t.Fatalf("reset:false got %d want 200", r2.StatusCode)
	}
	if st.lastRst || st.last != 43 {
		t.Fatalf("reset:false 没传对: last=%d reset=%v", st.last, st.lastRst)
	}

	for _, body := range []string{`{"fd":0}`, `{"fd":-3}`, `{"fd":"9"}`, `not-json`} {
		r3 := putTunFD(t, ts, body)
		r3.Body.Close()
		if r3.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: got %d want 400", body, r3.StatusCode)
		}
	}
	if st.calls != 2 {
		t.Fatalf("非法请求不该打到实现上，calls=%d", st.calls)
	}
}

// TestPutTunFDNoImpl 没注入（Windows 等）时必须明确拒绝，不能假装换了。
func TestPutTunFDNoImpl(t *testing.T) {
	ts := newFDServer(t, nil)
	resp := putTunFD(t, ts, `{"fd":42}`)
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

// TestPutTunFDError 换失败要报错，且不能推进 gen（旧设备继续工作）。
func TestPutTunFDError(t *testing.T) {
	st := &stubFD{err: errStub}
	ts := newFDServer(t, st)
	resp := putTunFD(t, ts, `{"fd":7}`)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("got %d want 400", resp.StatusCode)
	}
	if st.gen != 0 {
		t.Fatalf("失败不该推进 gen，当前 %d", st.gen)
	}
}
