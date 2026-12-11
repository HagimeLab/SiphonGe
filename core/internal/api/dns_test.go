package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	"github.com/HagimeLab/SiphonGe/internal/config"
	"github.com/HagimeLab/SiphonGe/internal/dnsx"
	"github.com/HagimeLab/SiphonGe/internal/router"
)

// stubDNS 模拟 DNS 引擎：返回固定记录，可注入错误。
type stubDNS struct {
	ans      []dnsx.Answer
	status   int
	err      error
	flushes  int
	lastName string
	lastType uint16
}

func (s *stubDNS) Query(ctx context.Context, name string, qtype uint16) ([]dnsx.Answer, int, error) {
	s.lastName, s.lastType = name, qtype
	if s.err != nil {
		return nil, 0, s.err
	}
	return s.ans, s.status, nil
}

func (s *stubDNS) CacheLen() int { return 3 }

func (s *stubDNS) FlushCache() int {
	s.flushes++
	return 3
}

func newDNSServer(t *testing.T, d DNSQuerier) *httptest.Server {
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
	if d != nil {
		s.SetDNS(d)
	}
	ts := httptest.NewServer(s.srv.Handler)
	t.Cleanup(ts.Close)
	return ts
}

func getAuthed(t *testing.T, url string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		t.Fatalf("建请求失败: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+testSecret)
	return do(t, req)
}

func postAuthed(t *testing.T, url string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, url, nil)
	if err != nil {
		t.Fatalf("建请求失败: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+testSecret)
	return do(t, req)
}

// GET /dns/query：结构与 mihomo 对齐，data 用字符串。
func TestDNSQueryOK(t *testing.T) {
	st := &stubDNS{ans: []dnsx.Answer{
		{Name: "www.example.com", Type: dnsx.TypeA, TTL: 60, IP: netip.MustParseAddr("93.184.216.34")},
		{Name: "www.example.com", Type: dnsx.TypeCNAME, TTL: 60, CNAME: "edge.example.net"},
	}}
	ts := newDNSServer(t, st)
	resp := getAuthed(t, ts.URL+"/dns/query?name=www.example.com&type=A")
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("状态码应为 200，实际 %d", resp.StatusCode)
	}
	var body struct {
		Status   int
		Question []map[string]any
		Answer   []struct {
			Name string
			Type uint16
			TTL  uint32
			Data string
		}
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("解析响应失败: %v", err)
	}
	if len(body.Answer) != 2 {
		t.Fatalf("应有 2 条记录，实际 %d", len(body.Answer))
	}
	if body.Answer[0].Data != "93.184.216.34" {
		t.Fatalf("A 记录的 data 应为 IP 字符串，实际 %q", body.Answer[0].Data)
	}
	if body.Answer[1].Data != "edge.example.net" {
		t.Fatalf("CNAME 记录的 data 应为域名，实际 %q", body.Answer[1].Data)
	}
	if st.lastName != "www.example.com" || st.lastType != dnsx.TypeA {
		t.Fatalf("传给引擎的参数不对: %q %d", st.lastName, st.lastType)
	}
}

// 参数缺失/不支持的类型/引擎报错都要是 400，且带可读原因。
func TestDNSQueryBadRequests(t *testing.T) {
	ts := newDNSServer(t, &stubDNS{})
	for _, u := range []string{
		"/dns/query",
		"/dns/query?name=example.com&type=MX",
	} {
		resp := getAuthed(t, ts.URL+u)
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("%s 应返回 400，实际 %d", u, resp.StatusCode)
		}
		resp.Body.Close()
	}
	// 没注入引擎
	ts2 := newDNSServer(t, nil)
	resp := getAuthed(t, ts2.URL+"/dns/query?name=example.com")
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("没有引擎时应返回 400，实际 %d", resp.StatusCode)
	}
	// 引擎报错
	ts3 := newDNSServer(t, &stubDNS{err: errors.New("全部上游失败")})
	resp3 := getAuthed(t, ts3.URL+"/dns/query?name=bad.example")
	defer resp3.Body.Close()
	if resp3.StatusCode != http.StatusBadRequest {
		t.Fatalf("引擎报错时应返回 400，实际 %d", resp3.StatusCode)
	}
}

func TestDNSQueryTypeNames(t *testing.T) {
	cases := map[string]uint16{"": dnsx.TypeA, "a": dnsx.TypeA, "AAAA": dnsx.TypeAAAA, "cname": dnsx.TypeCNAME}
	for name, want := range cases {
		got, ok := qtypeByName(name)
		if !ok || got != want {
			t.Fatalf("qtypeByName(%q) = %d,%v", name, got, ok)
		}
	}
	if _, ok := qtypeByName("TXT"); ok {
		t.Fatal("TXT 不该被支持")
	}
}

// POST /cache/dns/flush：204 + 引擎被调一次。
func TestFlushDNSCache(t *testing.T) {
	st := &stubDNS{}
	ts := newDNSServer(t, st)
	resp := postAuthed(t, ts.URL+"/cache/dns/flush")
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("状态码应为 204，实际 %d", resp.StatusCode)
	}
	if st.flushes != 1 {
		t.Fatalf("FlushCache 应被调 1 次，实际 %d", st.flushes)
	}
	// 没注入引擎
	ts2 := newDNSServer(t, nil)
	resp2 := postAuthed(t, ts2.URL+"/cache/dns/flush")
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusBadRequest {
		t.Fatalf("没有引擎时应返回 400，实际 %d", resp2.StatusCode)
	}
}
