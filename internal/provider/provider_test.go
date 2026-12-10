package provider

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/HagimeLab/SiphonGe/internal/config"
)

const airYAML = `proxies:
  - {name: "香港-01", type: ss, server: 1.1.1.1, port: 8388, cipher: aes-128-gcm, password: x}
  - {name: "香港-02", type: ss, server: 1.1.1.2, port: 8388, cipher: aes-128-gcm, password: x}
  - {name: "美国-01", type: ss, server: 1.1.1.3, port: 8388, cipher: aes-128-gcm, password: x}
`

func TestHTTPProviderBootstrapAndApply(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, airYAML)
	}))
	defer srv.Close()

	dir := t.TempDir()
	cfg := mustParse(t, fmt.Sprintf(`
proxies:
  - {name: "本地-01", type: ss, server: 9.9.9.9, port: 8388, cipher: aes-128-gcm, password: x}
proxy-providers:
  air:
    type: http
    url: %q
    interval: 3600
    filter: "香港"
proxy-groups:
  - {name: "🚀节点选择", type: select, use: [air]}
  - {name: "全部", type: select, include-all: true}
rules:
  - MATCH,🚀节点选择
`, srv.URL))

	m := New(cfg.ProxyProviders, dir, t.Logf)
	if got := m.Bootstrap(context.Background()); got != 2 {
		t.Fatalf("Bootstrap 应拉到 2 个节点（filter=香港），实际 %d", got)
	}
	if added := m.Apply(cfg); added != 2 {
		t.Fatalf("注入节点数应为 2，实际 %d", added)
	}
	if len(cfg.Proxies) != 3 {
		t.Fatalf("配置节点应为 3（本地 + 2 个 provider），实际 %d: %v", len(cfg.Proxies), names(cfg.Proxies))
	}

	g := cfg.ProxyGroups[0]
	if len(g.Proxies) != 2 || g.Proxies[0] != "香港-01" || g.Proxies[1] != "香港-02" {
		t.Fatalf("use 未正确展开: %v", g.Proxies)
	}
	all := cfg.ProxyGroups[1]
	if len(all.Proxies) != 3 {
		t.Fatalf("include-all 应含 3 个节点，实际 %v", all.Proxies)
	}

	// 缓存必须落盘，否则下次启动又要等网络
	if _, err := os.Stat(filepath.Join(dir, "providers", "air.yaml")); err != nil {
		t.Fatalf("provider 缓存未写入: %v", err)
	}
}

func TestCacheFallbackWhenServerDown(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, airYAML)
	}))
	dir := t.TempDir()
	specs := map[string]config.ProxyProvider{
		"air": {Type: "http", URL: srv.URL},
	}
	m := New(specs, dir, t.Logf)
	if got := m.Bootstrap(context.Background()); got != 3 {
		t.Fatalf("首次应拉到 3 个节点，实际 %d", got)
	}
	srv.Close() // 服务挂了：必须靠缓存继续工作，而不是把节点表清空

	m2 := New(specs, dir, t.Logf)
	if got := m2.Bootstrap(context.Background()); got != 3 {
		t.Fatalf("服务不可用时应从缓存读 3 个节点，实际 %d", got)
	}
}

func TestFileProviderAndBase64Body(t *testing.T) {
	dir := t.TempDir()
	// base64 分享链接形态：机场 provider 也可能是这个格式
	uris := "ss://YWVzLTEyOC1nY206eA@1.1.1.4:8388#新加坡-01\nss://YWVzLTEyOC1nY206eA@1.1.1.5:8388#新加坡-02\n"
	src := filepath.Join(dir, "air.txt")
	if err := os.WriteFile(src, []byte(base64.StdEncoding.EncodeToString([]byte(uris))), 0o644); err != nil {
		t.Fatal(err)
	}

	specs := map[string]config.ProxyProvider{"air": {Type: "file", Path: src}}
	m := New(specs, dir, t.Logf)
	if got := m.Bootstrap(context.Background()); got != 2 {
		t.Fatalf("file 型 provider 应解析 2 个节点，实际 %d", got)
	}
	cfg := &config.Config{}
	if added := m.Apply(cfg); added != 2 {
		t.Fatalf("注入应为 2，实际 %d", added)
	}
}

func TestNameConflictGetsProviderSuffix(t *testing.T) {
	dir := t.TempDir()
	body := `proxies:
  - {name: "重名", type: ss, server: 2.2.2.2, port: 1, cipher: aes-128-gcm, password: x}
`
	pa := filepath.Join(dir, "a.yaml")
	pb := filepath.Join(dir, "b.yaml")
	os.WriteFile(pa, []byte(body), 0o644)
	os.WriteFile(pb, []byte(body), 0o644)

	specs := map[string]config.ProxyProvider{
		"a": {Type: "file", Path: pa},
		"b": {Type: "file", Path: pb},
	}
	m := New(specs, dir, t.Logf)
	m.Bootstrap(context.Background())

	cfg := &config.Config{ProxyGroups: []config.ProxyGroup{
		{Name: "g", Type: "select", Use: []string{"a", "b"}},
	}}
	m.Apply(cfg)
	if len(cfg.Proxies) != 2 {
		t.Fatalf("重名节点不应被丢弃，实际 %d: %v", len(cfg.Proxies), names(cfg.Proxies))
	}
	if cfg.Proxies[0].Name != "重名" || cfg.Proxies[1].Name != "重名 [b]" {
		t.Fatalf("后缀命名不符合预期: %s / %s", cfg.Proxies[0].Name, cfg.Proxies[1].Name)
	}
	if len(cfg.ProxyGroups[0].Proxies) != 2 {
		t.Fatalf("组应含两个同名节点: %v", cfg.ProxyGroups[0].Proxies)
	}
}

func TestApplyIsIdempotent(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "p.yaml")
	os.WriteFile(src, []byte(airYAML), 0o644)
	specs := map[string]config.ProxyProvider{"p": {Type: "file", Path: src}}
	m := New(specs, dir, t.Logf)
	m.Bootstrap(context.Background())

	cfg := &config.Config{ProxyGroups: []config.ProxyGroup{{Name: "g", Type: "select", Use: []string{"p"}}}}
	m.Apply(cfg)
	first := len(cfg.Proxies)
	m.Apply(cfg) // 对同一份配置重复注入（热重载路径异常时会发生）
	if len(cfg.Proxies) != first {
		t.Fatalf("重复 Apply 导致节点累加: %d → %d", first, len(cfg.Proxies))
	}
	if len(cfg.ProxyGroups[0].Proxies) != first {
		t.Fatalf("重复 Apply 导致组成员累加: %v", cfg.ProxyGroups[0].Proxies)
	}
}

func mustParse(t *testing.T, s string) *config.Config {
	t.Helper()
	c, err := config.Parse([]byte(s))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func names(ps []config.Proxy) []string {
	out := make([]string, 0, len(ps))
	for _, p := range ps {
		out = append(out, p.Name)
	}
	return out
}
