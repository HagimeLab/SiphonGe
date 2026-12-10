package api

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/HagimeLab/SiphonGe/internal/config"
	"github.com/HagimeLab/SiphonGe/internal/logbuf"
	"github.com/HagimeLab/SiphonGe/internal/outbound"
	"github.com/HagimeLab/SiphonGe/internal/router"
	"github.com/HagimeLab/SiphonGe/internal/track"
)

const testSecret = "sek"

type stubTraffic struct{}

func (stubTraffic) Snapshot() (int64, int64, int64) { return 0, 0, 0 }

// newTestServer 起一个只有 DIRECT/REJECT 的最小路由 + API，不需要任何真实节点。
func newTestServer(t *testing.T) *httptest.Server {
	t.Helper()
	ts, _ := newServer(t, &config.Config{
		Mode:        "rule",
		ProxyGroups: []config.ProxyGroup{{Name: "P", Type: "select", Proxies: []string{"DIRECT", "REJECT"}}},
	})
	return ts
}

func newServer(t *testing.T, cfg *config.Config) (*httptest.Server, *router.Router) {
	t.Helper()
	r, err := router.New(cfg, nil)
	if err != nil {
		t.Fatalf("建路由失败: %v", err)
	}
	t.Cleanup(func() { _ = r.Close() })

	s := New("127.0.0.1:0", testSecret, r, cfg, stubTraffic{})
	ts := httptest.NewServer(s.srv.Handler)
	t.Cleanup(ts.Close)
	return ts, r
}

func authReq(t *testing.T, method, url string) *http.Request {
	t.Helper()
	req, err := http.NewRequest(method, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+testSecret)
	return req
}

func do(t *testing.T, req *http.Request) *http.Response {
	t.Helper()
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("请求失败: %v", err)
	}
	return resp
}

func wsURL(ts *httptest.Server, path string) string {
	return "ws" + strings.TrimPrefix(ts.URL, "http") + path
}

func TestConnectionsSnapshot(t *testing.T) {
	ts := newTestServer(t)
	tr := track.Default()
	tr.CloseAll()
	t.Cleanup(func() { tr.CloseAll() })

	c := tr.Add(track.Meta{
		Network: "tcp", Type: "Socks5",
		SrcIP: "127.0.0.1", SrcPort: 1234,
		DstIP: "1.1.1.1", DstPort: 443, Host: "example.com",
		Decision: track.Decision{
			Rule: "DOMAIN-SUFFIX", RulePayload: "example.com",
			Target: "P", Chains: []string{"P", "DIRECT"},
		},
	}, nil)
	c.AddUp(10)
	c.AddDown(20)

	resp := do(t, authReq(t, "GET", ts.URL+"/connections"))
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("状态码应为 200，实际 %d", resp.StatusCode)
	}

	var snap connSnapshot
	if err := json.NewDecoder(resp.Body).Decode(&snap); err != nil {
		t.Fatalf("解析失败: %v", err)
	}
	if len(snap.Connections) != 1 {
		t.Fatalf("应有 1 条连接，实际 %d", len(snap.Connections))
	}
	it := snap.Connections[0]
	if it.ID != c.ID() {
		t.Fatalf("id 不匹配: %s vs %s", it.ID, c.ID())
	}
	if it.Metadata.Host != "example.com" || it.Metadata.Type != "Socks5" || it.Metadata.Network != "tcp" {
		t.Fatalf("metadata 错误: %+v", it.Metadata)
	}
	if it.Metadata.SourcePort != "1234" || it.Metadata.DestinationPort != "443" {
		t.Fatalf("端口应以字符串给出: %+v", it.Metadata)
	}
	if it.Rule != "DOMAIN-SUFFIX" || it.RulePayload != "example.com" || it.RuleTarget != "P" {
		t.Fatalf("规则信息错误: %+v", it)
	}
	if len(it.Chains) != 2 || it.Chains[0] != "P" || it.Chains[1] != "DIRECT" {
		t.Fatalf("链路错误: %v", it.Chains)
	}
	if it.Upload != 10 || it.Download != 20 {
		t.Fatalf("字节数错误: up=%d down=%d", it.Upload, it.Download)
	}
	if snap.UploadTotal < 10 || snap.DownloadTotal < 20 {
		t.Fatalf("累计流量错误: %+v", snap)
	}
	if it.Start == "" {
		t.Fatal("start 不能为空")
	}
}

func TestConnectionsDelete(t *testing.T) {
	ts := newTestServer(t)
	tr := track.Default()
	tr.CloseAll()
	t.Cleanup(func() { tr.CloseAll() })

	c1 := tr.Add(track.Meta{Network: "tcp"}, nil)
	c2 := tr.Add(track.Meta{Network: "tcp"}, nil)

	resp := do(t, authReq(t, "DELETE", ts.URL+"/connections/"+c1.ID()))
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("删除应返回 204，实际 %d", resp.StatusCode)
	}
	if tr.Len() != 1 {
		t.Fatalf("应剩 1 条，实际 %d", tr.Len())
	}

	// 重复删除同一条：404，且不能影响剩下的连接。
	resp = do(t, authReq(t, "DELETE", ts.URL+"/connections/"+c1.ID()))
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("重复删除应返回 404，实际 %d", resp.StatusCode)
	}
	if tr.Len() != 1 {
		t.Fatalf("不该动到别的连接，实际 %d", tr.Len())
	}

	resp = do(t, authReq(t, "DELETE", ts.URL+"/connections"))
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("全部关闭应返回 204，实际 %d", resp.StatusCode)
	}
	if tr.Len() != 0 {
		t.Fatalf("应全部关闭，剩 %d", tr.Len())
	}
	_ = c2
}

func TestAuthHeaderAndToken(t *testing.T) {
	ts := newTestServer(t)

	resp, err := http.Get(ts.URL + "/version")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("无凭据应 401，实际 %d", resp.StatusCode)
	}

	// 浏览器发 WebSocket 带不了自定义头，必须允许 query 里的 token。
	resp, err = http.Get(ts.URL + "/version?token=" + testSecret)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("query token 应通过，实际 %d", resp.StatusCode)
	}
}

func TestLogsHistoryAndLevel(t *testing.T) {
	ts := newTestServer(t)
	lb := logbuf.Default()
	_, _ = lb.Write([]byte("marker-info-line\n"))
	_, _ = lb.Write([]byte("marker-失败-line\n"))

	// /logs 是长连接（补完历史后继续跟随），所以必须给客户端设超时，
	// 否则历史读完就永远阻塞在下一行上。
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(authReq(t, "GET", ts.URL+"/logs?level=error"))
	if err != nil {
		t.Fatalf("请求失败: %v", err)
	}
	defer resp.Body.Close()
	br := bufio.NewReader(resp.Body)

	sawErr, sawInfo := false, false
	for i := 0; i < 2000; i++ {
		line, err := br.ReadString('\n')
		if err != nil {
			break // 超时或连接结束：历史已经读完
		}
		var e logbuf.Entry
		if json.Unmarshal([]byte(strings.TrimSpace(line)), &e) != nil {
			continue
		}
		if strings.Contains(e.Payload, "marker-失败-line") {
			sawErr = true
			if e.Level != logbuf.LevelError {
				t.Fatalf("含「失败」的行应判为 error，实际 %s", e.Level)
			}
		}
		if strings.Contains(e.Payload, "marker-info-line") {
			sawInfo = true
		}
	}
	if !sawErr {
		t.Fatal("历史里应能读到 error 行")
	}
	if sawInfo {
		t.Fatal("?level=error 不应返回 info 行")
	}
}

func TestLogsWebSocket(t *testing.T) {
	ts := newTestServer(t)
	c, _, err := websocket.DefaultDialer.Dial(wsURL(ts, "/logs?token="+testSecret), nil)
	if err != nil {
		t.Fatalf("WS 握手失败: %v", err)
	}
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))

	// WS 只推后续日志，而订阅发生在升级之后：握手返回时可能还没订阅上，
	// 所以持续写、持续读，不能"写一次就断言"。
	lb := logbuf.Default()
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		tk := time.NewTicker(50 * time.Millisecond)
		defer tk.Stop()
		for {
			select {
			case <-stop:
				return
			case <-tk.C:
				_, _ = lb.Write([]byte("ws-marker-line\n"))
			}
		}
	}()

	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		var e logbuf.Entry
		if err := c.ReadJSON(&e); err != nil {
			t.Fatalf("读 WS 失败: %v", err)
		}
		if strings.Contains(e.Payload, "ws-marker-line") {
			return
		}
	}
	t.Fatal("WS 上没收到新写入的日志")
}

func TestConnectionsWebSocket(t *testing.T) {
	ts := newTestServer(t)
	tr := track.Default()
	tr.CloseAll()
	t.Cleanup(func() { tr.CloseAll() })
	tr.Add(track.Meta{Network: "tcp", Type: "TUN", Host: "ws.example"}, nil)

	c, _, err := websocket.DefaultDialer.Dial(wsURL(ts, "/connections?token="+testSecret), nil)
	if err != nil {
		t.Fatalf("WS 握手失败: %v", err)
	}
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))

	var snap connSnapshot
	if err := c.ReadJSON(&snap); err != nil {
		t.Fatalf("读 WS 失败: %v", err)
	}
	if len(snap.Connections) != 1 || snap.Connections[0].Metadata.Host != "ws.example" {
		t.Fatalf("WS 快照内容错误: %+v", snap)
	}
}

// fakeSocks5 起一个只做握手的 SOCKS5 服务：握手成功就算"这个节点可用"。
//
// 不能拿 DIRECT 测本地监听：SiphonGe 的直连拨号绑物理网卡（防 TUN 回环），拨不通 127.0.0.1。
func fakeSocks5(t *testing.T) (host string, port int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 300)
				// 问候：VER NMETHODS METHODS...
				if _, err := io.ReadFull(c, buf[:2]); err != nil {
					return
				}
				if _, err := io.ReadFull(c, buf[:int(buf[1])]); err != nil {
					return
				}
				if _, err := c.Write([]byte{0x05, 0x00}); err != nil {
					return
				}
				// 请求：VER CMD RSV ATYP ADDR PORT
				if _, err := io.ReadFull(c, buf[:4]); err != nil {
					return
				}
				switch buf[3] {
				case 0x01:
					_, _ = io.ReadFull(c, buf[:4+2])
				case 0x03:
					if _, err := io.ReadFull(c, buf[:1]); err != nil {
						return
					}
					_, _ = io.ReadFull(c, buf[:int(buf[0])+2])
				case 0x04:
					_, _ = io.ReadFull(c, buf[:16+2])
				default:
					return
				}
				_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
				_, _ = io.Copy(io.Discard, c)
			}(c)
		}
	}()

	h, p, _ := net.SplitHostPort(ln.Addr().String())
	pi, err := strconv.Atoi(p)
	if err != nil {
		t.Fatal(err)
	}
	return h, pi
}

func TestGroupDelay(t *testing.T) {
	host, port := fakeSocks5(t)
	ts, r := newServer(t, &config.Config{
		Mode:    "rule",
		Proxies: []config.Proxy{{Name: "N1", Type: "socks5", Server: host, Port: port}},
		ProxyGroups: []config.ProxyGroup{
			{Name: "P", Type: "select", Proxies: []string{"N1", "REJECT"}},
		},
	})

	// 出站默认用绑物理网卡的拨号器（防 TUN 回环），拨不通 127.0.0.1；
	// 这里用 dialer-proxy 的注入口换成普通拨号，只为让测试跑在本地。
	ob, ok := r.Nodes()["N1"]
	if !ok {
		t.Fatal("路由里没有 N1")
	}
	if err := outbound.SetDialer(ob, func(ctx context.Context, network, addr string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}); err != nil {
		t.Fatalf("注入拨号器失败: %v", err)
	}

	// 假 SOCKS5 接受任何目标地址，所以探测 URL 用什么都能握手成功。
	u := ts.URL + "/group/P/delay?url=http://example.com/&timeout=3000"
	resp := do(t, authReq(t, "GET", u))
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("状态码应为 200，实际 %d", resp.StatusCode)
	}

	var m map[string]int64
	if err := json.NewDecoder(resp.Body).Decode(&m); err != nil {
		t.Fatalf("解析失败: %v", err)
	}
	if _, ok := m["N1"]; !ok {
		t.Fatalf("结果里缺 N1: %v", m)
	}
	if _, ok := m["REJECT"]; !ok {
		t.Fatalf("结果里缺 REJECT: %v", m)
	}
	if m["N1"] <= 0 {
		t.Fatalf("N1 应能握手成功（延迟 > 0），实际 %d", m["N1"])
	}
	if m["REJECT"] != 0 {
		t.Fatalf("REJECT 应测不通（0），实际 %d", m["REJECT"])
	}

	// 不存在的组应报错而不是 200。
	resp2 := do(t, authReq(t, "GET", ts.URL+"/group/不存在/delay"))
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusBadRequest {
		t.Fatalf("未知分组应 400，实际 %d", resp2.StatusCode)
	}
}

func TestProxiesUDPFlag(t *testing.T) {
	ts := newTestServer(t)
	resp := do(t, authReq(t, "GET", ts.URL+"/proxies"))
	defer resp.Body.Close()

	var out struct {
		Proxies map[string]proxyInfo `json:"proxies"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("解析失败: %v", err)
	}
	if !out.Proxies["DIRECT"].UDP {
		t.Fatal("DIRECT 应标 udp=true")
	}
	if out.Proxies["REJECT"].UDP {
		t.Fatal("REJECT 不应标 udp")
	}
}
