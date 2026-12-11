package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"

	"github.com/HagimeLab/SiphonGe/internal/logbuf"
	"github.com/HagimeLab/SiphonGe/internal/track"
)

// wsUpgrader 把 /traffic、/memory、/logs、/connections 升级成 WebSocket。
//
// 面板（yacd / metacubexd / zashboard）默认走 WS；保留原来的 chunked / 一次性 JSON
// 是为了让 curl 和脚本还能直接读。CheckOrigin 放开：鉴权靠 Bearer/token，不靠同源。
var wsUpgrader = websocket.Upgrader{
	ReadBufferSize:  1024,
	WriteBufferSize: 4096,
	CheckOrigin:     func(*http.Request) bool { return true },
}

func isWS(r *http.Request) bool {
	return strings.EqualFold(r.Header.Get("Upgrade"), "websocket")
}

// upgrade 升级连接，并起一个读协程专门用来感知对端关闭。
//
// 返回 err 时 gorilla 已经写过 HTTP 错误响应，handler 直接收尾即可。
func upgrade(w http.ResponseWriter, r *http.Request) (*websocket.Conn, error) {
	c, err := wsUpgrader.Upgrade(w, r, nil)
	if err != nil {
		return nil, err
	}
	go func() {
		for {
			if _, _, err := c.ReadMessage(); err != nil {
				_ = c.Close()
				return
			}
		}
	}()
	return c, nil
}

func writeWS(c *websocket.Conn, v any) error {
	// 写超时不能省：面板卡住时没有 deadline 会让这个协程永远挂着。
	_ = c.SetWriteDeadline(time.Now().Add(10 * time.Second))
	return c.WriteJSON(v)
}

// ---- /connections ----

type connMetadata struct {
	Network         string `json:"network"`
	Type            string `json:"type"`
	SourceIP        string `json:"sourceIP"`
	DestinationIP   string `json:"destinationIP"`
	SourcePort      string `json:"sourcePort"`
	DestinationPort string `json:"destinationPort"`
	Host            string `json:"host"`
	SpecialProxy    string `json:"specialProxy"`
}

type connItem struct {
	ID            string       `json:"id"`
	Metadata      connMetadata `json:"metadata"`
	Upload        int64        `json:"upload"`
	Download      int64        `json:"download"`
	UploadSpeed   int64        `json:"uploadSpeed"`
	DownloadSpeed int64        `json:"downloadSpeed"`
	Start         string       `json:"start"`
	Chains        []string     `json:"chains"`
	Rule          string       `json:"rule"`
	RulePayload   string       `json:"rulePayload"`
	RuleTarget    string       `json:"ruleTarget"`
	DialerProxy   string       `json:"dialerProxy"`
}

type connSnapshot struct {
	DownloadTotal int64      `json:"downloadTotal"`
	UploadTotal   int64      `json:"uploadTotal"`
	Memory        int64      `json:"memory"`
	Connections   []connItem `json:"connections"`
}

func (s *Server) connSnapshot() connSnapshot {
	up, down := track.Default().Totals()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)

	items := track.Default().Snapshot()
	out := connSnapshot{
		DownloadTotal: down,
		UploadTotal:   up,
		Memory:        int64(ms.HeapInuse),
		Connections:   make([]connItem, 0, len(items)),
	}
	for _, it := range items {
		m := it.Meta
		chains := m.Chains
		if chains == nil {
			chains = []string{}
		}
		out.Connections = append(out.Connections, connItem{
			ID: it.ID,
			Metadata: connMetadata{
				Network:         m.Network,
				Type:            m.Type,
				SourceIP:        m.SrcIP,
				DestinationIP:   m.DstIP,
				SourcePort:      strconv.Itoa(int(m.SrcPort)),
				DestinationPort: strconv.Itoa(int(m.DstPort)),
				Host:            m.Host,
			},
			Upload:        it.Upload,
			Download:      it.Download,
			UploadSpeed:   it.UpSpeed,
			DownloadSpeed: it.DownSpeed,
			Start:         it.Start.Format(time.RFC3339Nano),
			Chains:        chains,
			Rule:          m.Rule,
			RulePayload:   m.RulePayload,
			RuleTarget:    m.Target,
			DialerProxy:   m.DialerProxy,
		})
	}
	return out
}

// getConnections：一次性 JSON，或者 WS 下每秒推一份完整快照（mihomo 的行为）。
func (s *Server) getConnections(w http.ResponseWriter, r *http.Request) error {
	if !isWS(r) {
		return json.NewEncoder(w).Encode(s.connSnapshot())
	}

	c, err := upgrade(w, r)
	if err != nil {
		return nil
	}
	defer c.Close()

	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		if err := writeWS(c, s.connSnapshot()); err != nil {
			return nil
		}
		select {
		case <-r.Context().Done():
			return nil
		case <-tick.C:
		}
	}
}

func (s *Server) closeAllConnections(w http.ResponseWriter, r *http.Request) error {
	track.Default().CloseAll()
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Server) closeConnection(w http.ResponseWriter, r *http.Request) error {
	if !track.Default().Close(r.PathValue("id")) {
		writeJSON(w, http.StatusNotFound, map[string]string{"message": "连接不存在或已关闭"})
		return nil
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// ---- /logs ----

// streamLogs：WS 只推后续日志（面板行为）；非 WS 先补历史再跟随，NDJSON + chunked。
//
// level 过滤是"不低于"：?level=warning 只给 warning 与 error。
func (s *Server) streamLogs(w http.ResponseWriter, r *http.Request) error {
	level := r.URL.Query().Get("level")
	if level == "" {
		level = logbuf.LevelInfo
	}

	if isWS(r) {
		c, err := upgrade(w, r)
		if err != nil {
			return nil
		}
		defer c.Close()

		id, ch := logbuf.Default().Subscribe()
		defer logbuf.Default().Unsubscribe(id)
		for {
			select {
			case <-r.Context().Done():
				return nil
			case e, ok := <-ch:
				if !ok {
					return nil
				}
				if !logbuf.AtLeast(e.Level, level) {
					continue
				}
				if err := writeWS(c, e); err != nil {
					return nil
				}
			}
		}
	}

	flusher, ok := w.(http.Flusher)
	if !ok {
		return fmt.Errorf("不支持流式响应")
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)

	// 先订阅再补历史：反过来会漏掉中间那几条（宁可重复，不漏）。
	id, ch := logbuf.Default().Subscribe()
	defer logbuf.Default().Unsubscribe(id)

	enc := json.NewEncoder(w)
	for _, e := range logbuf.Default().Snapshot() {
		if !logbuf.AtLeast(e.Level, level) {
			continue
		}
		if err := enc.Encode(e); err != nil {
			return nil
		}
	}
	flusher.Flush()

	for {
		select {
		case <-r.Context().Done():
			return nil
		case e, ok := <-ch:
			if !ok {
				return nil
			}
			if !logbuf.AtLeast(e.Level, level) {
				continue
			}
			if err := enc.Encode(e); err != nil {
				return nil
			}
			flusher.Flush()
		}
	}
}

// ---- /group/{name}/delay ----

// groupDelay 并发测一个组里所有成员的延迟，返回 {成员名: 毫秒}，失败的成员是 0。
func (s *Server) groupDelay(w http.ResponseWriter, r *http.Request) error {
	name := r.PathValue("name")
	g, ok := s.r.Group(name)
	if !ok {
		return fmt.Errorf("%q 不是策略组", name)
	}
	rawURL := r.URL.Query().Get("url")
	if rawURL == "" {
		rawURL = "http://www.gstatic.com/generate_204"
	}
	host, err := hostFromURL(rawURL)
	if err != nil {
		return err
	}
	timeout := 5000
	if v := r.URL.Query().Get("timeout"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			timeout = n
		}
	}
	d := time.Duration(timeout) * time.Millisecond

	out := make(map[string]int64, len(g.Members))
	var mu sync.Mutex
	sem := make(chan struct{}, 16)
	var wg sync.WaitGroup
	for _, member := range g.Members {
		wg.Add(1)
		go func(m string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			ms := s.probeMember(r.Context(), m, host, d)
			mu.Lock()
			out[m] = ms
			mu.Unlock()
		}(member)
	}
	wg.Wait()
	return json.NewEncoder(w).Encode(out)
}

func (s *Server) probeMember(ctx context.Context, name, host string, timeout time.Duration) int64 {
	ls := s.r.ResolveLease(name)
	if ls.OB == nil {
		return 0
	}
	defer ls.Release()

	dctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	start := time.Now()
	conn, err := ls.OB.Dial(dctx, "tcp", host)
	if err != nil {
		return 0
	}
	conn.Close()
	return msSince(start)
}

// msSince 把耗时折成毫秒，成功但不足 1 毫秒时按 1 算。
//
// 否则"0"会有歧义：面板分不清是"探测失败"还是"本地节点太快"。
func msSince(start time.Time) int64 {
	ms := time.Since(start).Milliseconds()
	if ms < 1 {
		return 1
	}
	return ms
}
