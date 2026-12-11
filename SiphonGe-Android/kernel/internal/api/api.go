// Package api 实现与 mihomo 兼容的 external-controller REST 接口，
// 目的是直接复用 yacd / metacubexd / zashboard 等成熟面板。
package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/HagimeLab/SiphonGe/internal/config"
	"github.com/HagimeLab/SiphonGe/internal/dnsx"
	"github.com/HagimeLab/SiphonGe/internal/outbound"
	"github.com/HagimeLab/SiphonGe/internal/provider"
	"github.com/HagimeLab/SiphonGe/internal/router"
)

// Traffic 提供实时流量与连接数。
type Traffic interface {
	Snapshot() (up, down, active int64)
}

// TUNController 由上层注入，承接 PATCH /configs 里的 tun.enable 开关。
//
// 之所以放在接口后面：API 包不该直接依赖 wintun/管理员权限那一套，
// 单测里用一个假实现就能覆盖"开、关、重复开、非法报文"四种情况。
type TUNController interface {
	SetTUNEnable(on bool) error
	TUNEnabled() bool
	TUNDevice() string
}

// TUNFDReplacer 由上层注入，承接 PUT /tun/fd：Android 换网时 VpnService 重新
// establish() 拿到新 fd，壳把它塞进来做"不拆栈的热替换"（在跑的长连接不断）。
//
// 与 TUNController 分开：只有"设备是外部注入 fd"的形态（Android）才有意义，
// 没注入时接口返回 501，而不是假装换了。
type TUNFDReplacer interface {
	// ReplaceTunFD 换成新 fd；新 fd 不可用时旧设备必须继续工作并返回错误。
	// reset 为真时顺带断开全部在途连接：换网后旧路径上的出站 socket 已成死链，
	// 留着只会让应用干等超时；同网重建 fd（改 MTU/黑白名单）时应传 false。
	ReplaceTunFD(fd int, reset bool) error
	// TunFDGen 返回当前设备代，壳据此判断重复上报。
	TunFDGen() uint64
}

// NetworkResetter 由上层注入，承接 POST /network/reset。
//
// 与 PUT /tun/fd 的 reset 分开：那个绑在"换 fd"上（Android VpnService 才用），
// 而手机从 Wi-Fi 切蜂窝、笔记本换网卡、甚至同一个 fd 换了底层网络，都只需要
// "把出站的持久连接赶回新网络"，不需要动 TUN 设备。
type NetworkResetter interface {
	// ResetNetwork 断开在途连接 + 清出站持久连接 + 清 DNS 缓存。
	// 返回 (断开的连接数, 被重置的出站数)。
	ResetNetwork() (closed int, reset int)
}

// InboundControl 由上层注入，承接 PATCH /configs 里的 mixed-port / allow-lan / bind-address。
//
// 语义是"换监听器"而不是"换配置"：Rebind 失败必须保持旧监听器继续服务，
// 否则面板上改错一个端口就会把正在上网的连接全掐掉。
type InboundControl interface {
	Rebind(addr string) error
	Addr() string
}

// FakeIPFlusher 由上层注入，承接 POST /cache/fakeip/flush。
//
// 单独一个接口而不是塞进 TUNController：不是所有运行形态都有 fake-ip（Mixed-only、
// Android 壳未注入），没注入时接口返回明确的 400，而不是假装成功。
type FakeIPFlusher interface {
	FlushFakeIP() (int, error)
}

// DNSQuerier 由上层注入，承接 GET /dns/query 与 POST /cache/dns/flush。
//
// 用接口而不是直接依赖 dnsx.Engine：API 包只需要"能查一条、能清缓存"，
// 单测里给个假实现就能覆盖四种响应形态，不必起真上游。
type DNSQuerier interface {
	Query(ctx context.Context, name string, qtype uint16) ([]dnsx.Answer, int, error)
	FlushCache() int
	CacheLen() int
}

type Server struct {
	r       *router.Router
	cfg     *config.Config
	secret  string
	traffic Traffic
	srv     *http.Server

	// reload 由上层注入（负责重新读盘、编译、原子切换）。
	// 为 nil 时 PUT /configs 返回 501，其余接口不受影响。
	reload func(path string, force bool) error

	// prov 是 proxy-providers 管理器；为 nil 时 /providers 系列返回空表。
	prov *provider.Manager

	// rules 是 rule-providers 管理器；为 nil 时 /providers/rules 返回空表。
	rules *provider.RuleManager

	// onReady 在监听成功后回调，供上层打"已监听"日志（bind 失败时不会触发）。
	onReady func(net.Addr)

	// tuns 非空时，PATCH /configs 里的 tun.enable 才可运行期起停 TUN。
	tuns TUNController

	// fdswap 非空时，PUT /tun/fd 才能热替换 TUN 设备（Android VpnService 换网）。
	fdswap TUNFDReplacer

	// netreset 非空时，POST /network/reset 才能把出站赶回新网络（不涉及 fd）。
	netreset NetworkResetter

	// fake 非空时，POST /cache/fakeip/flush 才能清 fake-ip 映射。
	fake FakeIPFlusher

	// dns 非空时，GET /dns/query 与 POST /cache/dns/flush 可用。
	dns DNSQuerier

	// inc 非空时，PATCH /configs 里的 mixed-port / allow-lan / bind-address 才可热改监听器。
	inc InboundControl

	// 运行期监听参数（改了端口之后 GET /configs 要反映真实值）。
	// 不能直接写 cfg：cfg 被路由快照共享，并发读写是数据竞争。
	mixMu    sync.Mutex
	mixPort  int
	allowLan bool
	bindAddr string

	// onPortChange 在监听地址切换成功后回调（参数为旧的/新的 "host:port"）。
	// 用 hook 而不是直接调系统代理：API 包不该掺 Windows 注册表那套。
	onPortChange func(oldAddr, newAddr string)
}

// defaultAPIAddr 是没配 external-controller 时的默认监听地址。
const defaultAPIAddr = "127.0.0.1:9090"

// normalizeAddr 把 external-controller / -api 的各种写法统一成 host:port。
//
// 面板与命令行经常只给端口（`-api 9095`、`external-controller: 9095`），原样交给
// net.Listen 会得到 "missing port in address"，结果是**整个 API 起不来**；
// 只给 ":9095" 又会监听 0.0.0.0 把控制面暴露到局域网。这里统一收成回环地址。
func normalizeAddr(addr string) string {
	addr = strings.TrimSpace(addr)
	switch {
	case addr == "":
		return defaultAPIAddr
	case strings.HasPrefix(addr, ":"):
		return "127.0.0.1" + addr
	case !strings.Contains(addr, ":"):
		return "127.0.0.1:" + addr
	default:
		return addr
	}
}

func New(addr, secret string, r *router.Router, cfg *config.Config, t Traffic) *Server {
	s := &Server{r: r, cfg: cfg, secret: secret, traffic: t}
	s.mixPort, s.allowLan, s.bindAddr = cfg.MixedPort, cfg.AllowLan, cfg.BindAddress
	s.mixPort, s.allowLan, s.bindAddr = cfg.MixedPort, cfg.AllowLan, cfg.BindAddress
	mux := http.NewServeMux()
	mux.HandleFunc("GET /version", s.wrap(s.version))
	mux.HandleFunc("GET /configs", s.wrap(s.getConfigs))
	mux.HandleFunc("PUT /configs", s.wrap(s.putConfigs))
	mux.HandleFunc("PATCH /configs", s.wrap(s.patchConfigs))
	mux.HandleFunc("GET /proxies", s.wrap(s.getProxies))
	mux.HandleFunc("GET /proxies/{name}", s.wrap(s.getProxy))
	mux.HandleFunc("PUT /proxies/{name}", s.wrap(s.selectProxy))
	mux.HandleFunc("DELETE /proxies/{name}", s.wrap(s.clearProxy))
	mux.HandleFunc("GET /proxies/{name}/delay", s.wrap(s.delay))
	mux.HandleFunc("GET /rules", s.wrap(s.getRules))
	mux.HandleFunc("GET /traffic", s.wrap(s.streamTraffic))
	mux.HandleFunc("GET /memory", s.wrap(s.memory))
	mux.HandleFunc("GET /connections", s.wrap(s.getConnections))
	mux.HandleFunc("DELETE /connections", s.wrap(s.closeAllConnections))
	mux.HandleFunc("DELETE /connections/{id}", s.wrap(s.closeConnection))
	mux.HandleFunc("GET /logs", s.wrap(s.streamLogs))
	mux.HandleFunc("GET /group/{name}/delay", s.wrap(s.groupDelay))
	mux.HandleFunc("GET /providers/proxies", s.wrap(s.getProviders))
	mux.HandleFunc("PUT /providers/proxies/{name}", s.wrap(s.refreshProvider))
	mux.HandleFunc("GET /providers/proxies/{name}/healthcheck", s.wrap(s.refreshProvider))
	mux.HandleFunc("GET /providers/rules", s.wrap(s.getRuleProviders))
	mux.HandleFunc("POST /cache/fakeip/flush", s.wrap(s.flushFakeIP))
	mux.HandleFunc("PUT /tun/fd", s.wrap(s.putTunFD))
	mux.HandleFunc("POST /network/reset", s.wrap(s.postNetworkReset))
	mux.HandleFunc("GET /dns/query", s.wrap(s.dnsQuery))
	mux.HandleFunc("POST /cache/dns/flush", s.wrap(s.flushDNSCache))
	mux.HandleFunc("PUT /providers/rules/{name}", s.wrap(s.refreshRuleProvider))

	s.srv = &http.Server{Addr: normalizeAddr(addr), Handler: cors(mux), ReadHeaderTimeout: 10 * time.Second}
	return s
}

// SetReloader 注入热重载函数（path 为空表示沿用上次的配置文件）。
func (s *Server) SetReloader(fn func(path string, force bool) error) { s.reload = fn }

// SetOnReady 注入"监听成功"回调。日志必须等 bind 成功之后再打：
// 原来先打"已监听"再 ListenAndServe，端口非法时会出现"已监听 → API 停止"的自相矛盾。
func (s *Server) SetOnReady(fn func(net.Addr)) { s.onReady = fn }

// SetTUN 注入 TUN 运行期开关（不注入时 PATCH /configs 的 tun 返回 400）。
func (s *Server) SetTUN(c TUNController) { s.tuns = c }

// SetTUNFD 注入 TUN 设备热替换（不注入时 PUT /tun/fd 返回 501）。
func (s *Server) SetTUNFD(c TUNFDReplacer) { s.fdswap = c }

// SetNetworkReset 注入换网清理（不注入时 POST /network/reset 返回 501）。
func (s *Server) SetNetworkReset(r NetworkResetter) { s.netreset = r }

// postNetworkReset 让出站整体回到当前网络：壳在 onAvailable / 网络切换回调里调一次。
//
// 语义刻意与 PUT /tun/fd 对齐但更窄：不动 TUN 设备、不重载配置、不写状态文件，
// 只断开在途连接、清出站的持久连接与 DNS 缓存，下一次拨号自然走新网络。
func (s *Server) postNetworkReset(w http.ResponseWriter, r *http.Request) error {
	if s.netreset == nil {
		return fmt.Errorf("当前实例未启用换网清理")
	}
	closed, reset := s.netreset.ResetNetwork()
	log.Printf("[API] 换网清理：断开 %d 条连接，重置 %d 个出站", closed, reset)
	writeJSON(w, http.StatusOK, map[string]any{"closed": closed, "reset": reset})
	return nil
}

// SetFakeIP 注入 fake-ip 清理器（不注入时 POST /cache/fakeip/flush 返回 400）。
func (s *Server) SetFakeIP(f FakeIPFlusher) { s.fake = f }

// SetDNS 注入 DNS 解析引擎（不注入时 /dns/query 返回 400）。
func (s *Server) SetDNS(d DNSQuerier) { s.dns = d }

// SetInbound 注入入站监听器控制（不注入时改端口返回 400）。
//
// 同时把运行期端口对齐到**实际监听地址**：启动参数 `-mixed 7894` 会覆盖配置文件里的
// mixed-port，如果这里不校正，GET /configs 会一直报配置文件里的那个旧值。
func (s *Server) SetInbound(c InboundControl) {
	s.inc = c
	if c == nil {
		return
	}
	if _, portStr, err := net.SplitHostPort(c.Addr()); err == nil {
		if n, err := strconv.Atoi(portStr); err == nil && n > 0 {
			s.mixMu.Lock()
			s.mixPort = n
			s.mixMu.Unlock()
		}
	}
}

// SetOnPortChange 注入"监听地址已切换"回调（用于同步系统代理里的端口）。
func (s *Server) SetOnPortChange(fn func(oldAddr, newAddr string)) { s.onPortChange = fn }

// SetBindAddr 覆盖 GET /configs 里回显的 bind-address。
//
// 为什么需要：allow-lan: true 但没写 bind-address 时，内核实际监听 0.0.0.0，
// 而配置结构体里填的是 127.0.0.1（默认值）。不校正的话面板显示的监听地址
// 与实际相反——这种"回显说谎"比不显示更糟。
func (s *Server) SetBindAddr(host string) {
	if host == "" {
		return
	}
	s.mixMu.Lock()
	s.bindAddr = host
	s.mixMu.Unlock()
}

// Addr 返回归一化后的监听地址。
func (s *Server) Addr() string { return s.srv.Addr }

// ListenAndServe 先显式 bind 再 Serve，这样"是否真的起来了"有确定答案。
func (s *Server) ListenAndServe() error {
	ln, err := net.Listen("tcp", s.srv.Addr)
	if err != nil {
		return err
	}
	if s.onReady != nil {
		s.onReady(ln.Addr())
	}
	if err := s.srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func (s *Server) Close() error { return s.srv.Close() }

func cors(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		h.ServeHTTP(w, r)
	})
}

func (s *Server) wrap(h func(http.ResponseWriter, *http.Request) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.authorized(r) {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"message": "unauthorized"})
			return
		}
		if err := h(w, r); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"message": err.Error()})
		}
	}
}

// authorized 认两种凭据：Authorization: Bearer <secret>，或 ?token= / ?secret=。
//
// 浏览器发 WebSocket 时不能带自定义头，面板只能把 token 塞进 query，所以必须放行后者。
func (s *Server) authorized(r *http.Request) bool {
	if s.secret == "" {
		return true
	}
	if strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ") == s.secret {
		return true
	}
	q := r.URL.Query()
	return q.Get("token") == s.secret || q.Get("secret") == s.secret
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) version(w http.ResponseWriter, r *http.Request) error {
	return json.NewEncoder(w).Encode(map[string]any{
		"version": "v1.19.0-SiphonGe",
		"meta":    true,
	})
}

func (s *Server) getConfigs(w http.ResponseWriter, r *http.Request) error {
	cfg := s.r.Config()
	if cfg == nil {
		cfg = s.cfg
	}
	tunInfo := map[string]any{"enable": false, "device": "", "stack": "system"}
	if s.tuns != nil {
		tunInfo["enable"] = s.tuns.TUNEnabled()
		tunInfo["device"] = s.tuns.TUNDevice()
	}
	s.mixMu.Lock()
	port, lan, bind := s.mixPort, s.allowLan, s.bindAddr
	s.mixMu.Unlock()
	return json.NewEncoder(w).Encode(map[string]any{
		"port":         port,
		"socks-port":   cfg.SocksPort,
		"mixed-port":   port,
		"redir-port":   cfg.RedirPort,
		"allow-lan":    lan,
		"bind-address": bind,
		"mode":         s.r.Mode(),
		"log-level":    cfg.LogLevel,
		"ipv6":         cfg.IPv6,
		"tun":          tunInfo,
	})
}

// putConfigs 对应 mihomo 的"重载配置"：
//
//	PUT /configs           → 重新读当前配置文件
//	PUT /configs {"path": "/x.yaml"} → 换成另一份
//
// 语义上不重启进程、不断连接：内核侧只是原子换快照，失败则保留旧配置。
func (s *Server) putConfigs(w http.ResponseWriter, r *http.Request) error {
	if s.reload == nil {
		return fmt.Errorf("当前实例不支持热重载")
	}
	var body struct {
		Path    string `json:"path"`
		Payload string `json:"payload"`
	}
	if r.ContentLength > 0 {
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			return fmt.Errorf("请求体解析失败: %w", err)
		}
	}
	if body.Payload != "" {
		return fmt.Errorf("暂不支持 payload 热加载，请写入文件后用 path 重载")
	}
	force := r.URL.Query().Get("force") == "true" || r.URL.Query().Get("force") == "1"
	if err := s.reload(body.Path, force); err != nil {
		return fmt.Errorf("重载失败，已保留原配置: %w", err)
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Server) patchConfigs(w http.ResponseWriter, r *http.Request) error {
	var body map[string]any
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		return err
	}
	if m, ok := body["mode"].(string); ok {
		s.r.SetMode(m)
	}
	// mixed-port / allow-lan / bind-address 运行期热改：换监听器而不是重启进程。
	if err := s.patchInbound(body); err != nil {
		return err
	}
	// tun.enable 运行期起停：这是 GUI 上"开启虚拟网卡"开关对应的接口。
	// device / stack 需要重建网卡才能改，这里只接受不改，动作交回启动参数。
	if raw, ok := body["tun"]; ok {
		if s.tuns == nil {
			return fmt.Errorf("当前实例不支持运行期切换 TUN")
		}
		m, ok := raw.(map[string]any)
		if !ok {
			return fmt.Errorf("tun 必须是对象")
		}
		if v, ok := m["enable"]; ok {
			on, ok := v.(bool)
			if !ok {
				return fmt.Errorf("tun.enable 必须是布尔值")
			}
			if err := s.tuns.SetTUNEnable(on); err != nil {
				return fmt.Errorf("切换 TUN 失败，已保持原状态: %w", err)
			}
		}
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// patchInbound 处理 mixed-port / allow-lan / bind-address 的热改。
//
// 三个字段任何一个变了都要重新 Listen：**先在新地址起监听，成功才替换**，
// 失败就返回错误并保持旧监听器继续服务——面板上改错一个端口不该把人断网。
func (s *Server) patchInbound(body map[string]any) error {
	port, hasPort, err := intField(body, "mixed-port")
	if err != nil {
		return err
	}
	if !hasPort { // 有的面板只发 "port"
		if port, hasPort, err = intField(body, "port"); err != nil {
			return err
		}
	}
	lan, hasLan, err := boolField(body, "allow-lan")
	if err != nil {
		return err
	}
	bind, hasBind, err := strField(body, "bind-address")
	if err != nil {
		return err
	}
	if !hasPort && !hasLan && !hasBind {
		return nil
	}
	if s.inc == nil {
		return fmt.Errorf("当前实例不支持运行期改端口")
	}

	s.mixMu.Lock()
	curPort, curLan, curBind := s.mixPort, s.allowLan, s.bindAddr
	s.mixMu.Unlock()

	if hasPort {
		curPort = port
	}
	if hasLan {
		curLan = lan
	}
	if hasBind {
		curBind = bind
	}
	if curPort < 1 || curPort > 65535 {
		return fmt.Errorf("mixed-port %d 不合法（1–65535）", curPort)
	}

	newAddr := listenAddr(curPort, curLan, curBind)
	if old := s.inc.Addr(); old != "" && old != newAddr {
		if err := s.inc.Rebind(newAddr); err != nil {
			return fmt.Errorf("监听 %s 失败，仍使用原地址 %s: %w", newAddr, old, err)
		}
		if s.onPortChange != nil {
			s.onPortChange(old, s.inc.Addr())
		}
	}

	s.mixMu.Lock()
	s.mixPort, s.allowLan, s.bindAddr = curPort, curLan, curBind
	s.mixMu.Unlock()
	return nil
}

// listenAddr 按 allow-lan / bind-address 算出真正的监听地址。
// 默认只监听回环；allow-lan 打开才可能落到 0.0.0.0（安全上必须显式打开）。
func listenAddr(port int, allowLan bool, bindAddr string) string {
	host := "127.0.0.1"
	if allowLan {
		host = bindAddr
		if host == "" || host == "*" {
			host = "0.0.0.0"
		}
	}
	return net.JoinHostPort(host, strconv.Itoa(port))
}

func intField(body map[string]any, key string) (int, bool, error) {
	v, ok := body[key]
	if !ok {
		return 0, false, nil
	}
	switch n := v.(type) {
	case float64: // encoding/json 的默认数字类型
		if n != float64(int(n)) {
			return 0, true, fmt.Errorf("%s 必须是整数", key)
		}
		return int(n), true, nil
	case int:
		return n, true, nil
	default:
		return 0, true, fmt.Errorf("%s 必须是数字", key)
	}
}

func boolField(body map[string]any, key string) (bool, bool, error) {
	v, ok := body[key]
	if !ok {
		return false, false, nil
	}
	b, ok := v.(bool)
	if !ok {
		return false, true, fmt.Errorf("%s 必须是布尔值", key)
	}
	return b, true, nil
}

func strField(body map[string]any, key string) (string, bool, error) {
	v, ok := body[key]
	if !ok {
		return "", false, nil
	}
	s, ok := v.(string)
	if !ok {
		return "", true, fmt.Errorf("%s 必须是字符串", key)
	}
	return s, true, nil
}

type proxyInfo struct {
	Type    string   `json:"type"`
	Name    string   `json:"name"`
	Alive   bool     `json:"alive"`
	UDP     bool     `json:"udp"`
	History []any    `json:"history"`
	Now     string   `json:"now,omitempty"`
	All     []string `json:"all,omitempty"`
}

func (s *Server) getProxies(w http.ResponseWriter, r *http.Request) error {
	out := make(map[string]proxyInfo, len(s.r.Order())+2)

	for _, name := range s.r.Order() {
		if g, ok := s.r.Group(name); ok {
			out[name] = proxyInfo{
				Type:    groupType(g.Type),
				Name:    name,
				Alive:   true,
				History: []any{},
				Now:     g.Current(),
				All:     g.Members,
			}
			continue
		}
		if ob, ok := s.r.Nodes()[name]; ok {
			out[name] = s.nodeInfo(name, ob)
		}
	}
	out["DIRECT"] = proxyInfo{Type: "Direct", Name: "DIRECT", Alive: true, UDP: true, History: []any{}}
	out["REJECT"] = proxyInfo{Type: "Reject", Name: "REJECT", Alive: true, History: []any{}}

	return json.NewEncoder(w).Encode(map[string]any{"proxies": out})
}

func groupType(t string) string {
	switch t {
	case "select", "":
		return "Selector"
	case "url-test":
		return "URLTest"
	case "fallback":
		return "Fallback"
	case "load-balance":
		return "LoadBalance"
	case "relay":
		return "Relay"
	default:
		return "Selector"
	}
}

func (s *Server) nodeInfo(name string, ob outbound.Outbound) proxyInfo {
	info := proxyInfo{
		Type:    ob.Kind(),
		Name:    name,
		Alive:   ob.Kind() != "unsupported",
		History: []any{},
	}
	// 面板据此决定要不要把节点标成"支持 UDP"。之前恒为 false，是没做断言。
	if _, ok := ob.(outbound.UDPOutbound); ok {
		info.UDP = true
	}
	// 把健康检查的最新结果摊平成 mihomo 的 history 结构，面板据此显示延迟。
	if d, ok, at, known := s.r.NodeStat(name); known {
		ms := 0
		if ok {
			ms = int(d.Milliseconds())
		}
		info.Alive = ok
		info.History = []any{map[string]any{
			"time":  at.Format(time.RFC3339),
			"delay": ms,
		}}
	}
	return info
}

func (s *Server) getProxy(w http.ResponseWriter, r *http.Request) error {
	name := r.PathValue("name")
	if g, ok := s.r.Group(name); ok {
		return json.NewEncoder(w).Encode(proxyInfo{
			Type: groupType(g.Type), Name: name, Alive: true,
			History: []any{}, Now: g.Current(), All: g.Members,
		})
	}
	if ob, ok := s.r.Nodes()[name]; ok {
		return json.NewEncoder(w).Encode(s.nodeInfo(name, ob))
	}
	return fmt.Errorf("代理 %q 不存在", name)
}

func (s *Server) selectProxy(w http.ResponseWriter, r *http.Request) error {
	name := r.PathValue("name")
	var body struct {
		Name string `json:"name"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		return err
	}
	g, ok := s.r.Group(name)
	if !ok {
		return fmt.Errorf("%q 不是策略组", name)
	}
	if !s.r.SelectGroup(name, body.Name) {
		return fmt.Errorf("%q 不在分组 %q 内", body.Name, name)
	}
	_ = g
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// clearProxy 取消用户钉住，交回健康检查自动挑（等价于面板上的"回到自动"）。
func (s *Server) clearProxy(w http.ResponseWriter, r *http.Request) error {
	if !s.r.ClearPin(r.PathValue("name")) {
		return fmt.Errorf("%q 不是可自动选择的策略组", r.PathValue("name"))
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// hostFromURL 把测速 URL 变成要拨的 host:port（没写端口就按 scheme 补）。
func hostFromURL(rawURL string) (string, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", err
	}
	host := u.Host
	if !strings.Contains(host, ":") {
		if u.Scheme == "https" {
			host += ":443"
		} else {
			host += ":80"
		}
	}
	return host, nil
}

func (s *Server) delay(w http.ResponseWriter, r *http.Request) error {
	name := r.PathValue("name")
	rawURL := r.URL.Query().Get("url")
	if rawURL == "" {
		rawURL = "http://www.gstatic.com/generate_204"
	}
	timeout := 2000
	if v := r.URL.Query().Get("timeout"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			timeout = n
		}
	}
	host, err := hostFromURL(rawURL)
	if err != nil {
		return err
	}

	ls := s.r.ResolveLease(name)
	if ls.OB == nil {
		return fmt.Errorf("代理 %q 不存在", name)
	}
	defer ls.Release()
	dctx, cancel := context.WithTimeout(r.Context(), time.Duration(timeout)*time.Millisecond)
	defer cancel()

	start := time.Now()
	conn, err := ls.OB.Dial(dctx, "tcp", host)
	if err != nil {
		return json.NewEncoder(w).Encode(map[string]any{"delay": 0, "message": err.Error()})
	}
	conn.Close()
	return json.NewEncoder(w).Encode(map[string]any{"delay": msSince(start)})
}

func (s *Server) getRules(w http.ResponseWriter, r *http.Request) error {
	eng := s.r.Engine()
	if eng == nil {
		return json.NewEncoder(w).Encode(map[string]any{"rules": []any{}})
	}
	type ruleItem struct {
		Type    string `json:"type"`
		Payload string `json:"payload"`
		Proxy   string `json:"proxy"`
	}
	entries := eng.Entries()
	items := make([]ruleItem, 0, len(entries))
	for i := range entries {
		en := &entries[i]
		items = append(items, ruleItem{Type: string(en.Kind), Payload: en.Payload, Proxy: en.Target})
	}
	return json.NewEncoder(w).Encode(map[string]any{"rules": items})
}

func (s *Server) streamTraffic(w http.ResponseWriter, r *http.Request) error {
	if isWS(r) {
		c, err := upgrade(w, r)
		if err != nil {
			return nil
		}
		defer c.Close()

		tick := time.NewTicker(time.Second)
		defer tick.Stop()
		var prevUp, prevDown int64
		for {
			select {
			case <-r.Context().Done():
				return nil
			case <-tick.C:
				up, down, _ := s.traffic.Snapshot()
				msg := map[string]int64{"up": up - prevUp, "down": down - prevDown}
				prevUp, prevDown = up, down
				if err := writeWS(c, msg); err != nil {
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

	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	var prevUp, prevDown int64
	for {
		select {
		case <-r.Context().Done():
			return nil
		case <-tick.C:
			up, down, _ := s.traffic.Snapshot()
			msg := fmt.Sprintf("{\"up\":%d,\"down\":%d}\n", up-prevUp, down-prevDown)
			prevUp, prevDown = up, down
			if _, err := w.Write([]byte(msg)); err != nil {
				return nil
			}
			flusher.Flush()
		}
	}
}

func (s *Server) memStats() map[string]any {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	return map[string]any{
		"inuse":   ms.HeapInuse / (1024 * 1024),
		"sys":     ms.Sys / (1024 * 1024),
		"oslimit": 0,
		// 已退休但仍被在途连接占用的旧配置快照数。正常应为 0，
		// 长期不归零说明有连接没归还租约（或确实有长连接在跑）。
		"retained": s.r.Retained(),
		// 协程数：健康检查每轮会起几十个短命协程，正常应回落到基线。
		"goroutines": runtime.NumGoroutine(),
	}
}

func (s *Server) memory(w http.ResponseWriter, r *http.Request) error {
	if isWS(r) {
		c, err := upgrade(w, r)
		if err != nil {
			return nil
		}
		defer c.Close()

		tick := time.NewTicker(time.Second)
		defer tick.Stop()
		for {
			if err := writeWS(c, s.memStats()); err != nil {
				return nil
			}
			select {
			case <-r.Context().Done():
				return nil
			case <-tick.C:
			}
		}
	}
	return json.NewEncoder(w).Encode(s.memStats())
}

// SetProviders 注入 proxy-providers 管理器。
func (s *Server) SetProviders(p *provider.Manager) { s.prov = p }

// SetRuleProviders 注入 rule-providers 管理器。
func (s *Server) SetRuleProviders(m *provider.RuleManager) { s.rules = m }

func (s *Server) getProviders(w http.ResponseWriter, r *http.Request) error {
	provs := map[string]any{}
	if s.prov != nil {
		provs = s.prov.Status()
	}
	return json.NewEncoder(w).Encode(map[string]any{"providers": provs})
}

// refreshProvider 手动刷新一个 provider，成功后立刻热重载，让新节点生效。
func (s *Server) refreshProvider(w http.ResponseWriter, r *http.Request) error {
	if s.prov == nil {
		return fmt.Errorf("当前实例没有 proxy-providers")
	}
	name := r.PathValue("name")
	if err := s.prov.RefreshOne(r.Context(), name); err != nil {
		return fmt.Errorf("刷新 %q 失败: %w", name, err)
	}
	if s.reload != nil {
		if err := s.reload("", false); err != nil {
			return fmt.Errorf("刷新成功但重载失败（旧节点继续服务）: %w", err)
		}
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// flushFakeIP 清空 fake-ip 映射表，对齐 mihomo 的 POST /cache/fakeip/flush。
//
// 返回 204 而不是 JSON：metacubexd / zashboard 只判状态码，多回一个 body 反而
// 会让"清缓存成功"的提示走错分支。没注入清理器（没开 TUN、或纯 Mixed 形态）
// 返回 400 并说明原因，不能静默成功——那会让用户以为映射清了，实际还在用旧假 IP。
func (s *Server) flushFakeIP(w http.ResponseWriter, r *http.Request) error {
	if s.fake == nil {
		return fmt.Errorf("当前未启用 fake-ip（需要 TUN 运行中且 fake-ip 打开）")
	}
	n, err := s.fake.FlushFakeIP()
	if err != nil {
		return err
	}
	// 顺手记一条：清缓存是低频人工操作，留痕比多攒几行日志值钱。
	log.Printf("[API] 已清空 fake-ip 映射：%d 条", n)
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// putTunFD 是 Android 换网的热替换入口：VpnService 重新 establish() 后，
// 壳把新 fd 塞进来，内核只换收发包的设备，不拆 netstack —— 在跑的连接不断。
//
// 请求体 {"fd": N, "reset": true|false}，reset 省略时按 true 处理：
//   - 换网重连：旧网络上的出站 socket 已成死链，断开让应用立刻重拨（reset 默认）；
//   - 同网重建 fd（改 MTU / per-app 名单后重新 establish）：底层没变，
//     传 reset:false，正在看视频/下载的长连接可以无缝活过换 fd。
//
// 返回 {"gen": 新代号}。没注入实现（Windows 等）时明确拒绝，不假装成功：
// Windows 的 TUN 是内核 WinTun 适配器，没有"外部 fd"这回事。
func (s *Server) putTunFD(w http.ResponseWriter, r *http.Request) error {
	if s.fdswap == nil {
		return fmt.Errorf("当前实例不支持热替换 TUN fd（仅 Android 壳注入 fd 时可用）")
	}
	var body struct {
		FD    int   `json:"fd"`
		Reset *bool `json:"reset"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body); err != nil {
		return fmt.Errorf("请求体必须是 {\"fd\": N, \"reset\": bool}: %w", err)
	}
	if body.FD <= 0 {
		return fmt.Errorf("fd 非法")
	}
	reset := body.Reset == nil || *body.Reset
	if err := s.fdswap.ReplaceTunFD(body.FD, reset); err != nil {
		return fmt.Errorf("热替换 TUN fd 失败，旧设备仍在工作: %w", err)
	}
	gen := s.fdswap.TunFDGen()
	log.Printf("[API] TUN fd 已热替换（fd=%d reset=%v gen=%d）", body.FD, reset, gen)
	writeJSON(w, http.StatusOK, map[string]any{"gen": gen, "reset": reset})
	return nil
}

// dnsQuery 是 mihomo 的 GET /dns/query?name=&type=，面板用它做"解析测试"。
//
// 返回结构对齐 mihomo：{Status, Question[], Answer[]}，Answer.data 用字符串
// （A/AAAA 给 IP，CNAME 给域名）。Status 是 DNS RCODE，0 表示成功。
func (s *Server) dnsQuery(w http.ResponseWriter, r *http.Request) error {
	if s.dns == nil {
		return fmt.Errorf("当前没有可用的 DNS 引擎")
	}
	name := strings.TrimSpace(r.URL.Query().Get("name"))
	if name == "" {
		return fmt.Errorf("缺少 name 参数")
	}
	qtype, ok := qtypeByName(r.URL.Query().Get("type"))
	if !ok {
		return fmt.Errorf("不支持的 type（可用 A / AAAA / CNAME）")
	}
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	ans, status, err := s.dns.Query(ctx, name, qtype)
	if err != nil {
		return fmt.Errorf("%s 解析失败: %v", name, err)
	}
	out := map[string]any{
		"Status": status,
		"Question": []map[string]any{
			{"name": name, "type": qtype},
		},
		"Answer": []map[string]any{},
	}
	list := make([]map[string]any, 0, len(ans))
	for _, a := range ans {
		data := a.CNAME
		if a.IP.IsValid() {
			data = a.IP.String()
		}
		if data == "" {
			continue
		}
		list = append(list, map[string]any{
			"name": a.Name, "type": a.Type, "TTL": a.TTL, "data": data,
		})
	}
	out["Answer"] = list
	return json.NewEncoder(w).Encode(out)
}

// flushDNSCache 对应 mihomo 的 POST /cache/dns/flush。
func (s *Server) flushDNSCache(w http.ResponseWriter, r *http.Request) error {
	if s.dns == nil {
		return fmt.Errorf("当前没有可用的 DNS 引擎")
	}
	n := s.dns.FlushCache()
	log.Printf("[API] 已清空 DNS 缓存：%d 条", n)
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// qtypeByName 把面板传的类型名转成数字。只支持常用的三种：
// 面板的解析测试会传 A/AAAA/CNAME，传别的类型没有展示意义。
func qtypeByName(s string) (uint16, bool) {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "", "A":
		return dnsx.TypeA, true
	case "AAAA":
		return dnsx.TypeAAAA, true
	case "CNAME":
		return dnsx.TypeCNAME, true
	}
	return 0, false
}

func (s *Server) getRuleProviders(w http.ResponseWriter, r *http.Request) error {
	provs := map[string]any{}
	if s.rules != nil {
		provs = s.rules.Status()
	}
	return json.NewEncoder(w).Encode(map[string]any{"providers": provs})
}

func (s *Server) refreshRuleProvider(w http.ResponseWriter, r *http.Request) error {
	if s.rules == nil {
		return fmt.Errorf("当前实例没有 rule-providers")
	}
	name := r.PathValue("name")
	if err := s.rules.RefreshOne(r.Context(), name); err != nil {
		return fmt.Errorf("刷新 %q 失败: %w", name, err)
	}
	if s.reload != nil {
		if err := s.reload("", false); err != nil {
			return fmt.Errorf("刷新成功但重载失败（旧规则继续服务）: %w", err)
		}
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}
