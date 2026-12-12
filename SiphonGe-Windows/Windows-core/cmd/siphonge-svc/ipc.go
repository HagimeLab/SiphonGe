//go:build windows

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// IPC 是 GUI ↔ 服务 的本地通道：Windows AF_UNIX 套接字文件 + 极简 JSON 接口。
//
// 为什么不用 TCP：本地回环端口对同一台机器上的任何进程都可见，还得额外做鉴权；
// 套接字文件靠 NTFS ACL 就能把访问面限制住，也不占端口。
// Go 在 Windows 上原生支持 AF_UNIX（本机 go1.27 实测可用），不需要 go-winio。
//
// 暴露的能力刻意收得很窄——只做"GUI 自己做不到、或者不该让 GUI 拿管理员权限去做"的事：
//
//	GET  /status             服务/内核/系统代理的整体状态（含内核**真实**端口）
//	POST /sysproxy/enable    把系统代理指向内核当前端口
//	POST /sysproxy/disable   还原到服务启动前的系统代理
//	POST /core/restart       重启内核子进程（崩溃自愈之外的手动干预）
//	POST /core/tun           转发给内核，起停 TUN
//	POST /service/stop       让服务自己退出（SCM 模式下走 Stop 控制码）
//	GET  /configs            内核 /configs 原样透传
type ipcServer struct {
	h   *handler
	ln  net.Listener
	srv *http.Server
}

// newIPCServer 建立 IPC：命名管道 + 极简 JSON 接口。
//
// 授权顺序（对齐 P1-C 的"先授权、后开放"）：每条管道实例在 CreateNamedPipe 之后、
// ConnectNamedPipe 之前写入精确 DACL 并回读校验（见 ipc_pipe.go hardenPipeHandle），
// 校验不过的实例直接作废；连接建立后再按对端 PID 的 token SID 二次校验。
// sockPath 既接受 \\.\pipe\... 管道名，也接受历史配置里的文件路径（自动映射到管道名）。
func newIPCServer(h *handler, sockPath, userSID string) (*ipcServer, error) {
	name := pipeNameFor(sockPath)
	ipcDirPath = name
	ipcSockPath = name
	ln, err := listenPipe(name, userSID)
	if err != nil {
		return nil, fmt.Errorf("监听 IPC 管道失败: %w", err)
	}
	if userSID != "" {
		setLastIPCSID(userSID)
	}
	log.Printf("IPC 就绪：%s（DACL：SYSTEM/Administrators 全权%s）", name,
		map[bool]string{true: "/" + userSID, false: ""}[userSID != ""])

	s := &ipcServer{h: h, ln: ln}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /status", s.status)
	mux.HandleFunc("POST /health/egress", s.healthEgress)
	mux.HandleFunc("POST /sysproxy/enable", s.proxyEnable)
	mux.HandleFunc("POST /sysproxy/disable", s.proxyDisable)
	mux.HandleFunc("POST /core/restart", s.coreRestart)
	// M3：宿主需要"内核开始/停止"这两个会话级动作（Clash 桌面端的启动/停止按钮），
	// 之前只有 restart，GUI 只能靠"重启"假装停止，语义不对。
	mux.HandleFunc("POST /core/start", s.coreStart)
	mux.HandleFunc("POST /core/stop", s.coreStop)
	mux.HandleFunc("POST /core/tun", s.coreTUN)
	mux.HandleFunc("POST /core/tun/safe", s.coreTunSafe)
	mux.HandleFunc("GET /tun/transaction", s.tunTransaction)
	mux.HandleFunc("POST /config/transaction", s.configTransaction)
	mux.HandleFunc("GET /config/transaction", s.configTransactionGet)
	mux.HandleFunc("POST /config/rollback", s.configRollback)
	mux.HandleFunc("GET /config/backups", s.configBackups)
	mux.HandleFunc("GET /config/diagnostics", s.configDiagnostics)
	mux.HandleFunc("POST /service/stop", s.serviceStop)
	mux.HandleFunc("GET /configs", s.configs)
	s.srv = &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	return s, nil
}

func (s *ipcServer) Run() {
	if err := s.srv.Serve(s.ln); err != nil && err != http.ErrServerClosed {
		log.Printf("IPC 服务停止: %v", err)
	}
}

func (s *ipcServer) Close() {
	// 两件都要做：srv.Close 终止活跃连接，ln.Close 兜住"Serve 还没注册监听"的
	// 启动竞态（那时 srv.Close 管不到 listener，管道会继续可连）。
	if s.srv != nil {
		_ = s.srv.Close()
	}
	if s.ln != nil {
		_ = s.ln.Close()
	}
}

// grantUsersAccess 已废弃：IPC 不再给 Users 组泛授权（见 ipc_acl.go）。
// 保留空实现会让后来者以为还有"临时放开"的口子，所以直接删掉。

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, err error) {
	writeJSON(w, code, map[string]string{"message": err.Error()})
}

// ---- handlers ----

func (s *ipcServer) status(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.h.status())
}

// healthEgress 是"用户主动检测出口"的唯一入口：同步跑一次真实探测并返回缓存结果。
//
// 与后台 ticker 共用 egressMonitor.check()：同一时刻只有一个探测，重复请求拿到的是
// checking=true 的当前状态（202），不会堆叠请求把节点压垮。
func (s *ipcServer) healthEgress(w http.ResponseWriter, r *http.Request) {
	h := s.h
	h.mu.Lock()
	m := h.egress
	h.mu.Unlock()
	if m == nil {
		writeErr(w, http.StatusServiceUnavailable, fmt.Errorf("出口探针未启动"))
		return
	}
	rep, already := m.check()
	code := http.StatusOK
	if already {
		code = http.StatusAccepted
	} else if rep.Result == "failed" {
		// 探测失败仍是"正常的检测结果"，不是服务错误；用 200 让 GUI 拿到完整报告。
		code = http.StatusOK
	}
	writeJSON(w, code, rep)
}

func (s *ipcServer) proxyEnable(w http.ResponseWriter, r *http.Request) {
	if err := s.h.applyProxy(); err != nil {
		writeErr(w, http.StatusBadGateway, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *ipcServer) proxyDisable(w http.ResponseWriter, r *http.Request) {
	if err := s.h.restoreProxyErr(); err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *ipcServer) coreRestart(w http.ResponseWriter, r *http.Request) {
	if err := s.h.restartCore(); err != nil {
		writeErr(w, http.StatusBadGateway, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// coreStart 让内核起来（已在跑就是 409，不重复起进程）。
func (s *ipcServer) coreStart(w http.ResponseWriter, r *http.Request) {
	h := s.h
	h.mu.Lock()
	if h.stopped {
		h.mu.Unlock()
		writeErr(w, http.StatusServiceUnavailable, fmt.Errorf("服务正在停止"))
		return
	}
	if h.cmd != nil && h.cmd.Process != nil {
		h.mu.Unlock()
		writeErr(w, http.StatusConflict, fmt.Errorf("内核已在运行（pid=%d）", h.cmd.Process.Pid))
		return
	}
	err := h.startCoreLocked()
	port := 0
	if err == nil {
		port = h.waitCorePortLocked(10 * time.Second)
	}
	h.mu.Unlock()
	if err != nil {
		writeErr(w, http.StatusBadGateway, err)
		return
	}
	log.Printf("内核已启动（IPC 请求），真实端口=%d", port)
	writeJSON(w, http.StatusOK, map[string]any{"started": true, "port": port})
}

// coreStop 停内核但保留服务本身：把 h.cmd 置空表示"被手动接管"，
// watcher 看到 superseded 就不会自动重启（否则用户点了停止，两秒后又自己起来）。
func (s *ipcServer) coreStop(w http.ResponseWriter, r *http.Request) {
	h := s.h
	h.mu.Lock()
	old := h.cmd
	h.cmd = nil
	h.mu.Unlock()
	if old == nil || old.Process == nil {
		writeErr(w, http.StatusConflict, fmt.Errorf("内核未在运行"))
		return
	}
	_ = old.Process.Kill()
	_, _ = old.Process.Wait()
	// 内核没了，系统代理还指着它就会整机断网：先还原再回报。
	if err := h.restoreProxyErr(); err != nil {
		log.Printf("停内核后还原系统代理失败: %v", err)
	}
	log.Printf("内核已停止（IPC 请求）")
	writeJSON(w, http.StatusOK, map[string]any{"stopped": true})
}

func (s *ipcServer) coreTUN(w http.ResponseWriter, r *http.Request) {	var body struct {
		Enable *bool `json:"enable"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Enable == nil {
		writeErr(w, http.StatusBadRequest, fmt.Errorf(`请求体应为 {"enable":true|false}`))
		return
	}
	if err := s.h.core().setTUN(*body.Enable); err != nil {
		writeErr(w, http.StatusBadGateway, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// coreTunSafe 是 TUN 安全事务入口：{"enable":true,"confirm_seconds":10,"dry_run":false}。
//
// 与 /core/tun 的区别是"结果的可信度"：/core/tun 只回 204 表示内核接受了开关，
// /core/tun/safe 会一路验证到"经代理真的能出网"，失败则回滚并返回完整报告。
func (s *ipcServer) coreTunSafe(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Enable         *bool `json:"enable"`
		ConfirmSeconds int   `json:"confirm_seconds"`
		DryRun         bool  `json:"dry_run"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, fmt.Errorf("请求体应为 {\"enable\":true,\"confirm_seconds\":10}"))
		return
	}
	if body.Enable == nil || !*body.Enable {
		writeErr(w, http.StatusBadRequest, fmt.Errorf("该接口只用于开启 TUN 的安全验证；关闭请用 POST /core/tun"))
		return
	}
	if !tunTxMu.TryLock() {
		writeErr(w, http.StatusConflict, fmt.Errorf("已有 TUN 事务在执行"))
		return
	}
	defer tunTxMu.Unlock()

	rep, err := s.h.runTunTransaction(time.Duration(body.ConfirmSeconds)*time.Second, body.DryRun)
	code := http.StatusOK
	if err != nil {
		code = http.StatusBadGateway
	}
	writeJSON(w, code, rep)
}

// tunTransaction 返回最近一次 TUN 安全事务报告（没有则 null）。
func (s *ipcServer) tunTransaction(w http.ResponseWriter, r *http.Request) {
	if rep := tunLastReport(); rep != nil {
		writeJSON(w, http.StatusOK, rep)
		return
	}
	writeJSON(w, http.StatusOK, nil)
}

// configTransaction 是配置事务入口。
//
//	{"path":"D:\\...\\new.yaml","verify_seconds":15,"dry_run":false}
//
// 只接受"文件路径"而不是配置正文：路径好审计、好回滚，也避免把整份订阅
// 塞进一次 IPC 请求里（几 MB 的 YAML 出错时连日志都难读）。
func (s *ipcServer) configTransaction(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Path          string `json:"path"`
		SHA256        string `json:"sha256"`
		VerifySeconds int    `json:"verify_seconds"`
		DryRun        bool   `json:"dry_run"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Path == "" {
		writeErr(w, http.StatusBadRequest, fmt.Errorf(`请求体应为 {"path":"<yaml>"}`))
		return
	}
	// 只接受候选目录内的 .yaml：这条 IPC 是"本机任意进程 → SYSTEM"的入口，
	// 路径校验放在这里，而不是交给 Host（Host 的校验对恶意调用方没有约束力）。
	cand, err := validateCandidatePath(body.Path)
	if err != nil {
		writeErr(w, http.StatusBadRequest, fmt.Errorf("候选配置被拒绝: %w", err))
		return
	}
	// sha256 必填：它是"诊断时那份内容"和"事务实际执行内容"之间唯一的绑定。
	// 允许空值等于允许"诊断 A、执行 B"，把整个快照机制变成摆设。
	sha, err := normalizeTxSHA(body.SHA256)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	body.SHA256 = sha
	if !cfgTxMu.TryLock() {
		writeErr(w, http.StatusConflict, fmt.Errorf("已有配置事务在执行"))
		return
	}
	defer cfgTxMu.Unlock()

	rep, err := s.h.runConfigTransaction(cand, body.SHA256, time.Duration(body.VerifySeconds)*time.Second, body.DryRun)
	code := http.StatusOK
	if err != nil {
		code = http.StatusBadGateway
	}
	writeJSON(w, code, rep)
}

func (s *ipcServer) configTransactionGet(w http.ResponseWriter, r *http.Request) {
	if rep := store.lastCfgTx(); rep != nil {
		writeJSON(w, http.StatusOK, rep)
		return
	}
	writeJSON(w, http.StatusOK, nil)
}

// configRollback 主动回退到 last-good（上一份提交成功的配置）。
func (s *ipcServer) configRollback(w http.ResponseWriter, r *http.Request) {
	if !cfgTxMu.TryLock() {
		writeErr(w, http.StatusConflict, fmt.Errorf("已有配置事务在执行"))
		return
	}
	defer cfgTxMu.Unlock()
	rep, err := s.h.rollbackToLastGood()
	code := http.StatusOK
	if err != nil {
		code = http.StatusBadGateway
	}
	writeJSON(w, code, rep)
}

func (s *ipcServer) configBackups(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, listConfigBackups(20))
}

// configDiagnostics 对配置做 DNS 引导依赖诊断。
//
// 默认诊断**当前活动配置**；带 ?path= 时诊断指定文件（用于"应用前先看一眼"）。
// UI 本轮不接，但结果必须能从这里拿到——否则下一次 TUN 故障还是只能靠日志回溯。
func (s *ipcServer) configDiagnostics(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Query().Get("path")
	if path == "" {
		path = opt.cfg
	} else {
		// 候选路径与事务入口同一边界：诊断也不能被用来读任意文件；
		// 而且必须用"拒绝写/删共享"的句柄读，避免诊断内容与事务内容不一致。
		cand, err := validateCandidatePath(path)
		if err != nil {
			writeErr(w, http.StatusBadRequest, fmt.Errorf("候选配置被拒绝: %w", err))
			return
		}
		if _, err := os.Stat(cand); err == nil {
			b, rerr := readCandidateLocked(cand)
			if rerr != nil {
				writeErr(w, http.StatusBadRequest, fmt.Errorf("候选配置被拒绝: %w", rerr))
				return
			}
			writeJSON(w, http.StatusOK, diagnoseConfig(b, cand))
			return
		}
		path = cand
	}
	b, err := os.ReadFile(path)
	if err != nil {
		writeErr(w, http.StatusNotFound, fmt.Errorf("读不到配置 %s: %w", path, err))
		return
	}
	writeJSON(w, http.StatusOK, diagnoseConfig(b, path))
}

// serviceStop 让服务自己停下来（GUI 的"退出"按钮）。//
// 先回 202 再动手：如果在响应写出之前就 shutdown，GUI 拿到的是"连接被重置"而不是"好的，正在退出"。
// 延迟 200ms 是给响应留出落地时间；真正的收尾（还原代理、杀内核、被 SCM 接走）都在退出的那条路上。
func (s *ipcServer) serviceStop(w http.ResponseWriter, r *http.Request) {
	s.h.mu.Lock()
	stop, mode := s.h.stopSelf, s.h.mode
	s.h.mu.Unlock()
	if stop == nil {
		writeErr(w, http.StatusServiceUnavailable, fmt.Errorf("当前环境不支持自停（未注入 stopSelf）"))
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]string{"message": "stopping", "mode": mode})
	go func() {
		time.Sleep(200 * time.Millisecond)
		stop()
	}()
}

func (s *ipcServer) configs(w http.ResponseWriter, r *http.Request) {
	code, data, err := s.h.core().raw("/configs")
	if err != nil {
		writeErr(w, http.StatusBadGateway, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_, _ = w.Write(data)
}

// ---- 客户端（-ctl）----

// normalizeTxSHA 校验并归一化事务 sha256：空值 / 非 64 位十六进制一律拒绝。
// 单独成函数是为了能直接单测——它守住的是"诊断的那份内容 = 执行的那份内容"。
func normalizeTxSHA(s string) (string, error) {
	v := strings.ToLower(strings.TrimSpace(s))
	if len(v) != 64 {
		return "", fmt.Errorf("缺少或非法的 sha256：事务必须绑定诊断时的内容（长度 %d）", len(v))
	}
	for _, c := range v {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return "", fmt.Errorf("sha256 含非法字符 %q", c)
		}
	}
	return v, nil
}

// ctlApplyConfig 供 GUI/命令行发起配置事务：siphonge-svc -apply-config <yaml>。
//
// 超时给到 3 分钟：重载要拉订阅、建出站、等节点探测，15s 会先于事务结束就断开。
func ctlApplyConfig(path, expectedSHA, sockPath string) error {
	if _, err := os.Stat(path); err != nil {
		return fmt.Errorf("配置文件不可读: %w", err)
	}
	// 事务入口只认候选目录内的文件：命令行传进来的任意路径先变成候选，
	// 不为管理员入口单开一条绕过校验的后门。
	cand, err := stageCandidateFromFile(path)
	if err != nil {
		return err
	}
	path = cand
	// 管理员命令行没给 sha 时，用刚暂存出来的候选内容自己算一个：
	// 仍然满足"服务端要求非空 sha"，又不逼管理员手工计算。
	if strings.TrimSpace(expectedSHA) == "" {
		if b, err := os.ReadFile(path); err == nil {
			expectedSHA = sha256Hex(b)
		}
	}
	cli := &http.Client{
		Timeout: 3 * time.Minute,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return dialPipe(ctx, pipeNameFor(sockPath))
			},
		},
	}
	body, _ := json.Marshal(map[string]any{"path": path, "sha256": expectedSHA})
	req, err := http.NewRequest(http.MethodPost, "http://pv/config/transaction", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := cli.Do(req)
	if err != nil {
		return fmt.Errorf("cannot reach service at %s: %w", sockPath, err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	var pretty bytes.Buffer
	if err := json.Indent(&pretty, data, "", "  "); err == nil {
		fmt.Println(pretty.String())
	} else {
		fmt.Println(string(data))
	}
	if resp.StatusCode >= 300 {
		return fmt.Errorf("配置事务失败（%d）", resp.StatusCode)
	}
	return nil
}

// ctlCommand 供命令行/GUI 联调用：siphonge-svc -ctl status。
func ctlCommand(cmd string, args []string, sockPath string) error {
	cli := &http.Client{
		Timeout: 15 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return dialPipe(ctx, pipeNameFor(sockPath))
			},
		},
	}
	// TUN 事务本身要跑基线探测 + 开设备 + 确认窗口，15s 的通用超时会先于事务结束就断开，
	// 让 GUI 看到"失败"而服务其实还在跑——这类"客户端先跑掉"的假失败必须避免。
	if strings.HasPrefix(strings.ToLower(cmd), "tun-smoke") {
		cli.Timeout = 3 * time.Minute
	}
	method, path, body := http.MethodGet, "/status", ""
	switch strings.ToLower(cmd) {
	case "status":
	case "egress-check":
		method, path = http.MethodPost, "/health/egress"
	case "proxy-on":
		method, path = http.MethodPost, "/sysproxy/enable"
	case "proxy-off":
		method, path = http.MethodPost, "/sysproxy/disable"
	case "restart":
		method, path = http.MethodPost, "/core/restart"
	case "tun-on":
		method, path, body = http.MethodPost, "/core/tun", `{"enable":true}`
	case "tun-off":
		method, path, body = http.MethodPost, "/core/tun", `{"enable":false}`
	case "tun-smoke":
		method, path, body = http.MethodPost, "/core/tun/safe", `{"enable":true,"confirm_seconds":10}`
	case "tun-smoke-dry":
		method, path, body = http.MethodPost, "/core/tun/safe", `{"enable":true,"confirm_seconds":10,"dry_run":true}`
	case "tun-report":
		path = "/tun/transaction"
	case "config-last":
		path = "/config/transaction"
	case "config-backups":
		path = "/config/backups"
	case "config-diagnostics":
		// 带参时只允许诊断候选文件（与服务端 validateCandidatePath 同一口径）。
		path = "/config/diagnostics"
		if len(args) > 0 {
			path += "?path=" + url.QueryEscape(args[0])
		}
	case "config-rollback":
		method, path = http.MethodPost, "/config/rollback"
	case "stop":
		method, path = http.MethodPost, "/service/stop"
	case "configs":
		path = "/configs"
	default:
		return fmt.Errorf("unknown command %q (want: status|egress-check|proxy-on|proxy-off|restart|tun-on|tun-off|tun-smoke|tun-smoke-dry|tun-report|config-last|config-backups|config-diagnostics|config-rollback|stop|configs)", cmd)
	}

	req, err := http.NewRequest(method, "http://pv"+path, bytes.NewReader([]byte(body)))
	if err != nil {
		return err
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := cli.Do(req)
	if err != nil {
		return fmt.Errorf("cannot reach service at %s: %w", sockPath, err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode >= 300 {
		return fmt.Errorf("%s", bytes.TrimSpace(data))
	}
	if len(bytes.TrimSpace(data)) == 0 {
		fmt.Println("ok")
		return nil
	}
	var pretty bytes.Buffer
	if err := json.Indent(&pretty, data, "", "  "); err == nil {
		fmt.Println(pretty.String())
	} else {
		fmt.Println(string(data))
	}
	return nil
}

