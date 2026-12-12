//go:build windows

package main

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/HagimeLab/SiphonGe/internal/sysproxy"
)

// ipcStatus 是 GET /status 的返回结构。GUI 只靠它就够画出主界面：
// 服务在不在、内核在不在、端口多少、TUN 开没开、系统代理指着谁。
type ipcStatus struct {
	Service struct {
		Running bool   `json:"running"`
		PID     int    `json:"pid"`
		Mode    string `json:"mode,omitempty"`
		Since   string `json:"since,omitempty"`
		IPC     string `json:"ipc,omitempty"`
	} `json:"service"`
	Core struct {
		Running   bool   `json:"running"`
		Reachable bool   `json:"reachable"`
		PID       int    `json:"pid"`
		Version   string `json:"version,omitempty"`
		MixedPort int    `json:"mixed_port"`
		TUN       bool   `json:"tun"`
		TUNDevice string `json:"tun_device,omitempty"`
		AllowLan  bool   `json:"allow_lan"`
	} `json:"core"`
	SysProxy struct {
		Enable uint32 `json:"enable"`
		Server string `json:"server"`
		Ours   bool   `json:"ours"`
	} `json:"sysproxy"`
	// State 暴露运行期状态目录与还原点的可信度，GUI 可据此提示"上次未正常退出"之类的问题。
	State struct {
		Dir      string               `json:"dir"`
		SysProxy sysproxySnapshotInfo `json:"sysproxy_snapshot"`
	} `json:"state"`
	// Recovery 说明本次启动是否处于"配置恢复受阻"状态。
	// blocked=true 时本服务不会设置系统代理，GUI 必须明确提示而不是显示"运行中"。
	Recovery struct {
		Blocked bool   `json:"blocked"`
		Reason  string `json:"reason,omitempty"`
	} `json:"recovery"`
	// Paths 让宿主不必猜目录：候选配置必须落在 candidates 内，否则服务端会拒绝。
	// last_good/backups 只用于展示与回退确认，Host 不得据此自行改写任何文件。
	Paths struct {
		Candidates string `json:"candidates"`
		Config     string `json:"config"`
		LastGood   string `json:"last_good"`
		Backups    string `json:"backups"`
	} `json:"paths"`
	// Versions 让宿主判断兼容性：协议版本不一致要报"不兼容"，不能当成服务离线。
	Versions struct {
		Service     string `json:"service_version"`
		Build       string `json:"build_version"`
		Core        string `json:"core_version,omitempty"`
		StateSchema int    `json:"state_schema_version"`
		IPCProtocol int    `json:"ipc_protocol_version"`
	} `json:"versions"`
	// Readiness 明确区分"服务起来了 / 内核起来了 / 代理路径指向我们 / 出口真的验证过"。
	// SCM 显示 RUNNING 只说明第一件，把这个当"代理正常"是上一版本最误导用户的地方。
	Readiness struct {
		ServiceUp       bool     `json:"service_up"`
		CoreReady       bool     `json:"core_ready"`
		ProxyOurs       bool     `json:"proxy_ours"`
		TunOn           bool     `json:"tun_on"`
		ProxyPathReady  bool     `json:"proxy_path_ready"`
		EgressVerified  bool     `json:"egress_verified"`
		EgressReady     bool     `json:"egress_ready"` // 兼容旧 GUI：等同 proxy_path_ready，不再代表真实出网
		Level           string   `json:"level"`        // ready / degraded / blocked / stopped（兼容字段）
		State           string   `json:"state"`        // 八态，见 readinessState()
		Reasons         []string `json:"reasons,omitempty"`
		// TunLastFail 存在即代表"内核自愈连续失败且 TUN 现在没开"（R3）。
		// GUI 必须据此提示"分流已失效"，不能因为服务在跑就显示正常。
		TunLastFail *tunLastFailInfo `json:"tun_last_fail,omitempty"`
	} `json:"readiness"`
	// Egress 是"最近一次真实出口探测"的缓存。GET /status 只读它，绝不现场探测。
	Egress egressReport `json:"egress"`
}

// tunLastFailInfo 是 tun.lastfail.json 的展示视图（内核写、服务只读）。
type tunLastFailInfo struct {
	At      string `json:"at"`
	Reason  string `json:"reason"`
	Adapter string `json:"adapter,omitempty"`
}

// readTunDegraded 判断"上次 TUN 自愈连续失败、且现在 TUN 是关的"。
// 两个条件都成立才算降级：lastfail 是历史记录，用户后来把 TUN 开起来并提交成功
// 时会删掉它；tun.state 为 true 时说明已经重新接手流量。
func readTunDegraded(dir string) (*tunLastFailInfo, bool) {
	if dir == "" {
		return nil, false
	}
	sb, err := os.ReadFile(filepath.Join(dir, "tun.state"))
	if err != nil {
		return nil, false
	}
	var ts struct {
		Enable bool `json:"enable"`
	}
	if json.Unmarshal(sb, &ts) != nil || ts.Enable {
		return nil, false
	}
	fb, err := os.ReadFile(filepath.Join(dir, "tun.lastfail.json"))
	if err != nil {
		return nil, false
	}
	var rep struct {
		At      string `json:"at"`
		Reason  string `json:"reason"`
		Adapter string `json:"adapter"`
	}
	if json.Unmarshal(fb, &rep) != nil || rep.Reason == "" {
		return nil, false
	}
	return &tunLastFailInfo{At: rep.At, Reason: rep.Reason, Adapter: rep.Adapter}, true
}

func (h *handler) status() ipcStatus {
	var st ipcStatus

	h.mu.Lock()
	cmd, stopped, since, mode := h.cmd, h.stopped, h.startedAt, h.mode
	blocked, reason := h.recoverBlocked, h.recoverReason
	h.mu.Unlock()
	st.Recovery.Blocked, st.Recovery.Reason = blocked, reason
	st.Paths.Candidates, st.Paths.Config = candidateDir(), opt.cfg
	// 单测里 store 可能为 nil（只验证状态形状），状态接口不能因为一个路径把服务打崩。
	if store != nil {
		st.Paths.LastGood, st.Paths.Backups = store.configLastGood(), store.configBackups()
	}

	st.Service.Running = !stopped
	st.Service.PID = os.Getpid()
	st.Service.IPC = opt.ipcPath
	st.Service.Mode = mode
	if !since.IsZero() {
		st.Service.Since = since.Format(time.RFC3339)
	}

	if cmd != nil && cmd.Process != nil && !stopped {
		st.Core.Running = true
		st.Core.PID = cmd.Process.Pid
	}
	api := h.core()
	if v, err := api.version(); err == nil {
		st.Core.Reachable = true
		st.Core.Version = v
		if cfg, err := api.configs(); err == nil {
			st.Core.MixedPort = cfg.MixedPort
			st.Core.TUN = cfg.Tun.Enable
			st.Core.TUNDevice = cfg.Tun.Device
			st.Core.AllowLan = cfg.AllowLan
		}
	}

	if cur, err := sysproxy.Snapshot(); err == nil {
		st.SysProxy.Enable = cur.ProxyEnable
		st.SysProxy.Server = cur.ProxyServer
		if st.Core.MixedPort > 0 {
			st.SysProxy.Ours = sysproxy.IsOurs(cur, proxyAddrOf(st.Core.MixedPort))
		}
	}

	if store != nil {
		st.State.Dir = store.dir
		st.State.SysProxy = store.sysproxySnapshotInfo()
	}

	st.Versions.Service = serviceVersion
	st.Versions.Build = buildVersion
	st.Versions.Core = st.Core.Version
	st.Versions.StateSchema = stateVersion
	st.Versions.IPCProtocol = ipcProtocolVersion

	st.Readiness.ServiceUp = st.Service.Running
	st.Readiness.CoreReady = st.Core.Reachable && st.Core.MixedPort > 0
	st.Readiness.ProxyOurs = st.SysProxy.Ours
	st.Readiness.TunOn = st.Core.TUN
	reasons := []string{}
	if st.Recovery.Blocked {
		reasons = append(reasons, "配置恢复受阻，未接管系统代理")
	}
	if !st.CoreReachableOK() {
		reasons = append(reasons, "内核控制面不可达")
	} else if st.Core.MixedPort == 0 {
		reasons = append(reasons, "内核端口未知")
	}
	if st.Readiness.CoreReady && !st.Readiness.ProxyOurs && !st.Readiness.TunOn {
		reasons = append(reasons, "系统代理未指向本服务且 TUN 未开启")
	}
	st.Readiness.Reasons = reasons
	st.Readiness.ProxyPathReady = st.Readiness.CoreReady && !st.Recovery.Blocked &&
		(st.Readiness.ProxyOurs || st.Readiness.TunOn)
	tunDegraded := false
	if store != nil {
		if info, bad := readTunDegraded(store.dir); bad {
			tunDegraded = true
			st.Readiness.TunLastFail = info
			reasons = append(reasons, fmt.Sprintf(
				"TUN 自愈失败（%s，%s），当前未接管流量", info.Reason, info.At))
			st.Readiness.Reasons = reasons
		}
	}
	// 兼容字段：老 GUI 只认 egress_ready。保留但**降级**为"代理路径就绪"，
	// 它绝不代表真实出网——真实出网只看 egress_verified / egress.result。
	st.Readiness.EgressReady = st.Readiness.ProxyPathReady
	st.Egress = h.egressSnapshot()
	st.Readiness.EgressVerified = st.Readiness.ProxyPathReady && st.Egress.Result == "ok" &&
		st.Egress.AgeSeconds >= 0 && st.Egress.AgeSeconds <= int(egressStaleAfter.Seconds())
	st.Readiness.State = readinessState(st)
	switch {
	case !st.Service.Running:
		st.Readiness.Level = "stopped"
	case st.Recovery.Blocked:
		st.Readiness.Level = "blocked"
	case tunDegraded:
		// TUN 自愈失败且当前没开：即使系统代理还指着我们，分流也已经变了样，
		// 不能报 ready。
		st.Readiness.Level = "degraded"
	case st.Readiness.ProxyPathReady:
		st.Readiness.Level = "ready"
	default:
		st.Readiness.Level = "degraded"
	}
	if st.Readiness.ProxyPathReady && !st.Readiness.EgressVerified {
		if st.Egress.Result == "unknown" {
			reasons = append(reasons, "代理路径已就绪，但出口尚未验证（不是网络正常）")
		} else if st.Egress.Result == "failed" {
			reasons = append(reasons, "最近一次出口探测失败: "+st.Egress.Error)
		}
		st.Readiness.Reasons = reasons
	}
	return st
}

// readinessState 是界面可直接展示的八态。排序即优先级：越靠前越基础。//
//	stopped          服务未运行
//	blocked          配置恢复受阻，本服务不接管代理
//	starting         服务在、内核未就绪
//	degraded         内核在，但代理/TUN 都没指向我们
//	proxy_path_ready 代理路径已就绪，出口未验证
//	verifying        正在做一次真实出口探测
//	egress_verified  最近一次真实探测成功且未过期
//	egress_failed    最近一次真实探测失败（代理/TUN 保持不动）
func readinessState(st ipcStatus) string {
	switch {
	case !st.Readiness.ServiceUp:
		return "stopped"
	case st.Recovery.Blocked:
		return "blocked"
	case !st.Readiness.CoreReady:
		return "starting"
	case st.Readiness.TunLastFail != nil:
		// 内核自愈失败（R3）：代理路径可能还指向我们，但流量已经没在正确地走。
		return "degraded"
	case !st.Readiness.ProxyPathReady:
		return "degraded"
	case st.Egress.Checking:
		return "verifying"
	case st.Readiness.EgressVerified:
		return "egress_verified"
	case st.Egress.Result == "failed":
		return "egress_failed"
	default:
		return "proxy_path_ready"
	}
}

func (h *handler) egressSnapshot() egressReport {
	h.mu.Lock()
	m := h.egress
	h.mu.Unlock()
	if m == nil {
		return egressReport{Result: "unknown", AgeSeconds: -1, Target: egressProbeURL}
	}
	return m.snapshot()
}

// mixedPortForProbe 取内核**真实**端口；拿不到就返回 0（探测会记"未验证"，而不是瞎猜端口）。
func (h *handler) mixedPortForProbe() int {
	h.mu.Lock()
	stopped := h.stopped
	h.mu.Unlock()
	if stopped {
		return 0
	}
	if cfg, err := h.core().configs(); err == nil && cfg.MixedPort > 0 {
		return cfg.MixedPort
	}
	return 0
}

// proxyPathReady 是后台探针的闸门：只有代理路径确实指向我们时才值得探测。
// 探测本身不修改任何状态，这个判断也只读。
func (h *handler) proxyPathReady() bool {
	h.mu.Lock()
	stopped, blocked := h.stopped, h.recoverBlocked
	h.mu.Unlock()
	if stopped || blocked {
		return false
	}
	cfg, err := h.core().configs()
	if err != nil || cfg.MixedPort <= 0 {
		return false
	}
	if cfg.Tun.Enable {
		return true
	}
	cur, err := sysproxy.Snapshot()
	if err != nil {
		return false
	}
	return sysproxy.IsOurs(cur, proxyAddrOf(cfg.MixedPort))
}

// CoreReachableOK 只是把 Core.Reachable 读成一个短名字，避免上面那行太长。
func (s *ipcStatus) CoreReachableOK() bool { return s.Core.Reachable }

func proxyAddrOf(port int) string { return "127.0.0.1:" + strconv.Itoa(port) }

// applyProxy 把系统代理指向内核**当前**端口（不是 -mixed 里的旧值）。
func (h *handler) applyProxy() error {
	port := opt.mixed
	if cfg, err := h.core().configs(); err == nil && cfg.MixedPort > 0 {
		port = cfg.MixedPort
	}
	if err := sysproxy.Apply(proxyAddrOf(port)); err != nil {
		return err
	}
	h.mu.Lock()
	h.appliedProxy = proxyAddrOf(port)
	h.mu.Unlock()
	log.Printf("系统代理已指向 %s（IPC 请求）", proxyAddrOf(port))
	return nil
}

// restoreProxyErr 是 restoreProxyGuarded 的带错版本，供 IPC 返回失败原因。
func (h *handler) restoreProxyErr() error { return h.restoreProxyGuarded() }

// restartCore 手动重启内核子进程（崩溃自愈之外的手工干预）。
// 老的 watch 协程会因为"cmd 已经被换掉"而安静退出，不会诱发双重启动。
func (h *handler) restartCore() error {
	h.mu.Lock()
	if h.stopped {
		h.mu.Unlock()
		return fmt.Errorf("服务正在停止")
	}
	old := h.cmd
	h.cmd = nil
	h.mu.Unlock()

	if old != nil && old.Process != nil {
		_ = old.Process.Kill()
		_, _ = old.Process.Wait()
	}
	time.Sleep(300 * time.Millisecond)

	h.mu.Lock()
	err := h.startCoreLocked()
	port := 0
	if err == nil {
		port = h.waitCorePortLocked(10 * time.Second)
	}
	h.mu.Unlock()
	if err != nil {
		return err
	}
	log.Printf("内核已重启（IPC 请求），真实端口=%d", port)
	return nil
}
