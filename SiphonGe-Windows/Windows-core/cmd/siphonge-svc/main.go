//go:build windows

// siphonge-svc：把内核跑成 Windows 服务，并负责系统代理的生命周期。
//
// 设计取舍：服务不内嵌内核，而是**守护一个 siphonge-core.exe 子进程**。
// 理由是崩溃隔离 —— 内核挂了服务还活着，能立刻清代理、重启子进程；
// 反过来如果内核崩在服务进程里，服务本身也没了，没人能善后。
package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/HagimeLab/SiphonGe/internal/sysproxy"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const serviceName = "SiphonGe"

type options struct {
	cfg       string
	mixed     int
	api       string
	secret    string
	coreExe   string
	stateDir  string // 运行期状态目录（默认 %ProgramData%\SiphonGe\state）
	statePath string
	tun       bool   // 启动内核时直接接管 TUN（默认关，交给 GUI 用 PATCH /configs 打开）
	tunState  string // TUN 开关状态文件：内核崩溃重启后按用户上次的选择恢复
	ipcPath   string // GUI ↔ 服务 的本地套接字路径（空 = 不开 IPC）
	ctl       string // 非空时按客户端模式执行一条 IPC 命令后退出
}

var opt options

// store 是运行期状态目录句柄，main 解析完参数后初始化。
var store *stateStore

func main() {
	var (
		runMode   = flag.Bool("run", false, "前台运行（不进 SCM，便于调试）")
		install   = flag.Bool("install", false, "安装为 Windows 服务（需管理员）")
		uninstall = flag.Bool("uninstall", false, "卸载服务（需管理员）")
		cleanup   = flag.Bool("cleanup", false, "清理系统代理残留后退出")
		repair    = flag.Bool("service-repair", false, "修复已存在服务的启动策略与失败恢复动作（需管理员，不改启动参数与配置）")
		newStart  = flag.String("start-type", "", "配合 -service-repair：仅在显式填写时迁移启动类型（demand / automatic / delayed-auto）；留空表示不改现有策略")
	)
	flag.StringVar(&opt.cfg, "f", "", "Clash 配置路径")
	flag.IntVar(&opt.mixed, "mixed", 7890, "混合入站端口")
	flag.StringVar(&opt.api, "api", "127.0.0.1:9090", "控制面地址")
	flag.StringVar(&opt.secret, "secret", "", "控制面密钥")
	flag.StringVar(&opt.coreExe, "exe", "", "siphonge-core.exe 路径（默认同目录）")
	flag.StringVar(&opt.stateDir, "state-dir", "", "运行期状态目录（默认 %ProgramData%\\SiphonGe\\state）")
	flag.StringVar(&opt.statePath, "state", "", "代理快照文件（默认 <state-dir>\\sysproxy.snapshot）")
	flag.BoolVar(&opt.tun, "tun", false, "内核启动时直接接管 TUN（默认关；GUI 可用 PATCH /configs 随时开）")
	flag.StringVar(&opt.tunState, "tun-state", "", "TUN 开关状态文件（默认同目录 siphonge-tun.state）")
	flag.StringVar(&opt.ipcPath, "ipc", "", "GUI↔服务 的 IPC 管道名（默认 \\\\.\\pipe\\SiphonGe\\Control，传 none 关闭；传文件路径会映射到管道名）")
	flag.StringVar(&opt.ctl, "ctl", "", "客户端模式：status/proxy-on/proxy-off/restart/tun-on/tun-off/tun-smoke/tun-smoke-dry/tun-report/config-last/config-backups/config-rollback/stop/configs")
	applyCfg := flag.String("apply-config", "", "客户端模式：对指定 YAML 发起配置事务（校验→备份→应用→验证→失败回滚）")
	applyCfgSHA := flag.String("apply-config-sha", "", "客户端模式：调用方期望的候选内容 sha256（与诊断时一致，不一致则拒绝）")
	flag.Parse()

	exe, _ := os.Executable()
	dir := filepath.Dir(exe)
	if opt.stateDir == "" {
		opt.stateDir = filepath.Join(os.Getenv("ProgramData"), "SiphonGe", "state")
	}
	store = newStateStore(opt.stateDir)
	if opt.coreExe == "" {
		opt.coreExe = filepath.Join(dir, "siphonge-core.exe")
	}
	if opt.statePath == "" {
		opt.statePath = store.sysproxyPath()
	}
	if opt.tunState == "" {
		opt.tunState = store.tunStatePath()
	}
	if opt.ipcPath == "" {
		opt.ipcPath = ipcPipeDefault
	}
	if strings.EqualFold(opt.ipcPath, "none") {
		opt.ipcPath = ""
	}

	// 没显式给 -secret 时从配置文件里取：安装器装包时不知道用户的 secret
	// （config.yaml 是装机后才生成的），不补这一步服务会拿空密钥去问内核，
	// 内核回 401，waitCorePort 一直失败，readiness 永远是 degraded。
	if opt.secret == "" && opt.cfg != "" {
		opt.secret = secretFromConfig(opt.cfg)
	}

	if opt.ctl != "" {
		if opt.ipcPath == "" {
			log.Fatal("-ctl requires an IPC socket (do not pass -ipc none)")
		}
		utf8Console() // conhost 默认 936，中文日志会变乱码
		// -ctl 允许 "config-diagnostics <候选路径>" 这种带参形式；路径由 Host 生成，
		// 恒为无空格的 ASCII 文件名，可以安全按空白切分。
		parts := strings.Fields(opt.ctl)
		args := append(parts[1:], flag.Args()...)
		if err := ctlCommand(parts[0], args, opt.ipcPath); err != nil {
			log.Fatalf("%v", err)
		}
		return
	}

	if *applyCfg != "" {
		if opt.ipcPath == "" {
			log.Fatal("-apply-config requires an IPC socket")
		}
		utf8Console()
		if err := ctlApplyConfig(*applyCfg, *applyCfgSHA, opt.ipcPath); err != nil {
			log.Fatalf("%v", err)
		}
		return
	}

	// 落一份日志文件。SCM 模式下 stderr 没有接收方，出问题会完全无从查证；
	// 前台调试时两边都写，方便同时看控制台和事后翻。
	setupLogging(filepath.Join(os.Getenv("ProgramData"), "SiphonGe", "siphonge-svc.log"))

	switch {
	case *cleanup:
		cleanupResidue()
		return
	case *install:
		if err := installService(exe); err != nil {
			log.Fatalf("安装服务失败: %v", err)
		}
		fmt.Println("已安装服务", serviceName, "，启动策略", defaultServicePolicy, "（可用 `sc qc SiphonGe` 核对）")
		return
	case *repair:
		utf8Console()
		if err := repairService(*newStart); err != nil {
			log.Fatalf("修复服务启动策略失败: %v", err)
		}
		return
	case *uninstall:
		if err := uninstallService(); err != nil {
			log.Fatalf("卸载服务失败: %v", err)
		}
		fmt.Println("已卸载服务", serviceName)
		return
	case *runMode:
		if opt.cfg == "" {
			log.Fatal("缺少 -f 配置路径")
		}
		h := &handler{mode: "foreground"}
		// 前台调试进程：GUI 说退出就优雅收尾再撤。走 os.Exit 是因为
		// waitConsole 正卡在读控制台，没有别的路能把它叫醒。
		h.stopSelf = func() {
			h.shutdown()
			fmt.Println("已按 IPC 请求退出")
			os.Exit(0)
		}
		if err := h.start(); err != nil {
			log.Fatalf("启动失败: %v", err)
		}
		fmt.Println("前台运行中，Ctrl+C 退出（退出会自动还原系统代理）")
		h.waitConsole()
		return
	}

	h := &handler{mode: "service", stopSelf: stopViaSCM}
	if err := svc.Run(serviceName, h); err != nil {
		log.Fatalf("服务运行失败: %v", err)
	}
}

// stopViaSCM 让 SCM 停自己。
//
// 服务**不能**自己 os.Exit：那样 SCM 看到的是"进程意外终止"，会按恢复策略把它重新拉起
// （我们配的是 3s/5s/10s 连拉三次），用户点一次退出就变成三进三出。
// 正解是发 Stop 控制码，让 SCM 走正常停止流程：它会给我们发 svc.Stop，
// Execute 里照常 shutdown()（还原代理、杀内核），这是唯一"停干净且不会被拉起"的路径。
func stopViaSCM() {
	m, err := mgr.Connect()
	if err != nil {
		log.Printf("自停失败（连不上 SCM）: %v", err)
		return
	}
	defer m.Disconnect()
	s, err := m.OpenService(serviceName)
	if err != nil {
		log.Printf("自停失败（打不开服务 %s）: %v", serviceName, err)
		return
	}
	defer s.Close()
	if _, err := s.Control(svc.Stop); err != nil {
		log.Printf("自停失败（Stop 控制码被拒）: %v", err)
		return
	}
	log.Printf("已向 SCM 请求停止服务")
}

// ---- 服务处理器 ----

type handler struct {
	mu      sync.Mutex
	cmd     *exec.Cmd
	job     windows.Handle
	orig    sysproxy.State
	hasOrig bool
	stopped bool

	startedAt time.Time
	ipc       *ipcServer

	// mode 说明自己是怎么跑起来的，GUI 据此决定"退出"按钮的含义：
	// service = 被 SCM 拉起（退出 = 停服务，不能真退，否则会被系统按恢复策略拉起）
	// foreground = -run 调试进程（退出 = 关进程）
	mode string
	// stopSelf 由 main 按启动方式注入；nil 表示当前环境不支持自停。
	stopSelf func()

	// appliedProxy 是本服务最后一次写入系统的代理地址。
	// 退出/崩溃恢复时只认它：如果用户中途自己改过代理，不能拿旧快照覆盖人家。
	appliedProxy string
	// recoverBlocked/recoverReason 表示启动时配置恢复受阻（没有可信回退配置）。
	// 这种启动不能当正常启动处理：不设置系统代理，并通过 /status 暴露给 GUI。
	recoverBlocked bool
	recoverReason  string

	// egress 负责"代理路径就绪"之后的真实出口探测：后台 60s 一次，GUI 可主动触发。
	// 它只记录结果，任何失败都不改变代理/TUN——这是与"自愈"分开的只读探针。
	egress *egressMonitor
}

func (h *handler) Execute(_ []string, r <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	const accepted = svc.AcceptStop | svc.AcceptShutdown | svc.AcceptPreShutdown | svc.AcceptSessionChange
	changes <- svc.Status{State: svc.StartPending}

	if err := h.start(); err != nil {
		log.Printf("启动失败: %v", err)
		changes <- svc.Status{State: svc.Stopped}
		return false, 1
	}
	changes <- svc.Status{State: svc.Running, Accepts: accepted}

	for c := range r {
		switch c.Cmd {
		case svc.Interrogate:
			changes <- c.CurrentStatus
		case svc.Stop, svc.Shutdown, svc.PreShutdown:
			// 关机/停服都走这里。PRESHUTDOWN 的窗口很短，先还原代理再做别的。
			changes <- svc.Status{State: svc.StopPending}
			h.shutdown()
			return false, 0
		case svc.SessionChange:
			// 登录/注销/切换用户：IPC 只授权"当前控制台用户"，会话一变就重授权，
			// 旧会话的 ACE 被摘掉（同一 SID 不重复跑 icacls）。
			refreshIPCAcl()
		}
	}
	h.shutdown()
	return false, 0
}

func (h *handler) start() error {
	h.mu.Lock()
	defer h.mu.Unlock()

	if h.startedAt.IsZero() {
		h.startedAt = time.Now()
	}

	// 0. 状态目录：先建目录、收紧权限，再把旧版本放在 exe 同目录的状态搬进来。
	//    顺序很重要——迁移要在任何读取之前完成，否则第一次启动会误判"没有快照"。
	if err := store.ensure(); err != nil {
		log.Printf("状态目录准备失败（将退回旧路径语义）: %v", err)
	} else {
		store.migrateLegacy(filepath.Dir(opt.coreExe))
	}
	_ = os.MkdirAll(logDir(), 0o755)
	// 候选配置目录：Host 只能把候选 YAML 放在这里，服务端路径校验也只认这里。
	// 建不出来不算致命（老机器 ACL 可能更严），但必须留痕——否则桌面端导入会一路 400。
	if err := ensureCandidateDir(); err != nil {
		log.Printf("候选配置目录准备失败: %v", err)
	}
	// 事务快照目录会被 store.ensure() 里的 `icacls <state>\* /reset /T` 打回继承权限，
	// 所以在启动流程末尾再收紧一次：否则"开机 → 第一次事务"之间，上一次失败事务
	// 留下的快照对本机 Users 可读。
	if err := ensureTxSnapshotDir(); err != nil {
		log.Printf("事务快照目录 ACL 收紧失败（配置事务将拒绝执行）: %v", err)
	}

	// 0.05 上次的 TUN 事务没走完，必须在内核启动之前收尾：
	//      内核会按 tun.state 自动恢复 TUN，直接放它起来等于把用户塞回一张可能已坏掉的网络。
	recoverTunTransaction()

	// 0.06 配置事务同理：已替换但未验证的配置不能拿来启动内核。
	//      恢复受阻（没有可信回退配置）时保留事务日志，本进程不设置系统代理，
	//      并通过 /status 报出去——不能把"配置可能坏着"伪装成正常启动。
	blocked, reason := recoverConfigTransaction()
	h.recoverBlocked, h.recoverReason = blocked, reason

	// 0.1 先起 IPC 再起内核：GUI 不用等内核就绪就能连上，启动期也能看到进度和错误。
	//    反过来说，内核起不来时服务会 return err，但 IPC 已经在了——GUI 至少能报"内核不可达"。
	h.startIPCLocked()

	// 0.2 出口探针：只读、60s 一次、失败不改任何状态。放在内核启动之前起，
	//     让 GUI 在启动早期也能看到"未验证"，而不是一个空字段。
	if h.egress == nil {
		h.egress = newEgressMonitor(h.mixedPortForProbe)
		go h.egress.run(h.proxyPathReady)
	}

	// 1. 处理上次崩溃/关机留下的残留：如果系统代理还指着我们，先还原。
	//    开机早期（尤其 delayed-auto）可能还没有活动控制台会话，Snapshot 会失败——
	//    这时**不能**跳过：跳过就等于把"17890 残留"当成用户的原始设置记进快照，
	//    下次退出时会"还原"到一个没人监听的端口。
	saved, savedErr := store.loadSysproxy()
	if savedErr == nil {
		if clean, changed := sanitizeDisabledProxy(saved, proxyAddr()); changed {
			log.Printf("快照里存在禁用态的残留代理字符串（%s），按未设置处理", proxyAddr())
			saved = clean
		}
	}
	if cur, cerr := h.snapshotUserProxy(60 * time.Second); cerr != nil {
		log.Printf("警告：开机阶段读不到登录用户的系统代理（%v），跳过残留判定，也不会覆盖旧快照", cerr)
	} else if sysproxy.IsOurs(cur, proxyAddr()) {
		if savedErr == nil {
			if err := sysproxy.Restore(saved); err != nil {
				log.Printf("检测到上次残留的系统代理，但还原失败: %v", err)
			} else {
				log.Printf("检测到上次残留的系统代理，已还原")
			}
		} else {
			// 没有快照，但代理确实指着我们：至少关掉，别让用户上不了网
			cur.ProxyEnable = 0
			if err := sysproxy.Restore(cur); err != nil {
				log.Printf("检测到残留但无快照，关闭系统代理失败: %v", err)
			} else {
				log.Printf("检测到残留但无快照，已关闭系统代理")
			}
		}
	}

	// 2. 快照当前状态并落盘（进程被强杀也能在下次启动还原）
	if cur, err := h.snapshotUserProxy(30 * time.Second); err == nil {
		if clean, changed := sanitizeDisabledProxy(cur, proxyAddr()); changed {
			// 禁用态 + 本服务地址 = 我们自己留下的历史字符串，按"未设置"保存，
			// 免得下次退出时又把 127.0.0.1:17890 写回注册表。
			log.Printf("系统代理处于禁用态但残留本服务地址（%s），按未设置保存快照", proxyAddr())
			cur = clean
		}
		if sysproxy.IsOurs(cur, proxyAddr()) {
			// 还原没成功（权限/句柄问题）：绝对不能把"指向我们的代理"当成用户原始配置。
			log.Printf("当前系统代理仍指向本服务，保留既有快照不覆盖（避免把残留当成用户设置）")
		} else {
			h.orig, h.hasOrig = cur, true
			if err := store.saveSysproxy(cur); err != nil {
				log.Printf("保存代理快照失败: %v", err)
			}
		}
	} else {
		log.Printf("警告：读取系统代理快照失败（%v），本次不保存新快照", err)
	}

	// 3. 起内核子进程（调用方已持锁）
	if err := h.startCoreLocked(); err != nil {
		return err
	}

	// 4. 等内核把端口监听起来再改系统代理，避免出现"代理已设、内核没起"的空窗。
	//    端口不猜：问内核要 /configs 里的真实值（面板可能已经热改过）。
	//    拿不到端口就**不设代理**：拿 -mixed 兜底等于把用户指向一个可能没人在听的端口，
	//    服务在跑、代理在指、网络不通——这是最难排查的一种"假运行"。
	port := h.waitCorePortLocked(10 * time.Second)
	if port == 0 {
		log.Printf("警告：10 秒内内核未就绪，跳过系统代理设置（服务保持 degraded，等 GUI/下次重启处理）")
		return nil
	}

	if h.recoverBlocked {
		// 内核可能仍然能用（也可能不能用），但此时把系统代理指过去等于赌一把：
		// 一旦配置是坏的，用户会直接失去上网能力。保持直连，把问题交给 GUI 提示。
		log.Printf("配置恢复受阻，跳过系统代理设置（原因: %s）", h.recoverReason)
		return nil
	}

	if err := sysproxy.Apply(fmt.Sprintf("127.0.0.1:%d", port)); err != nil {
		return fmt.Errorf("设置系统代理失败: %w", err)
	}
	h.appliedProxy = fmt.Sprintf("127.0.0.1:%d", port)
	log.Printf("系统代理已指向 127.0.0.1:%d，内核 pid=%d", port, h.cmd.Process.Pid)

	// 5. IPC 已在步骤 0 起好了，这里什么都不用做
	return nil
}

// startIPCLocked 起 IPC 监听，调用方必须持有 h.mu。幂等：已有实例就直接返回。
func (h *handler) startIPCLocked() {
	if opt.ipcPath == "" || h.ipc != nil {
		return
	}
	s, err := newIPCServer(h, opt.ipcPath, activeConsoleUserSID())
	if err != nil {
		log.Printf("IPC 启动失败（GUI 将无法控制服务）: %v", err)
		return
	}
	h.ipc = s
	// 会话 ACL 收紧失败时要从这里关监听、恢复时重建（见 ipc_acl.go closeIPCForUsers）。
	ipcHandler = h
	ipcSrvRef = s
	go s.Run()
	log.Printf("IPC 已监听 %s", opt.ipcPath)
	writeIPCDescriptor()
}

// writeIPCDescriptor 把"真实管道名"落到状态目录，供宿主发现。
//
// -ipc 允许传文件路径（历史配置），那种情况真实管道名是 FNV 哈希后的
// \\.\pipe\SiphonGe\<hex>；宿主只认死名字会连不上，于是由服务把答案写下来。
// 只写名字、不写任何凭据：读到它的进程仍需通过管道 DACL + 对端 SID 校验。
func writeIPCDescriptor() {
	if opt.stateDir == "" || ipcSockPath == "" {
		return
	}
	p := filepath.Join(opt.stateDir, "ipc.txt")
	if err := os.WriteFile(p, []byte(ipcSockPath+"\n"), 0o644); err != nil {
		log.Printf("写 IPC 描述文件失败（宿主将退回默认管道名）: %v", err)
	}
}

// setIPCServer 同步 h.ipc（会话 ACL 关闭/重建时用）。
// 返回 false 表示 Service 已停止、拒绝注册新实例（P1-K）。
// 锁顺序：ipcACLMu → h.mu（调用方持 ipcACLMu）。反方向（h.mu → ipcACLMu）不存在，
// shutdown 也是先释放 h.mu 再进 IPC 同步区，所以不会循环等待。
func (h *handler) setIPCServer(s *ipcServer) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if s == nil {
		h.ipc = nil
		return true
	}
	if h.stopped {
		return false
	}
	h.ipc = s
	return true
}

// core 返回访问内核控制面的客户端。
func (h *handler) core() *coreAPI { return newCoreAPI(opt.api, opt.secret) }

// secretFromConfig 从 Clash 风格配置里取顶层 `secret:` 的值。
// 只为安装器服务：安装时配置还不存在，无法通过命令行把 secret 传进来。
func secretFromConfig(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.HasPrefix(line, "secret:") {
			continue
		}
		v := strings.TrimSpace(strings.TrimPrefix(line, "secret:"))
		v = strings.Trim(v, `"'`)
		return strings.TrimSpace(v)
	}
	return ""
}

// waitCorePortLocked 等内核控制面可用，返回它**实际**监听的混合端口。
// 调用方必须持有 h.mu（这里只用 h.cmd 读取 pid，不阻塞锁的语义）。
func (h *handler) waitCorePortLocked(timeout time.Duration) int {
	api := h.core()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if _, err := api.version(); err == nil {
			if cfg, err := api.configs(); err == nil && cfg.MixedPort > 0 {
				return cfg.MixedPort
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
	return 0
}

// coreArgs 组装内核命令行。服务与安装服务共用一份，避免两处漂移。
func coreArgs() []string {
	args := []string{
		"-f", opt.cfg,
		"-mixed", fmt.Sprint(opt.mixed),
		"-api", opt.api,
		"-tun-state", opt.tunState,
	}
	if opt.secret != "" {
		args = append(args, "-secret", opt.secret)
	}
	if opt.tun {
		args = append(args, "-tun")
	}
	return args
}

// startCoreLocked 启动内核子进程，调用方必须已持有 h.mu。
func (h *handler) startCoreLocked() error {
	args := coreArgs()
	cmd := exec.Command(opt.coreExe, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	logPath := filepath.Join(logDir(), "siphonge-core.log")
	if f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644); err == nil {
		cmd.Stdout = f
		cmd.Stderr = f
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("启动内核失败: %w", err)
	}
	h.cmd = cmd
	h.bindToJob(cmd.Process.Pid) // 父进程被强杀时，子进程跟着一起死，不留孤儿
	go h.watch(cmd)
	return nil
}

// bindToJob 把子进程放进一个"关闭即杀"的作业对象。
// 没有这一步，服务被强杀后内核会变成孤儿进程继续占着端口和系统代理。
func (h *handler) bindToJob(pid int) {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		log.Printf("创建作业对象失败: %v", err)
		return
	}
	info := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{
		BasicLimitInformation: windows.JOBOBJECT_BASIC_LIMIT_INFORMATION{
			LimitFlags: windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
		},
	}
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		log.Printf("设置作业对象失败: %v", err)
		return
	}
	ph, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(pid))
	if err != nil {
		log.Printf("打开子进程失败: %v", err)
		return
	}
	defer windows.CloseHandle(ph)
	if err := windows.AssignProcessToJobObject(job, ph); err != nil {
		log.Printf("绑定子进程到作业对象失败: %v", err)
	}
	h.job = job
}

// watch 守护单个子进程：意外退出就重启；连续失败则还原代理并停止重试，避免无限重启把机器拖死。
func (h *handler) watch(c *exec.Cmd) {
	err := c.Wait()
	h.mu.Lock()
	stopped := h.stopped
	superseded := h.cmd != c // IPC 触发的重启已经把 cmd 换掉了，这个 watcher 不该再插手
	h.mu.Unlock()
	if stopped {
		return
	}
	if superseded {
		log.Printf("旧内核进程已退出（手动重启接替）: %v", err)
		return
	}
	log.Printf("内核进程退出: %v，2 秒后重启", err)

	for i := 1; i <= 3; i++ {
		time.Sleep(2 * time.Second)
		h.mu.Lock()
		if h.stopped {
			h.mu.Unlock()
			return
		}
		err := h.startCoreLocked()
		h.mu.Unlock()
		if err == nil {
			return // 新子进程有自己的 watcher
		}
		log.Printf("重启内核失败（第 %d 次）: %v", i, err)
	}
	log.Printf("连续失败 3 次，还原系统代理后停止重试")
	h.restoreProxy()
}

// snapshotUserProxy 读取"登录用户视角"的系统代理，带重试。
//
// 服务以 SYSTEM 启动，必须 impersonate 活动控制台会话才能看到用户的 Internet Settings。
// 开机/登录早期这一步会失败（没有活动会话），所以不能一次失败就放弃：
// 放弃的代价是把残留代理误记为用户原始设置。
func (h *handler) snapshotUserProxy(wait time.Duration) (sysproxy.State, error) {
	// 注入点：立刻当作"没有活动会话"，用于在正常机器上验证"读不到就不覆盖快照"。
	// 正常路径下 fault.point 不存在，这里只多一次 os.ReadFile。
	if faultActive("snapshot-unavailable") {
		return sysproxy.State{}, fmt.Errorf("故障注入 snapshot-unavailable：模拟读不到登录用户的 Internet Settings")
	}
	deadline := time.Now().Add(wait)
	var last error
	for {
		st, err := sysproxy.Snapshot()
		if err == nil {
			return st, nil
		}
		last = err
		if time.Now().After(deadline) {
			return st, last
		}
		time.Sleep(2 * time.Second)
	}
}

func (h *handler) shutdown() {
	h.mu.Lock()
	if h.stopped {
		h.mu.Unlock()
		return
	}
	h.stopped = true
	cmd := h.cmd
	egress := h.egress
	h.mu.Unlock()

	// 先关 IPC：GUI 立刻就知道服务在收尾，不会继续发请求。
	// P1-K：先置 ipcStopped + 递增 generation，让后台恢复任务立刻失效，再在
	// ipcACLMu 内关闭监听与所有连接；这里不持 h.mu（锁顺序 ipcACLMu → h.mu）。
	ipcShutdown("Service 停止，关闭 IPC")
	// 停掉出口探针：服务正在退出，再发请求只会让日志出现"退出后还在探测"的噪音。
	if egress != nil {
		egress.stop()
	}

	// 先还原代理：最要紧的一步。关机阶段用户配置单元可能已在拆除，
	// 失败是正常的（HKCU 句柄被标记删除），但**不能假装成功**：
	// 下次启动会按快照纠正，日志必须留下真实结论。
	if err := h.restoreProxyGuarded(); err != nil {
		log.Printf("停止时还原系统代理失败（下次启动按快照纠正）: %v", err)
	} else {
		log.Printf("停止时系统代理已还原")
	}

	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	}
	log.Printf("已停止")
}

func (h *handler) restoreProxy() {
	if err := h.restoreProxyGuarded(); err != nil {
		log.Printf("还原系统代理失败: %v", err)
	}
}

// restoreProxyGuarded 是"带用户改动保护"的还原逻辑，供退出与 IPC 共用。
func (h *handler) restoreProxyGuarded() error {
	h.mu.Lock()
	st, ok, applied := h.orig, h.hasOrig, h.appliedProxy
	h.mu.Unlock()
	if !ok {
		return nil
	}
	// 只还原"我们改过、且现在还是我们写的那份"代理设置。
	// 如果运行期间用户/其它软件自己改了代理（或者本来就把我们覆盖掉了），
	// 拿启动前的旧快照盖回去就是破坏用户当前配置——宁可不还原，也要保住用户的选择。
	if applied != "" {
		if cur, err := sysproxy.Snapshot(); err == nil {
			if !sysproxy.IsOurs(cur, applied) && !sysproxy.IsOurs(cur, proxyAddr()) && cur != st {
				log.Printf("系统代理已被其它程序修改（enable=%d server=%q），保留当前设置，不覆盖", cur.ProxyEnable, cur.ProxyServer)
				return nil
			}
		}
	}
	return sysproxy.Restore(st)
}

func (h *handler) waitConsole() {
	// 前台模式：收到 Ctrl+C / 关窗口就还原代理再退出
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, os.Interrupt, syscall.SIGTERM)
	<-ch
	h.shutdown()
}

func proxyAddr() string { return fmt.Sprintf("127.0.0.1:%d", opt.mixed) }

// sanitizeDisabledProxy 清掉"禁用态下仍留着本服务地址"的历史字符串。
//
// Windows 关代理只改 ProxyEnable，不会清 ProxyServer，我们或上一版程序写进去的
// "127.0.0.1:17890" 会一直留在注册表里。它不生效，但会让快照看起来像"用户原本就
// 用这个代理"，也容易在排障时误导。只在两边都确认是本服务地址时才清，别的值不动。
func sanitizeDisabledProxy(st sysproxy.State, addr string) (sysproxy.State, bool) {
	if st.ProxyEnable != 0 || st.ProxyServer != addr {
		return st, false
	}
	st.ProxyServer = ""
	return st, true
}

// logDir 是服务与内核日志的统一落点，与状态目录分开：日志可以清，状态不能。
func logDir() string { return filepath.Join(os.Getenv("ProgramData"), "SiphonGe", "logs") }

// cleanupResidue 供 -cleanup 使用：还原到快照；没有快照就关掉指向我们的代理。
func cleanupResidue() {
	if err := cleanupResidueErr(); err != nil {
		log.Fatalf("%v", err)
	}
}

// cleanupResidueErr 是 cleanupResidue 的可返回版本，卸载流程要据此决定能否删除服务。
func cleanupResidueErr() error {
	if st, err := store.loadSysproxy(); err == nil {
		if err := sysproxy.Restore(st); err != nil {
			return fmt.Errorf("按快照还原系统代理失败: %w", err)
		}
		fmt.Println("已按快照还原系统代理")
		return nil
	}
	cur, err := sysproxy.Snapshot()
	if err != nil {
		return fmt.Errorf("读取系统代理失败: %w", err)
	}
	if cur.ProxyEnable == 1 && cur.ProxyServer != "" {
		cur.ProxyEnable = 0
		if err := sysproxy.Restore(cur); err != nil {
			return fmt.Errorf("关闭系统代理失败: %w", err)
		}
		fmt.Println("已关闭系统代理（无快照，按残留处理）")
		return nil
	}
	fmt.Println("没有残留，无需处理")
	return nil
}

func installService(exe string) error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("连接服务管理器失败（需要管理员权限）: %w", err)
	}
	defer m.Disconnect()

	if s, err := m.OpenService(serviceName); err == nil {
		s.Close()
		return fmt.Errorf("服务 %s 已存在，先 -uninstall", serviceName)
	}
	// 服务自身的启动参数和内核参数同名同义（-f/-mixed/-api/-tun-state/-secret/-tun），
	// 所以直接复用 coreArgs()；只有 -ipc 是**服务独有**的，必须显式带上，
	// 否则安装时改过套接字路径的机器，GUI 会去默认路径找不到服务。
	args := coreArgs()
	// 状态目录必须显式写进服务参数：服务以 SYSTEM 启动，工作目录不可依赖，
	// 让 Python 宿主去猜恢复点的位置是上一个版本留下的隐患。
	args = append(args, "-state-dir", opt.stateDir)
	if opt.ipcPath == "" {
		args = append(args, "-ipc", "none")
	} else {
		args = append(args, "-ipc", opt.ipcPath)
	}
	s, err := m.CreateService(serviceName, exe, mgr.Config{
		DisplayName: "SiphonGe Proxy Core",
		Description: "SiphonGe 代理内核守护进程：崩溃自愈、关机/停服自动还原系统代理",
		// 产品默认 delayed-auto：开机由 SCM 拉起（不依赖用户登录 GUI），但延后到
		// 网络栈就绪之后；开机早期"没有活动控制台会话"的代理快照保护已有
		// snapshotUnavailable 故障注入验证，当前版本的真实重启回归仍待完成。
		// mgr.CreateService 对 DelayedAutoStart 会走 ChangeServiceConfig2
		// (SERVICE_CONFIG_DELAYED_AUTO_START_INFO)，不是拿普通 Automatic 冒充。
		StartType:        mgr.StartAutomatic,
		DelayedAutoStart: true,
	}, args...)
	if err != nil {
		return err
	}
	defer s.Close()
	// 失败自动重启（1 分钟内 3 次 restart）。写失败或回读不一致都视为安装失败：
	// 恢复动作是崩溃自愈的唯一保障，不能"打印安装成功、实际没有"。
	// 此时服务刚创建、还没有任何人依赖它，直接删掉比留一个半配置的服务更干净。
	deleteNew := func() error {
		if derr := s.Delete(); derr != nil {
			return derr
		}
		// Delete 只是标记删除，句柄关闭前服务可能仍以 STOPPED 状态存在。
		s.Close()
		return nil
	}
	if err := applyAndVerifyRecovery(s, func() (recoveryState, error) { return queryRecovery(s) }, deleteNew); err != nil {
		return fmt.Errorf("安装失败：%w", err)
	}
	return nil
}

// uninstallService 是"能安全卸载才卸载"的流程，而不是"删掉服务再说"。
//
// 卸载是唯一一个会永久带走控制面的操作：服务删了，TUN 还开着、代理还指着
// 127.0.0.1:17890 的机器就只剩手动改注册表这一条路。所以这里先停服、再逐项
// 回读确认（代理不再是我们的、tun.state=false、没有残留内核），有一项不成立
// 就**中止删除**并把状态目录留在原地，让用户/安装器能修好再重来。
func uninstallService() error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("连接服务管理器失败（需要管理员权限）: %w", err)
	}
	defer m.Disconnect()
	s, err := m.OpenService(serviceName)
	if err != nil {
		return fmt.Errorf("服务不存在: %w", err)
	}
	defer s.Close()

	// 1. 停服：等 SCM 真的到 STOPPED 再往下，避免"服务还在收尾时抢着清网络"。
	if st, err := s.Query(); err == nil && st.State != svc.Stopped {
		if _, err := s.Control(svc.Stop); err != nil {
			return fmt.Errorf("停止服务失败（%v），中止卸载：服务仍在运行，现在删除会留下无人管理的系统代理", err)
		}
		if err := waitServiceStopped(s, 30*time.Second); err != nil {
			return fmt.Errorf("%w，中止卸载（状态目录已保留）", err)
		}
	}

	// 2. 还原系统代理（快照优先；无快照则只关掉指向我们的那份）。
	if err := cleanupResidueErr(); err != nil {
		return fmt.Errorf("系统代理恢复失败: %v；已中止卸载并保留状态目录 %s，修复后重新执行 -uninstall", err, store.dir)
	}

	// 3. 回读核对：代理不再指向本服务、TUN 状态文件确认关闭。
	problems := []string{}
	if cur, err := sysproxy.Snapshot(); err != nil {
		problems = append(problems, "读取系统代理失败: "+err.Error())
	} else if sysproxy.IsOurs(cur, proxyAddr()) || (cur.ProxyEnable == 1 && strings.Contains(cur.ProxyServer, "127.0.0.1:"+fmt.Sprint(opt.mixed))) {
		problems = append(problems, fmt.Sprintf("系统代理仍指向本服务（%s）", cur.ProxyServer))
	}
	if err := verifyTunDisabled(opt.tunState); err != nil {
		// tun.state 不存在等价于"从未开启过"，不算问题。
		if _, statErr := os.Stat(opt.tunState); statErr == nil {
			problems = append(problems, "TUN 未确认关闭: "+err.Error())
		}
	}
	if _, err := os.Stat(store.configTxPath()); err == nil {
		problems = append(problems, "存在未完成的配置事务（"+store.configTxPath()+"）")
	}
	if len(problems) > 0 {
		return fmt.Errorf("卸载中止：%s；状态目录 %s 与恢复依据已保留，请先执行 -cleanup 或手工处理后重试",
			strings.Join(problems, "；"), store.dir)
	}

	// 4. 只有全部核对通过才删服务。状态目录一律不删：
	//    它是用户配置、last-good 和故障证据所在，卸载程序没有资格替用户清空。
	if err := s.Delete(); err != nil {
		return fmt.Errorf("删除服务失败: %w（状态目录 %s 已保留）", err, store.dir)
	}
	fmt.Printf("已卸载服务 %s；状态目录保留在 %s\n", serviceName, store.dir)
	return nil
}

// waitServiceStopped 轮询 SCM 直到服务进入 STOPPED。
func waitServiceStopped(s *mgr.Service, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		st, err := s.Query()
		if err != nil {
			return fmt.Errorf("查询服务状态失败: %w", err)
		}
		if st.State == svc.Stopped {
			return nil
		}
		time.Sleep(300 * time.Millisecond)
	}
	return fmt.Errorf("%v 内服务未停止", timeout)
}


