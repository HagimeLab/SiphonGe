//go:build windows

// Package tun 是 Windows 的 WinTun 落地层：
//
//	wintun.dll 适配器 → gVisor netstack（用户态 TCP/IP）→ 转发给内核路由（SiphonGe 的出站）
//
// 为什么必须走 netstack：TUN 只给"裸 IP 包"，没有 socket。要让应用以为自己连上了，
// 必须在用户态把 TCP 三次握手、拥塞控制、重组全做完——这就是 gVisor 的 tcpip 栈。
//
// 设计上只做三件事，不碰任何代理协议：
//  1. 建网卡（wintun），配地址、加 0.0.0.0/1 + 128.0.0.0/1 两条路由（比默认路由更长，所以不抢默认路由）
//  2. 把 netstack 里的 TCP/UDP 连接转成 net.Conn / 包会话，交给 Handler 去选路拨号
//  3. 退出时删路由、关设备；启动时先清上一轮崩溃留下的残局
package tun

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows/registry"
	"golang.zx2c4.com/wireguard/tun"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
	"golang.org/x/sys/windows"

	"github.com/HagimeLab/SiphonGe/internal/netx"
)

// ---------- 启动耗时观测 ----------
//
// 开 TUN 实测要 7 秒多，但这 7 秒花在哪以前全靠猜。这里把 Start 拆成几个阶段分别计时，
// 并统计外部命令（netsh / route / powershell）的调用次数与总耗时——Windows 上每起一个
// netsh 进程要 100~250ms，PowerShell 更是 500ms+，数量一多就是好几秒。
var (
	extCmdCount atomic.Int64
	extCmdNanos atomic.Int64
)

func extCmdReset() {
	extCmdCount.Store(0)
	extCmdNanos.Store(0)
}

func extCmdAdd(d time.Duration) {
	extCmdCount.Add(1)
	extCmdNanos.Add(int64(d))
}

// phaseTimer 记录 Start 各阶段耗时，最后汇总成一行日志。
type phaseTimer struct {
	t0, last time.Time
	parts    []string
}

func newPhaseTimer() *phaseTimer {
	now := time.Now()
	return &phaseTimer{t0: now, last: now}
}

func (p *phaseTimer) mark(name string) {
	now := time.Now()
	p.parts = append(p.parts, fmt.Sprintf("%s=%dms", name, now.Sub(p.last).Milliseconds()))
	p.last = now
}

func (p *phaseTimer) summary() string {
	return fmt.Sprintf("合计 %dms（%s）；外部命令 %d 次共 %dms",
		time.Since(p.t0).Milliseconds(), strings.Join(p.parts, " "),
		extCmdCount.Load(), time.Duration(extCmdNanos.Load()).Milliseconds())
}

// Handler 是 TUN 与内核路由之间的唯一接口。tun 包不认代理协议，只认它。
type Handler interface {
	// DialTCP 按目的地址（以及可选的原始域名）选路并拨一个 TCP 连接。
	// host 非空表示这条连接来自 fake-ip 反查，规则要按域名匹配、拨号也要用域名。
	// src 是应用侧地址（只给连接追踪展示用，选路不依赖它）。
	DialTCP(ctx context.Context, src, dst netip.AddrPort, host string) (conn net.Conn, release func(), err error)
	// OpenUDP 同上；host 非空时每个报文的目标都用 host:port。
	OpenUDP(ctx context.Context, src, dst netip.AddrPort, host string) (sess UDPSession, release func(), err error)
}

// UDPSession 是"目标地址随包携带"的 UDP 通道，和 outbound.UDPSession 同形。
type UDPSession interface {
	WriteTo(p []byte, addr string) error
	ReadFrom(p []byte) (int, string, error)
	SetReadDeadline(t time.Time) error
	Close() error
}

// Config 是 TUN 的全部可调项。
type Config struct {
	Name      string        // 适配器名，默认 pv-tun
	MTU       int           // 默认 1500
	Addr      string        // 网卡地址，默认 198.18.0.1
	PrefixLen int           // 默认 16
	DNS       string        // 下发给应用的 DNS，默认 1.1.1.1
	IPv6      bool          // 是否同时接管 IPv6（默认关，多数环境用不上且更容易踩坑）
	IPv6Addr  string        // 默认 fc00::1
	Timeout   time.Duration // 单连接空闲超时，默认 5 分钟
	Verbose   bool          // 逐连接日志 + 每 10s 统计
	MaxUDP    int           // 并发 UDP 会话上限，默认 512（QUIC/DNS 风暴保护）
	MaxUDPPer int           // 单个目的 IP 的 UDP 会话上限，默认 64（防单个 App 的 QUIC 重试吃满全表）
	MaxTCP    int           // 并发 TCP 连接上限，默认 2048
	DNSBypass bool          // 把系统自带 DNS 摘出 TUN（默认开）
	FakeIP    bool          // 域名 → 假 IP，让域名规则在 TUN 路径上生效
	FakeIPRange string      // 假 IP 网段，默认 198.19.0.0/16（必须避开 TUN 自己的网段）
	Steal       bool        // 已有其它 TUN 在接管时仍然强制接管（默认拒绝，防止整机断网）
	Logf      func(format string, a ...any)
	// OnFatal 在"内核自己已经救不回来"的情况下被调用（目前是 TUN 网卡被系统删掉）。
	// 上层据此退出进程并让守护进程（siphonge-svc）重建内核，而不是留一个假分流在跑。
	OnFatal func(string)
}

func (c *Config) fill() {
	if c.Name == "" {
		c.Name = "pv-tun"
	}
	if c.MTU == 0 {
		c.MTU = 1500
	}
	if c.Addr == "" {
		c.Addr = "198.18.0.1"
	}
	if c.PrefixLen == 0 {
		c.PrefixLen = 16
	}
	if c.DNS == "" {
		c.DNS = "1.1.1.1"
	}
	if c.IPv6Addr == "" {
		c.IPv6Addr = "fc00::1"
	}
	if c.Timeout == 0 {
		c.Timeout = 5 * time.Minute
	}
	if c.MaxUDP == 0 {
		c.MaxUDP = 2048
	}
	if c.MaxTCP == 0 {
		c.MaxTCP = 2048
	}
	if c.Logf == nil {
		c.Logf = func(string, ...any) {}
	}
}

// Tun 是一个已启动的 TUN 设备。
type Tun struct {
	cfg  Config
	dev  tun.Device
	st   *stack.Stack
	ep   *channel.Endpoint
	h    Handler
	done chan struct{}
	once sync.Once

	// 我们加过的路由，(prefix) 列表，清理时按这个删
	routes []string

	// 路由增删必须串行：Close 与换网自愈（watchNetLoop）会并发碰 netsh 和 routes/bypass。
	// closing 置位后禁止再补路由 —— 否则"先删后补"会留下指向已关闭网卡的 /1 路由，
	// 表现是整机断网。wg 让 Close 等自愈循环真正退出后再删路由。
	routeMu sync.Mutex
	closing atomic.Bool
	wg      sync.WaitGroup

	// TUN 网段，用来识别自环目的地址
	subnet netip.Prefix

	// 物理网卡信息（DNS 直连旁路要用）
	physAlias string
	physGW    string
	physIdx   int
	bypass    []string
	bypassSet map[string]bool

	// DNS：缓存 + single-flight + 直连兜底
	dns           *dnsCache
	dnsOnce       sync.Once
	dnsHit        int64
	dnsProxyOK    int64
	dnsDirectHit  int64
	dnsDirectFail int64

	// fake-ip：域名 ↔ 假地址的池子，nil 表示没开
	fake    *fakePool
	fakeHit int64
	// selfBypass：因"内核自己的域名"而跳过 fake-ip 的 A 查询数
	selfBypass int64

	// 并发上限与统计
	udpLive  int64
	dnsLive  int64 // DNS 自己的额度，不参与 udpLive
	tcpLive  int64
	udpDrop  int64
	tcpDrop  int64
	localDrop int64
	dstMu    sync.Mutex
	dstCount map[string]int64
	rstOut   int64 // 发往应用的 TCP RST 包数（诊断用）
	perMu    sync.Mutex
	perDst   map[string]int // 每个目的 IP 当前的 UDP 会话数（防单个 App 的 QUIC 重试吃满全表）
	bufPool  sync.Pool

	// 累计上下行字节数（API /traffic 与运行态日志用）。
	// 早先 TUN 侧把 Bidirectional 的两个返回值都丢了，/traffic 的 down 恒为 0。
	up   int64
	down int64

	// 热路径日志限速（控制台/管道写满会把转发 goroutine 卡死）
	logMu  sync.Mutex
	logWin time.Time
	logN   int
}

// logf 是一秒最多 200 行的日志。控制台或重定向管道写满会阻塞调用方，
// 而调用方是转发 goroutine，一旦卡住整条连接就停摆——这个坑实测踩过。
func (t *Tun) logf(format string, a ...any) {
	now := time.Now()
	t.logMu.Lock()
	if now.Sub(t.logWin) > time.Second {
		t.logWin = now
		t.logN = 0
	}
	t.logN++
	over := t.logN > 200
	t.logMu.Unlock()
	if !over {
		t.cfg.Logf(format, a...)
	}
}

func (t *Tun) noteDst(dst netip.AddrPort) {
	if t.dstCount == nil {
		return
	}
	k := dst.String()
	t.dstMu.Lock()
	if len(t.dstCount) < 4096 {
		t.dstCount[k]++
	}
	t.dstMu.Unlock()
}

// Stats 返回当前并发与丢弃计数，供 API 或日志使用。
func (t *Tun) Stats() (tcpLive, udpLive, tcpDrop, udpDrop int64) {
	return atomic.LoadInt64(&t.tcpLive), atomic.LoadInt64(&t.udpLive),
		atomic.LoadInt64(&t.tcpDrop), atomic.LoadInt64(&t.udpDrop)
}

func (t *Tun) topDst(n int) []string {
	t.dstMu.Lock()
	type kv struct {
		k string
		v int64
	}
	all := make([]kv, 0, len(t.dstCount))
	for k, v := range t.dstCount {
		all = append(all, kv{k, v})
	}
	t.dstMu.Unlock()
	sort.Slice(all, func(i, j int) bool { return all[i].v > all[j].v })
	out := make([]string, 0, n)
	for i := 0; i < len(all) && i < n; i++ {
		out = append(out, fmt.Sprintf("%s×%d", all[i].k, all[i].v))
	}
	return out
}

// Check 做启动前自检，返回人能看懂的问题清单。
func Check(cfg Config) []string {
	cfg.fill()
	var out []string
	if !IsElevated() {
		out = append(out, "当前进程不是管理员：创建/删除虚拟网卡和路由都会失败（需要以管理员身份运行）")
	}
	if p, err := findWintunDLL(); err != nil {
		out = append(out, "找不到 wintun.dll："+err.Error()+"；把它放到 exe 同目录")
	} else {
		out = append(out, "wintun.dll: "+p)
	}
	if ifi, err := net.InterfaceByName(cfg.Name); err == nil {
		out = append(out, fmt.Sprintf("已存在同名适配器 %s（index=%d）", cfg.Name, ifi.Index))
	}
	return out
}

// Start 建网卡 → 配地址 → 起 netstack → 加路由。任何一步失败都会把前面的动作回滚。
func Start(cfg Config, h Handler) (*Tun, error) {
	cfg.fill()
	extCmdReset()
	pt := newPhaseTimer()
	if !IsElevated() {
		return nil, errors.New("TUN 需要管理员权限（创建虚拟网卡、改路由都是特权操作）")
	}
	if _, err := findWintunDLL(); err != nil {
		return nil, err
	}

	// 接管前先确认没有别人已经在接管。放在建网卡之前，最坏情况也伤不到网络。
	// 实测教训：本机同时开着 Clash Verge（verge-mihomo 的 Meta Tunnel）时，
	// 它的默认路由 metric=0 抢全局，我们再插 0.0.0.0/1 + 128.0.0.0/1，
	// 两个 TUN 互相踩踏，结果是**整机断网**（比不接管更糟）。
	if !cfg.Steal {
		if name, ok := otherTunnel(); ok {
			return nil, fmt.Errorf("已有其它 TUN 在接管全局流量（%q）。两个 TUN 同时改路由会导致整机断网，"+
				"请先退出它（Clash Verge / Mihomo 关掉 TUN 模式），或加 -tun-steal 强制接管", name)
		}
	}
	pt.mark("检查其它TUN")

	// 先取物理网卡索引并绑定出站。
	// 现在优先读默认路由（SiphonGe 只加 /1，默认路由永远指向物理网卡），
	// 并且排除隧道型适配器；以前用"UDP 探测源地址"，TUN 起来后会把出站绑进自己的隧道。
	physIdx, physErr := physicalInterfaceIndex(cfg.Name)
	if physErr != nil {
		cfg.Logf("[TUN] 取物理网卡索引失败（不做绑定）: %v", physErr)
	} else {
		netx.BindToInterface(physIdx)
		cfg.Logf("[TUN] 本进程出站绑定网卡 index=%d", physIdx)
	}
	pt.mark("物理网卡")

	dev, err := tun.CreateTUN(cfg.Name, cfg.MTU)
	if err != nil {
		return nil, fmt.Errorf("创建 WinTun 适配器失败: %w", err)
	}
	pt.mark("建适配器")
	t := &Tun{cfg: cfg, dev: dev, h: h, done: make(chan struct{}), dstCount: make(map[string]int64, 256), physIdx: physIdx}
	if cfg.FakeIP {
		pfx, err := netip.ParsePrefix(cfg.FakeIPRange)
		if err != nil {
			cfg.Logf("[TUN] fake-ip 网段 %q 非法，回退 198.19.0.0/16", cfg.FakeIPRange)
			pfx = netip.MustParsePrefix("198.19.0.0/16")
		}
		if pfx.Overlaps(netip.PrefixFrom(netip.MustParseAddr(cfg.Addr), cfg.PrefixLen)) {
			cfg.Logf("[TUN] fake-ip 网段 %s 与 TUN 网段重叠，已改用 198.19.0.0/16", pfx)
			pfx = netip.MustParsePrefix("198.19.0.0/16")
		}
		t.fake = newFakePool(pfx)
		cfg.Logf("[TUN] fake-ip 已启用：%s（域名规则在 TUN 路径上生效）", pfx)
	}
	if physErr == nil {
		t.physicalNet(physIdx)
	}
	pt.mark("物理网关")

	// 擦掉上一轮崩溃可能留下的路由/地址，避免叠加
	t.clearStale()
	pt.mark("清残留")

	if err := t.configureIPv4(); err != nil {
		t.Close()
		return nil, err
	}
	if cfg.IPv6 {
		if err := t.configureIPv6(); err != nil {
			cfg.Logf("[TUN] IPv6 配置失败，退回仅 IPv4: %v", err)
			cfg.IPv6 = false
		}
	}
	pt.mark("配地址")

	if err := t.startStack(); err != nil {
		t.Close()
		return nil, err
	}
	pt.mark("起栈")
	// fake-ip 与 DNS 旁路互斥：旁路是为了防止"系统 DNS 进隧道 → 重试风暴"，
	// 而 fake-ip 下 A 查询在本地合成、根本不走上游，风暴不存在；
	// 反过来若还做旁路，系统 DNS 查询永远进不了 TUN，应用拿到的全是真 IP，
	// fake-ip 一次都命不中（实测：开了 fake-ip 但域名规则一条没生效）。
	if cfg.DNSBypass && t.fake == nil {
		t.setupDNSBypass()
	} else if t.fake != nil {
		cfg.Logf("[TUN] fake-ip 模式：不做 DNS 旁路，系统 DNS 一并进 TUN 由本地合成应答")
	}
	pt.mark("DNS旁路")
	if err := t.addRoutes(); err != nil {
		t.Close()
		return nil, err
	}
	pt.mark("加路由")
	// 换网自愈：出口网卡变了要重绑，TUN 网卡/路由没了要补
	// wg.Add 必须在 go 之前：否则 Close 的 wg.Wait 可能先跑，就等不到这个循环了。
	t.wg.Add(1)
	go t.watchNet()
	cfg.Logf("[TUN] 已启动 %s addr=%s/%d mtu=%d dns=%s", cfg.Name, cfg.Addr, cfg.PrefixLen, cfg.MTU, cfg.DNS)
	// 耗时汇总走标准日志而不是 cfg.Logf：后者默认是静音的（只有 -tun-log 才开），
	// 而"开 TUN 要几秒、慢在哪"是任何模式下都该能看到的东西。
	log.Printf("[TUN] 启动耗时 %s", pt.summary())
	if cfg.Verbose {
		go func() {
			tk := time.NewTicker(10 * time.Second)
			defer tk.Stop()
			for {
				select {
				case <-t.done:
					return
				case <-tk.C:
					tl, ul, td, ud := t.Stats()
					t.cfg.Logf("[TUN 统计] tcp=%d udp=%d 丢弃 tcp=%d udp=%d 本地丢弃=%d DNS 命中/隧道/直连=%d/%d/%d 假IP合成=%d self旁路=%d 池=%d RST出=%d 重点目标: %s",
						tl, ul, td, ud, atomic.LoadInt64(&t.localDrop),
						atomic.LoadInt64(&t.dnsHit), atomic.LoadInt64(&t.dnsProxyOK), atomic.LoadInt64(&t.dnsDirectHit),
						atomic.LoadInt64(&t.fakeHit), atomic.LoadInt64(&t.selfBypass), t.fakeLen(), atomic.LoadInt64(&t.rstOut),
						strings.Join(t.topDst(5), " "))
				}
			}
		}()
	}
	return t, nil
}

// Close 拆除：删路由 → 关栈 → 关设备。可以重复调用。
func (t *Tun) Close() error {
	var err error
	t.once.Do(func() {
		// 先立 flag 再关 done：自愈循环如果正卡在 repairRoutes 里，它拿到 routeMu 后
		// 会看到 closing 直接放弃；已经跑完的那一轮由 wg 兜住。这样删路由一定发生在
		// 最后一次补路由之后，不会留下指向死网卡的 /1 路由（那会整机断网）。
		t.closing.Store(true)
		if t.done != nil {
			close(t.done)
		}
		t.wg.Wait()
		t.routeMu.Lock()
		t.removeRoutesLocked()
		t.routeMu.Unlock()
		if t.st != nil {
			t.st.Close()
			t.st = nil
		}
		if t.dev != nil {
			err = t.dev.Close()
			t.dev = nil
		}
		netx.BindToInterface(0)
	})
	return err
}

// ---------- 网卡配置（netsh，最省事且与系统行为一致） ----------

func (t *Tun) run(args ...string) (string, error) {
	return runCmd("netsh", args...)
}

// runCmd 跑一个系统命令并合并输出（netsh / route 都用它）。
// 必须带超时：网卡驱动异常时 netsh 偶尔会挂住，而路由增删现在都在 routeMu 里串行，
// 一个挂住的 netsh 会把 Close 一起拖死。
func runCmd(name string, args ...string) (string, error) {
	t0 := time.Now()
	defer func() { extCmdAdd(time.Since(t0)) }()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

// routeAdd 加一条路由：优先原生 API，失败（或被 PV_TUN_NETS 禁用）回退 netsh。
// alias 给 netsh 用，idx 给原生用；nextHop 传 0.0.0.0 / :: 表示 on-link。
func (t *Tun) routeAdd(alias string, idx int, p netip.Prefix, nextHop netip.Addr, metric uint32) error {
	if nativeEnabled() && idx > 0 {
		err := nativeAddRoute(uint32(idx), p, nextHop, metric)
		if err == nil || errors.Is(err, windows.ERROR_OBJECT_ALREADY_EXISTS) {
			return nil
		}
		log.Printf("[TUN] 原生加路由 %s 失败（%v），回退 netsh", p, err)
	}
	fam := "ipv4"
	if p.Addr().Is6() {
		fam = "ipv6"
	}
	args := []string{"interface", fam, "add", "route", p.String(), alias}
	if p.Addr().Is4() {
		args = append(args, nextHop.String()) // IPv4 必须给下一跳；IPv6 的 netsh 语法不带
	}
	args = append(args, fmt.Sprintf("metric=%d", metric), "store=active")
	out, err := t.run(args...)
	if err != nil && !strings.Contains(out, "exists") && !strings.Contains(out, "已存在") {
		return fmt.Errorf("加路由 %s 失败: %s", p, out)
	}
	return nil
}

// routeDel 删掉某网卡上目的前缀匹配的路由，幂等（本来就没有也算成功）。返回删掉几条。
func (t *Tun) routeDel(alias string, idx int, p netip.Prefix) int {
	if nativeEnabled() && idx > 0 {
		n, err := nativeDelRoutes(uint32(idx), p)
		if err == nil {
			return n
		}
		log.Printf("[TUN] 原生删路由 %s 失败（%v），回退 netsh", p, err)
	}
	fam := "ipv4"
	if p.Addr().Is6() {
		fam = "ipv6"
	}
	t.run("interface", fam, "delete", "route", p.String(), alias)
	return 0
}

func (t *Tun) configureIPv4() error {
	// 优先原生配地址：netsh set address 一次要 300~600ms，CreateUnicastIpAddressEntry 只要几毫秒。
	// DNS 仍然走 netsh：SetInterfaceDnsSettings 在本机不可用（见 native_windows.go 的实测记录）。
	var ifIdx uint32
	if ifi, ierr := net.InterfaceByName(t.cfg.Name); ierr == nil {
		ifIdx = uint32(ifi.Index)
	}
	done := false
	if addr, err := netip.ParseAddr(t.cfg.Addr); nativeEnabled() && err == nil && addr.Is4() && ifIdx > 0 {
		if nerr := nativeSetIPv4(ifIdx, addr, t.cfg.PrefixLen); nerr == nil {
			done = true
		} else {
			log.Printf("[TUN] 原生配地址失败（%v），回退 netsh", nerr)
		}
	}
	if !done {
		mask := prefixToMask(t.cfg.PrefixLen)
		var last string
		for i := 0; i < 6; i++ {
			out, err := t.run("interface", "ipv4", "set", "address",
				"name="+t.cfg.Name, "static", t.cfg.Addr, mask)
			if err == nil {
				break
			}
			last = out
			time.Sleep(400 * time.Millisecond)
		}
		if last != "" {
			return fmt.Errorf("给 %s 配 IP 失败: %s", t.cfg.Name, last)
		}
	}
	if t.cfg.DNS != "" {
		t.setDNSNetsh()
	}
	return nil
}

// setDNSNetsh 是设置网卡 DNS 的 netsh 回退路径。
func (t *Tun) setDNSNetsh() {
	if out, err := t.run("interface", "ipv4", "set", "dnsservers",
		"name="+t.cfg.Name, "static", t.cfg.DNS, "primary"); err != nil {
		t.logf("[TUN] 设置 DNS 失败（不影响接管）: %s", out)
	}
}

func (t *Tun) configureIPv6() error {
	out, err := t.run("interface", "ipv6", "set", "address", t.cfg.Name, t.cfg.IPv6Addr)
	if err != nil {
		return fmt.Errorf("%s", out)
	}
	return nil
}

// otherTunnel 检查是否已有别的网卡在接管全局流量。
// 判据：默认路由（0.0.0.0/0）指向一张「非物理、非 pv-tun」的网卡。
// Clash Verge / Mihomo 的 Meta Tunnel、WireGuard、Tailscale 都属于这一类。
//
// 一次 PowerShell 调用把路由和网卡都取回来（只在启动时跑一次，约 100ms）。
func otherTunnel() (string, bool) {
	// 原生查询只要几毫秒；PowerShell 一次 1.1s，而且开 TUN 要查两遍。
	if nativeEnabled() {
		if name, ok, err := otherTunnelNative(); err == nil {
			return name, ok
		}
	}
	t0 := time.Now()
	defer func() { extCmdAdd(time.Since(t0)) }()
	const script = `$a=@{}; Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue | ForEach-Object { $a[[string]$_.ifIndex]=$_.InterfaceDescription }; ` +
		`Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Where-Object { $_.NextHop -ne '0.0.0.0' } | ForEach-Object { "$($_.ifIndex)|" + $a[[string]$_.ifIndex] }`
	out, err := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command", script).Output()
	if err != nil {
		return "", false
	}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, "|", 2)
		if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
			continue
		}
		desc := parts[1]
		if strings.HasPrefix(desc, "pv-tun") || isPhysicalName(desc) {
			continue
		}
		return desc, true
	}
	return "", false
}

// otherTunnelNative 是 otherTunnel 的原生实现：读路由表 + 网卡描述，不起任何进程。
// 判据与 PowerShell 版一致：默认路由的下一跳不是 0.0.0.0，且所在网卡既不是物理网卡
// 也不是 pv-tun 自己。返回 err 只表示"原生查询不可用"，由调用方回退 PowerShell。
func otherTunnelNative() (string, bool, error) {
	routes, err := nativeDefaultRoutes()
	if err != nil {
		return "", false, err
	}
	descs := adapterDescriptions()
	for _, r := range routes {
		desc := descs[r.IfIndex]
		if desc == "" {
			continue
		}
		if strings.HasPrefix(desc, "pv-tun") || isPhysicalName(desc) {
			continue
		}
		return desc, true, nil
	}
	return "", false, nil
}

// isPhysicalName 粗判物理网卡：以太网/WLAN/无线/Intel/Realtek/MediaTek 之类。
func isPhysicalName(name string) bool {
	lower := strings.ToLower(name)
	for _, k := range []string{"wlan", "wi-fi", "以太网", "ethernet", "realtek", "intel", "mediatek",
		"qualcomm", "broadcom", "marvell", "无线", "本地连接"} {
		if strings.Contains(lower, k) {
			return true
		}
	}
	return false
}

func (t *Tun) addRoutes() error {
	t.routeMu.Lock()
	defer t.routeMu.Unlock()
	return t.addRoutesLocked()
}

func (t *Tun) addRoutesLocked() error {
	// 接管前先确认没有别人已经在接管。
	// 实测教训：本机同时开着 Clash Verge（verge-mihomo 的 Meta Tunnel）时，
	// 它的默认路由 metric=0 抢全局，我们再插 0.0.0.0/1 + 128.0.0.0/1，
	// 两个 TUN 互相踩踏，结果是**整机断网**（比不接管更糟）。
	if !t.cfg.Steal {
		if name, ok := otherTunnel(); ok {
			return fmt.Errorf("已有其它 TUN 在接管全局流量（网卡 %q）。两个 TUN 同时改路由会导致整机断网，"+
				"请先退出它（Clash Verge / Mihomo 关掉 TUN 模式），或加 -tun-steal 强制接管", name)
		}
	}
	idx := t.ownTunIndex()
	onLink4 := netip.AddrFrom4([4]byte{})
	for _, s := range []string{"0.0.0.0/1", "128.0.0.0/1"} {
		p := netip.MustParsePrefix(s)
		if err := t.routeAdd(t.cfg.Name, idx, p, onLink4, 1); err != nil {
			return err
		}
		t.routes = append(t.routes, s)
	}
	if t.cfg.IPv6 {
		for _, s := range []string{"::/1", "8000::/1"} {
			p := netip.MustParsePrefix(s)
			if err := t.routeAdd(t.cfg.Name, idx, p, netip.IPv6Unspecified(), 1); err != nil {
				t.logf("[TUN] 加 IPv6 路由 %s 失败: %v", p, err)
				continue
			}
			t.routes = append(t.routes, s)
		}
	}
	return nil
}

// removeRoutesLocked 删路由。调用方必须已经持有 routeMu（Close 与换网自愈都会碰它）。
func (t *Tun) removeRoutesLocked() {
	idx := t.ownTunIndex()
	for _, s := range t.routes {
		if p, err := netip.ParsePrefix(s); err == nil {
			t.routeDel(t.cfg.Name, idx, p)
		}
	}
	t.routes = nil
	for _, s := range t.bypass {
		if p, err := netip.ParsePrefix(s); err == nil {
			t.routeDel(t.physAlias, t.physIdx, p)
		}
	}
	t.bypass = nil
}

// setupDNSBypass 把"系统自带的 DNS 服务器"从 TUN 里摘出去。
//
// 为什么必须做：Windows 的 DNS 客户端会同时问物理网卡上配置的 DNS（实测是
// 223.5.5.5 / 119.29.29.29），这些查询一旦被 /1 路由抓进 TUN，就要走
// "开端点 → 拨节点 → XUDP 转发"整条链路；一旦某次没回，系统立刻换新源端口重试，
// 每个重试又是一个新会话 —— 自激放大到 400+ 查询/秒、几千个会话、1.9GB 内存。
// 加 /32 主机路由让它们走物理链路，这个循环从根上断掉；应用侧真正想用的 DNS
// （TUN 网卡上配置的 1.1.1.1）仍然照常走隧道。
func (t *Tun) setupDNSBypass() {
	t.routeMu.Lock()
	defer t.routeMu.Unlock()
	t.setupDNSBypassLocked()
}

func (t *Tun) setupDNSBypassLocked() {
	if t.physAlias == "" || t.physGW == "" {
		t.logf("[TUN] 找不到物理网关，跳过 DNS 直连旁路")
		return
	}
	servers := systemDNSv4()
	if len(servers) == 0 {
		return
	}
	ok := make([]string, 0, len(servers))
	var tunDNS netip.Addr
	if t.cfg.DNS != "" {
		tunDNS, _ = netip.ParseAddr(t.cfg.DNS)
	}
	for _, ip := range servers {
		if t.subnet.Contains(ip) {
			continue
		}
		// TUN 网卡自己下发的那个 DNS 是要走隧道的（防污染），不能加旁路。
		// 实测教训：把 1.1.1.1 也加了旁路，结果 1.1.1.1 的查询从物理链路出去，
		// 拿回来的是被污染的应答（wikipedia → 31.13.94.36）。
		if tunDNS.IsValid() && ip == tunDNS {
			continue
		}
		p := ip.String() + "/32"
		// repairRoutes 会周期性地重跑这里，已加过的不能重复入账（否则 bypass 列表无限增长）
		if t.bypassSet != nil && t.bypassSet[p] {
			continue
		}
		gw, gerr := netip.ParseAddr(t.physGW)
		if gerr != nil {
			t.logf("[TUN] DNS 旁路 %s 跳过：物理网关 %q 解析失败", ip, t.physGW)
			continue
		}
		if err := t.routeAdd(t.physAlias, t.physIdx, netip.PrefixFrom(ip, 32), gw, 1); err != nil {
			t.logf("[TUN] DNS 旁路 %s 失败: %v", ip, err)
			continue
		}
		if t.bypassSet == nil {
			t.bypassSet = make(map[string]bool, 8)
		}
		t.bypassSet[p] = true
		t.bypass = append(t.bypass, p)
		ok = append(ok, ip.String())
	}
	if len(ok) > 0 {
		t.logf("[TUN] DNS 直连旁路: %s（系统 DNS 不进隧道，避免重试风暴）", strings.Join(ok, ","))
	}
}

// physicalNet 用 ifIndex 反查物理网卡的别名、IPv4 地址与默认网关（全部与系统语言无关）。
func (t *Tun) physicalNet(idx int) {
	ifs, err := net.Interfaces()
	if err != nil {
		return
	}
	var ifIP string
	for _, it := range ifs {
		if it.Index != idx {
			continue
		}
		t.physAlias = it.Name
		addrs, _ := it.Addrs()
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok || ipn.IP.To4() == nil || ipn.IP.IsLinkLocalUnicast() {
				continue
			}
			ifIP = ipn.IP.String()
			break
		}
	}
	if ifIP == "" && !nativeEnabled() {
		return
	}
	// 原生：按 ifIndex 直接取默认路由的下一跳，既不用本机地址也不起进程（route print 一次 ~1s）。
	if nativeEnabled() {
		if routes, rerr := nativeDefaultRoutes(); rerr == nil {
			for _, r := range routes {
				if int(r.IfIndex) == idx {
					t.physGW = r.NextHop.String()
					return
				}
			}
			return // 查到了但这张网卡上没有默认路由：与 route print 的结论一致
		}
	}
	// 从 route print 的 IPv4 路由表里取默认网关：0.0.0.0 0.0.0.0 <gw> <ifIP> <metric>
	out, err := runCmd("route", "print", "-4")
	if err != nil {
		return
	}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) < 5 || f[0] != "0.0.0.0" || f[1] != "0.0.0.0" {
			continue
		}
		if f[3] == ifIP {
			t.physGW = f[2]
			return
		}
	}
}

// systemDNSv4 从注册表读本机所有已配置的 IPv4 DNS（静态与 DHCP 都读），不依赖系统语言。
func systemDNSv4() []netip.Addr {
	const root = `SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces`
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, root, registry.READ)
	if err != nil {
		return nil
	}
	defer k.Close()
	subs, err := k.ReadSubKeyNames(-1)
	if err != nil {
		return nil
	}
	seen := map[netip.Addr]bool{}
	var out []netip.Addr
	for _, s := range subs {
		sk, err := registry.OpenKey(registry.LOCAL_MACHINE, root+`\`+s, registry.READ)
		if err != nil {
			continue
		}
		for _, val := range []string{"NameServer", "DhcpNameServer"} {
			raw, _, err := sk.GetStringValue(val)
			if err != nil || raw == "" {
				continue
			}
			for _, tok := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ' ' || r == ';' }) {
				ip, err := netip.ParseAddr(tok)
				if err != nil || !ip.Is4() || ip.IsLinkLocalUnicast() || seen[ip] {
					continue
				}
				seen[ip] = true
				out = append(out, ip)
			}
		}
		sk.Close()
	}
	return out
}

// clearStale 清掉上一轮（例如被强杀）留下的同名适配器上的路由。
// 这是"崩了不留后遗症"的关键：残留的 /1 路由指向一块死网卡，会直接表现为"全网上不了"。
func (t *Tun) clearStale() {
	idx := t.ownTunIndex()
	for _, s := range []string{"0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"} {
		p := netip.MustParsePrefix(s)
		if n := t.routeDel(t.cfg.Name, idx, p); n > 0 {
			t.logf("[TUN] 清掉残留路由 %s（%d 条）", s, n)
		}
	}
}

func prefixToMask(bits int) string {
	var m uint32
	if bits >= 32 {
		m = 0xffffffff
	} else {
		m = ^uint32(0) << (32 - bits)
	}
	return net.IPv4(byte(m>>24), byte(m>>16), byte(m>>8), byte(m)).String()
}

// ---------- netstack ----------

func (t *Tun) startStack() error {
	ep := channel.New(1024, uint32(t.cfg.MTU), "")
	t.ep = ep

	st := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{
			ipv4.NewProtocol,
			ipv6.NewProtocol,
		},
		TransportProtocols: []stack.TransportProtocolFactory{
			tcp.NewProtocol,
			udp.NewProtocol,
		},
	})
	t.st = st

	const nicID = tcpip.NICID(1)
	if err := st.CreateNIC(nicID, ep); err != nil {
		return fmt.Errorf("netstack 建网卡失败: %v", err)
	}
	// 允许网卡"假装"拥有任意地址：TUN 收到的包目的地址就是真实目标，不可能逐个 AddProtocolAddress
	st.SetSpoofing(nicID, true)
	st.SetPromiscuousMode(nicID, true)

	addr, err := netip.ParsePrefix(fmt.Sprintf("%s/%d", t.cfg.Addr, t.cfg.PrefixLen))
	if err != nil {
		return fmt.Errorf("网卡地址非法: %w", err)
	}
	t.subnet = addr.Masked()
	protoAddr := tcpip.AddrFromSlice(addr.Masked().Addr().AsSlice())
	if err := st.AddProtocolAddress(nicID, tcpip.ProtocolAddress{
		Protocol: header.IPv4ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{
			Address:   protoAddr,
			PrefixLen: t.cfg.PrefixLen,
		},
	}, stack.AddressProperties{}); err != nil {
		return fmt.Errorf("netstack 配地址失败: %v", err)
	}

	routes := []tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: nicID}}
	if t.cfg.IPv6 {
		routes = append(routes, tcpip.Route{Destination: header.IPv6EmptySubnet, NIC: nicID})
	}
	st.SetRouteTable(routes)

	// TCP：每个进来的 SYN 生成一个 ForwarderRequest，我们把它变成一个 net.Conn。
	// 目的地址先解析一次（非法目标直接 RST，别占名额也别起协程），随请求带下去。
	tcpFwd := tcp.NewForwarder(st, 0, 1024, func(r *tcp.ForwarderRequest) {
		dst := t.dstOf(r.ID())
		if !dst.IsValid() {
			r.Complete(true)
			return
		}
		if !t.acquireTCP() {
			r.Complete(true)
			return
		}
		go t.handleTCP(r, dst)
	})
	st.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpFwd.HandlePacket)

	// UDP：同样按五元组建端点，每个端点当一个"到某目标的私有 socket"。
	// DNS(53) 走自己的缓存/限流通道，不占 UDP 会话名额。
	// 目的地址在这里只解析一次、随协程带下去：组播/广播（mDNS 5353、SSDP 1900、LLMNR 5355）
	// 是持续背景流量，别为它们起空转协程，也别让 localDrop 被计两遍。
	udpFwd := udp.NewForwarder(st, func(r *udp.ForwarderRequest) {
		dst := t.dstOf(r.ID())
		if !dst.IsValid() {
			return
		}
		if dst.Port() != 53 && !t.acquireUDP() {
			return
		}
		go t.handleUDP(r, dst)
	})
	st.SetTransportProtocolHandler(udp.ProtocolNumber, udpFwd.HandlePacket)

	// 把 TUN 设备的包灌进 netstack。
	//
	// 设备缓冲是复用的，而 netstack 会长期持有 payload（TCP 重传队列），
	// 所以每个包必须复制一份。复制用的缓冲走 sync.Pool：gVisor 的
	// PacketBufferOptions.OnRelease 在最后一个引用释放时回调，正好把数组还回去。
	// 池容量按 MTU 固定，读缓冲区也是 MTU 大小，所以 sz 不会超。
	pktPool := sync.Pool{New: func() any {
		b := make([]byte, t.cfg.MTU)
		return &b
	}}
	go func() {
		bufs := make([][]byte, 32)
		sizes := make([]int, 32)
		b := make([]byte, 32*t.cfg.MTU)
		for i := range bufs {
			bufs[i] = b[i*t.cfg.MTU : (i+1)*t.cfg.MTU]
		}
		for {
			n, err := t.dev.Read(bufs, sizes, 0)
			if err != nil {
				select {
				case <-t.done:
				default:
					t.logf("[TUN] 读设备失败，退出收包循环: %v", err)
				}
				return
			}
			for i := 0; i < n; i++ {
				sz := sizes[i]
				if sz == 0 {
					continue
				}
				var proto tcpip.NetworkProtocolNumber
				switch bufs[i][0] >> 4 {
				case 4:
					proto = header.IPv4ProtocolNumber
				case 6:
					proto = header.IPv6ProtocolNumber
				default:
					continue
				}
				bp := pktPool.Get().(*[]byte)
				data := (*bp)[:sz]
				copy(data, bufs[i][:sz])
				pkt := buffer.MakeWithData(data)
				pkb := stack.NewPacketBuffer(stack.PacketBufferOptions{
					Payload: pkt,
					OnRelease: func() {
						*bp = data[:0]
						pktPool.Put(bp)
					},
				})
				ep.InjectInbound(proto, pkb)
				pkb.DecRef()
			}
		}
	}()

	// netstack 的回包写回设备。AsSlices 可能给出多段，拼进一块复用的暂存区
	// （dev.Write 会拷进环形缓冲，只在这一轮有效，所以可以复用）。
	go func() {
		var scratch []byte
		for {
			pkt := ep.ReadContext(context.Background())
			if pkt == nil {
				select {
				case <-t.done:
					return
				default:
					continue
				}
			}
			scratch = scratch[:0]
			for _, s := range pkt.AsSlices() {
				scratch = append(scratch, s...)
			}
			if len(scratch) > 0 {
				countPktFlags(t, scratch)
				if _, err := t.dev.Write([][]byte{scratch}, 0); err != nil {
					select {
					case <-t.done:
						pkt.DecRef()
						return
					default:
					}
				}
			}
			pkt.DecRef()
		}
	}()
	return nil
}

// countPktFlags 统计发往应用的 TCP RST 数量。
// 用途：排查"规则拒绝了但客户端要等 2 秒才收到 refused"。
// rstOut=0 说明 netstack 根本没发出来；rstOut 涨得很快而客户端还在等，说明包发出去了但被客户端忽略。
func countPktFlags(t *Tun, pkt []byte) {
	if len(pkt) < 20 || pkt[0]>>4 != 4 || pkt[9] != 6 {
		return
	}
	off := int(pkt[0]&0x0f) * 4
	if len(pkt) < off+14 {
		return
	}
	if pkt[off+13]&0x04 != 0 {
		n := atomic.AddInt64(&t.rstOut, 1)
		if dumpPkt && n <= 10 {
			lim := len(pkt)
			if lim > 60 {
				lim = 60
			}
			t.logf("[TUN RST] %x", pkt[:lim])
		}
	}
}

var dumpPkt = os.Getenv("PV_TUN_PKT") != ""

// dstOf 取"应用要访问的目的地"。// 坑：在 tcp/udp Forwarder 里，ID().LocalAddress 才是目的地址（服务端），
// RemoteAddress 是发起方的地址（本机 TUN 上的 198.18.0.1:临时端口）。
// 写反的后果不是报错，而是自己拨自己 → 回环进 TUN → 无限递归 + 应用傻等。
// srcOf 取这条连接的源地址（应用侧），只给连接追踪展示用。
// gVisor 的 ForwarderRequest 里，目的地址在 LocalAddress/LocalPort，源在 RemoteAddress/RemotePort。
func (t *Tun) srcOf(id stack.TransportEndpointID) netip.AddrPort {
	ip, ok := netip.AddrFromSlice(id.RemoteAddress.AsSlice())
	if !ok {
		return netip.AddrPort{}
	}
	return netip.AddrPortFrom(ip.Unmap(), id.RemotePort)
}

func (t *Tun) dstOf(id stack.TransportEndpointID) netip.AddrPort {
	ip, ok := netip.AddrFromSlice(id.LocalAddress.AsSlice())
	if !ok {
		return netip.AddrPort{}
	}
	a := netip.AddrPortFrom(ip.Unmap(), id.LocalPort)
	if badDest(a.Addr()) {
		atomic.AddInt64(&t.localDrop, 1)
		return netip.AddrPort{}
	}
	if t.inSubnet(a.Addr()) {
		// 目的地址落在 TUN 自己的网段里：拒绝，避免自环
		return netip.AddrPort{}
	}
	return a
}

// badDest 判断这个目的地址该不该被代理。
// 实测教训：Windows 的 mDNS(5353) / SSDP(1900) / LLMNR(5355) 是持续组播，
// 每条都会在 TUN 里开一个 UDP 会话且会话数秒级增长，512 的并发上限几秒钟就被吃满，
// 吃满之后连正常的 DNS 都排不进来。组播/广播/链路本地一律不接管。
func badDest(ip netip.Addr) bool {
	if !ip.IsValid() || ip.IsUnspecified() || ip.IsLoopback() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
		return true
	}
	return ip == netip.AddrFrom4([4]byte{255, 255, 255, 255})
}

func (t *Tun) inSubnet(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	return t.subnet.Contains(ip)
}

// hostOf 用假 IP 反查域名；没开 fake-ip 或不是假 IP 就返回空串。
func (t *Tun) hostOf(dst netip.AddrPort) string {
	if t.fake == nil {
		return ""
	}
	h, _ := t.fake.Lookup(dst.Addr())
	return h
}

// fakeLen 池里已分配多少个域名（没开 fake-ip 就是 0）。
func (t *Tun) fakeLen() int {
	if t.fake == nil {
		return 0
	}
	return t.fake.Len()
}

// perDstAcquire 给某个目的 IP 记一个 UDP 会话额度；超过上限就拒绝。
// 实测：国内 App 的 QUIC 在校园网里连不通时，10 秒内对同一个 112.47.x.x:443
// 会开出 2000+ 个 5 元组（每个源端口一个会话），不按目的 IP 限流，
// 单个目标就能把整张 UDP 表吃满，把别的应用的正常 UDP 全挤掉。
func (t *Tun) perDstAcquire(ip netip.Addr) bool {
	max := t.cfg.MaxUDPPer
	if max <= 0 {
		max = 64
	}
	key := ip.String()
	t.perMu.Lock()
	defer t.perMu.Unlock()
	if t.perDst == nil {
		t.perDst = make(map[string]int, 64)
	}
	if t.perDst[key] >= max {
		return false
	}
	t.perDst[key]++
	return true
}

func (t *Tun) perDstRelease(ip netip.Addr) {
	key := ip.String()
	t.perMu.Lock()
	defer t.perMu.Unlock()
	if n := t.perDst[key]; n > 1 {
		t.perDst[key] = n - 1
	} else {
		delete(t.perDst, key)
	}
}

// addrOf 生成给下游用的目标地址：有域名就用域名，否则用 IP:端口。
func (t *Tun) addrOf(dst netip.AddrPort, host string) string {
	if host != "" {
		return net.JoinHostPort(host, uitoa(int(dst.Port())))
	}
	return dst.String()
}

// acquireTCP 在起协程之前占一个并发名额；超限直接返回 false（调用方回 RST）。
func (t *Tun) acquireTCP() bool {
	if n := atomic.AddInt64(&t.tcpLive, 1); n > int64(t.cfg.MaxTCP) {
		atomic.AddInt64(&t.tcpLive, -1)
		atomic.AddInt64(&t.tcpDrop, 1)
		return false
	}
	return true
}

// acquireUDP 同上，作用于非 DNS 的 UDP 会话。
func (t *Tun) acquireUDP() bool {
	if n := atomic.AddInt64(&t.udpLive, 1); n > int64(t.cfg.MaxUDP) {
		atomic.AddInt64(&t.udpLive, -1)
		atomic.AddInt64(&t.udpDrop, 1)
		return false
	}
	return true
}

// handleTCP 的 dst 由 forwarder 回调解析后带入（非法目标在回调里已经 RST 掉）。
func (t *Tun) handleTCP(r *tcp.ForwarderRequest, dst netip.AddrPort) {
	// 名额已由 forwarder 回调在起协程前占好，这里只负责归还。
	defer atomic.AddInt64(&t.tcpLive, -1)
	t.noteDst(dst)
	host := t.hostOf(dst)

	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()

	conn, release, err := t.h.DialTCP(ctx, t.srcOf(r.ID()), dst, host)
	if err != nil {
		// 明确拒绝：直接 RST，别让应用傻等
		t.logf("[TUN] tcp %s 拨号失败: %v", t.addrOf(dst, host), err)
		r.Complete(true)
		return
	}
	var wq waiter.Queue
	ep, gerr := r.CreateEndpoint(&wq)
	if gerr != nil {
		r.Complete(true)
		release()
		conn.Close()
		return
	}
	r.Complete(false)
	local := gonet.NewTCPConn(&wq, ep)
	defer release()

	_ = local.SetDeadline(time.Time{})
	t.logf("[TUN] tcp %s", t.addrOf(dst, host))
	// TCP 侧原先没有空闲超时（cfg.Timeout 只给了 UDP）：客户端不再发数据也不发 FIN 的
	// 连接会一直占着 MaxTCP 配额，僵尸连接把 2048 吃满后新连接直接被丢。
	// 只包 TUN 侧：这里超时后 Bidirectional 返回，两边连接一起关。
	up, down := netx.Bidirectional(netx.WithIdle(local, t.tcpIdle()), conn)
	atomic.AddInt64(&t.up, up)
	atomic.AddInt64(&t.down, down)
}

// tcpIdle 是 TCP 侧的空闲超时。UDP 那个值（默认 5 分钟）对 TCP 偏短，
// 长轮询 / SSH / 远程桌面会被误杀，所以夹在 [2 分钟, 30 分钟] 之间。
func (t *Tun) tcpIdle() time.Duration {
	idle := t.cfg.Timeout
	if idle <= 0 {
		return 10 * time.Minute
	}
	if idle < 2*time.Minute {
		idle = 2 * time.Minute
	}
	if idle > 30*time.Minute {
		idle = 30 * time.Minute
	}
	return idle
}

// Traffic 返回累计上下行字节数与当前活跃会话数（TCP + UDP）。
func (t *Tun) Traffic() (up, down, active int64) {
	return atomic.LoadInt64(&t.up), atomic.LoadInt64(&t.down),
		atomic.LoadInt64(&t.tcpLive) + atomic.LoadInt64(&t.udpLive)
}

// handleUDP 的 dst 由 forwarder 回调解析后带入（非法目标在回调里就被拦下，
// 不会走到这里，也不再重复累加 localDrop）。
func (t *Tun) handleUDP(r *udp.ForwarderRequest, dst netip.AddrPort) {
	// DNS 单独走一条路：缓存 + single-flight + 直连兜底，绝不一问一会话
	if dst.Port() == 53 {
		t.handleDNS(r, dst)
		return
	}
	// UDP 数量必须封顶：浏览器 QUIC + 系统 DNS 会在几秒内开出上万个 5 元组，
	// 每个会话一套 gVisor 端点 + 两个 64KB 缓冲，不封顶就是 GB 级内存（实测 1.9GB）。
	// 名额由 forwarder 回调在起协程前占好（DNS 除外），这里只负责归还。
	defer atomic.AddInt64(&t.udpLive, -1)
	if !t.perDstAcquire(dst.Addr()) {
		atomic.AddInt64(&t.udpDrop, 1)
		return
	}
	defer t.perDstRelease(dst.Addr())
	t.noteDst(dst)
	host := t.hostOf(dst)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	sess, release, err := t.h.OpenUDP(ctx, t.srcOf(r.ID()), dst, host)
	if err != nil {
		t.logf("[TUN] udp %s 打开失败: %v", t.addrOf(dst, host), err)
		return
	}
	var wq waiter.Queue
	ep, gerr := r.CreateEndpoint(&wq)
	if gerr != nil {
		release()
		return
	}
	local := gonet.NewUDPConn(&wq, ep)
	defer release()
	defer local.Close()
	defer sess.Close()

	addrStr := t.addrOf(dst, host)

	// UDP 会话空转代价高，空闲超时用比 TCP 更短的独立值
	idle := t.cfg.Timeout
	if idle > time.Minute {
		idle = time.Minute
	}
	// DNS 是高频、每次一个新源端口：空闲超时必须短，否则会话数 ≈ QPS×超时，
	// 实测 119.29.29.29:53 单目标就压出 250 个会话，把并发上限吃满。
	if dst.Port() == 53 {
		idle = 5 * time.Second
	}

	up := t.getBuf()

	// 上行：应用 → 出站
	go func() {
		defer t.putBuf(up) // 让上行缓冲尽早归还（defer 顺序：这里先执行）
		for {
			local.SetReadDeadline(time.Now().Add(idle))
			n, err := local.Read(up)
			if err != nil {
				return
			}
			if err := sess.WriteTo(up[:n], addrStr); err != nil {
				return
			}
			atomic.AddInt64(&t.up, int64(n))
		}
	}()

	// 下行：出站 → 应用
	down := t.getBuf()
	defer t.putBuf(down)
	for {
		if err := sess.SetReadDeadline(time.Now().Add(idle)); err != nil {
			return
		}
		n, _, err := sess.ReadFrom(down)
		if err != nil {
			return
		}
		if _, err := local.Write(down[:n]); err != nil {
			return
		}
		atomic.AddInt64(&t.down, int64(n))
	}
}

// UDP 缓冲必须是 64KB：原先只有 8KB，超过 8KB 的 UDP 载荷（QUIC 握手包、
// DNSSEC、大包分片前的报文）会被直接截断，表现为"大包必丢"。
// 池里存 *[]byte 而不是 []byte：sync.Pool 存切片每次 Put 都会装箱分配（staticcheck SA6002）。
func (t *Tun) getBuf() []byte {
	if v := t.bufPool.Get(); v != nil {
		return *(v.(*[]byte))
	}
	return make([]byte, 65535)
}

func (t *Tun) putBuf(b []byte) {
	if cap(b) < 65535 {
		return
	}
	b = b[:65535]
	t.bufPool.Put(&b)
}

// ---------- 前置检查 ----------

// IsElevated 判断当前进程是否管理员。
func IsElevated() bool {
	tok := windows.GetCurrentProcessToken()
	return tok.IsElevated()
}

func findWintunDLL() (string, error) {
	exePath, err := os.Executable()
	if err != nil {
		exePath = "."
	}
	dir := filepath.Dir(exePath)
	for _, cand := range []string{
		filepath.Join(dir, "wintun.dll"),
		filepath.Join(".", "wintun.dll"),
		`C:\Windows\System32\wintun.dll`,
	} {
		if st, err := os.Stat(cand); err == nil && !st.IsDir() {
			return cand, nil
		}
	}
	return "", errors.New("wintun.dll 不在 exe 同目录，也不在 System32")
}

// physicalInterfaceIndex 找出物理出口网卡索引。
//
// **绝对不能只看"UDP 连接公网地址的源地址"**：TUN 起来以后 /1 路由比默认路由更长，
// 探测包的源地址会变成 TUN 自己的 198.18.0.1，探测就会返回 **TUN 的 index**。
// 换网自愈（watchNetLoop）每 2 秒探测一次，于是 TUN 起来 2 秒后就把 SiphonGe 的出站
// 从物理网卡重绑到自己的隧道上 —— 节点拨号与 DNS 全部自环，
// 实测表现：index 20 → 90、所有 curl 000、`dnsDirect read udp4: i/o timeout`。
//
// 所以这里改成：**优先读路由表里的默认路由**（SiphonGe 只加 /1、从不加默认路由，
// 默认路由永远指向物理网卡），并且任何隧道型适配器（IF_TYPE_TUNNEL：wintun、
// mihomo 的 Meta Tunnel）都直接排除；只有读不到默认路由时才退回 UDP 探测，
// 探测结果同样要过隧道排除。
func physicalInterfaceIndex(excludeNames ...string) (int, error) {
	skip := tunnelIfIndexes()
	if idx, err := defaultRouteIfIndex(skip, excludeNames); err == nil {
		return idx, nil
	} else {
		probeErr := err
		if idx, err2 := probeIfIndex(skip, excludeNames); err2 == nil {
			return idx, nil
		}
		return 0, fmt.Errorf("默认路由不可用（%v），UDP 探测也失败", probeErr)
	}
}

// tunnelIfIndexes 返回所有隧道型适配器的 ifIndex（含 IPv6 index）。
// wintun 建的 pv-tun、mihomo 建的 Meta Tunnel 都是 IF_TYPE_TUNNEL(131)。
func tunnelIfIndexes() map[int]bool {
	out := make(map[int]bool, 4)
	var size uint32 = 64 * 1024
	buf := make([]byte, size)
	flags := uint32(0)
	err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, flags, 0,
		(*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])), &size)
	if err == windows.ERROR_BUFFER_OVERFLOW {
		buf = make([]byte, size)
		err = windows.GetAdaptersAddresses(windows.AF_UNSPEC, flags, 0,
			(*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])), &size)
	}
	if err != nil {
		// 拿不到适配器类型就退化成"不排除"，靠默认路由本身兜底
		// （SiphonGe 自己不加默认路由，所以默认路由不会是 pv-tun）。
		return out
	}
	for aa := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])); aa != nil; aa = aa.Next {
		if aa.IfType != windows.IF_TYPE_TUNNEL {
			continue
		}
		if aa.IfIndex != 0 {
			out[int(aa.IfIndex)] = true
		}
		if aa.Ipv6IfIndex != 0 {
			out[int(aa.Ipv6IfIndex)] = true
		}
	}
	return out
}

// defaultRoute 是路由表里的一条默认路由。
type defaultRoute struct {
	ifIP   string
	metric int
}

// parseDefaultRoutes 从 `route print -4` 的输出里挑出默认路由，按 metric 升序。
//
// 只按列位置解析（目的 掩码 网关 本机地址 metric），不依赖系统语言：
// 中文 Windows 的表头是中文，但数据行格式一致。
func parseDefaultRoutes(out string) []defaultRoute {
	var cands []defaultRoute
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) < 5 || f[0] != "0.0.0.0" || f[1] != "0.0.0.0" {
			continue
		}
		m, err := strconv.Atoi(f[4])
		if err != nil {
			continue
		}
		cands = append(cands, defaultRoute{ifIP: f[3], metric: m})
	}
	sort.SliceStable(cands, func(i, j int) bool { return cands[i].metric < cands[j].metric })
	return cands
}

// ifIndexByAddr 按本机地址反查网卡索引；要求网卡 Up 且非回环。
func ifIndexByAddr(ifs []net.Interface, ip string) int {
	target := net.ParseIP(ip)
	if target == nil {
		return 0
	}
	for _, ifi := range ifs {
		if ifi.Flags&net.FlagLoopback != 0 || ifi.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, _ := ifi.Addrs()
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok && ipn.IP.Equal(target) {
				return ifi.Index
			}
		}
	}
	return 0
}

func nameExcluded(name string, excludeNames []string) bool {
	for _, n := range excludeNames {
		if n != "" && strings.EqualFold(name, n) {
			return true
		}
	}
	return false
}

// defaultRouteIfIndex 取 metric 最小的可用默认路由所在的网卡。
func defaultRouteIfIndex(skip map[int]bool, excludeNames []string) (int, error) {
	// 原生：路由表直接给出 ifIndex，不用"route print 再按本机地址反查"（一次 ~830ms）。
	if nativeEnabled() {
		idx, err := defaultRouteIfIndexNative(skip, excludeNames)
		if err == nil {
			return idx, nil
		}
		if !errors.Is(err, errNoNative) {
			return 0, err // 原生查询成功但没有可用默认路由，交给 probeIfIndex 兜底
		}
	}
	out, err := runCmd("route", "print", "-4")
	if err != nil {
		return 0, err
	}
	cands := parseDefaultRoutes(out)
	if len(cands) == 0 {
		return 0, errors.New("路由表里没有默认路由")
	}
	ifs, err := net.Interfaces()
	if err != nil {
		return 0, err
	}
	for _, c := range cands {
		idx := ifIndexByAddr(ifs, c.ifIP)
		if idx == 0 || skip[idx] {
			continue
		}
		for _, ifi := range ifs {
			if ifi.Index == idx && nameExcluded(ifi.Name, excludeNames) {
				idx = 0
				break
			}
		}
		if idx == 0 {
			continue
		}
		return idx, nil
	}
	return 0, fmt.Errorf("默认路由全部落在隧道/排除名单上（候选 %d 条）", len(cands))
}

// defaultRouteIfIndexNative 是 defaultRouteIfIndex 的原生实现。
// 返回 errNoNative 包裹的错误表示"原生查询不可用"，调用方回退 route print；
// 其余错误表示"查到了，但没有可用默认路由"。
func defaultRouteIfIndexNative(skip map[int]bool, excludeNames []string) (int, error) {
	routes, err := nativeDefaultRoutes()
	if err != nil {
		return 0, fmt.Errorf("%w: %v", errNoNative, err)
	}
	if len(routes) == 0 {
		return 0, errors.New("路由表里没有默认路由")
	}
	ifs, ierr := net.Interfaces()
	if ierr != nil {
		return 0, fmt.Errorf("%w: %v", errNoNative, ierr)
	}
	names := make(map[int]string, len(ifs))
	for _, ifi := range ifs {
		names[ifi.Index] = ifi.Name
	}
	for _, r := range routes {
		idx := int(r.IfIndex)
		if idx == 0 || skip[idx] {
			continue
		}
		if nameExcluded(names[idx], excludeNames) {
			continue
		}
		return idx, nil
	}
	return 0, fmt.Errorf("默认路由全部落在隧道/排除名单上（候选 %d 条）", len(routes))
}

// probeIfIndex 兜底：UDP "连接"公网地址（不发包），用内核选的源地址反查网卡。
// 结果同样要排除隧道型适配器 —— 否则 TUN 起来后它会返回 TUN 自己。
func probeIfIndex(skip map[int]bool, excludeNames []string) (int, error) {
	for _, probe := range []string{"223.5.5.5:53", "8.8.8.8:53", "1.1.1.1:53"} {
		c, err := net.Dial("udp", probe)
		if err != nil {
			continue
		}
		local := c.LocalAddr().(*net.UDPAddr).IP
		c.Close()
		ifs, err := net.Interfaces()
		if err != nil {
			return 0, err
		}
		for _, ifi := range ifs {
			if ifi.Flags&net.FlagLoopback != 0 || ifi.Flags&net.FlagUp == 0 {
				continue
			}
			if skip[ifi.Index] || nameExcluded(ifi.Name, excludeNames) {
				continue
			}
			addrs, _ := ifi.Addrs()
			for _, a := range addrs {
				if ipn, ok := a.(*net.IPNet); ok && ipn.IP.Equal(local) {
					return ifi.Index, nil
				}
			}
		}
	}
	return 0, errors.New("探测不到可用的物理出口")
}

