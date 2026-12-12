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
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows/registry"
	"golang.zx2c4.com/wireguard/tun"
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
	t := newTun(cfg, h, dev)
	t.physIdx = physIdx
	// R3：读循环发现"设备真坏了"（句柄失效/驱动重置）时走自愈，不再等守护进程重启。
	t.onDevErr = func(err error) { t.selfHeal("读设备失败: " + err.Error()) }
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

	if err := t.startNetstack(); err != nil {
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
		// NAT 会话先关：它们的读循环还会往设备写包，设备关掉之后再写会打一堆错误。
		if t.nat != nil {
			t.nat.close()
		}
		if t.st != nil {
			t.st.Close()
			t.st = nil
		}
		t.devMu.Lock()
		dev := t.dev
		t.dev = nil
		t.devMu.Unlock()
		if dev != nil {
			err = dev.Close()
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
// 判据：默认路由（0.0.0.0/0）指向一张「非物理、非自家」的网卡。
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
	// PowerShell 回退路径：一次取回路由 + 网卡的描述与别名，交给纯函数过滤。
	const script = `$a=@{}; Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue | ForEach-Object { $a[[string]$_.ifIndex]=$_.InterfaceDescription + '|' + $_.Name }; ` +
		`Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Where-Object { $_.NextHop -ne '0.0.0.0' } | ForEach-Object { "$($_.ifIndex)|" + $a[[string]$_.ifIndex] }`
	out, err := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command", script).Output()
	if err != nil {
		return "", false
	}
	list := make([]adapterInfo, 0, 4)
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		// 每行：ifIndex|描述|别名
		parts := strings.SplitN(line, "|", 3)
		if len(parts) != 3 || parts[0] == "" {
			continue
		}
		list = append(list, adapterInfo{Desc: parts[1], Name: parts[2]})
	}
	return foreignTunnelName(list)
}

// otherTunnelNative 是 otherTunnel 的原生实现：读路由表 + 网卡描述，不起任何进程。
// 判据与 PowerShell 版一致：默认路由的下一跳不是 0.0.0.0，且所在网卡既不是物理网卡
// 也不是自家适配器。返回 err 只表示"原生查询不可用"，由调用方回退 PowerShell。
func otherTunnelNative() (string, bool, error) {
	routes, err := nativeDefaultRoutes()
	if err != nil {
		return "", false, err
	}
	infos := adapterInfos()
	list := make([]adapterInfo, 0, len(routes))
	for _, r := range routes {
		for _, a := range infos {
			if a.Index == r.IfIndex {
				list = append(list, a)
				break
			}
		}
	}
	name, ok := foreignTunnelName(list)
	return name, ok, nil
}

// foreignTunnelName 从"默认路由指向的网卡"里挑出别人的 TUN。
//
// 自有网卡（别名或描述是 siphonmi / pv-tun，含 Windows 的 " 2" 重名后缀）跳过：
// 旧版本留下的 pv-tun 必须继续认，否则升级后会被当成外部 TUN 拒绝启动。
// 常见物理网卡按描述跳过。抽成纯函数，升级兼容路径才能在单测里覆盖，不用真网卡。
func foreignTunnelName(list []adapterInfo) (string, bool) {
	for _, a := range list {
		if isOwnAdapterName(a.Name) || isOwnAdapterName(a.Desc) || isPhysicalName(a.Desc) {
			continue
		}
		name := a.Name
		if name == "" {
			name = a.Desc
		}
		return name, true
	}
	return "", false
}

// isOwnAdapterName 判断网卡名是否属于 SiphonGe 自己。
//
// Wintun 遇到重名会自动加 " 2" 这类后缀，所以按"本名 + 空格 + 数字"判；改名前的
// "pv-tun" 必须继续认——旧机器上可能还留着那个适配器，不认就会把它当成"别人的
// TUN"而拒绝启动（这正是当初不敢改名的原因，现在两边都认）。不能退化成裸前缀：
// siphonmix / pv-tunnel 这类相邻名字不属于自己。
func isOwnAdapterName(name string) bool {
	return ownAdapterName(name, DefaultName) || ownAdapterName(name, legacyTunName)
}

// legacyTunName 是改名前的适配器名，只用于识别旧机器上的残留实例。
const legacyTunName = "pv-tun"

func ownAdapterName(name, base string) bool {
	if name == base {
		return true
	}
	rest, ok := strings.CutPrefix(name, base)
	if !ok || len(rest) < 2 || rest[0] != ' ' {
		return false
	}
	for _, r := range rest[1:] {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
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

func (t *Tun) addRoutesLocked() error { return t.addRoutesLockedChecked(true) }

// addRoutesLockedChecked：check=false 用于"自愈重建"——那时网卡是我们自己刚建的，
// 默认路由本来就还指着物理网卡，再做一次"别人是否在接管"的判定只会误报。
func (t *Tun) addRoutesLockedChecked(check bool) error {
	// 接管前先确认没有别人已经在接管。
	// 实测教训：本机同时开着 Clash Verge（verge-mihomo 的 Meta Tunnel）时，
	// 它的默认路由 metric=0 抢全局，我们再插 0.0.0.0/1 + 128.0.0.0/1，
	// 两个 TUN 互相踩踏，结果是**整机断网**（比不接管更糟）。
	if check && !t.cfg.Steal {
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
	// R4：IPv6 DNS 也要摘出去。只处理 IPv4 的系统 DNS 时，开了 IPv6 TUN 之后
	// 系统仍会优先走 v6 的 DNS（运营商下发），这些 :53 会被 ::/1 抓进隧道——
	// 一旦某次没回就触发与 v4 完全相同的重试风暴。
	servers = append(servers, systemDNSv6()...)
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
		bits := 32
		nextHop := netip.Addr{}
		if ip.Is6() {
			// R4：IPv6 用 /128 主机路由，下一跳留空（on-link）。
			bits = 128
		} else {
			gw, gerr := netip.ParseAddr(t.physGW)
			if gerr != nil {
				t.logf("[TUN] DNS 旁路 %s 跳过：物理网关 %q 解析失败", ip, t.physGW)
				continue
			}
			nextHop = gw
		}
		p := netip.PrefixFrom(ip, bits).String()
		// repairRoutes 会周期性地重跑这里，已加过的不能重复入账（否则 bypass 列表无限增长）
		if t.bypassSet != nil && t.bypassSet[p] {
			continue
		}
		if err := t.routeAdd(t.physAlias, t.physIdx, netip.PrefixFrom(ip, bits), nextHop, 1); err != nil {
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
	return systemDNS(`SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces`, true)
}

// systemDNSv6 读 IPv6 侧配置的 DNS（R4 旁路用）。
func systemDNSv6() []netip.Addr {
	return systemDNS(`SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces`, false)
}

func systemDNS(root string, want4 bool) []netip.Addr {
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
			for _, ip := range parseDNSServers(raw, want4) {
				if seen[ip] {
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

// parseDNSServers 把注册表里的 DNS 串（逗号/空格/分号分隔，可能混着 v4 与 v6）
// 拆成地址列表；want4 决定只取 v4 还是只取 v6，链路本地地址一律丢掉
// （没有 zone 的 fe80:: 路由不出去，加了 /128 也只会变成黑洞）。
func parseDNSServers(raw string, want4 bool) []netip.Addr {
	var out []netip.Addr
	for _, tok := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ' ' || r == ';' || r == '\t' || r == '\n' || r == '\r'
	}) {
		ip, err := netip.ParseAddr(tok)
		if err != nil || ip.IsLinkLocalUnicast() {
			continue
		}
		ip = ip.Unmap()
		if ip.Is4() != want4 {
			continue
		}
		out = append(out, ip)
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
// wintun 建的 siphonmi（旧版是 pv-tun）、mihomo 建的 Meta Tunnel 都是 IF_TYPE_TUNNEL(131)。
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
		// （SiphonGe 自己不加默认路由，所以默认路由不会是自家适配器）。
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

