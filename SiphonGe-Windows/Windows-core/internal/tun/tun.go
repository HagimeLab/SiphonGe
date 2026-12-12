// Package tun 是 SiphonGe 的 TUN 落地层：设备 → gVisor netstack（用户态 TCP/IP）→ 转发给内核路由的出站。
//
// 平台中立是硬约束：这个包不认识任何操作系统，只认"一条已经打开、按包收发的 fd"。
// 建网卡、配地址、写路由、设 DNS、换网重连全部由平台层/壳负责，内核只管数据面。
//
//	tun.go        Handler / Config / Tun 结构、日志与统计、缓冲池 —— 与平台无关
//	tun_fd.go     把外部 fd 包成 device（单包读 / 单包写）
//	tun_fd_start.go  AttachFD / Start / Close / ReplaceFD —— 唯一入口
//	tun_stack.go  netstack 建栈 + TCP/UDP forwarder，只依赖 device 接口
//
// 为什么必须走 netstack：TUN 只给"裸 IP 包"，没有 socket。要让应用以为自己连上了，
// 必须在用户态把 TCP 三次握手、拥塞控制、重组全做完——这就是 gVisor 的 tcpip 栈。
package tun

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/HagimeLab/SiphonGe/internal/dnsx"
	"github.com/HagimeLab/SiphonGe/internal/sniff"

	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// 编译期断言：*dnsx.Engine 必须满足 TUN 侧的 Engine 接口（热重载代理同理）。
var _ Engine = (*dnsx.Engine)(nil)

// DefaultName 是 WinTun 适配器默认名。
//
// 改名前的版本用 "pv-tun"。旧机器上可能还留着那个名字的适配器，所以
// isOwnAdapterName 同时认两个前缀——否则升级后会把自家遗留适配器当成
// "别人的 TUN"而拒绝启动。
const DefaultName = "siphonmi"

// device 是 TUN 设备的最小抽象：批量读、批量写、关闭。
// 由 fdDevice（外部 fd）满足——单包读、单包写，用 1 个元素的 buf 切片调用同一套接口。
// 要接别的设备形态（utun / 系统 TUN 库），实现这三个方法即可，不用改这个包的任何逻辑。
type device interface {
	Read(bufs [][]byte, sizes []int, offset int) (n int, err error)
	Write(bufs [][]byte, offset int) (n int, err error)
	Close() error
}

// Handler 是 TUN 与内核路由之间的唯一接口。tun 包不认代理协议，只认它。
type Handler interface {
	// DialTCP 按目的地址（以及可选的原始域名）选路并拨一个 TCP 连接。
	// host 供规则匹配用（fake-ip 反查或首包嗅探得到，可空）。
	// byHost 表示实际拨号目标用 host:port 还是 dst：由 TUN 侧按
	// sniffer.override-destination / skip-domain / force-domain 判定后传下来，
	// 握手层不需要也不应该再猜一次。
	// src 是应用侧地址（只给连接追踪展示用，选路不依赖它）。
	DialTCP(ctx context.Context, src, dst netip.AddrPort, host string, byHost bool) (conn net.Conn, release func(), err error)
	// OpenUDP 同上；byHost 为真时每个报文的目标都用 host:port。
	OpenUDP(ctx context.Context, src, dst netip.AddrPort, host string, byHost bool) (sess UDPSession, release func(), err error)
}

// UDPSession 是"目标地址随包携带"的 UDP 通道，和 outbound.UDPSession 同形。
type UDPSession interface {
	WriteTo(p []byte, addr string) error
	ReadFrom(p []byte) (int, string, error)
	SetReadDeadline(t time.Time) error
	Close() error
}

// Config 是 TUN 的全部可调项。
// 平台中立的部分照旧（MTU/地址/并发/嗅探）；Windows 原生路径需要的
// 适配器名、DNS 下发、IPv6 旁路与 OnFatal 回调也放在这里，由 tun_windows.go 消费，
// 其他平台的文件不读这些字段。
type Config struct {
	Name        string        // WinTun 适配器名，默认 siphonmi（见 DefaultName）
	MTU         int           // 默认 1500
	Addr        string        // 内核认为自己所在的地址，默认 198.18.0.1（只用于识别自环与 fake-ip 网段避让）
	PrefixLen   int           // 默认 16
	DNS         string        // 下发给系统的 DNS，默认 1.1.1.1（仅 Windows 原生路径使用）
	IPv6        bool          // 是否同时处理 IPv6 包（默认关；平台没把 v6 路由进 fd 时开了也没用）
	IPv6Addr    string        // WinTun 的 v6 地址，默认 fc00::1
	DNSBypass   bool          // 把系统自带 DNS 摘出 TUN（默认开，仅 Windows）
	Timeout     time.Duration // 单连接空闲超时，默认 5 分钟
	Verbose     bool          // 逐连接日志 + 每 10s 统计
	MaxUDP      int           // 并发 UDP 会话上限，默认 2048（QUIC/DNS 风暴保护）
	MaxUDPPer   int           // 单个目的 IP 的 UDP 会话上限，默认 64（防单个 App 的 QUIC 重试吃满全表）
	MaxTCP      int           // 并发 TCP 连接上限，默认 2048
	FakeIP      bool          // 域名 → 假 IP，让域名规则在 TUN 路径上生效
	FakeIPRange string        // 假 IP 网段，默认 198.19.0.0/16（必须避开 TUN 自己的网段）
	// FakeIPFilter 是用户配置的 fake-ip-filter（+ 后缀 / 通配），命中的域名不做假 IP。
	// 内置的本地域名、连通性检查域名、内核自己的域名不受它影响，永远绕过。
	FakeIPFilter []string
	// FakeIPFilterFn 非空时优先于 FakeIPFilter：每次判定现取一次名单。
	// 这是给 `dns:` 热重载用的——改了 fake-ip-filter 不该重建网卡。
	FakeIPFilterFn func() []string
	// Engine 是 DNS 解析引擎（dnsx）。非 nil 时 :53 的真实解析走它；
	// nil 时退回"隧道 + 直连兜底"之外什么都不做——只剩 fake-ip 与 SERVFAIL。
	// 用接口而不是 *dnsx.Engine：热重载时换引擎，网卡不用重建。
	Engine Engine
	// Sniffer 是 sniffer: 段在 TUN 侧的落地形态；SnifferFn 非空时每次现取（热重载）。
	Sniffer   SniffConfig
	SnifferFn func() SniffConfig
	// DNSHijackOff 关掉 :53 劫持（UDP 与 TCP 都关）。
	// 默认开：应用硬编码 223.5.5.5 / 8.8.8.8 时也能拿到 fake-ip 与域名规则；
	// 关掉后 :53 只当普通流量，fake-ip 路径随之失效，一般只在排障时关。
	DNSHijackOff bool
	// UDPNetstack 让 UDP 回退到 netstack 的 udp.Forwarder（默认 false = 真 Full-Cone）。
	// netstack 那条路是"每个五元组一个已连接端点"的对称语义，P2P / WebRTC 打洞这类
	// 场景收不到非对称回包，只作为排障开关保留（对应配置 tun.udp-full-cone: false）。
	UDPNetstack bool
	// Steal 已有其它 TUN 在接管时仍然强制接管（默认拒绝，防止整机断网）。
	Steal bool
	Logf  func(format string, a ...any)
	// OnFatal 在"内核自己已经救不回来"的情况下被调用（目前是 TUN 网卡被系统删掉）。
	// 上层据此退出进程并让守护进程（siphonge-svc）重建内核，而不是留一个假分流在跑。
	OnFatal func(string)
	// OnRebuilt 在 TUN 设备被自愈重建成功后调用（网卡被删/驱动重置后的 reclaim）。
	// 上层用它重置出站持久连接与 DNS 缓存——旧连接挂在已经不存在的网卡上。
	OnRebuilt func()
}

func (c *Config) fill() {
	if c.Name == "" {
		c.Name = DefaultName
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
//
// 结构体放在这里（而不是 tun_windows.go）是因为 dns.go / fakeip.go 这类平台无关
// 文件要直接读写这些计数与缓存；Tun 只声明一次，平台差异靠 dev 的实现和
// 各自文件里的方法来承担。
type Tun struct {
	cfg  Config
	dev  device
	st   *stack.Stack
	ep   *channel.Endpoint
	h    Handler
	done chan struct{}
	once sync.Once

	// devMu 保护 dev：壳在换网时会重新拿到一条 fd，我们要在"不拆 netstack"的
	// 前提下换设备（在跑的长连接因此不会断）。
	// 读循环按代启动（devGen），写循环活到 Close、每包现取当前设备。
	devMu  sync.RWMutex
	devGen atomic.Uint64
	// readDone 是"当前这一代读循环"的退出信号；换设备时先等它退出再起新循环，
	// 避免新旧两代同时往一个 channel.Endpoint 注入。
	readDone chan struct{}

	// 我们加过的路由，(prefix) 列表，清理时按这个删（仅 Windows 原生路径使用）
	routes []string

	// 路由增删必须串行：Close 与换网自愈（watchNetLoop）会并发碰 netsh 和 routes/bypass。
	// closing 置位后禁止再补路由 —— 否则"先删后补"会留下指向已关闭网卡的 /1 路由，
	// 表现是整机断网。wg 让 Close 等自愈循环真正退出后再删路由。
	// closing 同时禁止换设备，Close 等所有循环真正退出后返回。
	routeMu sync.Mutex
	closing atomic.Bool
	wg      sync.WaitGroup

	// TUN 网段，用来识别自环目的地址
	subnet netip.Prefix

	// 物理网卡信息（DNS 直连旁路要用）（仅 Windows 原生路径使用）
	physAlias string
	physGW    string
	physIdx   int
	bypass    []string
	bypassSet map[string]bool

	// DNS 统计（缓存/single-flight/解析本身都在 dnsx.Engine 里）
	dnsHit       int64
	dnsProxyOK   int64
	dnsDirectHit int64

	// fake-ip：域名 ↔ 假地址的池子，nil 表示没开
	fake    *fakePool
	fakeHit int64
	// selfBypass：因"内核自己的域名"而跳过 fake-ip 的 A 查询数
	selfBypass int64

	// 并发上限与统计
	udpLive   int64
	dnsLive   int64 // DNS 自己的额度，不参与 udpLive
	tcpLive   int64
	udpDrop   int64
	tcpDrop   int64
	localDrop int64
	// udpTooBig：回包超过 MTU 被丢的次数（真 Full-Cone 路径自己组包，ip 分片不做）
	udpTooBig int64
	// nat 是真 Full-Cone 的 NAT 表（nil = 关闭，UDP 走 netstack 的 udp.Forwarder）
	nat      *udpNat
	dstMu    sync.Mutex
	dstCount map[string]int64
	rstOut   int64 // 发往应用的 TCP RST 包数（诊断用）
	perMu    sync.Mutex
	perDst   map[string]int // 每个目的 IP 当前的 UDP 会话数（防单个 App 的 QUIC 重试吃满全表）
	bufPool  sync.Pool
	// pktPool 是回包组包的复用缓冲（NAT 下行热路径）：每个回包都要一块
	// MTU 级的头部+载荷空间，走池子才能做到 0 分配。
	pktPool sync.Pool

	// 设备自愈（R3）：rebuildMu 串行化重建，healing 保证同一时刻只有一条自愈链，
	// onDevErr 是读循环发现"设备真坏了"时上交的钩子（nil = 不处理，保持旧行为）。
	rebuildMu sync.Mutex
	healing   atomic.Bool
	onDevErr  func(error)
	// 自愈的三个可调项（单测注入；生产环境留空走 Rebuild / 默认退避 / ProgramData）。
	healDelays      []time.Duration
	rebuildHook     func(*Tun) error
	failPathOverride string

	// 累计上下行字节数（API /traffic 与运行态日志用）。
	// 早先 TUN 侧把 Bidirectional 的两个返回值都丢了，/traffic 的 down 恒为 0。
	up   int64
	down int64

	// 热路径日志限速（控制台/管道写满会把转发 goroutine 卡死）
	logMu  sync.Mutex
	logWin time.Time
	logN   int

	// QUIC 跨包重组：ClientHello 被拆到多个 UDP 包时靠它拼回来。
	// 延迟创建——不用 QUIC 嗅探的部署不付任何成本。
	quicReasmOnce sync.Once
	quicReasm     *sniff.QUICReassembler
}

// quicSniffer 返回 QUIC 重组器（首次调用时创建）。
func (t *Tun) quicSniffer() *sniff.QUICReassembler {
	t.quicReasmOnce.Do(func() {
		t.quicReasm = sniff.NewQUICReassembler()
	})
	return t.quicReasm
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

// Traffic 返回累计上下行字节数与当前活跃会话数（TCP + UDP）。
func (t *Tun) Traffic() (up, down, active int64) {
	return atomic.LoadInt64(&t.up), atomic.LoadInt64(&t.down),
		atomic.LoadInt64(&t.tcpLive) + atomic.LoadInt64(&t.udpLive)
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

// getPkt / putPkt 是 NAT 回包组包专用的复用缓冲（读循环的 buf 不能同时当输出用）。
func (t *Tun) getPkt() []byte {
	if v := t.pktPool.Get(); v != nil {
		return *(v.(*[]byte))
	}
	return make([]byte, 65535)
}

func (t *Tun) putPkt(b []byte) {
	if cap(b) < 65535 {
		return
	}
	b = b[:65535]
	t.pktPool.Put(&b)
}
