package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	_ "net/http/pprof"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/HagimeLab/SiphonGe/internal/api"
	"github.com/HagimeLab/SiphonGe/internal/config"
	"github.com/HagimeLab/SiphonGe/internal/dnsx"
	"github.com/HagimeLab/SiphonGe/internal/inbound"
	"github.com/HagimeLab/SiphonGe/internal/logbuf"
	"github.com/HagimeLab/SiphonGe/internal/netx"
	"github.com/HagimeLab/SiphonGe/internal/outbound"
	"github.com/HagimeLab/SiphonGe/internal/provider"
	"github.com/HagimeLab/SiphonGe/internal/router"
	"github.com/HagimeLab/SiphonGe/internal/rule"
	"github.com/HagimeLab/SiphonGe/internal/sub"
	"github.com/HagimeLab/SiphonGe/internal/tun"
)

func main() {
	cfgPath := flag.String("f", "", "配置文件路径")
	geoFlag := flag.String("geoip", "", "geoip.dat 路径（默认自动在配置目录/当前目录查找）")
	geositeFlag := flag.String("geosite", "", "geosite.dat 路径（默认自动在配置目录/当前目录查找）")
	tunOn := flag.Bool("tun", false, "启用 WinTun 虚拟网卡接管系统流量（需管理员 + exe 同目录 wintun.dll；外部 fd 平台见 -tun-fd）")
	tunFD := flag.Int("tun-fd", -1, "外部创建好的 TUN 设备 fd（Android VpnService.establish；Windows 原生路径不接受）")
	tunState := flag.String("tun-state", "", "TUN 开关状态文件（传入时：起停状态落盘，重启后自动恢复）")
	tunCheck := flag.Bool("tun-check", false, "只做 TUN 前置检查后退出")
	tunName := flag.String("tun-name", "siphonmi", "TUN 适配器名（仅 Windows 原生路径）")
	tunMTU := flag.Int("tun-mtu", 1500, "TUN MTU")
	tunAddr := flag.String("tun-ip", "198.18.0.1", "TUN 网卡地址（内核视角，用于识别自环与 fake-ip 网段避让）")
	tunDNS := flag.String("tun-dns", "1.1.1.1", "下发给系统的 DNS（仅 Windows 原生路径）")
	tunDNSBypass := flag.Bool("tun-dns-bypass", true, "把系统自带 DNS 走物理链路（不进隧道，防止 DNS 重试风暴）")
	tunV6 := flag.Bool("tun-ipv6", false, "同时接管 IPv6（仅 Windows 原生路径会把 v6 路由进来）")
	tunSteal := flag.Bool("tun-steal", false, "已有其它 TUN（Clash/Mihomo/WireGuard）接管时仍强制接管（默认拒绝，防止整机断网）")
	tunVerbose := flag.Bool("tun-log", false, "打开 TUN 的逐连接日志")
	tunMaxUDP := flag.Int("tun-max-udp", 2048, "TUN 并发 UDP 会话上限（QUIC/DNS 风暴保护，超限丢弃）")
	tunMaxUDPPer := flag.Int("tun-max-udp-per", 64, "单个目的 IP 的 UDP 会话上限（防单个 App 的 QUIC 重试吃满全表）")
	tunMaxTCP := flag.Int("tun-max-tcp", 2048, "TUN 并发 TCP 连接上限（超限直接 RST）")
	tunFakeIP := flag.Bool("tun-fakeip", true, "域名 → 假 IP，让 DOMAIN/DOMAIN-SUFFIX 规则在 TUN 路径上生效")
	tunFakeRange := flag.String("tun-fakeip-range", "198.19.0.0/16", "fake-ip 网段（不能与 -tun-ip 重叠）")
	tunSniff := flag.Bool("tun-sniff", true, "从首包嗅探 TLS SNI / HTTP Host（IP 直连时也能命中域名规则）")
	tunDNSHijack := flag.Bool("tun-dns-hijack", true, "劫持 :53（UDP 与 TCP），让 fake-ip 与域名规则覆盖硬编码 DNS 的应用")
	tunUDPNetstack := flag.Bool("tun-udp-netstack", false, "UDP 回退到 netstack 的对称语义（默认走真 Full-Cone 包级 NAT，P2P/WebRTC 打洞需要它）")
	mixedPort := flag.Int("mixed", 0, "覆盖混合入站端口")
	apiAddr := flag.String("api", "", "覆盖 external-controller 监听地址")
	secret := flag.String("secret", "", "覆盖 API secret")
	statsOnly := flag.Bool("stats", false, "只打印解析与编译统计后退出")
	bench := flag.Bool("bench", false, "运行规则匹配基准测试后退出")
	benchN := flag.Int("bench-n", 200000, "基准测试迭代次数")
	probeName := flag.String("probe", "", "探测单个节点：传节点名")
	probeAll := flag.Bool("probe-all", false, "并发探测全部节点并排名")
	probeTarget := flag.String("probe-target", "cp.cloudflare.com:80", "探测目标 host:port（建议明文 80）")
	probePath := flag.String("probe-path", "/generate_204", "探测目标的 HTTP 路径")
	probeTimeout := flag.Duration("probe-timeout", 8*time.Second, "单节点超时")
	probeConc := flag.Int("probe-conc", 12, "probe-all 并发数")
	debug := flag.Bool("debug", false, "打印拨号各阶段")
	tsv := flag.String("probe-tsv", "", "把探测结果写成 TSV 文件")
	udpProbe := flag.String("udp-probe", "", "对该节点做一次 UDP(DNS) 探测")
	udpTarget := flag.String("udp-target", "1.1.1.1:53", "UDP 探测目标")
	watch := flag.Bool("watch", true, "监听配置文件变化并热重载")
	health := flag.Bool("health", true, "周期探测 url-test/fallback 组成员，按延迟自动选路")
	flag.Parse()

	// 日志同时进 stderr 与环形缓冲：面板的实时日志（GET /logs）靠这个缓冲。
	log.SetOutput(io.MultiWriter(os.Stderr, logbuf.Default()))

	// PV_PPROF=127.0.0.1:6060 打开 pprof（排查内存/协程用）
	if addr := os.Getenv("PV_PPROF"); addr != "" {
		go func() { log.Printf("[pprof] %s", addr); log.Println(http.ListenAndServe(addr, nil)) }()
	}

	if *cfgPath == "" {
		log.Fatal("必须通过 -f 指定配置文件")
	}

	t0 := time.Now()
	cfg, err := sub.Load(context.Background(), *cfgPath)
	if err != nil {
		log.Fatalf("加载配置失败: %v", err)
	}
	loadMS := time.Since(t0).Milliseconds()

	// proxy-providers：订阅里最常见的"节点不写在主配置"的形态。
	// 只解析不注入时节点表是空的，规则全塌到 MATCH，看上去能上网其实全直连。
	var pm *provider.Manager
	if len(cfg.ProxyProviders) > 0 {
		pm = provider.New(cfg.ProxyProviders, filepath.Dir(*cfgPath), log.Printf)
		bp := time.Now()
		got := pm.Bootstrap(context.Background())
		added := pm.Apply(cfg)
		log.Printf("[provider] %d 个 provider：缓存加载 %d 个节点，注入后新增 %d 个（%d ms）",
			pm.Len(), got, added, time.Since(bp).Milliseconds())
	}

	t1 := time.Now()
	geoPath := *geoFlag
	if geoPath == "" {
		// 默认在配置文件同目录找 geoip.dat，其次当前目录
		dir := filepath.Dir(*cfgPath)
		for _, cand := range []string{filepath.Join(dir, "geoip.dat"), "geoip.dat"} {
			if _, err := os.Stat(cand); err == nil {
				geoPath = cand
				break
			}
		}
	}
	var geo *rule.GeoIP
	if geoPath != "" {
		geo, err = rule.LoadGeoIP(geoPath)
		if err != nil {
			log.Printf("geoip.dat 加载失败（GEOIP 规则将跳过）: %v", err)
		} else if geo != nil {
			log.Printf("geoip.dat 已索引: %s", geoPath)
		}
	}
	// geosite.dat：GEOSITE 规则的数据源。找不到时不是错误，只是 GEOSITE 会记为未实现
	// （并在启动统计里明确列出来，避免"以为在分流其实是透明规则"）。
	gsPath := *geositeFlag
	if gsPath == "" {
		dir := filepath.Dir(*cfgPath)
		for _, cand := range []string{filepath.Join(dir, "geosite.dat"), "geosite.dat"} {
			if _, err := os.Stat(cand); err == nil {
				gsPath = cand
				break
			}
		}
	}
	if gsPath != "" {
		log.Printf("geosite.dat: %s（GEOSITE 规则出现时才加载）", gsPath)
	}

	// rule-providers：RULE-SET 的数据源。同样先读缓存，缺缓存才同步拉。
	var rm *provider.RuleManager
	if len(cfg.RuleProviders) > 0 {
		rm = provider.NewRules(cfg.RuleProviders, filepath.Dir(*cfgPath), log.Printf)
		rp := time.Now()
		ok := rm.Bootstrap(context.Background())
		log.Printf("[rule-provider] %d 个 provider：%d 个已加载（%d ms）", rm.Len(), ok, time.Since(rp).Milliseconds())
	}

	var src rule.Sources
	if gsPath != "" || rm != nil {
		src = &provider.Sources{GeoPath: gsPath, Rules: rm, Logf: log.Printf}
	}

	engine := rule.CompileWithSources(cfg.Rules, geo, src)
	compileMS := time.Since(t1).Milliseconds() // fallback-filter.geoip 要判断"答案 IP 是不是 CN"。这里只把需要的那一国前缀取出来
	// （CN 约一万条，约 0.5MB），随后 geoip.dat 的 14MB 原文照旧释放——
	// 让 dnsx 自己再加载一份 MMDB 会白白多占十几 MB，违背这个项目的内存定位。
	// fallback-filter.geoip 需要判断"答案 IP 是不是 CN"。这里只打一行启动日志说明规模，
	// 真正的 CIDR 由 dnsx 在第一次判定时按国家代码从当前规则引擎现取——
	// 不做启动快照：换了 geoip.dat / 改了 geoip-code 之后热重载就能生效，
	// 也支持 CN 以外的国家代码（快照那版只认 CN，换 code 会静默失效）。
	if cfg.DNSOpts.Enabled() && cfg.DNSOpts.FallbackFilter.GeoIP && geo != nil {
		code := cfg.DNSOpts.FallbackFilter.GeoIPCode
		if code == "" {
			code = "CN"
		}
		log.Printf("[DNS] fallback-filter.geoip：%s 有 %d 条 CIDR（按需取值，热重载后自动跟随新数据）", code, len(geo.Prefixes(code)))
	}
	geo = nil // 原始数据只在编译期用，之后交给 GC
	runtime.GC()

	printStats(cfg, engine, loadMS, compileMS)

	if *statsOnly {
		return
	}
	if *bench {
		runBench(engine, *benchN)
		return
	}

	r, err := router.New(cfg, engine)
	if err != nil {
		log.Fatalf("构建路由失败: %v", err)
	}
	defer r.Close()
	r.SetGeoPath(geoPath)
	if src != nil {
		r.SetSources(src) // 热重载时用它重新展开 GEOSITE / RULE-SET
	}
	if pm != nil {
		r.SetProviders(pm) // 之后每次热重载都会先注入 provider 节点
	}

	// 主端口（给系统代理、面板与日志用）：mixed-port 优先，其次 port，最后默认 7890。
	// mihomo 里 port: 是"只接 HTTP"、socks-port: 是"只接 SOCKS5"、mixed-port: 两者都接，
	// 三个可以同时存在；只写 port 的老配置因此不会再顺带接受 SOCKS5（与 mihomo 一致）。
	port := cfg.MixedPort
	if port == 0 {
		port = cfg.Port
	}
	if port == 0 {
		port = 7890
	}
	if *mixedPort != 0 {
		port = *mixedPort
	}

	if *debug {
		outbound.Debug = true
	}

	probeTSV = *tsv

	// DNS 引擎：没配 dns: 时走 legacy（隧道问应用原本的 DNS + 直连兜底），配了就走配置上游。
	// fake-ip 池仍留在 tun（反查在 handleTCP 热路径、flush API 也在那），这里只做真实解析。
	dnsBridge := &router.TUNBridge{R: r}

	// sniffer 段：写了就按配置，没写沿用 -tun-sniff（默认开）与内置端口。
	// 用 atomic + 函数取值，热重载改了 sniffer 不用重建网卡。
	sniffInit := sniffCfgFrom(cfg, *tunSniff)
	var sniffCur atomic.Pointer[tun.SniffConfig]
	sniffCur.Store(&sniffInit)
	sniffFn := func() tun.SniffConfig { return *sniffCur.Load() }
	if cfg.HasSniffer {
		log.Printf("[sniffer] 已启用 sniffer: 段（enable=%v override-destination=%v TLS %d 端口 / HTTP %d 端口 / skip %d / force %d）",
			sniffInit.Enable, sniffInit.OverrideDestination, len(sniffInit.TLSPorts), len(sniffInit.HTTPPorts),
			len(sniffInit.SkipDomain), len(sniffInit.ForceDomain))
	}
	dnsDeps := dnsx.Deps{
		Tunnel: func(ctx context.Context, dst netip.AddrPort) (dnsx.Session, func(), error) {
			s, rel, err := dnsBridge.OpenUDP(ctx, netip.AddrPort{}, dst, "", false)
			if err != nil {
				return nil, nil, err
			}
			return s, rel, nil
		},
		// respect-rules：到 DNS 服务器的连接按 rules 拨（可能走代理），
		// 未开启时引擎会把这个钩子摘掉，行为与历史一致（绑物理网卡直连）。
		RuleDial: r.DialByRules,
		Logf:     log.Printf,
	}
	// fallback-filter.geoip 的国家前缀从当前规则引擎现取：任意 code、热重载自动跟新。
	// geoip.dat 没加载时 CountryPrefixes 返回 nil，fromconfig 已经就此告警过一次。
	dnsDeps.CountryPrefixes = r.CountryPrefixes
	dnsDeps.CountryPrefixesGen = r.GeoGen
	// nameserver-policy 里的 geosite: 前缀：复用已加载的 geosite.dat，不另读一份。
	// 没有 geosite.dat 时不注入，引擎会把这类 policy 当"跳过"处理并打日志。
	if ps, ok := src.(*provider.Sources); ok {
		if gs := ps.GeoSiteIndex(); gs != nil {
			dnsDeps.GeoSiteMatch = gs.Match
			log.Printf("[DNS] nameserver-policy 的 geosite: 已接上 geosite.dat")
		}
		// nameserver-policy 里的 rule-set: 前缀：复用 rule-providers 的集合。
		// 集合会定时刷新，MatchRuleSet 内部按 Set 指针失效预编译缓存，这里不做快照。
		dnsDeps.RuleSetMatch = ps.MatchRuleSet
		dnsDeps.RuleSetKnown = ps.HasRuleSet
		log.Printf("[DNS] nameserver-policy 的 rule-set: 已接上 rule-providers")
	}

	// 外面套一层 dnsc.go 的 dnsReloader：`dns:` 段可以热重载，
	// netx 钩子 / TUN :53 / API / fake-ip-filter 四处引用者共用同一个代理。
	dnsEng := &dnsReloader{deps: dnsDeps, legacy: dnsx.Config{Nameservers: []string{"tunnel://"}, DirectFallback: true}}
	if cfg.DNSOpts.Enabled() {
		dc, warns := dnsx.FromConfig(cfg.DNSOpts, dnsDeps)
		cfg.Stats.Warnings = append(cfg.Stats.Warnings, warns...)
		dnsEng.set(dnsx.New(dc, dnsDeps), cfg.DNSOpts.FakeIPFilter)
		log.Printf("[DNS] 已启用 dns: 段（nameserver %d / fallback %d / policy %d / hosts %d）",
			len(cfg.DNSOpts.Nameserver), len(cfg.DNSOpts.Fallback), len(cfg.DNSOpts.NameserverPolicy), len(cfg.DNSOpts.Hosts))
	} else {
		dnsEng.set(dnsx.New(dnsx.Config{Nameservers: []string{"tunnel://"}, DirectFallback: true}, dnsDeps), nil)
		log.Printf("[DNS] 未配置 dns: 段，使用内置路径（隧道 → 直连兜底）")
	}

	// 直连流量（Direct 出站 + TUNBridge 反查）的域名解析交给 DNS 引擎：
	// DoH/DoT/fallback-filter/nameserver-policy 对真实建连生效。
	// 代理出站仍然传 host:port 给落地机解析（见 netx.Lookup 的注释）。
	netx.SetLookup(dnsEng.LookupIP)

	// proxy-server-nameserver：解析代理服务器自身域名（trojan/ss 的 server:）的专用上游。
	// 配了就接管 net.Dialer 的解析连接——否则 respect-rules 一开，
	// "解析节点域名 → 走代理 → 代理要先连节点"就是死循环。
	if len(cfg.DNSOpts.ProxyServerNameserver) > 0 {
		netx.SetResolverDial(dnsEng.ProxyResolverDial)
		log.Printf("[DNS] proxy-server-nameserver 已接管代理服务器域名解析（%d 个上游）",
			len(cfg.DNSOpts.ProxyServerNameserver))
	}

	// dns.listen：独立 UDP/TCP DNS 服务（mihomo 的 dns.listen）。
	// 没配就不起——TUN 内联 :53 与 /dns/query 已经够用。
	dnsLn := &dnsListen{}
	dnsLn.Apply(cfg.DNSOpts.Listen, dnsEng)
	defer dnsLn.Close()

	// 命令行与 YAML 的重叠开关收口（见 cfgbridge.go）：
	// 显式 flag > YAML > flag 默认值。热重载不重算这里——改 ipv6 / fake-ip-range
	// 需要重建网卡，属于 Restart 生命周期，入口在启动参数。
	setFlags := map[string]bool{}
	flag.Visit(func(f *flag.Flag) { setFlags[f.Name] = true })
	tunOpts := resolveTunOverrides(cfg, *tunV6, *tunFakeIP, *tunFakeRange, setFlags)
	if tunOpts.IPv6 != *tunV6 || tunOpts.FakeIP != *tunFakeIP || tunOpts.FakeIPRange != *tunFakeRange {
		log.Printf("[配置] TUN 开关按配置文件生效：ipv6=%v fake-ip=%v fake-ip-range=%s",
			tunOpts.IPv6, tunOpts.FakeIP, tunOpts.FakeIPRange)
	}
	logConfigAudit(configAudit(cfg, tunOpts), log.Printf)

	tunCfg := tun.Config{
		Engine: dnsEng, FakeIPFilter: cfg.DNSOpts.FakeIPFilter, FakeIPFilterFn: dnsEng.FakeIPFilter,
		Name: *tunName, MTU: *tunMTU, Addr: *tunAddr, DNS: *tunDNS,
		IPv6: tunOpts.IPv6, Timeout: 5 * time.Minute, Verbose: *tunVerbose,
		MaxUDP: *tunMaxUDP, MaxUDPPer: *tunMaxUDPPer, MaxTCP: *tunMaxTCP, DNSBypass: *tunDNSBypass, FakeIP: tunOpts.FakeIP, FakeIPRange: tunOpts.FakeIPRange, Steal: *tunSteal, Sniffer: sniffInit, SnifferFn: sniffFn, DNSHijackOff: !*tunDNSHijack, UDPNetstack: *tunUDPNetstack,
	}
	// 网卡被系统删掉这类"自己救不回来"的情况：退出进程，交给 siphonge-svc 重建，
	// 而不是留一个假分流在跑（用户会以为流量还在走代理）。
	// tc 在后面才构造（TUN 自愈回调不早于 Start 触发），所以用指针延迟取。
	var tcRef *tunCtl
	tunCfg.OnFatal = func(msg string) {
		log.Printf("[TUN] 自愈失败，退出以便守护进程重建: %s", msg)
		// 先把 tun.state 记为 false：否则守护进程按旧状态把 TUN 拉起来，
		// 又会重新踩一遍"网卡建不出来"的循环。
		if tcRef != nil {
			tcRef.save(false)
		}
		os.Exit(3)
	}
	// R3：设备被原地重建成功（睡眠唤醒/驱动重置）后，旧连接挂在已经不存在的
	// 网卡上，出站持久连接与 DNS 缓存必须一起重置，否则表现为"看着恢复了但全超时"。
	tunCfg.OnRebuilt = func() {
		if tcRef == nil {
			return
		}
		closed, reset := tcRef.ResetNetwork()
		log.Printf("[TUN] 自愈后已重置网络：断开 %d 条连接、重置 %d 个出站", closed, reset)
	}
	if *tunVerbose {
		tunCfg.Logf = log.Printf
	} else {
		tunCfg.Logf = func(string, ...any) {}
	}
	// 外部 fd：平台层建好虚拟网卡后把 fd 传进来（继承 fd / systemd socket / VpnService）。
	// 内核不认识网卡名、路由表和系统 DNS，这些全由平台层负责。
	if *tunFD >= 0 {
		if err := tun.AttachFD(*tunFD); err != nil {
			log.Fatalf("接管外部 TUN fd 失败: %v", err)
		}
		log.Printf("[TUN] 已接收外部 fd=%d（建网卡/路由/DNS 由平台层负责）", *tunFD)
	}
	if *tunCheck {
		lines := tun.Check(tunCfg)
		for _, l := range lines {
			log.Printf("[TUN 检查] %s", l)
		}
		return
	}

	if !*health {
		r.SetHealth(false)
	}

	{
		nt, np := normTarget(*probeTarget, *probePath)
		probeTarget, probePath = &nt, &np
	}

	if *udpProbe != "" {
		runUDPProbe(r, *udpProbe, *udpTarget, *probeTimeout)
		return
	}
	if *probeName != "" {
		runProbe(r, *probeName, *probeTarget, *probePath, *probeTimeout)
		return
	}
	if *probeAll {
		runProbeAll(r, cfg, *probeTarget, *probePath, *probeTimeout, *probeConc)
		return
	}

	// allow-lan 没写 bind-address 时按 mihomo 语义听 0.0.0.0；
	// 没开 allow-lan 一律只听回环（见 cfgbridge.go 的 resolveBindHost）。
	bindHost := resolveBindHost(cfg)
	// 入站鉴权：写了 authentication 就按它开；格式非法直接退出，
	// 绝不静默退化成"任何人都能用的开放代理"。
	authList := cfg.Authentication

	startInbound := func(proto inbound.Proto, p int) *inbound.Mixed {
		listenOn := net.JoinHostPort(bindHost, strconv.Itoa(p))
		ln, err := net.Listen("tcp", listenOn)
		if err != nil {
			log.Fatalf("监听 %s（%s）失败: %v", listenOn, proto, err)
		}
		m := inbound.NewMixed(ln, r.Decide)
		m.SetProto(proto)
		if err := m.SetAuth(authList); err != nil {
			log.Fatalf("入站 authentication 配置非法: %v", err)
		}
		go func() {
			// Serve 只在 Accept 失败且不是"换端口"时返回，所以不用再判空。
			log.Printf("%s 入站停止: %v", proto, m.Serve())
		}()
		if m.AuthEnabled() {
			log.Printf("%s 入站已监听 %s（鉴权开启，用户 %v）", proto, listenOn, m.Users())
		} else {
			log.Printf("%s 入站已监听 %s", proto, listenOn)
		}
		return m
	}

	var mx *inbound.Mixed
	// 与 mihomo 同构：三个端口彼此独立，谁配了就起谁。
	if cfg.MixedPort > 0 || *mixedPort != 0 {
		p := cfg.MixedPort
		if *mixedPort != 0 {
			p = *mixedPort
		}
		mx = startInbound(inbound.ProtoMixed, p)
	}
	if cfg.Port > 0 {
		proto := inbound.ProtoHTTP
		if cfg.SocksPort <= 0 && cfg.MixedPort <= 0 && *mixedPort == 0 {
			// 兼容旧配置：本项目的 port 历史上就是 mixed（同一口既接 HTTP 又接 SOCKS5）。
			// 只写 port 的老配置不该因为对齐 mihomo 语义而突然丢掉 SOCKS5；
			// 一旦用户显式写了 socks-port 或 mixed-port，port 就退回纯 HTTP。
			proto = inbound.ProtoMixed
			log.Printf("只配置了 port: %d，未配置 socks-port/mixed-port，按旧行为在该口同时接 HTTP 与 SOCKS5", cfg.Port)
		}
		m := startInbound(proto, cfg.Port)
		if mx == nil {
			mx = m
		}
	}
	if cfg.SocksPort > 0 {
		m := startInbound(inbound.ProtoSOCKS5, cfg.SocksPort)
		if mx == nil {
			mx = m
		}
	}
	if mx == nil {
		mx = startInbound(inbound.ProtoMixed, port)
	}

	addr := cfg.ExternalController
	if addr == "" {
		addr = "127.0.0.1:9090"
	}
	if *apiAddr != "" {
		addr = *apiAddr
	}
	sc := cfg.Secret
	if *secret != "" {
		sc = *secret
	}
	tm := &trafficSrc{mx: mx}
	as := api.New(addr, sc, r, cfg, tm)
	// 端口/allow-lan 热改：换监听器，并同步系统代理里指向本机的端口，
	// 否则面板改完端口后系统代理仍指着旧端口，用户就上不了网了。
	as.SetInbound(mx)
	// 回显必须等于真实监听地址（allow-lan 未写 bind-address 时是 0.0.0.0）。
	as.SetBindAddr(bindHost)
	as.SetOnPortChange(func(oldAddr, newAddr string) {
		log.Printf("[入站] 监听地址已切换 %s → %s", oldAddr, newAddr)
		// 系统代理（注册表/WinINet/NetworkManager）指向本机的旧端口这件事由平台层负责同步：
		// 内核不碰系统网络配置，只在日志里把变化说清楚。
	})
	if pm != nil {
		as.SetProviders(pm) // 暴露 /providers/proxies 与手动刷新
	}
	if rm != nil {
		as.SetRuleProviders(rm) // 暴露 /providers/rules 与手动刷新
	}
	// 热重载的共用侧路：DNS 引擎与 sniffer 策略都不在路由快照里，必须显式同步。
	applySide := func(c *config.Config) {
		dnsEng.Rebuild(c)
		// listen 地址可能跟着改了：先关旧再绑新（端口相同、地址不同会撞 already in use）。
		dnsLn.Apply(c.DNSOpts.Listen, dnsEng)
		s := sniffCfgFrom(c, *tunSniff)
		sniffCur.Store(&s)
		log.Printf("[sniffer] 已同步（enable=%v override-destination=%v）", s.Enable, s.OverrideDestination)
	}
	// 面板或脚本调 PUT /configs 时，走同一条热重载路径（读盘 → 编译 → 原子切换）。
	var wt *watcher
	if *watch {
		wt = newWatcher(*cfgPath, r)
		// 内容变化的自动重载也要重建 DNS 引擎：dns: 段改上游/策略/policy 不该重启内核。
		wt.onReload = applySide
	}
	as.SetReloader(func(p string, force bool) error {
		if p == "" {
			p = *cfgPath
			if wt != nil {
				p = wt.current()
			}
		}
		if wt == nil {
			c, err := r.ReloadFromFile(p, force)
			if err == nil {
				applySide(c) // 路由换了，dns/sniffer 一起换
			}
			return err
		}
		return wt.reload(p, force)
	})
	// "已监听"只在真正 bind 成功后才打（端口占用/写法非法时不会假报成功）。
	as.SetOnReady(func(a net.Addr) {
		log.Printf("external-controller 已监听 %s（secret=%v）", a, sc != "")
	})
	go func() {
		if err := as.ListenAndServe(); err != nil {
			log.Printf("API 停止: %v", err)
		}
	}()

	if wt != nil {
		log.Printf("已监听配置文件变化（%s，每 2s 检查）", *cfgPath)
		go wt.run()
	}

	// provider / rule-provider 的定时刷新：成功后统一走一条热重载路径，
	// 新节点、新规则集合都要重新编译才会生效。
	if pm != nil || rm != nil {
		reloadNow := func(why string) {
			p := *cfgPath
			if wt != nil {
				p = wt.current()
			}
			c, err := r.ReloadFromFile(p, false)
			if err != nil {
				log.Printf("[%s] 刷新后重载失败，继续用旧配置: %v", why, err)
				return
			}
			applySide(c) // 订阅刷新也顺手同步 dns: 段与 sniffer 策略
			log.Printf("[%s] 已刷新并热重载（节点 %d，规则 %d）", why, len(r.Nodes())-2, r.Engine().Len())
		}
		if pm != nil {
			go pm.Run(context.Background(), func() { reloadNow("provider") })
		}
		if rm != nil {
			go rm.Run(context.Background(), func() { reloadNow("rule-provider") })
		}
	}

	// TUN 放在入站/API 都起来之后：它一开就接管系统流量，前面任何一步失败都不该先把网断掉。
	// 运行期由 tunCtl 管：-tun 决定启动时是否直接接管，PATCH /configs 可以随时起停。
	tc := &tunCtl{cfg: tunCfg, r: r, tm: tm, statePath: *tunState, dns: dnsEng}
	tcRef = tc
	as.SetTUN(tc)
	as.SetTUNFD(tc)        // 换 fd 热替换（平台层重新 establish 之后 PUT /tun/fd）
	as.SetNetworkReset(tc) // POST /network/reset：不换 fd 也能把出站赶回新网络
	as.SetDNS(dnsEng)
	as.SetFakeIP(tc)
	defer tc.Close()
	if *tunOn {
		if err := tc.SetTUNEnable(true); err != nil {
			log.Printf("[TUN] 启动失败（继续只提供 Mixed 入站）: %v", err)
		} else {
			log.Printf("[TUN] 已接管系统流量")
		}
	} else if on, err := tc.restore(); err != nil {
		// 状态文件说上次是开的，但这次没起来（比如用户把别的 TUN 打开了）：
		// 记一条日志继续跑，不因为"恢复失败"直接退出。
		log.Printf("[TUN] %v", err)
	} else if on {
		log.Printf("[TUN] 按上次状态自动接管系统流量（-tun-state %s）", *tunState)
	}

	// 周期性输出运行态，便于观察内存曲线
	go func() {
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		for range t.C {
			act, tot, up, down := mx.Stats()
			if tu := tm.tun.Load(); tu != nil {
				tuUp, tuDown, tuAct := tu.Traffic()
				up += tuUp
				down += tuDown
				act += tuAct
			}
			log.Printf("[运行态] 活跃连接=%d 累计=%d 上行=%s 下行=%s",
				act, tot, human(up), human(down))
		}
	}()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	<-sig
	log.Print("正在退出…")
	_ = as.Close()
	_ = mx.Close()
}

// trafficSrc 汇总各入站的流量：Mixed 与 TUN 的计数相加。
// TUN 在 API 起来之后才启动，所以用原子指针后挂。
// 早先 /traffic 只看 Mixed，开 TUN 时 down 恒为 0（TUN 侧把两个方向都丢了）。
type trafficSrc struct {
	mx  *inbound.Mixed
	tun atomic.Pointer[tun.Tun]
}

func (t *trafficSrc) Snapshot() (up, down, active int64) {
	up, down, active = t.mx.Snapshot()
	if tu := t.tun.Load(); tu != nil {
		tuUp, tuDown, tuAct := tu.Traffic()
		up += tuUp
		down += tuDown
		active += tuAct
	}
	return up, down, active
}

func printStats(cfg *config.Config, engine *rule.Engine, loadMS, compileMS int64) {
	st := cfg.Stats
	es := engine.Stats()

	log.Printf("配置解析: %d ms，节点 %d（失败 %d），分组 %d，规则 %d，rule-providers %d",
		loadMS, st.Proxies, st.ProxyFailed, st.Groups, st.Rules, st.RuleProviders)
	log.Printf("规则编译: %d ms，可匹配 %d 条，未实现 %d 条，集合展开 %d 项",
		compileMS, len(engine.Raw()), es.Unsupported, es.Expanded)

	kinds := make([]string, 0, len(es.ByKind))
	for k := range es.ByKind {
		kinds = append(kinds, string(k))
	}
	sort.Strings(kinds)
	for _, k := range kinds {
		log.Printf("  %-16s %d", k, es.ByKind[rule.Kind(k)])
	}
	if len(es.UnsupportedK) > 0 {
		uk := make([]string, 0, len(es.UnsupportedK))
		for k := range es.UnsupportedK {
			uk = append(uk, string(k))
		}
		sort.Strings(uk)
		for _, k := range uk {
			log.Printf("  [未实现] %-16s %d", k, es.UnsupportedK[rule.Kind(k)])
		}
	}
	for _, w := range st.Warnings {
		log.Printf("  [告警] %s", w)
	}
}

func runBench(engine *rule.Engine, n int) {
	ctxs := buildCtxs(engine)
	if len(ctxs) == 0 {
		log.Print("没有可用于基准测试的规则")
		return
	}
	log.Printf("基准：%d 条上下文 × %d 轮，规则数 %d", len(ctxs), n, engine.Len())

	run := func(name string, fn func(*rule.Ctx) rule.Result) {
		// 预热
		for _, c := range ctxs {
			fn(c)
		}
		start := time.Now()
		hit := 0
		for i := 0; i < n; i++ {
			if fn(ctxs[i%len(ctxs)]).Matched {
				hit++
			}
		}
		d := time.Since(start)
		per := float64(d.Nanoseconds()) / float64(n)
		log.Printf("%-12s 总耗时 %8.1f ms  单次 %7.0f ns  命中率 %.1f%%",
			name, float64(d.Milliseconds()), per, float64(hit)*100/float64(n))
	}

	run("索引匹配", engine.Match)
	run("线性扫描", engine.MatchLinear)
}

func buildCtxs(engine *rule.Engine) []*rule.Ctx {
	var ctxs []*rule.Ctx
	seen := make(map[string]bool)
	for _, raw := range engine.Raw() {
		e, err := rule.Parse(raw)
		if err != nil {
			continue
		}
		switch e.Kind {
		case rule.KDomain:
			if !seen[e.Payload] && len(ctxs) < 500 {
				seen[e.Payload] = true
				ctxs = append(ctxs, &rule.Ctx{Host: e.Payload, DstPort: 443, Network: "tcp"})
			}
		case rule.KDomainSuffix:
			h := "www." + strings.TrimPrefix(e.Payload, ".")
			if !seen[h] && len(ctxs) < 500 {
				seen[h] = true
				ctxs = append(ctxs, &rule.Ctx{Host: h, DstPort: 443, Network: "tcp"})
			}
		}
	}
	// 补一些必然不命中的域名，避免只测命中路径
	for i := 0; len(ctxs) < 500 && i < 100; i++ {
		h := fmt.Sprintf("no-such-host-%d.example.invalid", i)
		ctxs = append(ctxs, &rule.Ctx{Host: h, DstPort: 443, Network: "tcp"})
	}
	return ctxs
}

func human(b int64) string {
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := int64(unit), 0
	for n := b / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(b)/float64(div), "KMGTPE"[exp])
}
