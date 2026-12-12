//go:build windows

// Package procinfo 把"这条连接是哪个进程的"补齐：Windows 没有 Linux 那种
// SO_PEERCRED / 单连接查 PID 的接口，只能把 iphlpapi 的整张 TCP/UDP 表拉下来，
// 按本地端点（app 自己那一侧的 IP:port）反查 OwningPid，再换成 exe 路径。
//
// 代价与策略：
//   - 整表拉取在千行量级，一次 1–2ms，绝对不能每条连接都做；
//   - 表按 500ms 缓存（map 命中是 O(1)）；
//   - 新连接天然不在旧表里，所以未命中时允许"立即重建"，但 100ms 内只重建一次，
//     防止连接风暴把 CPU 打在 iphlpapi 上。宁可这一批连接拿不到进程名（退回按域名/IP 匹配），
//     也不能让选路变慢。
package procinfo

import (
	"errors"
	"net/netip"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	afInet         = 2
	afInet6        = 23
	tcpTablePIDAll = 5 // TCP_TABLE_OWNER_PID_ALL
	udpTablePID    = 1 // UDP_TABLE_OWNER_PID

	errInsufficientBuffer = 122

	tcpRowSize          = 24 // MIB_TCPROW_OWNER_PID
	tcp6RowSize         = 56 // MIB_TCP6ROW_OWNER_PID
	udpRowSize          = 12 // MIB_UDPROW_OWNER_PID
	udp6RowSize         = 28 // MIB_UDP6ROW_OWNER_PID
	tcpStateEstablished = 5
)

var (
	iphlpapi                = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetExtendedTCPTable = iphlpapi.NewProc("GetExtendedTcpTable")
	procGetExtendedUDPTable = iphlpapi.NewProc("GetExtendedUdpTable")

	// 进程名缓存：pid → exe 路径。pid 会被复用，所以带 60s 过期。
	procMu        sync.Mutex
	procCache     = make(map[uint32]procEntry)
	lastProcPrune time.Time
)

type procEntry struct {
	path string
	ok   bool
	at   time.Time
}

type tableKey struct {
	v6 bool
	ap netip.AddrPort
}

type tableSnap struct {
	m       map[tableKey]uint32
	builtAt time.Time
	mu      sync.Mutex
	lastTry time.Time
}

var (
	tcpSnap tableSnap
	udpSnap tableSnap
)

const (
	snapTTL      = 500 * time.Millisecond
	rebuildGap   = 100 * time.Millisecond
	procCacheTTL = 60 * time.Second
	procCacheMax = 2048
)

// lookupTCPWindows 用 app 侧的本地端点（源地址:源端口）反查进程 exe 路径。
// ok=false 表示查不到（没权限、连接已消失、风暴期间被限流）。
//
// 命名成 Windows 私有是为了和平台中立的 procinfo.go 共存：那层负责"注入/派发"，
// 真正的系统调用在这里，由 init() 注册进去。
func lookupTCPWindows(local netip.AddrPort) (string, bool) {
	return lookup(&tcpSnap, local, true)
}

// lookupUDPWindows 同上，UDP 表只有本地端点，能直接按它匹配。
func lookupUDPWindows(local netip.AddrPort) (string, bool) {
	return lookup(&udpSnap, local, false)
}

// init 把自己注册进平台中立的派发层：LookupTCP/LookupUDP 与 PROCESS-NAME /
// PROCESS-PATH 规则从这一刻起才真正有数据，Available() 返回 true。
func init() {
	SetLookup(lookupTCPWindows, lookupUDPWindows)
}

func lookup(s *tableSnap, local netip.AddrPort, tcp bool) (string, bool) {
	if !local.IsValid() || local.Port() == 0 {
		return "", false
	}
	local = netip.AddrPortFrom(local.Addr().Unmap(), local.Port())

	// 先用现有快照匹配；未命中且离上次重建够久，再重建一次重试。
	if pid, ok := s.find(candidates(local, tcp), tcp, false); ok {
		return exeOf(pid)
	}
	if pid, ok := s.find(candidates(local, tcp), tcp, true); ok {
		return exeOf(pid)
	}
	return "", false
}

// candidates 返回该端点可能出现在表里的形态。
// UDP 的坑：Windows 的 UDP 表把未显式 bind 的洞记成 0.0.0.0:port / [::]:port（通配地址），
// 所以按精确地址查不到，必须再按通配地址兜一次。
func candidates(local netip.AddrPort, tcp bool) []tableKey {
	out := []tableKey{{v6: local.Addr().Is6(), ap: local}}
	if !tcp {
		if local.Addr().Is4() {
			out = append(out, tableKey{ap: netip.AddrPortFrom(netip.IPv4Unspecified(), local.Port())})
		} else {
			out = append(out, tableKey{v6: true, ap: netip.AddrPortFrom(netip.IPv6Unspecified(), local.Port())})
		}
	}
	return out
}

// find 在快照里按候选键查找。fresh=false 只读现有快照（可能已过期），
// fresh=true 时若满足重建间隔就重建后重试——新连接天然不在旧表里，必须有这条路径。
func (s *tableSnap) find(keys []tableKey, tcp bool, fresh bool) (uint32, bool) {
	s.mu.Lock()
	if !fresh {
		// 快照还在保鲜期内才读；过期了就走重建路径，别拿旧表下结论。
		if time.Since(s.builtAt) < snapTTL {
			for _, k := range keys {
				if pid, ok := s.m[k]; ok {
					s.mu.Unlock()
					return pid, true
				}
			}
		}
		s.mu.Unlock()
		return 0, false
	}
	if time.Since(s.lastTry) < rebuildGap {
		s.mu.Unlock()
		return 0, false
	}
	s.lastTry = time.Now()
	s.mu.Unlock()

	m := build(tcp)

	s.mu.Lock()
	s.m = m
	s.builtAt = time.Now()
	for _, k := range keys {
		if pid, ok := s.m[k]; ok {
			s.mu.Unlock()
			return pid, true
		}
	}
	s.mu.Unlock()
	return 0, false
}

func build(tcp bool) map[tableKey]uint32 {
	out := make(map[tableKey]uint32, 512)
	if tcp {
		if b, err := rawTable(procGetExtendedTCPTable, afInet, tcpTablePIDAll); err == nil {
			parseTCP4(b, out)
		}
		if b, err := rawTable(procGetExtendedTCPTable, afInet6, tcpTablePIDAll); err == nil {
			parseTCP6(b, out)
		}
		return out
	}
	if b, err := rawTable(procGetExtendedUDPTable, afInet, udpTablePID); err == nil {
		parseUDP4(b, out)
	}
	if b, err := rawTable(procGetExtendedUDPTable, afInet6, udpTablePID); err == nil {
		parseUDP6(b, out)
	}
	return out
}

// rawTable 调 iphlpapi 拉整张表。第一次调用只用它拿所需长度。
func rawTable(proc *windows.LazyProc, af uint32, class uint32) ([]byte, error) {
	size := uint32(0)
	tableClass := uintptr(class)
	r, _, _ := proc.Call(0, uintptr(unsafe.Pointer(&size)), 0, uintptr(af), tableClass, 0)
	if r != errInsufficientBuffer && r != 0 {
		return nil, errors.New("iphlpapi: 取表长度失败")
	}
	for i := 0; i < 3; i++ {
		if size == 0 {
			return nil, errors.New("iphlpapi: 表长度为空")
		}
		buf := make([]byte, size)
		r, _, _ = proc.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, uintptr(af), tableClass, 0)
		if r == 0 {
			return buf[:size], nil
		}
		if r != errInsufficientBuffer {
			return nil, errors.New("iphlpapi: 取表失败")
		}
	}
	return nil, errors.New("iphlpapi: 表在膨胀，放弃")
}

func rows(b []byte, rowSize int, fn func(row []byte)) {
	if len(b) < 4 {
		return
	}
	n := int(*(*uint32)(unsafe.Pointer(&b[0])))
	for i := 0; i < n; i++ {
		off := 4 + i*rowSize
		if off+rowSize > len(b) {
			return
		}
		fn(b[off : off+rowSize])
	}
}

func le32(b []byte, off int) uint32 { return *(*uint32)(unsafe.Pointer(&b[off])) }

// netPort：表里的端口是网络字节序存在 DWORD 的低 16 位，小端读进来要翻一下。
func netPort(v uint32) uint16 { return uint16(v>>8) | uint16(v&0xff)<<8 }

func addr4(v uint32) netip.Addr {
	return netip.AddrFrom4([4]byte{byte(v), byte(v >> 8), byte(v >> 16), byte(v >> 24)})
}

func put(out map[tableKey]uint32, a netip.Addr, port uint16, pid uint32, state uint32) {
	if pid == 0 || port == 0 {
		return
	}
	k := tableKey{v6: a.Is6(), ap: netip.AddrPortFrom(a, port)}
	if old, ok := out[k]; ok && old != 0 {
		// 同一个本地端点可能同时有 ESTABLISHED 和 TIME_WAIT 行，
		// 优先相信 ESTABLISHED 那条（TIME_WAIT 的 pid 常常已经失效）。
		if state != tcpStateEstablished {
			return
		}
	}
	out[k] = pid
}

func parseTCP4(b []byte, out map[tableKey]uint32) {
	rows(b, tcpRowSize, func(r []byte) {
		// dwState, dwLocalAddr, dwLocalPort, dwRemoteAddr, dwRemotePort, dwOwningPid
		put(out, addr4(le32(r, 4)), netPort(le32(r, 8)), le32(r, 20), le32(r, 0))
	})
}

func parseTCP6(b []byte, out map[tableKey]uint32) {
	rows(b, tcp6RowSize, func(r []byte) {
		// ucLocalAddr[16], dwLocalScopeId, dwLocalPort, ucRemoteAddr[16], dwRemoteScopeId, dwRemotePort, dwState, dwOwningPid
		a, ok := netip.AddrFromSlice(r[0:16])
		if !ok {
			return
		}
		put(out, a, netPort(le32(r, 20)), le32(r, 52), le32(r, 48))
	})
}

func parseUDP4(b []byte, out map[tableKey]uint32) {
	rows(b, udpRowSize, func(r []byte) {
		put(out, addr4(le32(r, 0)), netPort(le32(r, 4)), le32(r, 8), 0)
	})
}

func parseUDP6(b []byte, out map[tableKey]uint32) {
	rows(b, udp6RowSize, func(r []byte) {
		// ucLocalAddr[16], dwLocalScopeId, dwLocalPort, dwOwningPid
		a, ok := netip.AddrFromSlice(r[0:16])
		if !ok {
			return
		}
		put(out, a, netPort(le32(r, 20)), le32(r, 24), 0)
	})
}

// exeOf 把 pid 换成 exe 完整路径。带缓存：同一批连接基本都来自同几个进程。
func exeOf(pid uint32) (string, bool) {
	now := time.Now()
	procMu.Lock()
	if e, ok := procCache[pid]; ok && now.Sub(e.at) < procCacheTTL {
		procMu.Unlock()
		return e.path, e.ok
	}
	procMu.Unlock()

	path, ok := queryExe(pid)

	procMu.Lock()
	if len(procCache) >= procCacheMax && now.Sub(lastProcPrune) > procCacheTTL {
		procCache = make(map[uint32]procEntry, procCacheMax/2)
		lastProcPrune = now
	}
	procCache[pid] = procEntry{path: path, ok: ok, at: now}
	procMu.Unlock()
	return path, ok
}

// queryExe 用 PROCESS_QUERY_LIMITED_INFORMATION 取路径——这个权限对普通进程够用，
// 不需要管理员（少数受保护进程会失败，那时就当查不到）。
func queryExe(pid uint32) (string, bool) {
	if pid == 0 {
		return "", false
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "", false
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, windows.MAX_PATH)
	n := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &n); err != nil {
		return "", false
	}
	p := windows.UTF16ToString(buf[:n])
	if p == "" {
		return "", false
	}
	return strings.ToLower(p), true
}
