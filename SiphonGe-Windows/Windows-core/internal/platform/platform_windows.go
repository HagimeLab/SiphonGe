//go:build windows

package platform

// Windows 原生路由 / 网卡实现（iphlpapi 的 *2 系列 API）。
//
// 为什么不用 netsh：开一次 TUN 要起 12 个外部进程（2 次 PowerShell、2 次 route print、
// 8 次 netsh），实测合计 7.7s，占 9.0s 总耗时的 86%——Windows 上每起一个 netsh 要
// 150~750ms，PowerShell 更是 1.1s。同一批动作走原生 API 只要几毫秒。
//
// 本文件从 internal/tun/native_windows.go 原样迁移（R2/M1），行为不变；
// nativeSetIPv4 仍留在 internal/tun（与 wintun 适配器语义强绑定）。

import (
	"net/netip"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modiphlpapi = syscall.NewLazyDLL("iphlpapi.dll")

	procCreateIpForwardEntry2 = modiphlpapi.NewProc("CreateIpForwardEntry2")
	procDeleteIpForwardEntry2 = modiphlpapi.NewProc("DeleteIpForwardEntry2")
	procConvertIndexToLuid    = modiphlpapi.NewProc("ConvertInterfaceIndexToLuid")
	procConvertLuidToIndex    = modiphlpapi.NewProc("ConvertInterfaceLuidToIndex")
)

// callIPHLp 调一个"直接返回 DWORD 错误码"的 iphlpapi 函数（不是 GetLastError）。
// 必须先 Find()：LazyProc.Call 在符号缺失时会 panic，而调用方是在 HTTP 处理协程里——
// 实测本机 iphlpapi.dll 就没有 GetUnicastIpAddressTable2，缺符号必须变成"回退 netsh"而不是崩。
func callIPHLp(p *syscall.LazyProc, arg uintptr) error {
	if err := p.Find(); err != nil {
		return err
	}
	r1, _, _ := p.Call(arg)
	if r1 != 0 {
		return windows.Errno(r1)
	}
	return nil
}

// LUIDFromIndex 把网卡索引换成 LUID。纯转换，不修改系统状态。
func LUIDFromIndex(idx uint32) (uint64, error) {
	var luid uint64
	if err := procConvertIndexToLuid.Find(); err != nil {
		return 0, err
	}
	r1, _, _ := procConvertIndexToLuid.Call(uintptr(idx), uintptr(unsafe.Pointer(&luid)))
	if r1 != 0 {
		return 0, windows.Errno(r1)
	}
	return luid, nil
}

func indexFromLuid(luid uint64) (uint32, error) {
	var idx uint32
	if err := procConvertLuidToIndex.Find(); err != nil {
		return 0, err
	}
	r1, _, _ := procConvertLuidToIndex.Call(uintptr(luid), uintptr(unsafe.Pointer(&idx)))
	if r1 != 0 {
		return 0, windows.Errno(r1)
	}
	return idx, nil
}

// ---------- sockaddr / 前缀互转 ----------

// Sockaddr 把 netip.Addr 填进 SOCKADDR_INET 联合体（28 字节）。纯转换。
func Sockaddr(a netip.Addr) windows.RawSockaddrInet {
	var out windows.RawSockaddrInet
	if a.Is4() {
		v4 := windows.RawSockaddrInet4{Family: windows.AF_INET}
		b := a.As4()
		copy(v4.Addr[:], b[:])
		*(*windows.RawSockaddrInet4)(unsafe.Pointer(&out)) = v4
		return out
	}
	v6 := windows.RawSockaddrInet6{Family: windows.AF_INET6}
	b := a.As16()
	copy(v6.Addr[:], b[:])
	*(*windows.RawSockaddrInet6)(unsafe.Pointer(&out)) = v6
	return out
}

func addrFromSockaddr(s windows.RawSockaddrInet) (netip.Addr, bool) {
	switch s.Family {
	case windows.AF_INET:
		v4 := (*windows.RawSockaddrInet4)(unsafe.Pointer(&s))
		return netip.AddrFrom4(v4.Addr), true
	case windows.AF_INET6:
		v6 := (*windows.RawSockaddrInet6)(unsafe.Pointer(&s))
		return netip.AddrFrom16(v6.Addr), true
	}
	return netip.Addr{}, false
}

func prefixFromRow(p windows.IpAddressPrefix) (netip.Prefix, bool) {
	a, ok := addrFromSockaddr(p.Prefix)
	if !ok {
		return netip.Prefix{}, false
	}
	bits := int(p.PrefixLength)
	if (a.Is4() && bits > 32) || (a.Is6() && bits > 128) {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(a, bits).Masked(), true
}

func familyOfPrefix(p netip.Prefix) uint16 {
	if p.Addr().Is4() {
		return windows.AF_INET
	}
	return windows.AF_INET6
}

// ---------- 路由表 ----------

type nativeRoute struct {
	Route
	row windows.MibIpForwardRow2
}

// readRoutes 读整张路由表（family 传 AF_UNSPEC 拿 IPv4+IPv6）。
func readRoutes(family uint16) ([]nativeRoute, error) {
	var table *windows.MibIpForwardTable2
	if err := windows.GetIpForwardTable2(family, &table); err != nil {
		return nil, err
	}
	defer windows.FreeMibTable(unsafe.Pointer(table))
	rows := table.Rows()
	out := make([]nativeRoute, 0, len(rows))
	for i := range rows {
		r := rows[i]
		pfx, ok := prefixFromRow(r.DestinationPrefix)
		if !ok {
			continue
		}
		idx := r.InterfaceIndex
		if idx == 0 && r.InterfaceLuid != 0 {
			if v, err := indexFromLuid(r.InterfaceLuid); err == nil {
				idx = v
			}
		}
		nh, _ := addrFromSockaddr(r.NextHop)
		out = append(out, nativeRoute{
			Route: Route{
				IfIndex:  idx,
				Prefix:   pfx,
				NextHop:  nh,
				Metric:   r.Metric,
				Protocol: r.Protocol,
			},
			row: r,
		})
	}
	return out, nil
}

// AddRoute 加一条路由（等价 netsh ... add route <p> <if> <nh> metric=N store=active）。
// 下一跳给 0.0.0.0 / :: 表示 on-link。
//
// 写接口：只允许 siphonge-core 进程调用（R1.2 §3 单一执行者）。
func AddRoute(ifIndex uint32, p netip.Prefix, nextHop netip.Addr, metric uint32) error {
	luid, err := LUIDFromIndex(ifIndex)
	if err != nil {
		return err
	}
	row := windows.MibIpForwardRow2{
		InterfaceLuid:     luid,
		InterfaceIndex:    ifIndex,
		DestinationPrefix: windows.IpAddressPrefix{Prefix: Sockaddr(p.Addr()), PrefixLength: uint8(p.Bits())},
		NextHop:           Sockaddr(nextHop),
		Metric:            metric,
		Protocol:          windows.MIB_IPPROTO_NETMGMT,
		Origin:            uint32(windows.NlroManual),
		ValidLifetime:     0xffffffff,
		PreferredLifetime: 0xffffffff,
	}
	return callIPHLp(procCreateIpForwardEntry2, uintptr(unsafe.Pointer(&row)))
}

// DelRoutes 删掉某网卡上目的前缀匹配的全部路由，返回删掉几条。
// 按"网卡 + 前缀"匹配而不是按下一跳：/1 路由与 DNS 旁路主机路由的下一跳可能随
// 换网变化，删的时候不关心它原来指向哪。
//
// 写接口：只允许 siphonge-core 进程调用（R1.2 §3 单一执行者）。
func DelRoutes(ifIndex uint32, p netip.Prefix) (int, error) {
	routes, err := readRoutes(familyOfPrefix(p))
	if err != nil {
		return 0, err
	}
	want := p.Masked()
	n := 0
	var firstErr error
	for i := range routes {
		r := &routes[i]
		if r.IfIndex != ifIndex || r.Prefix != want {
			continue
		}
		row := r.row
		if err := callIPHLp(procDeleteIpForwardEntry2, uintptr(unsafe.Pointer(&row))); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		n++
	}
	return n, firstErr
}

// ---------- 适配器 ----------

// Interfaces 返回所有网卡的 (ifIndex, 描述, 别名)，IPv6 索引也展开成一条。
func Interfaces() ([]Interface, error) {
	var size uint32 = 64 * 1024
	buf := make([]byte, size)
	err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, 0, 0,
		(*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])), &size)
	if err == windows.ERROR_BUFFER_OVERFLOW {
		buf = make([]byte, size)
		err = windows.GetAdaptersAddresses(windows.AF_UNSPEC, 0, 0,
			(*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])), &size)
	}
	if err != nil {
		return nil, err
	}
	out := make([]Interface, 0, 8)
	for aa := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])); aa != nil; aa = aa.Next {
		info := Interface{
			Index: aa.IfIndex,
			Desc:  windows.UTF16PtrToString(aa.Description),
			Name:  windows.UTF16PtrToString(aa.FriendlyName),
		}
		if aa.IfIndex != 0 {
			out = append(out, info)
		}
		if aa.Ipv6IfIndex != 0 && aa.Ipv6IfIndex != aa.IfIndex {
			ipv6 := info
			ipv6.Index = aa.Ipv6IfIndex
			out = append(out, ipv6)
		}
	}
	return out, nil
}

// DefaultRoutes 取 IPv4 默认路由（0.0.0.0/0 且下一跳不是 0.0.0.0），按 metric 升序。
func DefaultRoutes() ([]Route, error) {
	routes, err := readRoutes(windows.AF_INET)
	if err != nil {
		return nil, err
	}
	out := make([]Route, 0, 4)
	for i := range routes {
		r := routes[i]
		if r.Prefix.Bits() != 0 || !r.Prefix.Addr().Is4() {
			continue
		}
		if !r.NextHop.IsValid() || r.NextHop.IsUnspecified() {
			continue
		}
		out = append(out, r.Route)
	}
	// metric 小的优先；相同则保持路由表原顺序
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j].Metric < out[j-1].Metric; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out, nil
}
