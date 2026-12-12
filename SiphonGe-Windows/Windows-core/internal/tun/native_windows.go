//go:build windows

package tun

// Windows 原生网络能力的调用侧（R2/M1 后实现已迁到 internal/platform）。
//
// 分工：
//   - internal/platform：网卡枚举、路由表读写、索引/LUID 转换（纯能力，无业务状态）。
//   - 本文件：只保留 nativeSetIPv4（与 wintun 适配器语义强绑定，R1.2 §2.2 决定不迁）。
//   - nativeEnabled()：PV_TUN_NETS 回退开关，属于 tun 自己的排障策略，不放进 platform。

import (
	"errors"
	"net/netip"
	"os"
	"syscall"
	"unsafe"

	"github.com/HagimeLab/SiphonGe/internal/platform"
	"golang.org/x/sys/windows"
)

var procCreateUnicastIpAddressEntry = syscall.NewLazyDLL("iphlpapi.dll").NewProc("CreateUnicastIpAddressEntry")

// nativeEnabled 允许用环境变量强制回退到 netsh。
func nativeEnabled() bool {
	return os.Getenv("PV_TUN_NETS") == ""
}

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

// ---------- 类型别名：保持 tun 内部调用点与单测不变 ----------

type adapterInfo = platform.Interface

type nativeRoute = platform.Route

// errNoNative 用来区分"原生查询失败"和"原生查询成功但没有匹配项"。
var errNoNative = platform.ErrNoNative

func adapterInfos() []adapterInfo {
	list, err := platform.Interfaces()
	if err != nil {
		return nil
	}
	return list
}

func nativeDefaultRoutes() ([]nativeRoute, error) {
	return platform.DefaultRoutes()
}

// nativeAddRoute 加一条路由（等价 netsh ... add route <p> <if> <nh> metric=N store=active）。
// 下一跳给 0.0.0.0 / :: 表示 on-link。
func nativeAddRoute(ifIndex uint32, p netip.Prefix, nextHop netip.Addr, metric uint32) error {
	return platform.AddRoute(ifIndex, p, nextHop, metric)
}

// nativeDelRoutes 删掉某网卡上目的前缀匹配的全部路由，返回删掉几条。
func nativeDelRoutes(ifIndex uint32, p netip.Prefix) (int, error) {
	return platform.DelRoutes(ifIndex, p)
}

// ---------- 单播地址（留在 tun） ----------

// nativeSetIPv4 给网卡加一个 IPv4 地址（等价 netsh set address static）。
// 不做"先删旧的"：wintun 适配器每次都是新建的，旧地址只会留在已经消失的旧实例上；
// 万一同一个实例上已经有这个地址，CreateUnicastIpAddressEntry 返回
// ERROR_OBJECT_ALREADY_EXISTS，按成功处理。
//
// 为什么不迁进 platform（R1.2 §2.2）：它只有在"刚创建 wintun 适配器、需要立刻给地址"
// 这个语境下才有意义（DAD 状态、前缀长度都跟着 TUN 配置走），platform 不该理解 TUN 语义；
// 目前也只有 configureIPv4 一个调用方。
func nativeSetIPv4(ifIndex uint32, addr netip.Addr, bits int) error {
	luid, err := platform.LUIDFromIndex(ifIndex)
	if err != nil {
		return err
	}
	sa := platform.Sockaddr(addr)
	row := windows.MibUnicastIpAddressRow{
		Address:            *(*windows.RawSockaddrInet6)(unsafe.Pointer(&sa)),
		InterfaceLuid:      luid,
		InterfaceIndex:     ifIndex,
		PrefixOrigin:       1, // IpPrefixOriginManual
		SuffixOrigin:       1, // IpSuffixOriginManual
		ValidLifetime:      0xffffffff,
		PreferredLifetime:  0xffffffff,
		OnLinkPrefixLength: uint8(bits),
		DadState:           4, // IpDadStatePreferred：不做 DAD，省掉 tentative 等待
	}
	if err := callIPHLp(procCreateUnicastIpAddressEntry, uintptr(unsafe.Pointer(&row))); err != nil &&
		!errors.Is(err, windows.ERROR_OBJECT_ALREADY_EXISTS) {
		return err
	}
	return nil
}

// ---------- DNS：保持 netsh ----------
//
// SetInterfaceDnsSettings 的历史结论已在 R1.1 撤回：原探针 Flags=0、Domain=NULL、
// 结构版本未与 SDK 头文件对齐，不满足 API 契约，崩溃不能作为根因。R4 会按
// WINDOWS_PLATFORM_ADAPTER_R1.md §6.2 的六步重新验证；在此之前 DNS 继续走 netsh
// （一次约 1s，是目前 TUN 开启耗时的最大单项）。
