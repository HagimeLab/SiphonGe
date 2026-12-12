// Package platform 是 Windows 原生网络能力的唯一落点（R1.2 §2.1）。
//
// 边界（不可突破）：
//   - 本包只被 siphonge-core 编译；siphonge-svc 不 import 本包（诊断走 Core HTTP API）。
//   - 本包不做业务决策、不持有全局状态、不读环境变量；所有失败以错误返回，
//     恢复/回滚/事务由调用方（internal/tun、cmd/siphonge-core）决定。
//   - 系统修改类接口（AddRoute/DelRoutes）只允许 core 进程调用，见写接口文件注释。
//   - 纯转换（LUIDFromIndex/Sockaddr）不修改系统状态，供 internal/tun 配地址时复用。
//
// 非 Windows 平台编译时由 platform_other.go 提供 ErrUnsupported 桩，
// 保证 GOOS=linux/darwin 的 go build ./... 仍然通过。
package platform

import (
	"errors"
	"net/netip"
)

// Interface 是一张网卡的两种名字。
//
// Desc 是 InterfaceDescription（驱动给的，Wintun 统一是 "WireGuard Tunnel"），
// 用来判"是不是物理网卡"；Name 是 FriendlyName（适配器别名，即我们传的 siphonmi），
// 判"是不是自家 TUN"必须用它——按 Desc 判的话所有 Wintun 网卡都长一样，分不出敌我。
type Interface struct {
	Index uint32
	Desc  string
	Name  string
}

// Route 是路由表里的一条记录。row（原始 MibIpForwardRow2）只在包内保留。
type Route struct {
	IfIndex  uint32
	Prefix   netip.Prefix
	NextHop  netip.Addr
	Metric   uint32
	Protocol uint32
}

var (
	// ErrNoNative 区分"原生查询失败"和"查询成功但没有匹配项"，调用方据此回退 PowerShell/route。
	ErrNoNative = errors.New("原生路由查询不可用")
	// ErrUnsupported 表示当前平台没有该能力（非 Windows 构建）。
	ErrUnsupported = errors.New("当前平台不支持原生网络操作")
)
