//go:build windows

package main

// 版本三元组：服务版本 / 状态格式版本 / IPC 协议版本。
//
// 桌面宿主必须能回答一个问题："这个服务我能不能用？"
//   - service_version 给人看；
//   - state_schema_version 决定服务重启后能不能读懂磁盘上的还原点；
//   - ipc_protocol_version 决定 /status、/config/apply 这些接口的语义。
//
// 只有 state_schema_version 与 ipc_protocol_version 相同才算兼容：
// 版本号不同但协议相同，可以继续用；协议不同，必须明确报"不兼容"，
// 而不是让 GUI 把 400/解析失败当成"服务离线"去重试。
const (
	serviceVersion     = "1.2.0"
	ipcProtocolVersion = 1

	// 服务与控制面之间的最小可信版本：低于这个值的宿主不得驱动配置事务。
	minHostIPCProtocol = 1
)

// buildVersion 由构建脚本注入：-ldflags "-X main.buildVersion=<git sha>"
var buildVersion = "dev"
