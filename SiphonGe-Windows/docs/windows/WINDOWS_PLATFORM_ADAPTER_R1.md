# SiphonGe Windows Platform Adapter 架构设计（R1）

| 项 | 值 |
| --- | --- |
| 阶段 | R1（只设计，不改生产代码） |
| 基线 | `067d7d5`（P2-3 修复后） |
| 前置 | R0 审计报告 `WINDOWS_NATIVE_CORE_AUDIT.md`（P0=0 / P1=4 / P2=7 / P3=4） |
| 本阶段新增实验 | 网络事件订阅探针（实测通过）、`SetInterfaceDnsSettings` 最小复现（稳定复现 0xC0000005） |
| 状态 | 待审核；未开始 R2 |

---

## 1. 现状事实（设计依据，全部可核验）

| 事实 | 证据 |
| --- | --- |
| 原生路由/网卡 API 已在使用，外部命令只是回退 | `core/internal/tun/native_windows.go`（`GetIpForwardTable2` / `CreateIpForwardEntry2` / `DeleteIpForwardEntry2` / `CreateUnicastIpAddressEntry` / `GetAdaptersAddresses` / `ConvertInterfaceIndexToLuid`） |
| 平台分叉目前集中在 `internal/tun` 包，用文件名后缀 + build tag 隔离 | `tun_windows.go`（947 行）、`native_windows.go`、`netmon_windows.go`、`tun_android.go`、`tun_fd.go` |
| 换网是 2s 轮询 + 60s 补路由 | `netmon_windows.go:24-27` |
| TUN 设备消失即 `os.Exit(3)`，服务 2s 后重启 | `siphonge-core/main.go:325-328`、`siphonge-svc/main.go:520-551` |
| 服务默认读安装目录的 `config.yaml` | `build/install-service.ps1:63-73` |
| 系统代理只写不读回 | `internal/sysproxy/sysproxy_windows.go:76-140` |
| 本机内核 | Windows build 26300（UBR 10248），`iphlpapi.dll` 10.0.26100.9949 |

---

## 2. 目标架构

### 2.1 分层

```
┌──────────────────────────────────────────────────────────┐
│ UI（PyQt6 Host / 未来的原生壳）                            │
│  只做展示与交互；不直接读写注册表/路由/DNS                  │
└───────────────┬──────────────────────────────────────────┘
                │ /api/*（Bearer）  /host/*（实例令牌）
┌───────────────▼──────────────────────────────────────────┐
│ siphonge-svc（LocalSystem，唯一系统控制面）                │
│  生命周期 · 系统代理事务 · TUN 事务 · 配置事务 · IPC ACL    │
│  恢复与失败关闭 · 事件编排（去抖/合并/有界重试）             │
└───────┬──────────────────────────────┬───────────────────┘
        │ 子进程 + HTTP(127.0.0.1)      │ 直接调用（同进程）
┌───────▼──────────────┐   ┌───────────▼───────────────────┐
│ siphonge-core        │   │ internal/platform（新增）       │
│  协议/转发/DNS/规则   │   │  纯 Windows 能力，无业务状态    │
│  TUN 数据面          │   │  返回错误分类，不做恢复决策      │
└───────┬──────────────┘   └───────────────────────────────┘
        │ 调用（同进程）
┌───────▼──────────────────────────────────────────────────┐
│ internal/tun（保留）                                       │
│  device 抽象 · netstack · forwarder · fake-ip · UDP NAT    │
│  平台差异只剩"设备怎么来"和"路由/DNS 怎么配"                │
└──────────────────────────────────────────────────────────┘
```

**关键决定：不新建 `core/adapter/` 和 `core/platform/{linux,darwin}` 的完整树。** 现有 `internal/tun` 已经是事实上的平台适配层（`tun_windows.go` / `tun_android.go`），再造一层空目录只会让"同一个能力有两个入口"。新增的 `internal/platform` 只承载**会被 TUN 与 Service 同时用到、且需要平台分叉**的四类能力。

### 2.2 接口（最小集，只给有真实调用方的）

```go
package platform

type InterfaceInfo struct {
    Index int
    LUID  uint64   // Windows: NET_LUID；其他平台为 0
    Name  string   // FriendlyName（siphonmi）
    Desc  string   // InterfaceDescription（Wintun 统一为 "WireGuard Tunnel"）
    MTU   int
    Up    bool
}

type Route struct {
    IfIndex int
    Prefix  netip.Prefix
    NextHop netip.Addr // 零值 = on-link
    Metric  uint32
}

// 只读网络状态：TUN 启动、诊断、IPC 状态都调用它
type NetworkProvider interface {
    Interfaces() ([]InterfaceInfo, error)
    DefaultRoute(family Family, skip map[int]bool) (Route, bool, error)
}

// 系统修改：只允许 Service 与 core 的 TUN 装配路径调用
type RouteManager interface {
    Add(ifIndex int, p netip.Prefix, nextHop netip.Addr, metric uint32) error
    Delete(ifIndex int, p netip.Prefix) error
    List(family Family) ([]Route, error)
}

// 事件：Windows 用 Notify*；其他平台返回 ErrUnsupported，调用方回落轮询
type EventSubscriber interface {
    Subscribe(ctx context.Context, fn func(Event)) (cancel func(), err error)
}

type Event struct {
    Kind    EventKind // InterfaceUp / InterfaceDown / RouteChanged
    IfIndex int
    At      time.Time
}
```

**明确不做的抽象**（避免"为了接口完整"造空壳）：

| 候选接口 | 不做的理由 |
| --- | --- |
| `DNSInspector` | DNS 诊断当前在 `svc/dns_diag.go`，只有 1 个调用方；抽接口后仍要读同一份 config，收益为负 |
| `NetworkRecovery` | 恢复决策必须知道 Journal/快照/事务状态，属于 Service 职责，抽到 platform 会把安全状态机撕成两半 |
| `TUNAdapter` | `internal/tun` 已有 `device` 接口（`tun_fd.go`/`tun_windows.go`），再造一层是重复 |
| `SystemProxyManager` | 只有 1 个实现，且与 HKCU/会话强绑定，留在 `internal/sysproxy` |

### 2.3 编译边界

- `internal/platform` 的跨平台文件不带 tag；Windows 实现用 `_windows.go`；其他平台用 `_other.go` 返回 `ErrUnsupported`。
- `internal/tun` 继续保留 `tun_windows.go`，但**路由/网卡查询改为调用 `platform`**，`PV_TUN_NATIVE=0` 开关保留（用于对照与回退）。
- CI 增加：`GOOS=windows/linux/darwin go build ./... && go vet ./...`（P2-3 已让这条命令可用）。

---

## 3. 职责边界

| 能力 | Core（`internal/tun`） | Platform（`internal/platform`） | Service | UI |
| --- | --- | --- | --- | --- |
| 建/删 wintun 适配器 | ✅ 调 wintun | ❌ | 只发启停指令 | ❌ |
| 加/删路由 | 决策（加哪些 /1） | 执行（`CreateIpForwardEntry2`） | 授权 + 事务 | ❌ |
| 网卡枚举/默认网关 | 使用 | 提供 | 诊断展示 | 展示 |
| 网络事件 | 消费（Rebuild/重绑） | 采集 + 去抖 | 编排（不重复订阅） | ❌ |
| 系统代理 | ❌ | ❌ | ✅ 唯一写入方 | 只读展示 |
| 配置写入 | ❌ | ❌ | ✅ 事务 | 只发候选 |
| 恢复决策 | 只报告"设备丢了" | 只返回错误分类 | ✅ 决定重启/回滚/失败关闭 | ❌ |

**硬规则**：`platform` 包不 import `internal/tun`、不 import `cmd/*`、不持有任何全局状态（除只读缓存）；它返回错误，不决定重试。

---

## 4. 迁移路径（每步可编译、可回滚、行为不变）

| 步骤 | 内容 | 落点 | 验收 |
| --- | --- | --- | --- |
| M1（R2） | 把 `native_windows.go` 的 `adapterInfos` / `nativeDefaultRoutes` / `nativeAddRoute` / `nativeDelRoute` / `nativeSetIPv4` 移入 `platform`，`tun` 侧改为薄包装 | `internal/platform/*_windows.go` | `go build ./...` 三平台通过；`-tun-check` 输出与改造前逐行一致；`PV_TUN_NATIVE=0` 仍可回退 |
| M2（R2） | `netmon_windows.go` 的 2s 轮询改为「事件订阅 + 300ms 去抖 + 5s 兜底轮询」 | `platform/events_windows.go` + `tun/netmon_windows.go` | 拔插网线/切 Wi-Fi 的恢复时间从「最长 60s」降到「≤2s」；无事件时兜底轮询仍工作 |
| M3（R3） | `Tun.Rebuild()` + 状态机（见 §8） | `tun/tun_stack.go`、`tun_windows.go` | 注入"设备句柄失效"后进程不退出、`/status` 3s 内恢复；注入"连续失败"仍走 exit(3) |
| M4（R4） | `systemDNSv6` + `/128` 旁路 + 诊断项 | `tun/tun_windows.go`、`svc/dns_diag.go` | 开 IPv6 TUN 后 `:53` 无 v6 流量进隧道；诊断面板显示旁路状态 |
| M5（R5） | 事件处理统一到 Service 编排，去掉多处重复监听 | `svc` + `platform` | 同一事件只处理一次；有界重试与取消可测 |

每步都是一个独立提交，禁止合并。

---

## 5. Windows 原生 API 可用性矩阵

| API | 本机实测 | 接入方式 | 用途 | 风险 | 结论 |
| --- | --- | --- | --- | --- | --- |
| `GetAdaptersAddresses` | 已在用（生产） | `x/sys/windows` | 网卡枚举、物理网卡识别 | 低 | 保留为唯一网卡信息源 |
| `GetIpForwardTable2` | 已在用（生产） | 动态调用 | 默认路由、路由表 | 低 | 保留 |
| `CreateIpForwardEntry2` / `DeleteIpForwardEntry2` | 已在用（生产） | 动态调用 | /1 路由、DNS /32 旁路 | 中（需正确 `NextHop`/`InterfaceLuid`） | 保留 |
| `CreateUnicastIpAddressEntry` | 已在用（生产） | 动态调用 | IPv4 地址配置 | 低 | 保留；R4 扩展到 IPv6 |
| `ConvertInterfaceIndexToLuid` | 已在用（生产） | 动态调用 | 索引 ↔ LUID | 低 | 保留 |
| `NotifyIpInterfaceChange` | **本轮实测通过**：`ret=0`，handle 有效，3s 内收到 2 次回调，`CancelMibChangeNotify2` 返回 0，耗时 1.6ms | `syscall.NewCallback` | 网卡上下线/参数变化 | 中（回调在系统线程，必须只投递到 channel） | R2 接入 |
| `NotifyRouteChange2` | **本轮实测通过**：`ret=0`，3s 内 2 次回调，取消成功 | `syscall.NewCallback` | 路由变化 | 中（同上） | R2 接入 |
| `SetInterfaceDnsSettings` | **稳定复现崩溃**：`0xC0000005`，PC 落在 `iphlpapi+0x1d1e`，`rdi=0xdeadbeef`（LUID） | 动态调用 | 替代 netsh 设 DNS | **高（会打死进程）** | R4 前不得在主进程调用 |
| `GetInterfaceDnsSettings` | 导出存在（`0x7ff8e8426bc0`），未调用验证 | 动态调用 | 读回 DNS（回读验证用） | 中 | R4 先验证读路径 |
| Wintun（`wintun.dll`） | 已在用（生产） | `wireguard/wintun` | 设备读写 | 低 | R3 评估批量读写与缓冲区 |

---

## 6. `SetInterfaceDnsSettings` 崩溃调查

### 6.1 本轮新增证据（可复现）

探针：`%TEMP%\sg-r1probe\dns_probe.go`（独立进程，伪造 LUID `0xDEADBEEF`，不改任何接口）。

```
sizeof(DNS_INTERFACE_SETTINGS)=80
GetProcAddress(SetInterfaceDnsSettings)   addr=0x7ff8e8431ba0 err=<nil>
GetProcAddress(GetInterfaceDnsSettings)   addr=0x7ff8e8426bc0 err=<nil>
calling SetInterfaceDnsSettings luid=0xDEADBEEF version=1 ...
Exception 0xc0000005 0x0 0xdeadbeef 0x7ff8e8431d1e
PC=0x7ff8e8431d1e   rdi=0xdeadbeef   rsi=0x224c87a1c130
```

### 6.2 三条排除结论

1. **不是 Go 侧结构体大小错误**：`sizeof=80` 与 `netioapi.h` 的 `DNS_INTERFACE_SETTINGS`（v1，8 个 ULONG + 3 个指针 + ULONG64）一致，且崩溃 PC 在 DLL 内部，不在 Go 的写内存路径。
2. **不是"伪造 LUID 触发"**：调用在解析 LUID 之前就崩了（否则应返回 `ERROR_NOT_FOUND`/`ERROR_INVALID_PARAMETER`）。
3. **与历史记录一致**：`Domain/NameServer/SearchList=NULL` → `0xC0000005`；传空串 → `ERROR_INVALID_PARAMETER(87)`（2026-12-10 记录于 `native_windows.go:248-252`）。说明 DLL 在写路径上会无条件解引用字符串指针，且对空串不接受。

### 6.3 根因假设（需 R4 验证，不在 R1 定论）

最可能的原因不是"我们结构体写错了"，而是**该 build（26100 内核）上 `DNS_INTERFACE_SETTINGS` 的版本语义已变化**：`SetInterfaceDnsSettings` 在 24H2 之后按 `Version` 字段选择布局，若 `Version` 不被识别，它仍按"最新布局"读取，导致后面的 `Domain` 字段被当成别的指针/长度，进而解引用非法地址。

次可能：`Domain` 必须是非 NULL 的合法字符串，且 `Flags` 必须显式声明"我要设置哪些字段"（`DNS_SETTING_DOMAIN` 等位），否则 DLL 把未声明字段当有效指针处理。

### 6.4 R4 的验证方案（精确到步骤）

1. **拿正确的头文件**：安装 Windows SDK 10.0.26100（或用 `winmd`/官方文档核对），把 `DNS_INTERFACE_SETTINGS` / `DNS_INTERFACE_SETTINGS_VERSION1/2` / `DNS_SETTING_*` 位标志逐字段抄进 Go，附结构体 `sizeof` 断言与 C 端 `static_assert` 对照。
2. **先只读**：用真实接口 LUID 调 `GetInterfaceDnsSettings`，与 `netsh interface ipv4 show dnsservers` 输出比对；不一致就继续查结构，不进入写。
3. **同值回写**：读出当前设置 → 原样写回（不改任何值）→ 再读回比对。只有这一步通过，才允许"改值"。
4. **隔离进程**：以上全部在独立 helper（`siphonge-dnsprobe.exe`）里执行，主进程只通过子进程调用；崩溃时主进程记录 exit code 与 stderr，不连带服务。
5. **崩溃取证**：临时配置 WER `LocalDumps`（`HKLM\SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps\siphonge-dnsprobe.exe`），抓 dump 看访问地址与调用栈。
6. **兜底**：任一步失败，DNS 继续 netsh，并把"为什么不用原生 API"写进 `/config/diagnostics`，不允许静默回退。

---

## 7. 网络事件订阅设计（R2）

本轮实测证明 `NotifyIpInterfaceChange` / `NotifyRouteChange2` 在本机可用（§5）。设计约束：

- **回调线程**：Windows 在系统线程回调，回调内只做 `select { case ch <- ev: default: }`（非阻塞投递），绝不做 IO/加锁。
- **去抖与合并**：300ms 窗口内同 `IfIndex` 的同类事件合并为一条；`RouteChanged` 只保留最后一次。
- **有界重试**：Rebuild/重绑最多 3 次（1s/2s/4s），失败进入 `Exiting`。
- **兜底轮询**：事件订阅成功后仍保留 5s 一次的轻量探测（只查 TUN 适配器是否存在），防"事件丢了但状态坏了"。
- **取消**：`cancel()` 调 `CancelMibChangeNotify2`，并等待在途回调退出（用 `sync.WaitGroup` + `atomic` 计数）。
- **单一订阅者**：只允许 Service 或 Core 其中一方订阅；当前架构下由 **Core** 订阅（它需要立即 Rebuild），Service 只消费 Core 上报的状态，避免两处竞争。

---

## 8. TUN 原地 Rebuild 生命周期（R3 设计，R5 实施）

### 8.1 状态机

```
Running ──(连续 3 次探测不到设备, ≈6s)──► DeviceLost
DeviceLost ──(尝试 1)──► Rebuilding ──成功──► Running
                    ├──(失败)──► Backoff(1s) ──► Rebuilding
                    ├──(失败)──► Backoff(2s) ──► Rebuilding
                    └──(失败)──► Backoff(4s) ──► Rebuilding
Rebuilding ──(3 次失败)──► Closing ──► OnFatal ──► exit(3) ──► Service 重启（现有路径）
```

### 8.2 Rebuild 做什么、不做什么

| 保留 | 重建 | 必须关闭 |
| --- | --- | --- |
| gVisor `stack`（连接会 RST，但规则/端口/路由表保留） | `device`（wintun 适配器） | `udpNat`（会话绑旧设备，读循环必须停） |
| DNS 缓存 / single-flight | `/1`、`128.0.0.0/1` 路由 | 旧 `readDone` channel |
| fake-ip 池 | DNS /32、/128 旁路（重新探测物理网关） | 旧 `devGen`（代递增） |
| 出站会话池（节点连接） | `netx.BindToInterface`（重新探测物理网卡） | — |

### 8.3 失败回退与最终退出条件

- Rebuild 失败 3 次 → 关闭 stack → 调 `OnFatal` → `exit(3)` → 走现有"Service 2s 后重启"路径（**不得新增第二条恢复路径**）。
- **最终退出条件**（只有这三条）：① `wintun.dll` 缺失/加载失败；② 无管理员权限；③ stack 重建失败。其余情况一律原地 Rebuild。
- Rebuild 期间 IPC `/status` 必须返回 `tun.state="rebuilding"`，UI 显示"网络适配器重建中"，不允许显示"已连接"。

### 8.4 测试

- 注入 `dev.Close()` 后的读错误（模拟句柄失效）→ 断言进程未退出、3s 内 `tun.enable=true`、`tun.rebuild_count=1`。
- 注入 `CreateTUN` 连续失败 → 断言仍 `exit(3)` 且 Service 重启成功。
- 睡眠唤醒：`powercfg /requests` 前后抓 `/status` 的 `tun.state` 与恢复耗时。

---

## 9. P1-1 配置权限隔离设计

### 9.1 目标：四者同源

```
安装器
  └─► %ProgramData%\SiphonGe\config\config.yaml        ← 唯一活动配置（ACL: SYSTEM/Admins F, Users R）
        ├─ 订阅导入（Host → Service）：写 candidates\<uuid>.yaml（同目录，同 ACL）
        ├─ 配置事务（Service）：candidates → 校验/诊断 → 原子替换 config.yaml
        ├─ 配置备份：backups\cfg-*.yaml（同 ACL）
        └─ Service 启动：-f %ProgramData%\SiphonGe\config\config.yaml
```

**不允许**：安装目录里的 `bin\config.yaml` 继续作为活动配置（可以保留为"出厂模板"，只读）。

### 9.2 Service 启动校验（失败关闭）

1. 解析路径，拒绝 `..`、拒绝 reparse point/symlink（`GetFileAttributes` 带 `FILE_ATTRIBUTE_REPARSE_POINT`）。
2. 所有者必须是 `SYSTEM` 或 `Administrators`（`GetNamedSecurityInfo` 取 owner SID）。
3. DACL 中不得存在对 `Users` / `Authenticated Users` / `Everyone` / `INTERACTIVE` 的写权限（`FILE_WRITE_DATA|FILE_APPEND_DATA|WRITE_DAC|WRITE_OWNER|DELETE`）。
4. 父目录同样校验（防止"文件只读但目录可替换"）。
5. 任一失败 → 服务拒绝启动，写 `Application` 事件日志（source `SiphonGe`，ID 1001），保留 last-good，IPC 返回 `config.permission_blocked`。

**开发旁路**：`PV_ALLOW_UNSAFE_CONFIG=1`（仅当同时传 `-dev`），并在 `/status` 里显示 `config.unsafe=true`，UI 顶部红色横幅。

### 9.3 迁移

- 安装器检测旧路径 `bin\config.yaml`：若存在且新路径不存在 → 复制（不移动、不删除）→ 记录迁移日志。
- 宿主 `webui_host.py` 的 `CONFIG` 常量改为从 `-config` 参数/注册表读取，默认指向 ProgramData 路径。
- 配置事务的 `opt.cfg` 必须与 Service 启动参数同源（同一次启动内不允许出现两个路径）。

### 9.4 测试

- 标准用户 `Set-Content` 活动配置 → 拒绝（ACL）；`takeown` 后 → 服务启动被拒（校验）。
- 把配置放在 `%TEMP%`（用户可写）→ 服务启动必须失败并写事件日志。
- 迁移：旧路径有配置、新路径为空 → 启动后新路径存在且内容一致，旧文件仍在。

---

## 10. P1-2 系统代理身份与回读设计

### 10.1 两种运行模式（必须分开处理）

| 模式 | 判定 | 身份处理 | 失败行为 |
| --- | --- | --- | --- |
| `ModeService`（LocalSystem） | 进程令牌用户为 `SYSTEM` 且由 SCM 启动 | 必须 `impersonateActiveUser()`；**模拟失败 = 失败关闭**：不写注册表，返回 `ErrNoActiveSession`，IPC 503 + `sysproxy.verified=false` | 不重试、不降级写 SYSTEM 的 HKCU |
| `ModeUser`（前台调试） | 交互式用户直接运行 | 跳过模拟，直接操作当前用户 HKCU | 回读失败 → 返回错误 |

**当前缺陷**：`Apply`/`Restore` 在 `impersonateActiveUser()` 返回错误时仍然继续（`if err == nil { defer restore() }`），会写到 `HKU\S-1-5-18`（SYSTEM 自己的 Internet Settings）并返回成功。`ModeService` 下必须改为直接返回错误。

### 10.2 回读验证

- `Apply(addr)` 成功后回读：`ProxyEnable==1`、`ProxyServer` 解析后包含 `127.0.0.1:<port>`、`ProxyOverride` 包含 `<local>`。
- `Restore(st)` 成功后回读：`ProxyEnable==st.ProxyEnable`；`HadServer` 时 `ProxyServer` 与快照等价（按 host:port 集合比较，允许 `http=`/`https=` 前缀规范化）；`HadOverride` 同理。
- 不一致 → 再 `Restore` 一次 → 仍不一致 → 返回错误，写事件日志，`/status` 显示 `sysproxy.verified=false` + 具体字段差异。
- `/host/sysproxy` 增加 `verified`、`verifiedAt`、`diff` 三个字段（只增不改，兼容现有 UI）。

### 10.3 快照与崩溃

- 快照仍然"先写快照再改注册表"，原子写（`state.go:writeAtomic`）。
- 若 `Apply` 回读失败且回滚也失败 → **保留快照**、标记 `sysproxy.dirty=true`，服务停止时不删除快照，下次启动优先按快照恢复。

### 10.4 测试

- 注入"模拟失败" → `ModeService` 下 `Apply` 必须返回错误且注册表未被修改（用测试注册表根）。
- 注入"写入不落盘" → 回读失败 → 返回错误 + `verified=false`。
- `ModeUser` 下正常 Apply/Restore 往返一致。
- 组策略锁定代理的真机验证（R7）。

---

## 11. 对现有机制的影响分析

| 机制 | 影响 | 结论 |
| --- | --- | --- |
| Service 生命周期（Start/Stop/Job Object/重启） | Rebuild 只影响 core 内部，Service 的重启路径不变 | 不变 |
| IPC（AF_UNIX + 精确 DACL + 会话轮换） | 新增 `tun.state`、`sysproxy.verified`、`config.permission_blocked` 字段；不新增路由 | 增强，不破坏 |
| TUN Journal（`tun.transaction`） | Rebuild 不写 Journal（它不是"开 TUN 事务"）；仅在 `tun-on` 事务内允许 Rebuild | 不变；需在文档明确"Rebuild 不属于事务" |
| 配置事务（last-good/回滚/诊断） | 活动配置路径变化 → `opt.cfg` 与宿主写入路径必须同源；事务代码本身不变 | 需同步改路径（M1 内完成） |
| 崩溃恢复（`recover*`） | 新增 `tun.state=rebuilding` 的启动处理（重启后一律从 `Running` 开始，不留 rebuild 状态） | 增强 |
| 系统代理快照/还原 | 新增回读与 `dirty` 标记；快照格式不变 | 增强 |
| 卸载/停止还原 | `ModeService` 模拟失败时不再"假装成功"，卸载脚本需处理 503 | 需同步改安装器提示 |

**不可破坏的红线**（沿用 R0 §4）：状态目录 ACL、快照原子写、Journal 先落盘、失败关闭、IPC 先授权后开放。

---

## 12. 分阶段计划（R2 起）

| 阶段 | 内容 | 验收证据 |
| --- | --- | --- |
| R2 | `internal/platform` + M1/M2；事件订阅替代轮询 | 三平台编译；拔插网线恢复 ≤2s 的实测日志；`-tun-check` 前后一致 |
| R3 | `Tun.Rebuild()` + 状态机 + 基准（吞吐/RTT/分配） | 故障注入不退出；基准表（改造前/后） |
| R4 | IPv6 DNS 旁路 + 诊断项；`SetInterfaceDnsSettings` helper 验证 | v6 DNS 不进隧道（抓包）；helper 同值回写通过或明确放弃 |
| R5 | 事件编排收敛到 Service；恢复路径统一 | 同一事件只处理一次；睡眠唤醒恢复时间 |
| R6 | 综合压测 + 故障注入矩阵 | 全部指标有基线对照 |
| R7 | 集成验收（安装/卸载/重启/多用户/Win10） | 验收清单逐项通过 |

---

## 13. 未验证与风险

1. **`GetInterfaceDnsSettings` 未调用验证**：只确认导出存在；读写往返是否也崩，R4 才能回答。
2. **没有 Windows SDK 头文件**（本机未安装），结构体定义来自公开文档；R4 必须以 26100 SDK 为准重抄一遍并加 `sizeof` 断言。
3. **事件订阅只在"无网络变化"时验证了初始回调**，没有做真实拔插；R2 必须在有物理网卡切换的机器上复测。
4. **Rebuild 只做了设计**，`stack` 复用的竞态（`devGen`/`readDone`/`udpNat`）未实测；R3 必须先用故障注入压一遍。
5. **P1-1 的 ACL 校验规则**在域环境/漫游配置下可能有例外（如企业统一管理的配置目录），需要 R7 在域机验证。
6. 本设计**没有改一行生产代码**，所有"预期收益"都要等 R2/R3 的实测数据，届时以数据为准。
