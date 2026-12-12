# SiphonGe Windows Platform Adapter 架构设计（R1.2）

| 项 | 值 |
| --- | --- |
| 阶段 | R1.2（只修订架构文档；不开始 R2，不创建 `internal/platform`，不改生产代码） |
| 基线 | `c7bc8b9`（R1.1）← `75a099a`（R1 初版） |
| 修订原因 | R1.1 审核：2 处直接影响 R2 编码的边界/并发缺陷 + 3 处影响收敛性的设计漏洞 |
| 本版结论 | svc 明确不 import platform；回调取消改锁保护；`tun.rebuild` 清理者唯一且不依赖 `tun.state`；补 degraded 收敛；系统代理改用 `RegOpenCurrentUser` + 命名返回值；ACL 第 4 步改用 AuthzAccessCheck |

## 0. 修订清单

### 0.1 R1 → R1.1

| # | R1 的问题 | 处理 |
| --- | --- | --- |
| 1 | 用 `Flags=0`、`Domain=NULL`、伪造 LUID 的探针崩溃，推断"26100 内核 Version 语义变化" | **结论作废**。探针不满足 API 契约（`Flags` 未声明要设置的字段，结构版本未与头文件对齐）。§6 改为"先对齐 C 头文件再验证"，不再给根因 |
| 2 | 系统代理设计漏了 Windows 模拟身份绑定在 OS 线程上 | §10 增加 `runtime.LockOSThread()` 全流程约束，覆盖 `Snapshot`/`Apply`/`Restore` |
| 3 | §8.2"Rebuild 不写 Journal"与 §11"只在 tun-on 事务内允许 Rebuild"自相矛盾 | §8 重写：Rebuild 是**已提交生命周期内的内部恢复**，用独立标记文件而非 Journal |
| 4 | Service 与 Core 都可能调用 `platform`，同一批路由有两个修改者 | §3 增加"执行进程"列，确立**单一执行者** |
| 5 | 配置 ACL 只排除 4 个 SID | §9 改为**白名单 + 真实权限模拟** + 逐级父路径 + reparse point |
| 6 | Rebuild 阶段标注三处不一致 | 统一为：**R1 设计、R3 实施** |
| 7 | §8.3 "三次失败 + 1s/2s/4s"次数不严格 | 共 3 次尝试，间隔 1s、2s、4s，第 3 次失败进入 Closing |
| 8 | §7 未定义回调取消与在途回调的生命周期 | §7 增加取消规则与在途计数 |
| 9 | §4 M2 写"≤2s"，无真实拔插证据 | 改为"目标 ≤1s（待 R2 实测）"，并标注当前无证据 |

### 0.2 R1.1 → R1.2（本轮）

| # | R1.1 的缺口（审核指出） | R1.2 处理 |
| --- | --- | --- |
| 1 | §2.1 架构图与 §4 M5 仍写 svc→platform，与 §3 冲突 | **定稿：svc 不 import `internal/platform`**，诊断一律走 Core HTTP API；重画 §2.1，改 §4 M5 落点 |
| 2 | §7 "先读 closed 再 `Add(1)`" 与 `Wait`/`close(ch)` 存在 WaitGroup 竞态与 `send on closed channel` | §7 改为**短互斥锁保护 closed 检查 + Add(1)**，`Wait` 与 `close` 在锁外且顺序固定；补不变量说明 |
| 3 | §8.5 第 1 行/第 5 行对"谁清理 tun.rebuild"矛盾；`tun.state=false` 时 `clearStale` 不执行（`main.go:541` 只有 restore 成功才走到 `tun.New()`） | §8.5 重写：**唯一清理者是 Core 启动的 `reclaim()`**，与 `tun.state` 无关；给出 ①→④ 启动顺序；svc 只读标记 |
| 4 | exit(3) 后 `tun.state` 仍 enable=true，遇 wintun.dll 缺失会无限重试且状态不一致 | §8.3 新增 `tun.lastfail.json` 与 degraded 收敛规则（不改写用户意图，svc 停自动重试） |
| 5 | §10 未提服务进程 `HKEY_CURRENT_USER` 预定义句柄缓存；`defer tok.revert()` 会吞掉 RevertToSelf 错误 | §10.1 改为 `RegOpenCurrentUser` + 命名返回值 `err` 回填；明确禁用 `registry.CURRENT_USER` |
| 6 | §9.2 第 4 步对 LocalSystem 令牌 `CreateRestrictedToken` 逻辑不成立（SYSTEM SID 仍在，永远可写） | 改用 `AuthzAccessCheck` + `Users` 上下文；并说明"自定义组/域组"实际由第 3 步白名单拦截 |

---

## 1. 现状事实（设计依据）

| 事实 | 证据 |
| --- | --- |
| 原生路由/网卡 API 已在使用，外部命令只是回退 | `core/internal/tun/native_windows.go`（`GetIpForwardTable2` / `CreateIpForwardEntry2` / `DeleteIpForwardEntry2` / `CreateUnicastIpAddressEntry` / `GetAdaptersAddresses` / `ConvertInterfaceIndexToLuid`） |
| 平台分叉集中在 `internal/tun`，用文件名后缀 + build tag 隔离 | `tun_windows.go`、`native_windows.go`、`netmon_windows.go`、`tun_android.go`、`tun_fd.go` |
| 换网是 2s 轮询 + 60s 补路由 | `netmon_windows.go:24-27` |
| TUN 设备消失即 `os.Exit(3)`，服务 2s 后重启 | `siphonge-core/main.go:325-328`、`siphonge-svc/main.go:520-551` |
| 服务默认读安装目录的 `config.yaml` | `build/install-service.ps1:63-73` |
| 系统代理只写不读回，模拟失败仍继续 | `internal/sysproxy/sysproxy_windows.go:76-140` |
| 两个独立进程 | `siphonge-svc.exe`（LocalSystem）与 `siphonge-core.exe`（子进程，Job Object 绑定） |
| 本机内核 | Windows build 26300（UBR 10248），`iphlpapi.dll` 10.0.26100.9949 |

---

## 2. 目标架构

### 2.1 分层

```
┌──────────────────────────────────────────────────────────┐
│ UI（PyQt6 Host / 原生壳）                                  │
│  只做展示与交互；不直接读写注册表/路由/DNS                  │
└───────────────┬──────────────────────────────────────────┘
                │ /api/*（Bearer）  /host/*（实例令牌）
┌───────────────▼──────────────────────────────────────────┐
│ siphonge-svc（LocalSystem，唯一系统控制面）                │
│  生命周期 · 系统代理事务 · TUN 事务授权 · 配置事务 · IPC ACL│
│  恢复编排 · 失败关闭 · 事件消费（不订阅）                   │
└───────┬──────────────────────────────────────────────────┘
        │ 子进程 + HTTP(127.0.0.1)：只发命令、读状态
        │ ★ svc 不 import internal/platform（R1.2 定稿）
┌───────▼──────────────────────────────────────────────────┐
│ siphonge-core（系统修改的唯一执行者）                       │
│  协议/转发/DNS/规则 · TUN 数据面                           │
│  网卡枚举 · 路由增删 · 事件订阅 · 物理网卡重绑 · Rebuild      │
└───────┬──────────────────────────────────────────────────┘
        │ 同进程调用（只有 core 编译 platform）
┌───────▼──────────────────────────────────────────────────┐
│ internal/platform（新增）  +  internal/tun（保留）          │
│  纯 Windows 能力，无业务状态、不做恢复决策                  │
│  device 抽象 · netstack · forwarder · fake-ip · UDP NAT    │
└──────────────────────────────────────────────────────────┘
```

不新建 `core/adapter/` 完整目录树：现有 `internal/tun` 已是事实上的平台适配层。`internal/platform` 只承载"被 Core 使用、且需要平台分叉"的能力。

**依赖边界（定稿）**：`internal/platform` 只被 `siphonge-core` 编译进二进制。`siphonge-svc` **不 import** `internal/platform`（包括只读的 `NetworkProvider`）—— diagnostics 一律通过 Core 的 HTTP API 取（`GET /status`、`GET /tun/transaction`、`POST /tun/report`）。理由：① 保持"一个系统资源一个修改者"；② 避免 svc 与 core 各自持有一份网卡视图而产生判断分歧；③ 平台代码只需在一个进程里做兼容性验证。

### 2.2 接口（最小集）

```go
package platform

type InterfaceInfo struct {
    Index int
    LUID  uint64
    Name  string
    Desc  string
    MTU   int
    Up    bool
}

type Route struct {
    IfIndex int
    Prefix  netip.Prefix
    NextHop netip.Addr
    Metric  uint32
}

type NetworkProvider interface {
    Interfaces() ([]InterfaceInfo, error)
    DefaultRoute(family Family, skip map[int]bool) (Route, bool, error)
}

type RouteManager interface {
    Add(ifIndex int, p netip.Prefix, nextHop netip.Addr, metric uint32) error
    Delete(ifIndex int, p netip.Prefix) error
    List(family Family) ([]Route, error)
}

type EventSubscriber interface {
    Subscribe(ctx context.Context, fn func(Event)) (cancel func(), err error)
}

type Event struct {
    Kind    EventKind
    IfIndex int
    At      time.Time
}
```

**明确不做的抽象**：`DNSInspector`（只有 `svc/dns_diag.go` 一个调用方）、`NetworkRecovery`（恢复决策必须知道 Journal/快照/事务状态，属 Service）、`TUNAdapter`（`internal/tun` 已有 `device` 接口）、`SystemProxyManager`（与 HKCU/会话强绑定，留在 `internal/sysproxy`）。

**`nativeSetIPv4` 的去向（回答审核问题）**：**保留在 `internal/tun`，不进 `platform`。** 它只被 `configureIPv4` 调用（`tun_windows.go:295`），与 wintun 适配器语义强绑定（地址/前缀/DAD 状态）；把它抽到 `platform` 会迫使 `platform` 理解"这是 TUN 网卡"，边界反而更脏。`platform` 不提供"配地址"接口，除非将来出现第二个调用方。

---

## 3. 职责边界与单一执行者

**单一执行者原则：一个系统资源只能有一个实际修改者。** 本项目是两个进程，因此"谁能改"必须落到进程级。

| 能力 | 执行进程（修改者） | siphonge-svc | siphonge-core | 说明 |
| --- | --- | --- | --- | --- |
| 网卡枚举 / 默认路由查询 | Core | ❌ 不 import（只读经 `GET /status`） | ✅ 调 `NetworkProvider` | svc 不持有网卡视图 |
| 路由创建 / 删除 | **Core** | 不直接改；只发 `POST /core/tun` 授权 | ✅ 调 `RouteManager` | 现有实现已在 core 内，保持不变 |
| 网络事件订阅 | **Core** | 不订阅 | ✅ 调 `EventSubscriber` | 单一订阅者；svc 只消费 core 上报的 `tun.state` |
| 物理网卡重新绑定（`IP_UNICAST_IF`） | **Core** | 不参与 | ✅ `netx.BindToInterface` | 出站 socket 属于 core 进程 |
| TUN Rebuild / `tun.rebuild` 清理 | **Core** | 只读标记做展示与诊断 | ✅ 执行 | 见 §8.5 |
| 系统代理（HKCU） | **Service** | ✅ 唯一 | ❌ | core 不碰注册表 |
| 配置 ACL 校验 / 配置写入 | **Service** | ✅ 唯一 | ❌ | core 只读配置 |
| 进程生命周期 / Job Object | **Service** | ✅ | ❌ | 现有实现 |

结论：`siphonge-svc` 不 import `internal/platform`（连只读的 `NetworkProvider` 也不 import）；`internal/platform` 只被 core 编译。写接口（`RouteManager`）单独成文件并加注释"只允许 core 进程调用"。

---

## 4. 迁移路径（每步可编译、可回滚、行为不变）

| 步骤 | 内容 | 落点 | 验收 |
| --- | --- | --- | --- |
| M1（R2） | 把 `native_windows.go` 的 `adapterInfos` / `nativeDefaultRoutes` / `nativeAddRoute` / `nativeDelRoute` 移入 `platform`；`nativeSetIPv4` 留在 `tun` | `internal/platform/*_windows.go` | 三平台编译通过；`-tun-check` 输出与改造前逐行一致；`PV_TUN_NATIVE=0` 仍可回退 |
| M2（R2） | `netmon_windows.go` 的 2s 轮询改为「事件订阅 + 300ms 去抖 + 5s 兜底轮询」 | `platform/events_windows.go`、`tun/netmon_windows.go` | **目标**：事件到达后 ≤1s 完成重绑（当前无真实拔插证据，R2 实测后填真实数字） |
| M3（R3） | `Tun.Rebuild()` + 状态机（见 §8） | `tun/tun_stack.go`、`tun_windows.go` | 注入"设备句柄失效"后进程不退出、3s 内恢复；注入"连续失败"仍走 exit(3) |
| M4（R4） | `systemDNSv6` + `/128` 旁路 + 诊断项 | `tun/tun_windows.go`、`svc/dns_diag.go` | 开 IPv6 TUN 后 `:53` 无 v6 流量进隧道 |
| M5（R5） | 事件消费与恢复路径统一（订阅仍在 core 内） | `core`（订阅/消费/重绑）+ `svc`（只消费 core HTTP 上报，不 import platform） | 同一事件只处理一次；有界重试与取消可测 |

每步独立提交，禁止合并。

---

## 5. Windows 原生 API 可用性矩阵

| API | 本机实测 | 接入方式 | 用途 | 风险 | 结论 |
| --- | --- | --- | --- | --- | --- |
| `GetAdaptersAddresses` | 已在用（生产） | `x/sys/windows` | 网卡枚举 | 低 | 保留为唯一网卡信息源 |
| `GetIpForwardTable2` | 已在用（生产） | 动态调用 | 默认路由/路由表 | 低 | 保留 |
| `CreateIpForwardEntry2` / `DeleteIpForwardEntry2` | 已在用（生产） | 动态调用 | /1 路由、DNS 旁路 | 中（需正确 `NextHop`/`InterfaceLuid`） | 保留 |
| `CreateUnicastIpAddressEntry` | 已在用（生产） | 动态调用 | IPv4 地址 | 低 | 保留；R4 扩展到 IPv6 |
| `ConvertInterfaceIndexToLuid` | 已在用（生产） | 动态调用 | 索引 ↔ LUID | 低 | 保留 |
| `NotifyIpInterfaceChange` | 本轮实测：`ret=0`，handle 有效，3s 内 2 次回调，取消返回 0，注册 1.6ms | `syscall.NewCallback` | 网卡上下线 | 中（回调在系统线程） | R2 接入 |
| `NotifyRouteChange2` | 本轮实测：`ret=0`，3s 内 2 次回调，取消成功 | `syscall.NewCallback` | 路由变化 | 中（同上） | R2 接入 |
| `SetInterfaceDnsSettings` | **探针无效**（`Flags=0` + 结构版本未对齐），崩溃结论作废；仅确认导出存在 | 动态调用 | 替代 netsh 设 DNS | **高（可能打死进程）** | R4 前不得在主进程调用 |
| `GetInterfaceDnsSettings` | 导出存在，未调用验证 | 动态调用 | 回读 DNS | 中 | R4 先验证读路径 |
| Wintun（`wintun.dll`） | 已在用（生产） | `wireguard/wintun` | 设备读写 | 低 | R3 评估批量读写与缓冲 |

---

## 6. `SetInterfaceDnsSettings`：撤回结论，重做验证

### 6.1 R1 初版的错误

R1 的探针用了：`Version=1`、`Flags=0`、`Domain/NameServer/SearchList=NULL`、伪造 `LUID=0xDEADBEEF`。

这组参数**不满足 API 契约**：

1. `Flags` 是"本次要设置哪些字段"的位掩码，`Flags=0` 时库函数对"未声明字段"的行为没有文档保证；
2. `DNS_INTERFACE_SETTINGS` 存在多个版本（V1 只到 `NameServer`，后续版本才追加 `SearchList`/`RegistrationEnabled`/`EnableLLMNR`/`EnableDoh` 等），R1 用的 80 字节布局没有与任何 SDK 头文件做 `static_assert` 对照；
3. 因此"`0xC0000005` 说明 26100 内核 Version 语义变化"是**过度推断，本版撤回**，也不再用它排除"无效接口标识"的可能。

结论：**原探针的任何结果都不得作为 R4 的技术依据。**

### 6.2 正确的验证顺序（R4 执行）

1. **头文件对齐**：安装 Windows SDK 10.0.26100（或从官方文档逐字段抄录，注明文档链接与日期），把 `DNS_INTERFACE_SETTINGS` 的各版本（V1/V2/V3…）与 `DNS_SETTING_*` 位标志完整落到 Go；C 侧写一个 `static_assert(sizeof(...) == 预期)` 的对照程序，Go 侧用 `unsafe.Sizeof` 断言两边一致。
2. **只读**：用真实接口 LUID 调 `GetInterfaceDnsSettings`，与 `Get-DnsClientServerAddress` / `netsh interface ipv4 show dnsservers` 比对；不一致就回到第 1 步，不进入写。
3. **同值回写**：`Flags` 只置"名字服务器"对应位，写回读到的原值（DNS 不变）；读回比对一致后再进入"改值"。
4. **隔离进程**：全部在 `siphonge-dnsprobe.exe`（独立 helper）里执行，主进程只通过子进程调用，崩溃不连带服务。
5. **崩溃取证**：临时配置 WER `LocalDumps` 抓 dump，记录访问地址、调用栈、`Flags` 与结构体版本。
6. **兜底**：任一步失败，DNS 继续 netsh，并在 `/config/diagnostics` 明确写出"原生 API 不可用及原因"，不允许静默回退。

**在 1~3 全部通过之前，`SetInterfaceDnsSettings` 不得出现在 Service 或 Core 主进程的调用路径上。**

---

## 7. 网络事件订阅设计（R2）

实测已证明 `NotifyIpInterfaceChange` / `NotifyRouteChange2` 在本机可用（§5）。生命周期规则：

1. **回调线程**：Windows 在系统线程回调。回调内只做"加锁判 closed → `inFlight.Add(1)` → 解锁 → 非阻塞投递 → `Done`"，绝不做 IO/日志/业务。
2. **取消（`cancel()` 定义）——必须用锁消除 WaitGroup 竞态**：

   ```go
   type sub struct {
       mu       sync.Mutex   // 保护 closed 与 inFlight.Add，锁内不做 Wait
       closed   bool
       inFlight sync.WaitGroup
       ch       chan Event   // 缓冲 1024，非阻塞投递
       handle   uintptr
   }

   // 回调（系统线程）
   func (s *sub) onEvent(e Event) {
       s.mu.Lock()
       if s.closed { s.mu.Unlock(); return }   // 与置位同锁，杜绝"关后 Add"
       s.inFlight.Add(1)
       s.mu.Unlock()
       defer s.inFlight.Done()
       select { case s.ch <- e: default: }     // 满则丢弃，不阻塞系统线程
   }

   func (s *sub) cancel() {
       s.mu.Lock()
       if s.closed { s.mu.Unlock(); return }
       s.closed = true                          // 之后不会再有任何 Add(1)
       s.mu.Unlock()
       CancelMibChangeNotify2(s.handle)         // 停新回调
       s.inFlight.Wait()                        // 等已进入的回调退出；锁外等，避免死锁
       close(s.ch)                              // 此时已无发送者
       s.handle = 0
   }
   ```

   **不变量**：① `closed` 检查与 `Add(1)` 在同一把锁内，`cancel()` 置位也用同一把锁 → `Wait` 返回后不可能再有新 `Add`；② `close(ch)` 在 `Wait` 之后，且此时无人可发送 → 不会 `send on closed channel`；③ 锁不跨越 `Wait`/`close` → 不阻塞回调、不自我死锁。
   `cancel()` 幂等，重复调用直接返回。
3. **投递语义**：`ch` 容量 1024；满则丢弃并累加 `dropped` 计数（暴露到 `/status`）。事件是"提示"而不是"事实"，丢弃后由 5s 兜底轮询校正。
4. **去抖与合并**：300ms 窗口内同 `IfIndex` 的同类事件合并为一条；`RouteChanged` 只保留最后一次。
5. **有界重试**：Rebuild/重绑最多 3 次（1s/2s/4s），失败进入 Closing（见 §8.3）。
6. **兜底轮询**：订阅成功后仍保留 5s 一次的轻量探测（只查 TUN 适配器是否存在）。
7. **单一订阅者**：只有 Core 订阅；svc 不订阅、不 import platform，只消费 Core 上报的 `tun.state`。

---

## 8. TUN 原地 Rebuild 生命周期（R1 设计 / R3 实施）

### 8.1 定位（回答审核的核心问题）

**Rebuild 是"TUN 已提交并运行中"的内部恢复操作，不是新事务，也不写在 `tun.transaction` 里。**

理由：`tun.transaction` 的语义是"一次用户发起的开 TUN 尝试，必须有确认窗口和回滚"。Rebuild 发生时 TUN 早就提交了，没有"回滚到关"的语义 —— 回滚会把用户的正常代理直接关掉。因此两者不能混用，但也必须各自可恢复。

### 8.2 三个恢复层各自覆盖什么

| 层 | 文件 | 覆盖范围 | 谁写 |
| --- | --- | --- | --- |
| 开 TUN 事务 | `state\tun.transaction` | 用户/服务发起的"开 TUN"全过程（含确认窗口与回滚） | Service（`tun_safe.go`） |
| TUN 开关状态 | `state\tun.state` | "用户希望 TUN 是开还是关" | Core（现有机制） |
| **Rebuild 标记** | `state\tun.rebuild` | 一次原地重建的中间状态 | **Core**（新增，R3） |

`tun.rebuild` 内容：`{"gen":N,"phase":"replacing_device|reapplying_routes|done","startedAt":"...","ifIndex":X}`，原子写。

### 8.3 状态机与严格次数

```
Running ──(连续 3 次探测不到设备, ≈6s)──► DeviceLost
DeviceLost ──尝试#1（间隔 1s）──► Rebuilding ──成功──► Running（清 tun.rebuild）
           ──尝试#2（间隔 2s）──► Rebuilding ──成功──► Running
           ──尝试#3（间隔 4s）──► Rebuilding ──成功──► Running
           ──尝试#3 失败──► Closing ──► OnFatal ──► exit(3) ──► Service 重启（现有路径）
```

- **严格定义**：共 3 次尝试，退避 1s、2s、4s；第 3 次失败即进入 Closing，不再有第 4 次。
- **最终退出条件只有三条**：① `wintun.dll` 缺失/加载失败；② 无管理员权限；③ `stack` 重建失败。其余一律原地 Rebuild。
- Closing 前必须：关闭 `udpNat` → 关旧 `device` → `netx.BindToInterface(0)` → 清理 `tun.rebuild` 标记（失败则保留，下次启动处理）。

**exit(3) 之后的收敛（本轮新增，回答审核缺口 2）**

现有 `siphonge-core/main.go:535-547` 的逻辑是：`tc.restore()` 只在 `tun.state` 为 enable 时执行；`tun.New()` 内部才调 `clearStale()`（`tun_windows.go:151`）。于是出现两种状态不一致：

| 情形 | 现状 | R1.2 规定 |
| --- | --- | --- |
| Rebuild 中途被杀，且重启前 `tun.state` 已变 false | `restore()` 返回 false → `clearStale()` 不执行 → `/1` 路由残留在死适配器上，表现为"全网上不了" | Core 启动**先**做 reclaim（§8.5），与 `tun.state` 无关 |
| 3 次失败 exit(3) → Service 2s 重启 → `tc.restore()` 仍读到 enable=true | 若原因是 `wintun.dll` 缺失/无权限，`New()` 每次都失败：只打日志、以 Mixed 继续跑，而 `tun.state` 仍残留 `enable=true` → 形成"每次重启都重试同一件注定失败的事" | 写入 `state\tun.lastfail.json` 并上报 degraded，svc 停止自动重试（见下） |

`tun.lastfail.json`：`{"reason":"wintun_missing|not_elevated|stack_init_failed|rebuild_exhausted","at":"...","attempts":N}`。

- `reason ∈ {wintun_missing, not_elevated}` 视为**不可恢复**：Core 启动时若读到该文件且 `at` 晚于 `tun.state` 的 mtime，则**不再自动开 TUN**，`/status` 返回 `tun.state="degraded"`、`tun.degraded_reason=...`，并在首屏提示"TUN 未能启动：缺少 wintun.dll / 需要管理员权限"。
- **不改写 `tun.state`**：它记录用户意图，由用户/事务决定；degraded 只是运行层的补充事实。
- svc 侧：`autoretry` 在看到 degraded 后置 false，避免"重启—失败—重启"空转；用户在 UI 修好环境（装回 dll / 提权）后手动点开启，先清 `tun.lastfail.json` 再走正常 `tun-on` 事务。
- 判定"不可恢复"只在启动阶段做一次，运行中 Rebuild 失败仍按 §8.3 走 exit(3)。

### 8.4 Rebuild 做什么、不做什么

| 保留 | 重建 | 必须关闭/重置 |
| --- | --- | --- |
| gVisor `stack`（连接会 RST，规则/路由表保留） | `device`（wintun 适配器） | `udpNat`（会话绑旧设备） |
| DNS 缓存 / single-flight | `/1`、`128.0.0.0/1` 路由 | 旧 `readDone` channel |
| fake-ip 池 | DNS 旁路（重新探测物理网关） | `devGen`（代递增） |
| 出站会话池（节点连接） | `netx.BindToInterface` | — |

### 8.5 启动收敛顺序与崩溃并发（清理者唯一）

**唯一清理者：`siphonge-core` 启动早期的 `reclaim()`。** svc 只读 `tun.rebuild` 做展示/诊断，不删路由、不删标记（严格遵循 §3 单一执行者）。顺序固定为：

```
① reclaim()             ← 与 tun.state 无关，先跑
   读 state\tun.rebuild
   ├─ 不存在 → 跳过
   └─ 存在   → 执行幂等清理（等价 clearStale：按 ownTunIndex 删
               0.0.0.0/1、128.0.0.0/1、::/1、8000::/1；再确认同名适配器
               不存在）→ 成功则删标记；失败保留标记 + 写日志（下次再试）
② 读 state\tun.state    ← 用户意图
③ 读 state\tun.lastfail.json（§8.3）→ 不可恢复原因则 degraded，不开 TUN
④ enable=true 且无 degraded → tun.New()（内部仍会 clearStale，双保险）
```

`reclaim()` 不依赖 `tunCtl`、不建适配器、不需要 netstack：只做"删残留路由 + 删标记"，因此 `tun.state=false` 时也必然执行 —— 这正是现有代码（`main.go:541` 只在 `restore()` 返回 restored=true 时才走到 `clearStale`）会漏掉的路径。

| 场景 | 处理 |
| --- | --- |
| Rebuild 中途进程被杀 | 下次 Core 启动 `reclaim()` 兜底（①），随后按 `tun.state` 决定开或不开；`tun.state=false` 也会清 |
| Rebuild 与用户关闭 TUN 并发 | `Close()` 先置 `closing=1` 再关 `done`；Rebuild 每次重试前检查 `closing`，为真立即放弃，由 `Close()` 完成拆除 |
| Rebuild 与 Service shutdown 并发 | svc 走 `POST /core/tun {"enable":false}` → Core `Close()`；同上，`closing` 优先 |
| Rebuild 与 tun-on 事务并发 | `tun-on` 事务要求"TUN 当前必须是关"（`tun_safe.go:202` 已有检查）；运行中 Rebuild 只发生在"已开"状态，时间轴互斥；确认窗口内 `setTUN(true)` 幂等直接返回，不建第二个适配器 |
| svc 下次启动如何识别未完成 Rebuild | 只读 `tun.rebuild` 是否存在 → `/status` 显示 `tun.rebuild_pending=true` 供 UI/诊断；清理由 Core 做 |

**结论：不需要第二套 Journal。** `tun.transaction`（开 TUN 尝试，svc 写）+ `tun.state`（用户意图，core 写）+ `tun.rebuild`（重建中间态，core 写）+ `tun.lastfail`（降级原因，core 写）四者职责正交，且启动顺序 ①→④ 单调收敛：任一中间态被杀，下一次启动都从 `reclaim()` 回到确定态。

### 8.6 测试

- 注入 `dev.Close()` 后的读错误 → 进程不退出，3s 内 `tun.enable=true`、`tun.rebuild_count=1`。
- 注入 `CreateTUN` 连续失败（3 次）→ 断言 `exit(3)`，Service 重启成功，且 `tun.rebuild` 已被清理或保留可被下次清理。
- Rebuild 中途 `kill -9`（故障注入点 `rebuild-hold`）→ 重启后 `clearStale` 生效，无残留 `/1` 路由。
- 睡眠唤醒：`powercfg /requests` 前后抓 `/status` 的 `tun.state` 与恢复耗时。

---

## 9. P1-1 配置权限隔离设计

### 9.1 目标：四者同源

```
安装器
  └─► %ProgramData%\SiphonGe\config\config.yaml        ← 唯一活动配置
        ├─ 订阅导入（Host → Service）：candidates\<uuid>.yaml（同目录）
        ├─ 配置事务（Service）：candidates → 校验/诊断 → 原子替换 config.yaml
        ├─ 备份：backups\cfg-*.yaml
        └─ Service 启动：-f %ProgramData%\SiphonGe\config\config.yaml
```

安装目录里的 `bin\config.yaml` 降级为"出厂模板（只读）"，不再作为活动配置。

### 9.2 校验：白名单 + 真实权限模拟（替代"排除几个 SID"）

审核指出：仅排除 `Users/Authenticated Users/Everyone/INTERACTIVE` 不等于安全（域组、自定义本地组、显式 SID、继承 ACE、父目录可替换）。改为：

1. **路径解析**：从盘符根到目标文件，逐级 `GetFinalPathNameByHandle` + 检查 `FILE_ATTRIBUTE_REPARSE_POINT`；任一级是 reparse point/symlink → 拒绝。
2. **所有者白名单**：`GetNamedSecurityInfo` 取 owner，必须 ∈ {`SYSTEM`, `Administrators`}；其余一律拒绝。
3. **DACL 逐条枚举**：只允许 trustee ∈ {`SYSTEM`, `Administrators`, `TrustedInstaller`（若存在）} 的 ACE 携带写类权限。**不做"黑名单 SID 匹配"**，任何不在白名单里的 ACE，只要含 `FILE_WRITE_DATA|FILE_APPEND_DATA|DELETE|WRITE_DAC|WRITE_OWNER` 就拒绝。
4. **标准用户模拟校验（Authz，替代无效的 CreateRestrictedToken）**：

   R1.1 原方案"对 LocalSystem 令牌做 `CreateRestrictedToken` 禁掉 Administrators 再 AccessCheck"是**逻辑不成立**的：LocalSystem 令牌的 `TokenUser` 是 `S-1-5-18`，本身不含 `BUILTIN\Users`，禁掉 Administrators 后仍然命中 `SYSTEM:(F)` → AccessCheck 永远返回可写 → 把合法配置误杀，也验证不了任何组。

   改为：用 **AuthzAccessCheck**，以"标准用户"身份构造客户端上下文：
   - 首选 `AuthzInitializeContextFromSid`（SID = `S-1-5-32-545`，即 `BUILTIN\Users`），或
   - 备选 `AuthzInitializeContextFromToken` + 一个只含 `Users`/`Everyone` 的受限令牌；
   - 请求掩码 `FILE_WRITE_DATA|FILE_APPEND_DATA|DELETE|WRITE_DAC|WRITE_OWNER`；返回可写即拒绝。

   **覆盖范围要说清楚（不夸大）**：
   - "自定义本地组 / 域组 / 继承 ACE / 显式 SID"这些具体的授权来源，是由**第 3 步白名单 DACL 枚举**拦住的（任何非白名单 trustee 携带写权限即拒），不是第 4 步。
   - 第 4 步的价值是"端到端反证"：连一个普通 Users 成员都写不了，才说明没有隐蔽的 Everyone/INTERACTIVE 之类通道。
   - 若 R2 实测发现 `AuthzInitializeContextFromSid(Users)` 在本地不可用，则**只保留第 3 步 + 所有者检查**，并在 R2 报告里明确写"未做端到端模拟"，不得宣称覆盖域组。
5. **逐级父目录**：对第 1 步解析出的每一级目录重复 2~4（目录的写权限等同于"可以替换文件"）。
6. **失败关闭**：任一检查失败 → Service 拒绝启动，写 `Application` 事件日志（source `SiphonGe`，ID 1001），保留 last-good，IPC 返回 `config.permission_blocked`。

开发旁路：`PV_ALLOW_UNSAFE_CONFIG=1` 且必须同时传 `-dev`；`/status` 显示 `config.unsafe=true`，UI 顶部红色横幅。

### 9.3 迁移

- 安装器检测旧路径：存在且新路径不存在 → 复制（不移动、不删除）→ 记迁移日志。
- 宿主 `webui_host.py` 的 `CONFIG` 改为从 `-config` 参数/注册表读取，默认指向 ProgramData。
- 配置事务的 `opt.cfg` 必须与 Service 启动参数同源（同一进程内不允许两个路径）。

### 9.4 测试

- 标准用户 `Set-Content` 活动配置 → 拒绝。
- 创建一个"仅某自定义本地组可写"的目录 → 服务启动必须被拒（由第 3 步白名单枚举拦截，不是第 4 步）。
- 用 `Users` 令牌对合法配置做 `AuthzAccessCheck` → 必须返回不可写（第 4 步自检；若该 API 不可用，报告里明确写"未做端到端模拟"）。
- 把配置放在 `%TEMP%` → 服务启动失败并写事件日志 1001。
- 父目录设为 `Users:(M)`、文件本身只读 → 仍必须拒绝（第 5 步）。
- 迁移：旧路径有配置、新路径为空 → 启动后新路径存在且内容一致，旧文件仍在。

---

## 10. P1-2 系统代理身份与回读设计（含 OS 线程约束）

### 10.1 关键约束：模拟身份绑定在 OS 线程上

`ImpersonateLoggedOnUser` 修改的是**当前 OS 线程**的令牌，而 Go 的 goroutine 会在系统调用之间切换 OS 线程。如果不锁定线程，会出现：

- 模拟在 thread A 生效，注册表读写跑到 thread B（写进 SYSTEM 的 HKCU）；
- `RevertToSelf` 在 thread C 执行，把别人的模拟状态还原掉。

**因此 `Snapshot` / `Apply` / `Restore` 三个函数都必须：**

```go
func Apply(st Snapshot, addr string) (err error) {   // 命名返回值，供 defer 回填错误
    runtime.LockOSThread()
    defer runtime.UnlockOSThread()

    tok, ierr := impersonateActiveUser()   // 内部 ImpersonateLoggedOnUser
    if ierr != nil {
        return ierr                        // 失败关闭：不读不写
    }
    defer func() {                         // RevertToSelf 的错误不得被吞
        if rerr := tok.revert(); rerr != nil && err == nil {
            err = rerr                     // 线程身份不确定 → 让调用方失败关闭
        }
    }()
    // 同一线程内：RegOpenCurrentUser → 读/写 → 回读 → RegCloseKey
}
```

- 模拟失败：`ModeService` 下直接返回错误，**不写任何键**；`ModeUser` 下不需要模拟。
- `revert()` 必须 `defer`，保证 panic/错误路径也恢复身份；**`RevertToSelf` 失败本身要作为返回值向外传播**（用命名返回值 `err` 回填），因为此时线程身份不确定，调用方必须失败关闭。
- `Snapshot` / `Restore` 用同一模板（命名返回值 + defer revert）。

**HKCU 预定义句柄缓存（Windows 服务的坑，必须显式处理）**

`registry.CURRENT_USER`（即 `HKEY_CURRENT_USER`）在服务进程里是**进程级缓存**：首次被访问时会被解析并固定为"服务账户（LocalSystem）的 HKCU"，或指向 `HKEY_USERS\.DEFAULT`；之后再 `ImpersonateLoggedOnUser` 也不会改变它 —— 于是"模拟了用户"却仍写进 SYSTEM 的配置单元。

规定：

1. `ModeService` 下**禁止使用** `registry.CURRENT_USER` / `HKEY_CURRENT_USER` 常量句柄。
2. 模拟成功后必须 `RegOpenCurrentUser(KEY_READ|KEY_WRITE, &hKCU)` 取得"当前线程令牌对应的用户根键"，所有读写都从 `hKCU` 展开（`RegOpenKeyEx(hKCU, "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings", ...)`），并在同一线程 `defer RegCloseKey(hKCU)`。
3. 备选方案 `RegDisablePredefinedCache()`（进程启动最早期调用）**不采用**：它影响整个进程的全局行为，容易牵连其他组件；`RegOpenCurrentUser` 是局部、可审计的做法。
4. `ModeUser` 下两种方式等价，统一走 `RegOpenCurrentUser` 以保持同一代码路径。
5. 若 `RegOpenCurrentUser` 失败 → 失败关闭（不写），不得回退到预定义句柄。

### 10.2 两种运行模式

| 模式 | 判定 | 身份处理 | 失败行为 |
| --- | --- | --- | --- |
| `ModeService`（LocalSystem） | 令牌用户为 `SYSTEM` 且由 SCM 启动 | 必须模拟活动控制台用户；失败 = 失败关闭 | 不写注册表；IPC 503 + `sysproxy.verified=false`；不重试、不降级写 SYSTEM 的 HKCU |
| `ModeUser`（前台调试） | 交互式用户直接运行 | 跳过模拟，操作当前 HKCU | 回读失败 → 返回错误 |

### 10.3 回读验证

- `Apply(addr)` 后回读：`ProxyEnable==1`、`ProxyServer` 解析后包含 `127.0.0.1:<port>`、`ProxyOverride` 包含 `<local>`。
- `Restore(st)` 后回读：`ProxyEnable==st.ProxyEnable`；`HadServer` 时按 host:port 集合比较（允许 `http=`/`https=` 前缀规范化）；`HadOverride` 同理。
- 不一致 → 再 `Restore` 一次 → 仍不一致 → 返回错误 + 事件日志 + `/status` 显示 `sysproxy.verified=false` 与字段差异。
- `/host/sysproxy` 增加 `verified`、`verifiedAt`、`diff`（只增字段，兼容现有 UI）。

### 10.4 快照与崩溃

- 先写快照再改注册表；快照原子写（`state.go:writeAtomic`）。
- `Apply` 回读失败且回滚也失败 → 保留快照、标 `sysproxy.dirty=true`，服务停止时不删快照，下次启动优先按快照恢复。

### 10.5 测试

- 注入"模拟失败"→ `ModeService` 下 `Apply` 返回错误且注册表未被修改（测试注册表根）。
- 注入"写入不落盘"→ 回读失败 → 返回错误 + `verified=false`。
- 并发压力：多个 goroutine 同时 Apply/Restore，断言每次模拟/还原成对出现（用线程 ID 记录验证）。
- `ModeUser` 下 Apply/Restore 往返一致。

---

## 11. 对现有机制的影响分析

| 机制 | 影响 | 结论 |
| --- | --- | --- |
| Service 生命周期 | Rebuild 只影响 core 内部；Service 重启路径不变 | 不变 |
| IPC | 新增 `tun.state`、`sysproxy.verified`、`config.permission_blocked` 字段；不新增路由 | 增强 |
| TUN Journal（`tun.transaction`） | **不混用**：Rebuild 用 `tun.rebuild`，Journal 只覆盖"开 TUN 尝试" | 不变 |
| TUN 状态（`tun.state`） | Rebuild 不修改"用户意图"；只有用户/服务显式开关才改 | 不变 |
| `tun.rebuild`（新增） | 只由 Core 写；启动时幂等清理 | 新增，见 §8.5 |
| 配置事务 | 活动配置路径变化 → `opt.cfg` 与宿主写入路径必须同源；事务代码不变 | 需同步改路径（M1 内完成） |
| 崩溃恢复（`recover*`） | 新增"`tun.rebuild` 残留"处理；重启后一律从确定态开始 | 增强 |
| 系统代理快照/还原 | 新增模拟失败失败关闭 + 回读 + `dirty` 标记；格式不变 | 增强 |
| 卸载/停止还原 | `ModeService` 模拟失败时不再假装成功；卸载脚本需处理 503 | 需同步改提示 |

红线（不得破坏）：状态目录 ACL、快照原子写、Journal 先落盘、失败关闭、IPC 先授权后开放。

---

## 12. 分阶段计划

| 阶段 | 内容 | 验收证据 |
| --- | --- | --- |
| R2 | `internal/platform` + M1/M2；事件订阅替代轮询（订阅在 core） | 三平台编译；真实拔插的恢复耗时（不预设数值）；`-tun-check` 前后一致 |
| R3 | `Tun.Rebuild()` + 状态机 + `reclaim()` + `tun.lastfail` + 基准（吞吐/RTT/分配） | 故障注入不退出；`tun.state=false` 时残留路由也被清；基准表（改造前/后） |
| R4 | IPv6 DNS 旁路 + 诊断项；`SetInterfaceDnsSettings` helper 验证 | v6 DNS 不进隧道（抓包）；helper 同值回写通过或明确放弃 |
| R5 | 事件消费与恢复路径统一（订阅仍在 core，svc 只消费 HTTP 上报） | 同一事件只处理一次；睡眠唤醒恢复时间 |
| R6 | 综合压测 + 故障注入矩阵 | 指标有基线对照 |
| R7 | 集成验收（安装/卸载/重启/多用户/Win10） | 验收清单逐项通过 |

---

## 13. 未验证与风险

1. **`SetInterfaceDnsSettings` 的结论全部撤回**：现有证据只能说明"参数不满足契约时会崩"，不能说明任何根因；R4 必须从 C 头文件开始。
2. **没有 Windows SDK 头文件**（本机未安装），所有结构体定义必须 R4 重抄并加静态断言。
3. **事件订阅只验证了初始回调**（无真实拔插）；`≤1s` 恢复是目标，不是结论，R2 实测后回填。
4. **Rebuild 只有设计**：`stack` 复用与 `udpNat` 关闭的竞态未实测；`tun.rebuild` 的崩溃窗口需要在 R3 用 `rebuild-hold` 注入验证；`reclaim()` 在 `tun.state=false` 路径上的实际行为要以故障注入验证（当前只有代码路径分析）。
5. **ACL 的端到端模拟**依赖 `AuthzInitializeContextFromSid(Users)` 可用性，R2 才能确认；域组场景仍留 R7。若不可用则降级为"仅白名单枚举"，需在报告里明确写清覆盖范围。
6. **系统代理 `RegOpenCurrentUser`** 的句柄语义需在真实服务上下文（本地系统 + 活动用户）+ 用户切换场景实测（R2/后端阶段），本设计只给出规则。
7. 本设计**没有改一行生产代码**；所有"增强"都要等对应阶段的实测。
