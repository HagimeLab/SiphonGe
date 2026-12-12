# SiphonGe Windows Native Core 现状审计报告（R0）

| 项 | 值 |
| --- | --- |
| 审计对象 | `https://github.com/HagimeLab/SiphonGe` |
| 代码基线 | `672d326`（WebView2 壳提交）／工作区干净（2 个未跟踪证据 JSON 按约定不入库） |
| 审计时间 | 2026-12-12 |
| 审计机 | Windows 11 专业版 build 26300，Go 1.27.4 windows/amd64，WebView2 Runtime 158.0.4370.61 |
| 审计方式 | 只读：阅读源码 + 实跑单测/交叉编译 + 采集运行时证据（ACL、日志、`-ctl status`） |
| 生产代码改动 | **零**（本报告为唯一产出） |
| 结论 | **未发现 P0**；P1 4 条、P2 7 条、P3 4 条 |

---

## 0. 结论摘要

1. **这不是一个"只在 Windows 上能跑"的移植品。** 路由增删、网卡发现、默认网关、IPv4 地址配置都已经走原生 IP Helper API（`GetIpForwardTable2` / `CreateIpForwardEntry2` / `DeleteIpForwardEntry2` / `CreateUnicastIpAddressEntry` / `GetAdaptersAddresses` / `ConvertInterfaceIndexToLuid`），外部命令只是回退路径。
2. **控制面边界是清楚的。** 系统代理、TUN、路由、配置写入全部经 `siphonge-svc.exe`；GUI 通过 AF_UNIX + 精确 DACL 的 IPC 调用，自身不碰系统状态。
3. **恢复能力是这项目最强的一块。** 系统代理快照、TUN 事务 Journal、配置事务（last-good + 回滚 + 诊断）、崩溃/注销/会话切换恢复、Job Object 关进程树，都有实现也有测试；`go test ./internal/...` **16 秒全绿**。
4. **真正的短板集中在四处**：默认安装把 SYSTEM 读取的配置放在用户可写目录（P1）、系统代理写入后不回读（P1）、IPv6 DNS 完全没进旁路与诊断（P1）、网络事件一律用"杀内核重启"处理（P1）。
5. **性能没有基线。** 全仓 564 个 Test、只有 1 个 Benchmark；TUN 启动有实测数据（2002~3237ms，其中外部命令 848~1672ms），但没有吞吐/RTT/分配的改造前基线。R3 的任何"优化"目前都无法被证伪或证实。

---

## 1. 审计方法

**读过的真实源码**（不是文档推测）：

| 范围 | 文件 |
| --- | --- |
| 服务生命周期 | `core/cmd/siphonge-svc/main.go`（`main`/`start`/`startCoreLocked`/`bindToJob`/`watch`/`shutdown`/`restoreProxy`） |
| IPC 与授权 | `core/cmd/siphonge-svc/ipc.go`、`ipc_acl.go`（`hardenIPC`/`commitSessionACL`/`refreshIPCAcl`/`recheckOnce`） |
| 状态与快照 | `core/cmd/siphonge-svc/state.go`（`ensure`/`tightenACL`/`writeAtomic`/快照迁移） |
| TUN 事务 | `core/cmd/siphonge-svc/tun_safe.go`（`runTunTransaction`/`rollbackTun`/`tunEvidence`） |
| 配置事务 | `core/cmd/siphonge-svc/config_tx.go`（`runConfigTransaction`/`persistCommit`/`rollbackConfig`/`recoverConfigTransactionAt`） |
| 系统代理 | `core/internal/sysproxy/sysproxy_windows.go`（`Snapshot`/`Apply`/`Restore`/`impersonateActiveUser`） |
| TUN 平台层 | `core/internal/tun/tun_windows.go`（`Start`/`Close`/`routeAdd`/`routeDel`/`configureIPv4`/`setupDNSBypassLocked`/`systemDNSv4`/`clearStale`/`addRoutes`） |
| 原生 API | `core/internal/tun/native_windows.go`、`core/internal/netx/bind_windows.go` |
| 数据面 | `core/internal/tun/tun_stack.go`（`startStack`/`startReadLoop`）、`udp_nat.go`、`dns.go`、`sniff.go` |
| 换网自愈 | `core/internal/tun/netmon_windows.go`（`watchNet`/`watchNetLoop`） |
| 内核入口 | `core/cmd/siphonge-core/main.go`（flags、`OnFatal`、TUN 装配） |
| 安装 | `SiphonGe-Windows/build/install-service.ps1` |

**跑过的命令与结果**：

```
go vet ./internal/...                        exit=0   16s
go test ./internal/... -count=1               exit=0   16s（16 包 ok，congestion/congestionv2/sysproxy 无测试）
go test ./cmd/... -count=1                    exit=1   6s（仅 3 个 ipc_stop 用例因非提权无法 bind C:\Windows\Temp\pvipc，已知环境约束）
GOOS=linux  go build ./...                    exit=1   svc 包导入 golang.org/x/sys/windows 失败
GOOS=darwin go build ./...                    exit=1   同上
GOOS=linux  go build ./cmd/siphonge-core      exit=0   25,529,950 B
GOOS=darwin go build ./cmd/siphonge-core      exit=0   通过
```

**没有做的事**：没有改任何生产代码，没有跑真机 TUN 吞吐压测，没有在第二台机器（Windows 10 / 多网卡 / 域环境）复验。

---

## 2. 当前架构：真实调用链

### 2.1 控制面（GUI → Service → Core）

```
WebUI(bridge.js)  fetch /api/*  fetch /host/*
   │                    │            │
   │            PyQt6 webui_host.py（或 WebView2 壳 server.rs）
   │                    │  注入 Bearer / 校验 X-Siphon-Token
   ├─ /api/*  ──────────┴──────────────► 127.0.0.1:19190（内核 API，secret）
   └─ /host/* ────────────────────────► AF_UNIX  http://./control.sock
                                              │
                                     siphonge-svc.exe（LocalSystem）
                                       ipc.go:77-92 路由表
                                       ipc_acl.go:186 hardenIPC（目录/套接字 DACL + 回读校验）
                                              │
                            ┌─────────────────┼──────────────────┐
                            ▼                 ▼                  ▼
                   sysproxy.Apply/Restore  coreAPI /configs   tun_safe / config_tx
                   （HKCU + 广播）          （HTTP 到内核）      （Journal + 回滚）
```

要点：

- IPC 是 `net.Listen("unix", ...)`（`ipc.go:61`），先收紧目录 DACL、再监听、再给套接字写 DACL 并**回读校验**（`ipc_acl.go:186-230`），任一步失败就关闭监听并收回目录权限。
- 套接字实测 ACL：`SYSTEM:(F) / Administrators:(F) / <用户>:(R,W)`，无 `Users` 泛授权。
- 会话切换（注销/切换用户）时 `refreshIPCAcl()` 按新 SID 重建 ACL，连续失败 3 次则保持收紧并关闭 IPC（`ipc_acl.go:306-380`、`recheckLoop`）。

### 2.2 系统代理路径

```
svc start() → snapshotUserProxy()（impersonate 活动会话，读 HKCU Internet Settings）
            → 写 %ProgramData%\SiphonGe\state\sysproxy.snapshot（state.go:279 writeAtomic）
            → sysproxy.Apply("127.0.0.1:<真实混合端口>")（sysproxy_windows.go:76）
                 HKCU\...\Internet Settings: ProxyEnable=1, ProxyServer, ProxyOverride
                 InternetSetOption(SETTINGS_CHANGED / REFRESH)  ← 只广播，不回读
            → 退出/停止时 restoreProxyGuarded()（main.go:622）→ sysproxy.Restore(snapshot)
```

### 2.3 TUN 路径（数据面）

```
应用 → Windows 网络栈 → wintun 适配器（siphonmi, MTU 1400）
  → tun_windows.go:Start（103）: clearStale → CreateTUN → configureIPv4（原生 CreateUnicastIpAddressEntry，
      失败回退 netsh）→ addRoutes（/1、128.0.0.0/1，原生优先）→ setupDNSBypass（系统 DNS /32 走物理链路）
       → startNetstack
  → tun_stack.go:startStack（125）: channel.New(1024, MTU) + gVisor stack（IPv4/IPv6, TCP/UDP）
  → startReadLoop（239）：批量读 32 包 → 非 DNS UDP 先走 udp_nat.go 的包级 NAT（fastUDP）
       → 否则复制进 sync.Pool → buffer.MakeWithData → stack
  → tcp.NewForwarder(st, 0, 1024)（173）/ udp.NewForwarder（191）→ handleTCP / handleUDP → outbound
  → 回包 writeLoop → 设备写
```

DNS 走独立通道：`dns.go` 抓 `:53`（UDP/TCP）→ 限流 `dnsMaxLive=256` → `dnsx.Resolve`（hosts / 策略上游 / DoH/DoT / 缓存 / single-flight / fallback 污染判定）→ 写回应答；fake-ip 池在 `tun` 包内，反查在 `handleTCP` 热路径。

### 2.4 换网与恢复

```
netmon_windows.go:watchNet → 每 2s 轮询 physicalInterfaceIndex
   出口 ifIndex 变化 → netx.BindToInterface(idx) + refreshPhysical + repairRoutes
   每 60s 重跑 repairRoutes（netsh 补路由）
   TUN 适配器连续 3 次（≈6s）找不到 → OnFatal → siphonge-core main.go:327 os.Exit(3)
       → svc watch（main.go:520）: 2s 后重启，最多 3 次；3 次失败 → restoreProxy() 并停止重试
```

---

## 3. Windows 原生能力盘点

### 3.1 已使用原生 API（`native_windows.go` / `netx/bind_windows.go`）

| 能力 | API | 位置 |
| --- | --- | --- |
| 网卡枚举 | `GetAdaptersAddresses` | `native_windows.go`（`adapterInfos`） |
| 默认路由查询 | `GetIpForwardTable2` | `nativeDefaultRoutes` |
| 加路由 | `CreateIpForwardEntry2` | `nativeAddRoute` |
| 删路由 | `DeleteIpForwardEntry2` | `nativeDelRoute` |
| IPv4 地址配置 | `CreateUnicastIpAddressEntry` | `nativeSetIPv4` |
| 网卡名→LUID→索引 | `ConvertInterfaceIndexToLuid` / `ConvertInterfaceLuidToIndex` | `native_windows.go` |
| 出站网卡绑定 | `IP_UNICAST_IF` / `IPV6_UNICAST_IF` | `netx/bind_windows.go:48-88` |
| 单实例/进程树 | Mutex + Job Object | `svc`/`core` 两侧 |
| IPC | AF_UNIX + NTFS DACL | `ipc.go` / `ipc_acl.go` |

`PV_TUN_NATIVE=0` 可强制回退外部命令，说明原生路径有开关与对照验证手段。

### 3.2 仍依赖外部命令或通用实现

| 能力 | 现状 | 位置 | 备注 |
| --- | --- | --- | --- |
| 接口 DNS 设置 | `netsh interface ipv4 set dnsservers` | `tun_windows.go:333` | `SetInterfaceDnsSettings` 在本机实测崩溃，已记录；每次开 TUN 1 次外部命令 848~1672ms |
| IPv6 地址配置 | `netsh interface ipv6 set address` | `tun_windows.go:340` | 未走 `CreateUnicastIpAddressEntry` |
| IPv6 路由 | 原生优先，回退 `netsh interface ipv6 add route` | `tun_windows.go:496/291` | next-hop 语法分支不同 |
| 状态目录 ACL | `icacls`（含子项 `/reset`） | `state.go:106-123` | 有踩坑注释与回读自检 |
| 默认网关回退 | `route print -4` 解析 | `tun_windows.go:625` | 仅原生失败时走 |
| 网络事件 | **无事件 API，2s 轮询** | `netmon_windows.go:24` | 未用 `NotifyIpInterfaceChange` / `NotifyRouteChange2` |
| 系统代理 | 注册表 + `InternetSetOption` | `sysproxy_windows.go` | 无回读验证 |

---

## 4. 已有安全与恢复基础设施（不得在后续阶段破坏）

| 设施 | 实现 | 验证 |
| --- | --- | --- |
| 状态目录 ACL | SYSTEM/Admins F + Users R，子项 `/reset` 继承回读自检 | `state_test.go`、`session-acl-*.json` |
| 代理快照 | `sysproxy.snapshot`，原子写，含版本与篡改校验 | `TestSnapshotTamperRejected`、`TestSnapshotFutureVersionRejected` |
| TUN 事务 | Journal 先落盘 → 基线探测 → 确认窗口三项证据 → 幂等回滚 → 启动恢复 | `tun_safe_test.go`、故障注入 `tun-apply-hold` |
| 配置事务 | 快照（拒写/拒删句柄）→ 备份 → 结构/语义/DNS 诊断 → 原子替换 → 热重载 → 三项验证 → last-good 回读 → COMMITTED | `config_tx_test.go`、`config-apply-hold`/`config-verify-hold` |
| 恢复受阻失败关闭 | 无 last-good 或回退配置不可解析 → 保留 Journal、`recovery.blocked` | `TestRecoverConfigNoFallbackBlocks` 等 |
| 会话授权 | IPC ACL 按活动控制台 SID 重建，连续失败保持收紧 | `session_acl_*` 日志与单测 |
| 进程树 | Job Object `KILL_ON_JOB_CLOSE` | `main.go:491 bindToJob` |
| 卸载/停止还原 | `-cleanup` + `restoreProxyGuarded` | `install-service.ps1:51` |

---

## 5. 测试与验证现状

| 指标 | 数值 |
| --- | --- |
| Go 测试文件 | 120 |
| `Test*` 函数 | 564 |
| `Benchmark*` 函数 | **1**（`BenchmarkSS2022ConnWrite`） |
| `go vet ./internal/...` | 通过（16s） |
| `go test ./internal/...` | 全绿（16s，16 包） |
| `go test ./cmd/...` | 仅 3 个 `ipc_stop` 用例因非提权失败（已知 DACL 环境约束，提权后历史全绿） |
| Windows 专项脚本 | 10 个（`test-lifecycle`、`test-crash-recovery`、`test-session-acl`、`test-crossaccount`、`test-service-policy`、`test-egress`、`test-residual-proxy`、`test-config-ui`、`test_host_peer.py`、`verify-after-reboot`）+ `rescue-network.ps1` |
| 无测试的包 | `internal/sysproxy`、`internal/congestion`、`internal/congestionv2` |

---

## 6. 问题清单

### P0：0 条

已审的高危面（本地提权、IPC 越权、系统代理残留、TUN 残留路由、配置回滚）**均有防护且有测试**，未发现可直接利用的严重安全或数据面故障。下面 P1-1 是"安装姿态"问题，需要管理员权限才能被利用，故列 P1 而非 P0。

### P1（重要安全/稳定性缺陷）

---

#### P1-1 默认安装把 SYSTEM 读取的配置放在用户可写目录

- **真实位置**：`SiphonGe-Windows/build/install-service.ps1:63-73`（`$dstCfg = $srcCfg` 为默认路径）、`:85-88`（`-install -f $dstCfg`）
- **问题**：默认安装不复制配置，服务直接以 LocalSystem 读取 `AppDir\bin\config.yaml`；该文件随安装目录继承 ACL。当前 `dist` 位于 `D:\desktop` 下，实测为 `Authenticated Users:(I)(M)`、`Users:(I)(RX)` —— **任意已登录用户可写**。
- **证据**：

```
icacls ...\SiphonGe-Windows\dist\SiphonGe\bin\config.yaml
  BUILTIN\Administrators:(I)(F)
  NT AUTHORITY\SYSTEM:(I)(F)
  NT AUTHORITY\Authenticated Users:(I)(M)
  BUILTIN\Users:(I)(RX)
```

- **影响**：普通用户可以改 `proxies` / `proxy-providers`（指向自己的恶意节点）、`external-controller`、`secret`、`tun`。改完之后：用户点"应用配置"由**服务**执行事务并热重载，或服务重启时读取 —— 即本地权限边界被绕过（流量劫持 + 以 SYSTEM 加载 attacker 控制的 provider 下载地址）。
- **推荐方案**（任一即可，建议 A+B）：
  A. `install-service.ps1` 默认 `-IsolateConfig`，配置落到 `%ProgramData%\SiphonGe\config\`（该目录已收紧为 SYSTEM/Admins F + Users R），宿主写配置改为写这份，服务与宿主都指向它；
  B. 服务启动时校验配置文件 ACL/所有者：非 SYSTEM/Admins 可写则**拒绝启动**并写事件日志（失败关闭），开发机用 `PV_ALLOW_WRITABLE_CONFIG=1` 放行。
- **改造风险**：A 会改变"宿主导入订阅后服务立刻生效"的既有语义（需要同步改 Host 的写入路径与配置事务的 `opt.cfg`），属于跨组件改动；B 可能挡住"直接把 dist 放桌面调试"的场景，需要环境变量旁路。
- **测试方法**：新建标准用户 → `Set-Content config.yaml` 必须失败；`icacls` 断言脚本；启动服务读取可写配置 → 必须明确报错退出（单测注入 ACL 为 NULL DACL 的临时文件）。

---

#### P1-2 系统代理写入后不回读验证

- **真实位置**：`core/internal/sysproxy/sysproxy_windows.go:76-103`（`Apply`）、`:106-140`（`Restore`）
- **问题**：只做 `SetDWordValue/SetStringValue` + `InternetSetOption` 广播，**没有回读比对**。写入被组策略、安全软件或注册表虚拟化拦截时，函数仍返回 `nil`。这与任务书第八节"不能把状态写入成功等同于系统操作成功，必须回读验证关键系统状态"直接冲突。
- **证据**：函数体无 `Snapshot()`/`GetValue` 调用；`/host/sysproxy` 返回的 `enabled` 来自 `-ctl status`，而 `-ctl status` 的 sysproxy 块同样读注册表当前值（可证伪），但 `Apply` 的返回值不代表写入结果。
- **影响**：面板显示"系统代理已开"，实际浏览器不走代理（或相反，关闭后仍残留代理导致断网）；恢复失败时无告警。
- **推荐方案**：`Apply`/`Restore` 末尾调用内部 `readKey()` 回读三字段并逐项比对（`ProxyServer` 允许协议前缀规范化，按"host:port 集合"比较）；不一致返回错误，由 IPC 映射为 500 + 明确文案，并把回读结果写进 `/status` 的 `sysproxy.verified` 字段。
- **改造风险**：部分系统/安全软件会重写 `ProxyOverride`（追加 `<local>`），严格相等会误报；回读需要再 `OpenKey` 一次（约 1ms，可忽略）。
- **测试方法**：stub 注册表实现"写入不落盘"→ `Apply` 必须返回错误；真机用组策略锁定代理后调 `POST /sysproxy/enable`，断言 500 且 `/status` 显示未验证。

---

#### P1-3 IPv6 DNS 未纳入旁路与诊断

- **真实位置**：`core/internal/tun/tun_windows.go:642-677`（`systemDNSv4` 只读 `SYSTEM\...\Tcpip\Parameters\Interfaces` 的 `NameServer`/`DhcpNameServer`）、`:537-585`（`setupDNSBypassLocked` 只加 `/<32>` 主机路由）
- **问题**：开启 IPv6 TUN（`tun.ipv6: true` 或 `-tun-ipv6`）后 `::/1` 与 `8000::/1` 被接管，但**系统 IPv6 DNS 既没有旁路，也没有诊断**。IPv4 上踩过的"系统 DNS 重试风暴 → 大量 UDP 会话 → 1.9GB 内存"（`dns.go:24-34` 注释记录）会在 IPv6 DNS 上原样复现。
- **证据**：代码路径可证（无 `Tcpip6` 分支、无 `/128` 路由）；`tun.enable` 默认 `false`、配置无 `ipv6: true`，因此**默认不触发，未实测**。
- **影响**：IPv6 环境下 DNS 解析失败、隧道内 DNS 放大、或 IPv6 DNS 泄漏不可见（诊断面板不会报）。
- **推荐方案**：
  1. 新增 `systemDNSv6()`：注册表 `Tcpip6\Parameters\Interfaces` 的 `NameServer`/`DhcpNameServer`，回退 `netsh interface ipv6 show dnsservers`；
  2. `setupDNSBypassLocked` 对 v6 DNS 加 `/128` 旁路（下一跳 `::`）；
  3. `/config/diagnostics` 增加 `ipv6_dns_bypass` 检查项，`-tun-check` 打印 v6 DNS 清单与旁路状态。
- **改造风险**：IPv6 `netsh add route` 不带 next-hop，与 v4 分支不同；原生 `CreateIpForwardEntry2` 的 `NextHop` 必须为 `::`（on-link）否则创建失败。
- **测试方法**：单测解析固定 `netsh` 输出样例；真机开 IPv6 TUN 后 `Resolve-DnsName -Type AAAA` 校验走物理链路；Wireshark 确认 `:53` 无 v6 流量进隧道。

---

#### P1-4 网络事件一律"杀内核重启"，违反 R5 的"不得无条件重启 Core"

- **真实位置**：`core/internal/tun/netmon_windows.go:66-74`（适配器连续 3 次消失 → `OnFatal`）、`core/cmd/siphonge-core/main.go:325-328`（`os.Exit(3)`）、`core/cmd/siphonge-svc/main.go:520-551`（2s 后重启，最多 3 次，失败还原代理）
- **问题**：睡眠唤醒、驱动重置、适配器被外部删除时，直接终止整个内核进程。所有 TCP 连接、UDP NAT 会话、DNS 缓存、fake-ip 池全部丢失；恢复链路 = 退出 + 2s + 重建 TUN（实测 2.0~3.2s），期间分流完全失效。
- **证据**：代码路径 + 启动耗时实测日志：

```
[TUN] 启动耗时 合计 3237ms（建适配器=1167ms 配地址=1701ms 加路由=52ms）；外部命令 1 次共 1672ms
[TUN] 启动耗时 合计 2002ms（建适配器=824ms  配地址=890ms  加路由=53ms）；外部命令 1 次共 848ms
```

- **影响**：合盖/唤醒后 3~6 秒断流，游戏/会议/长连接全部重连；频繁唤醒会反复重建适配器（每次 1~3s + 路由抖动）。
- **推荐方案**：区分"可原地恢复"与"不可恢复"。新增 `Tun.Rebuild()`：保留 `stack`、规则引擎、DNS 缓存、fake-ip 池、出站会话池，只重建 `device` 与 `/1` 路由；仅当 `stack` 或设备创建连续失败时才 `OnFatal`。**失败必须回落到现有 exit(3) 路径**，不能卡在半恢复状态。
- **改造风险**：原地重建时在途连接会 RST（可接受），但需确保 `close(done)` 与读循环代际切换不出竞态（`startReadLoop` 已按 `devGen` 设计，可复用）；`netx.BindToInterface` 需同步刷新。
- **测试方法**：用现有故障注入机制在 `watchNet` 触发点注入"设备句柄失效"→ 断言进程未退出、`/status` 在 3s 内恢复 `tun.enable=true`、`shell_procs` 不变；再注入"CreateTUN 连续失败"→ 断言仍走 exit(3)+重启。

### P2（性能、架构、维护）

| # | 位置 | 问题 | 证据 | 建议 |
| --- | --- | --- | --- | --- |
| P2-1 | `netmon_windows.go:24-27`、`:23` | 换网靠 2s 轮询，路由修补 60s 一次；未用 `NotifyIpInterfaceChange` / `NotifyRouteChange2` | 代码；`repairRoutes` 周期常量 | R5 改为事件订阅 + 去抖（300~500ms）合并，保留轮询做兜底 |
| P2-2 | `tun_windows.go:333`、`:340` | DNS 与 IPv6 地址仍走 netsh | 日志：外部命令 848~1672ms，占启动 42%~52% | 先做 DNS 原生 API 的可用性矩阵（`SetInterfaceDnsSettings` 崩溃原因定位），再替换；IPv6 地址用 `CreateUnicastIpAddressEntry` |
| P2-3 | `core/cmd/siphonge-svc/*.go` | 包级无 `//go:build windows`，仅部分文件带 tag → 全仓交叉编译失败 | `GOOS=linux go build ./...` → `imports golang.org/x/sys/windows: build constraints exclude all Go files`；`siphonge-core` 单独编译正常（25.5MB） | 给 `main.go`/`ipc.go` 等补 `//go:build windows`，并把 svc 的共享逻辑抽到 `internal/service`；CI 加 `GOOS=linux/darwin go build ./...` |
| P2-4 | 全仓 | 只有 1 个 Benchmark，无 TUN 吞吐/RTT/分配基线 | 120 测试文件 / 564 Test / 1 Bench | R3 前先建基线：`BenchmarkTunReadLoop`、`BenchmarkTCPForward`、`BenchmarkUDPNAT`（`-benchmem`），再谈优化 |
| P2-5 | `internal/sysproxy` | 唯一"改用户系统状态"的模块零单测 | `go test ./internal/...` 显示 `[no test files]` | 抽出注册表读写接口做注入测试（与 P1-2 一起做） |
| P2-6 | `tun_stack.go:173` vs `:54` | TCP forwarder backlog 1024 < `MaxTCP` 2048，高并发先撞 backlog | 代码常量 | 让 backlog 跟随 `MaxTCP`（或 2 倍），补一条并发压测用例 |
| P2-7 | `native/webview2-host/src/server.rs` | 宿主写能力全部 501，桌面壳只能读 | 实测 W11/501 文案 | 明确产品主宿主（PyQt6 或 WebView2），另一个降级为验证件；不要把 501 当完成态 |

### P3（优化建议）

| # | 位置 | 问题 | 建议 |
| --- | --- | --- | --- |
| P3-1 | `webview2-host/src/server.rs` `/host/metrics` | 骨架，无真实指标 | 接 `-ctl status` 的 pid/端口/连接数 + 壳自身内存 |
| P3-2 | `app/webui_host.py` + `native/webview2-host` | 双宿主并行，契约靠人工同步 | 抽一份 `docs/windows/HOST_API_CONTRACT.md` 并用脚本比对两侧路由表 |
| P3-3 | `tun` 包 | IPv6 覆盖少（测试里基本是 v4），默认关闭 | 加 `tun_stack_test` 的 v6 用例：`::/1` 抓包、v6 DNS 劫持、v6 fake-ip |
| P3-4 | `tun_windows.go:227` | `Close()` 里全局 `netx.BindToInterface(0)`，多实例会互相干扰 | 单实例下无害；若未来支持多 TUN，改为引用计数 |

---

## 7. 与任务书阶段的对应关系

| 阶段 | 本报告对应条目 | 建议首个动作 |
| --- | --- | --- |
| R1 架构设计 | P2-3（平台隔离）、P2-7（宿主定位） | 先定 `adapter/` 边界：只抽"会被多方调用"的 `RouteManager` / `NetworkInterfaceProvider`，不要先造 6 个空接口 |
| R2 网络适配基础 | P2-1、P2-2 | 事件订阅 + netsh 替换要一起做（都属于"系统状态读写的原生路径"） |
| R3 TUN/Wintun | P1-4、P2-6、P2-4 | 先补基准，再改 Rebuild，最后动 backlog |
| R4 DNS/IPv6 | P1-3 | `systemDNSv6` + `/128` 旁路 + 诊断项，三件一起提交 |
| R5 网络事件与恢复 | P1-4、P2-1 | 原地重建 + 事件去抖，必须带"失败回落"测试 |
| R6 性能与稳定性 | P2-4、P2-6 | 改造前基线表（吞吐/RTT/CPU/内存/分配/GC） |
| R7 集成验收 | P1-1、P1-2、P2-7 | 安装姿态 + 代理回读 + 主宿主定型，否则验收无法闭环 |

---

## 8. 未验证事项与风险声明

1. **P1-1 的利用链未实际执行**（未用标准用户真实改写服务配置并触发提权路径），只有 ACL 与代码路径证据。
2. **P1-3 未在开启 IPv6 TUN 的机器上复现**，默认配置不触发；结论来自代码路径。
3. **TUN 启动耗时是 2026-12-12 14:19/14:20 的历史日志**，未在本次审计中重跑（会改动系统网络状态，超出 R0 只读边界）。
4. **`go test ./cmd/...` 的 3 个失败是环境约束**（`C:\Windows\Temp\pvipc` 精确 DACL，非提权无法 bind），不是产品缺陷；提权复跑历史全绿，本次未提权复跑。
5. **未覆盖 Windows 10、多网卡、域环境、企业代理（PAC/WPAD）**，这些是 R7 实机验收项。
6. 本报告没有给出任何性能提升比例 —— 因为**当前没有任何基线数据**，任何比例都会是编造。

---

## 附录：本次审计的可复现命令

```powershell
cd D:\desktop\代理组件\SiphonGe\core
$env:PATH = "C:\go\bin;$env:PATH"

go vet ./internal/...
go test ./internal/... -count=1
go test ./cmd/... -count=1

$env:GOOS='linux';  $env:GOARCH='amd64'; $env:CGO_ENABLED='0'
go build ./...                       # 预期失败（P2-3）
go build -o $env:TEMP\sg-core-linux ./cmd/siphonge-core   # 预期成功

# 证据采集
icacls 'SiphonGe-Windows\dist\SiphonGe\bin\config.yaml'
icacls 'C:\ProgramData\SiphonGe\ipc\control.sock'
Select-String 'C:\ProgramData\SiphonGe\logs\siphonge-core.log' -Pattern '启动耗时'
& 'SiphonGe-Windows\dist\SiphonGe\bin\siphonge-svc.exe' -ctl status
```

---

## 9. R1 阶段补记（2026-12-12）

### P2-8 单个测试对并发负载敏感（新增，未修复）

- **真实位置**：`core/internal/outbound`（`TestWireGuardResetNetworkRebuildsTunnel`）
- **现象**：`go test ./... -count=1` 全量并发时该用例 10.01s 超时失败；单独 `go test ./internal/outbound -run TestWireGuardResetNetworkRebuildsTunnel -count=1` 连跑 3 次全部 PASS（5.22s / 5.10s / 5.12s，exit=0）。
- **影响**：CI 偶发红灯，容易被误判为回归；不影响产品运行时行为。
- **建议**：把用例内部 10s 超时改为对负载不敏感的实现（或按 `testing.Short()` 调整），单独提交，不混入 R2/R3。
- **状态**：未修复，登记待处理。
### 更正：`SetInterfaceDnsSettings` 的"崩溃"结论不作技术依据（R1.1）

本报告 §3.2 与 §6 P2-2 引用的"`SetInterfaceDnsSettings` 在本机实测崩溃"，来源是 `native_windows.go:248-252` 的历史记录。R1.1 复核后确认：当时的复现参数不满足 API 契约（`Flags` 未声明要设置的字段、结构版本未与 SDK 头文件对齐、使用伪造 LUID），**不能据此推断根因，也不能据此排除"无效接口标识"**。R4 必须按 `WINDOWS_PLATFORM_ADAPTER_R1.md` §6.2 的六步重新验证。本报告的 P2-2 仍然成立（DNS 目前确实走 netsh），但"原生 API 不可用"这一判断待 R4 重新给出。