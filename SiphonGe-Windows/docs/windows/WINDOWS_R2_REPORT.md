# R2 报告：Windows 网络适配基础（M1 + M2）

| 项 | 值 |
| --- | --- |
| 阶段 | R2（R1.2 `a87f656` 放行后执行） |
| 提交 | M1 `9ae3a02`、M2 `27aceae`、M2 修复 `（见 §10）`、报告 `d850563` |
| 范围 | `internal/platform` 最小集（网卡/路由）+ 事件订阅替代 2s 轮询 |
| 未做（按约定不夹带） | 无 Rebuild/reclaim（R3）、无 IPv6 DNS 旁路（R4） |

## 1. 阶段目标

1. 把"平台能力"从 `internal/tun` 抽到 `internal/platform`，为 R3/R4/R5 提供唯一落点。
2. 换网检测从"2s 轮询"改为"系统事件 + 300ms 去抖 + 5s 兜底"，并给出真实可观测的耗时。
3. 严格保持行为不变：`-tun-check` 前后一致、`PV_TUN_NETS=1` 回退路径仍可用、单测不减少。

## 2. 实际修改

### M1（`9ae3a02`）

| 文件 | 改动 |
| --- | --- |
| `core/internal/platform/platform.go` | 新增：`Interface`、`Route`、`ErrNoNative`、`ErrUnsupported`；写明边界（只被 core 编译、不做决策、不读环境变量） |
| `core/internal/platform/platform_windows.go` | 从 `internal/tun/native_windows.go` 原样迁入：`GetAdaptersAddresses`、`GetIpForwardTable2`、`Create/DeleteIpForwardEntry2`、`ConvertInterfaceIndexToLuid`、sockaddr 互转、默认路由排序 |
| `core/internal/platform/platform_other.go` | `//go:build !windows` 桩，返回 `ErrUnsupported` |
| `core/internal/tun/native_windows.go` | 缩减为调用侧：`adapterInfo = platform.Interface`、`nativeRoute = platform.Route`（type alias，调用点与单测零改动）；`nativeSetIPv4` 留在 tun，只复用 `platform.LUIDFromIndex` / `platform.Sockaddr` |

**关键决策**：`nativeSetIPv4` 不进 platform。它只被 `configureIPv4` 调用，且与 wintun 新适配器、DAD 状态强绑定；platform 不该理解"这是 TUN 网卡"。为此 platform 只额外暴露两个**纯转换**（不触碰系统状态）：`LUIDFromIndex`、`Sockaddr`。

### M2（`27aceae`）

| 文件 | 改动 |
| --- | --- |
| `core/internal/platform/events.go` | `Subscriber`：`deliver()` 在锁内判 `closed` 并 `inFlight.Add(1)`，锁外投递（非阻塞，满则 `dropped++`）；`markClosed()` 同锁置位；`waitInFlight()`/`closeChan()` 分开暴露，保证 `Wait` 后无新 `Add`、`close` 后无发送者 |
| `core/internal/platform/events_windows.go` | `SubscribeEvents()`：`NotifyIpInterfaceChange` + `NotifyRouteChange2`，`initialNotification=false`，先 `Find()` 缺符号返回错误；`Close()` 幂等，顺序为 置位 → `CancelMibChangeNotify2` → `waitInFlight` → `close(ch)` |
| `core/internal/platform/events_other.go` | 非 Windows 桩 |
| `core/internal/tun/netmon_windows.go` | 事件驱动 + 300ms 去抖；5s 兜底轮询；订阅失败退回 `watchNetLoop`（纯轮询版保留）；`netTick(st, fast, at)` 抽出并记录「事件 → 重绑 Nms」 |

**为什么事件不带行内容**：MIB 行结构体随系统版本有差异，错读字段比多探测一次代价大。事件只作"提示"，消费方一律重探。

## 3. 关键调用链（真实文件/函数）

```
NotifyIpInterfaceChange / NotifyRouteChange2   (系统线程)
  → platform.events_windows.go: cbIf / cb  → Subscriber.deliver
  → Subscriber.ch (1024)
  → tun.watchNetEvents  (300ms 去抖)
  → tun.netTick(st, fast=true, at=事件时刻)
      → physicalInterfaceIndex(cfg.Name)         ← internal/netx
      → netx.BindToInterface(idx)                ← 只在这里改出站绑定
      → t.refreshPhysical(idx)                   ← routeMu 内：DNS 旁路迁移
      → t.repairRoutes()                         ← 幂等补 /1 路由
      → 日志：事件 → 重绑 Nms
```

兜底路径：`time.NewTicker(5s)` → `netTick(st, false, 零值)` → 同样流程，但 TUN 消失需连续 3 次。

## 4. 测试结果（真实输出）

| 项 | 命令 | 结果 |
| --- | --- | --- |
| 编译 | `go build ./...`（windows / `GOOS=linux` / `GOOS=darwin`） | 三次均 exit 0 |
| 静态检查 | `go vet ./...` | exit 0 |
| 单元测试 | `go test ./internal/... -count=1` | 全绿（tun 5.10s、platform 2.69s） |
| 竞态 | `go test -race ./internal/platform/... ./internal/tun -run 'Subscriber|Event|WatchNet'` | 通过 |
| 事件并发关闭回归 | `TestSubscriberConcurrentClose`（50 轮 × 8 生产者 × 200 次投递） | 无 panic、无死锁；重复 `markClosed` 返回 false |
| 关闭后投递 | `TestSubscriberDeliverAfterCloseIsDropped` | 静默丢弃，不 panic |
| 缓冲满 | `TestSubscriberDropsWhenFull` | 不阻塞，`dropped > 0` |
| 真实订阅取消 | `TestSubscribeEventsRealAPICancel` | 注册 2s 后 `Close()` < 2s，幂等，事件流关闭 |
| 平台能力 | `TestInterfacesReturnsRealAdapters` / `TestDefaultRoutesShape` / `TestSockaddrRoundTrip` | PASS |
| 去抖 | `TestWatchNetEventsDebounces` | 5 条事件（50ms 间隔）→ 1 次重绑 |
| 原有行为 | `TestWatchNetRebindsToCurrentPhysical` | PASS（0.13s） |
| 依赖边界 | `go list -deps ./cmd/siphonge-svc` | 命中 `internal/platform` 0 次（core 1 次） |
| 行为等价 | `-tun-check`（`a87f656` 基线二进制 vs 当前） | 除时间戳/毫秒外逐行一致 |
| 回退路径 | `PV_TUN_NETS=1` + `-tun-check` | 与原生路径输出一致 |

## 5. 实机证据与性能数据

1. **真实事件到达**（`SG_EVENT_PROBE=1`，25s）：收到 1 条接口事件，订阅后 19684ms 到达，`dropped=0`。说明本机确实能收到 `NotifyIpInterfaceChange`，且投递链路不漏。
2. **去抖耗时**（合成事件，测试环境）：`[TUN] 换网处理完成：事件 → 重绑 757ms（index 19）`。这 757ms 包含测试 Tun 没有真实适配器时 `repairRoutes` 回退 netsh 的开销；真实 TUN 下路由走原生 API（R0 实测单次几毫秒）。
3. **未取得的数据（如实）**：真实网卡拔插 / Wi-Fi↔有线切换的真实耗时。原因：当前进程非管理员（`-tun-check` 明确报"不是管理员"），无法 `Disable-NetAdapter`，也无法创建 wintun 适配器。R2 不虚报该指标。

## 6. 安全影响

- 事件回调内不做 IO/日志/业务，投递非阻塞 → 不会因为消费慢而卡住系统线程。
- `Close()` 顺序保证不 `send on closed channel`；重复关闭幂等。
- 事件不携带行内容 → 不引入跨版本结构体解析风险（这是 R4 DNS 教训的直接应用）。
- 未新增任何系统写操作；路由写仍只在 core（`platform.AddRoute/DelRoutes` 仅被 tun 调用）。

## 7. 已知问题

1. 真实拔插/切换耗时未测（无管理员），需在 R6/R7 用提权环境补。
2. TUN 适配器消失的事件路径改为"1 次即认账"，若某些驱动删除适配器不发事件，则依赖 5s 兜底 × 3 次（最长 15s）。R3 的 Rebuild 会用事件直接驱动，届时重估这个窗口。
3. `platform.Sockaddr` 只在 windows 构建存在（tun 侧仅 windows 使用），非 Windows 包内不可引用——已用 build tag 隔离，编译验证通过。

## 8. Git

- M1：`9ae3a02` feat(platform): R2/M1 抽出 internal/platform（网卡枚举 + 路由读写），行为不变
- M2：`27aceae` feat(netmon): R2/M2 网络事件驱动换网（300ms 去抖 + 5s 兜底），替换 2s 轮询

## 9. 下一步（R3，需审核放行）

`Tun.Rebuild()` + `reclaim()` + `tun.lastfail`，按 R1.2 §8 实施；基准测试同时建立（吞吐/RTT/分配次数/GC），改造前基线用 `a87f656` 二进制。

## 10. M2 审核修复（27aceae 之后）

审核逐行审 diff 时抓到两处，均已修并补回归测试：

| # | 问题 | 原因 | 修复 |
| --- | --- | --- | --- |
| 1 | 首次去抖触发后，后续换网永久失效 | `case <-debC:` 只把 `debC` 置 nil，`deb` 仍非 nil；下一轮事件走 else 分支只 `Reset`，从不重新挂 `debC`，`<-debC` 再不触发 | `case <-debC:` 同时 `deb = nil`；`TestWatchNetEventsDebounces` 增加第二轮断言（两轮各重绑 1 次，共 2 次） |
| 2 | 轮询与事件交错时 `tunMiss == limit` 可能漏触发 OnFatal | 轮询先把 `tunMiss` 推到 1~2，事件把它推到 2~3，而 fast 路径 `limit=1`，相等判断永远不成立 | 改 `>=`，加 `fatalSent` 只报一次，适配器恢复时复位；新增 `TestNetTickFatalOnceAcrossPollAndEvent`（轮询→事件→事件→轮询，OnFatal 恰好 1 次） |

修复后实测：`TestWatchNetEventsDebounces` PASS（两轮重绑，`事件 → 重绑 768ms`）、`TestNetTickFatalOnceAcrossPollAndEvent` PASS、`-race`（tun + platform，4.8s/3.4s）通过、`go test ./internal/...` 全绿。
