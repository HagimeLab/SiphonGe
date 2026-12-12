# SiphonGe Windows 产品架构（阶段 0 冻结稿）

- 基线：`main` @ `0fb9cd7`
- 日期：2026-12-12
- 状态：待评审（评审通过后作为阶段 1 的架构基线）

## 1. 目标形态

四层结构，自下而上：

```
┌──────────────────────────────────────────────────────────┐
│ L4  Desktop UI      app/webui  (HTML/CSS/JS, 离线依赖)    │
│     总览 / 节点 / 连接 / 配置 / 日志 / 设置                │
└───────────────▲──────────────────────────────────────────┘
                │ 同源 HTTP（127.0.0.1:17999）
┌───────────────┴──────────────────────────────────────────┐
│ L3  Desktop Host    WebView2 窗口 + 托盘 + IPC 客户端      │
│     唯一桌面入口；不提权；不直接杀内核                      │
└───────────────▲──────────────────────────────────────────┘
                │ Named Pipe / 本地套接字 RPC（版本化 JSON）
┌───────────────┴──────────────────────────────────────────┐
│ L2  Windows Service   siphonge-svc.exe（SYSTEM）          │
│     CoreSupervisor / Tunnel / SysProxy / DNS / Config     │
│     Health / Recovery / Log / Security                    │
└───────────────▲──────────────────────────────────────────┘
                │ 精确 PID + Job Object
┌───────────────┴──────────────────────────────────────────┐
│ L1  Go Core        siphonge-core.exe                      │
│     TUN / 路由 / DNS / 规则 / 连接 / 流量                  │
└──────────────────────────────────────────────────────────┘
```

三条硬边界：

1. **UI 不碰系统**：UI 只能通过 Host 的 HTTP 面读写数据；任何提权动作由 Service 执行。
2. **Service 不依赖 UI**：UI 退出、崩溃、被卸载，代理继续按策略运行。
3. **Core 无平台耦合**：不把 Windows 服务逻辑塞进内核；Core 仍可单独启动、单独测试。

## 2. 现状与目标的差距（只列结构性差异）

| 目标 | 现状 | 差距 |
| --- | --- | --- |
| L3 是原生窗口 | Edge `--app` 外部进程承载 UI | 需要一个真正的窗口宿主（WebView2） |
| L3 不提权 | 宿主用 `ShellExecuteW(runas)` 启停内核 | 提权动作要移交 Service |
| L2 是唯一控制面 | 宿主自己管内核、自己写 HKCU 系统代理 | 需要把生命周期与系统资源收归 Service |
| IPC 版本化 RPC | Service 已有 `control.sock`，宿主未接入 | 需要协议冻结 + 客户端实现 |
| 端口/路径稳定 | 路径全部按源码相对定位 | 需要 `%ProgramData%` / `%LOCALAPPDATA%` 分层 |

## 3. 进程关系

| 进程 | 身份 | 生命周期 | 谁启动 |
| --- | --- | --- | --- |
| `SiphonGe.exe`（Desktop Host） | 当前用户 | 用户登录会话 | 用户 / 开机启动 |
| `siphonge-svc.exe`（Service） | LocalSystem | 系统 | SCM，开机自启 |
| `siphonge-core.exe`（Core） | SYSTEM（由 Service 创建） | 跟随 Service + 崩溃重启 | Service |
| Edge/WebView2 渲染进程 | 当前用户 | 跟随 Host | Host |

关键：**同一时刻只允许一个 Service 托管一个 Core**。Service 用 Job Object 绑定子进程（`core/cmd/siphonge-svc/main.go:345`），Service 被强杀时 Core 一起退出，避免孤儿进程占端口。

## 4. 端口 / 路径 / 命名约定

| 项 | 值 | 来源 |
| --- | --- | --- |
| 控制台 HTTP | `127.0.0.1:17999` | `webui_host.py:1041` |
| 内核控制面 | `127.0.0.1:19190`，secret `siphon` | `bin/config.yaml` |
| 混合代理端口 | 17890（受订阅模板影响） | `bin/config.yaml` |
| 内核 API 头 | `Authorization: Bearer <secret>` | 宿主注入 |
| 桌面→宿主认证 | `X-Siphon-UI: 1` + 实例 token | 本次新增 |
| Service IPC | `%ProgramData%\SiphonGe\control.sock`（AF_UNIX） | `main.go:79` |
| 程序目录 | `%ProgramFiles%\SiphonGe` | 目标 |
| 服务数据 | `%ProgramData%\SiphonGe\{config,logs,state,subscriptions}` | 目标 |
| 用户偏好 | `%LOCALAPPDATA%\SiphonGe\{preferences.json,ui-state.json}` | 目标 |

> 冲突点（须评审）：方案写的是 **Named Pipes**，现有 Service 实现是 **AF_UNIX socket 文件**（`ipc.go:25` 注释明确说明）。两者在 Windows 上都能工作，但 ACL 模型完全不同：命名管道靠 pipe ACL，AF_UNIX 靠文件 ACL。改协议栈需要 Go 工具链重编译 Service。

## 5. 控制流

### 5.1 启动代理（目标态）

1. UI 点「开启」→ `POST /host/proxy/start`（带实例 token）。
2. Host 转成 IPC `StartProxy`（版本、requestId、超时）。
3. Service 校验调用者 SID ∈ {当前登录用户, Administrators}，写审计日志。
4. `CoreSupervisor` 组装参数：`-f <config> -mixed <port> -api 127.0.0.1:19190 -secret <s>`。
5. `CreateProcess` → 绑定 Job Object → 等 `/version` 200（≤25s）。
6. `TunnelManager` 按 `tun-state` 恢复上次的 TUN 选择；`SystemProxyManager` 备份 HKCU 后写入 `127.0.0.1:<mixed>`。
7. `HealthMonitor` 每 5s 采一次 `/version`、`/connections`、进程 WS；连续 3 次失败进入 `degraded`，按指数退避重启（1/2/4/8s，上限 3 次，之后 `failed` 并停止改网络）。

### 5.2 配置导入（保留现有 7 步，收敛执行者）

1. 下载（≤8MB，curl 优先）→ 2. 结构校验（必须含 `proxies`/`proxy-groups`）→ 3. 拆块合并（保留本机 `mixed-port/socks-port/secret/api/tun/sniffer`）→ 4. `-stats` 干跑校验（40s 超时）→ 5. 备份到 `config/backups`（保留 10 份）→ 6. `PUT /configs` 热重载 → 7. 失败回滚并复核 `/version`。

现状这 7 步全部在 `webui_host.py:532-598`，属 L3 越权；阶段 1 后整体下沉到 Service 的 `ConfigManager`。

## 6. 权限边界

| 能力 | UI | Host | Service | Core |
| --- | --- | --- | --- | --- |
| 读节点/连接/流量 | ✅ | ✅ | ✅ | ✅ |
| 切节点、改模式 | ✅（经 Host） | ✅ | ✅ | ✅ |
| 启停内核 | ❌ | ❌（阶段 1 后） | ✅ | — |
| 创建/删除 TUN | ❌ | ❌ | ✅ | ✅（持句柄） |
| 写系统代理/DNS | ❌ | ❌（阶段 1 后） | ✅ | ❌ |
| 导入订阅 | ✅（发起） | ✅（转发） | ✅（执行+校验） | — |
| 安装/升级/卸载 | ❌ | ❌ | ✅（安装器） | — |

## 7. Alpha 1 验收定义（沿用方案原文，落成本项目口径）

用户不打开终端、不写 YAML、不点 UAC，即可完成：安装 → 打开窗口 → 开启代理 → 切节点 → 关窗后代理继续跑 → 重启电脑后自动恢复 → 卸载不留残。

对应 14 条验收清单见 `WINDOWS_TEST_PLAN.md` §4。

---

## 6. 架构补充：状态目录与两个事务（轮次 2）

### 6.1 状态目录统一到 `%ProgramData%\SiphonGe\state`

旧实现把 sysproxy 快照放在 svc.exe 同目录，升级覆盖、重装、多版本回滚都会丢还原点。
现在固定为：

```
%ProgramData%\SiphonGe\
  state\   sysproxy.snapshot / tun.state / service.state / recovery.state
           tun.transaction / config.transaction / *.last.json
  config\  last-good.yaml / active.json / backups\
  logs\    siphonge-svc.log / siphonge-core.log
```

- 由服务创建，ACL 收紧为 SYSTEM/Administrators 全权、Users 只读（实测普通用户写入被拒）。
- 所有落盘状态统一信封 `{version, saved_at, sha256, payload}`，读时校验版本与哈希；
  损坏或跨版本一律拒绝解读——宁可"没有还原点"，也不能拿坏数据去改系统网络。
- 写入走同目录临时文件 + fsync + MoveFileEx 原子替换。
- 旧版 exe 同目录状态自动迁移：先写新格式并校验，成功后才把旧文件改名 `.migrated`。

### 6.2 TUN 安全事务

`POST /core/tun/safe`（`-ctl tun-smoke`）：事务日志先落盘 → 基线探测（开 TUN 前代理必须本来就通）
→ 开 TUN → 10s 确认窗口内取证（适配器存在 + 内核 `tun.enable=true` + 经代理真实出网）
→ 证据齐即提交，否则回滚。回滚幂等、只关 TUN、不动系统代理。
服务启动时若发现未完成事务，**在内核启动之前**把 `tun.state` 重置为 false 再继续。

### 6.3 配置事务

`POST /config/transaction`（`-apply-config <yaml>`）：PREPARING（备份现网配置 + 记录各策略组当前选择）
→ VALIDATING（YAML/端口/引用完整性）→ APPLYING（原子替换 + 内核热重载）
→ VERIFYING（内核在线 + 节点数>0 + 经代理真实出网）→ COMMITTED。
失败回滚：写回旧配置 → 重载 → **还原节点选择** → 复核出网；仍不通过则重启内核再验，
最后才 FAILED 并保留事务日志。`last-good.yaml` 只随提交前进，`config/active.json` 记录当前活动配置来源。

### 6.4 已知边界

- 快照与服务状态都在 ProgramData，但 `tun.state` 仍由内核读写（同一目录），服务负责目录与 ACL。
- IPC 仍是 AF_UNIX 上的 HTTP；Named Pipes 迁移需要改 Go 网络层，未做。
- `core\bin\*.exe` 不入库，构建需 Go 1.27+：`SiphonGe-Windows\build\build-core.ps1 [-Core]`。

## 7. 轮次 3：恢复安全不变式与 DNS 诊断

### 7.1 恢复不变式（三条，写进代码注释与测试）

1. **先写后删**：任何恢复动作都先落盘目标状态，再删除事务日志；顺序反了就等于"抹掉证据"。
2. **写成功不算成功**：写完后必须回读并校验目标状态（TUN 看 `enable=false`，配置看 sha256），
   校验通过才算恢复完成。
3. **不可信就不动**：没有可信回退配置、回退文件解析失败、CLI 代理被用户改过——一律保留现状并上报，
   宁可"未恢复"，也不拿坏数据去改系统网络。

### 7.2 启动语义：`recovery_blocked`

`recoverConfigTransaction` 返回 `(blocked, reason)`。受阻时：

- 事务日志保留（唯一恢复依据），`config.last.json` 记 `result=recovery_blocked`；
- **不设置系统代理**（把用户指到一个可能坏的端口等于直接断网）；
- `GET /status` 暴露 `recovery.blocked=true` + 原因，GUI 必须显示异常而不是"运行中"；
- 服务继续运行，等人工通过 `-apply-config` / `-ctl config-rollback` 介入。

已提交（`COMMITTED`）事务的残留日志只做清理，不回退——配置已验证过，回退反而是破坏。

### 7.3 提交顺序（不可交换）

`last-good 写入` → `回读校验 sha256` → `active.json` → `持久化 COMMITTED` → `清理日志`。

`COMMITTED` 先于清日志：中途崩溃时下次启动看到"已提交 + 日志残留"，只清理不回退。

### 7.4 系统代理的"用户改动保护"

服务只还原"自己写的那份"（`appliedProxy`）或"启动快照本身"。运行期代理被其它程序改过时，
退出/崩溃恢复都保留现值并记录日志——旧快照不能覆盖用户当前选择。

### 7.5 DNS 引导依赖诊断

`diagnoseConfig` 在配置事务 APPLYING 之前执行，也在 `GET /config/diagnostics` 暴露：

| 级别 | 触发 | 处理 |
| --- | --- | --- |
| ERROR | 私网引导 DNS + TUN 开 + 劫持 any:53（引导自噬）；nameserver 指向 dns.listen（自指） | 阻止应用 |
| WARNING | 只有域名型引导 DNS；TUN 开时私网引导可能不可达；域名型 DoH 无 IP 引导 | 应用但随报告返回 |
| INFO | TUN 未开时的私网引导；TUN 开但无 dns-hijack；dns.enable=false | 仅提示 |

不自动修改用户 DNS：内网 DNS 在企业环境是正常配置，只给 `suggested_action`。

## 8. 轮次 4：生命周期与就绪语义

### 8.1 三层状态必须分开

`GET /status` 新增 `readiness`，不再让"SCM 显示 RUNNING"冒充"代理可用"：

| 字段 | 含义 | 怎么来的 |
| --- | --- | --- |
| `service_up` | 服务进程在 | 自身状态 |
| `core_ready` | 内核控制面可达且拿到 mixed 端口 | 实时 `GET /configs` |
| `proxy_ours` | 系统代理确实指向本服务 | 注册表快照比对 |
| `tun_on` | 内核报告 TUN 已开 | `GET /configs` |
| `egress_ready` | 出口可用 = core_ready && 未被 blocked && (代理是我们 || TUN 开) | 组合判定 |
| `level` | ready / degraded / blocked / stopped | 上述组合 |

启动门禁：内核 10 秒内没给出真实端口，**不再用 `-mixed` 兜底设代理**，服务保持 degraded。
"服务在跑、代理指着死端口、全网上不去"是上一版最难排查的假运行。

### 8.2 版本与兼容

`versions` 暴露 `service_version / build_version / core_version / state_schema_version / ipc_protocol_version`。
宿主判断规则：`ipc_protocol_version` 不一致要报"不兼容"，不能把请求失败当成服务离线反复重试；
`state_schema_version` 由服务自己校验（高于支持版本直接拒绝解读，不覆盖）。

### 8.3 卸载 = 先恢复，再删除

`siphonge-svc.exe -uninstall` 的顺序：

1. 停服并轮询到 `STOPPED`（停不下来就中止，绝不删一个还在改网络的服务）；
2. 还原系统代理（快照优先，无快照只关掉指向我们的那份）；
3. 回读核对：代理不再指向本服务、`tun.state=false`、没有未完成配置事务；
4. 全部通过才 `Delete()`；**状态目录一律保留**（配置、last-good、故障证据都在里面）；
5. 任一项不通过 → 中止删除、报出具体项、保留恢复依据，让用户修完重试。

### 8.4 升级边界

程序目录（`dist\SiphonGe`）与用户数据（`%ProgramData%\SiphonGe`）彻底分离；
卸载/重装不触碰 `config\`、`state\`、`logs\`；服务启动时先处理旧事务再起内核，
所以"升级中断"等价于"一次带残留事务的启动"，由既有恢复逻辑兜底。

### 8.5 开机阶段的残留代理保护（真重启后补）

服务以 SYSTEM 运行，`sysproxy` 依赖 impersonate 活动控制台会话才能读写用户的 `Internet Settings`。
开机早期（尤其 delayed-auto）这一步会失败，因此：

1. 读不到就重试（开机 60s、写快照前 30s），**不允许**把"读不到"当成"没有残留"；
2. 写快照前再判 `IsOurs`：代理仍指向本服务说明上次还原失败，保留旧快照，不把残留记成用户设置；
3. 关机阶段还原失败是预期内的（用户配置单元在拆除），日志必须如实记录，下次启动按快照纠正。

StartType 用 delayed-auto：给网络栈与会话留出就绪窗口，代价是开机后约 1–2 分钟才接管代理。

### 8.6 服务启动策略（delayed-auto）与迁移边界

产品默认 `AUTO_START (DELAYED)`，由 `service_policy.go` 单点定义，安装与修复共用：

| 入口 | 行为 |
| --- | --- |
| `-install` | 新装即 delayed-auto；服务已存在则拒绝（不隐式改配置） |
| `-service-repair` | 幂等修复：读旧值（含恢复动作）→ 记账 → **默认不改 StartType** → 重投 3s/5s/10s → 回读逐项校验 |
| GUI 启动/停服 | 只 start/stop，不改 SCM 配置 |
| 卸载 | 不删 `state\`、`config\`，策略随服务一起消失 |

记账文件 `%ProgramData%\SiphonGe\state\service-history.json` 记录 `at / action / target_policy /
old_start_type / old_delayed_auto_start / old_binary_path_name / new_start_type / new_delayed_auto_start /
new_binary_path_name / result / error`，用于回答"这台机器原来是什么策略、启动参数是什么、谁改的"。
读取语义是严格的：文件不存在才从空历史开始；文件存在但读取失败或 JSON 损坏时**拒绝迁移**，不覆盖旧历史。
`-service-repair` 只在明确的安装/升级/修复流程里调用；`state_schema_version` 不变。

安装路径同样不忽略关键配置错误：`SetRecoveryActions` 写入失败、回读失败、回读值与 3s/5s/10s/60s
不一致，任一发生即视为安装失败；此时服务刚创建、尚无人依赖，直接 `Delete()` 回滚，
删除也失败则明确报告"半安装状态 + `sc delete SiphonGe` 人工指引"，绝不打印安装成功。


---

### 8.7 就绪状态模型：代理路径与出口验证分离

控制面对"能不能上网"的回答分两层，任何 UI 只允许按这两层分别表述，禁止用"已连接"一词把两者混起来：

| 层 | 字段 | 含义 | 判定依据 | 副作用 |
| --- | --- | --- | --- | --- |
| 路径层 | `readiness.proxy_path_ready` | 流量**有可能**走本代理 | 服务未 stopped/blocked、内核 configs 可达且 mixed 端口在、TUN 已开或系统代理指向本端口 | 纯读取，不外呼 |
| 出口层 | `readiness.egress_verified` / `egress.result` | 流量**确实**能出网 | 最近一次 204 探测 `ok` 且年龄 ≤ 180s | 只读缓存；探测仅由 `POST /health/egress` 或 60s ticker 触发 |

`readiness.state` 八态（单一字符串，供 UI 直接映射）：`stopped / blocked / starting / degraded /
proxy_path_ready / verifying / egress_verified / egress_failed`。`level`（ready/degraded/blocked/stopped）保留只为兼容旧脚本。

约束：

- `/status` 永不外呼。 出口探测只在显式请求或后台 ticker 中发生，避免 UI 轮询把探测变成压测。
- 探测无副作用。 失败只更新报告与日志，不改系统代理、不关 TUN、不重启内核、不切节点。
- 防重入优先于"保证拿到最新值"。 已有探测在飞时返回 202 + `checking=true`，不排队。
- 失败不降级路径。 `egress_failed` 下 `proxy_path_ready` 仍为 true：路径还在，只是出口不通，两者要能分别呈现。

### 8.8 配置事务桌面接入（提交 2）

分工只有一条线：**候选由 Host 暂存，事务只由 Service 执行。**

| 层 | 权限 | 允许做 | 明确不做 |
|---|---|---|---|
| WebUI | 无文件系统权 | 选文件/粘贴、展示诊断、发起事务、展示结果 | 不写 config.yaml、不自己热重载、不自己复制 last-good |
| Desktop Host | 普通用户 | 写候选目录、调白名单 IPC（`config/transaction`、`config/diagnostics`、`config/backups`、`config/rollback`） | 不写活动配置、不删事务 journal、不改状态目录、不绕过 recovery_blocked |
| Service（SYSTEM） | 服务账户 | 校验候选路径、跑 11 步事务、备份、写 last-good、回滚、清理系统网络资源 | 不信任 Host 传来的任意路径（一律 `validateCandidatePath`） |

候选路径边界（服务端强制，Host 只是镜像提示）：

1. 绝对化 + `Clean` 后必须位于 `<data-dir>\candidates`（兄弟前缀 `candidates2` 也算越界）。
2. 扩展名仅 `.yaml/.yml`，普通文件，1 B – 8 MiB。
3. 逐级 `rejectReparseChain`：任一层是 reparse point（symlink/junction）即拒绝。
4. 事务入口与诊断入口**同一套校验**，不给"诊断能读、事务不能写"留缝隙。

提交门槛（Host，2026-12-12 增加）：

- `svc.diagnostics(path)` 返回空 → `503 diagnostics_unavailable`（不假装通过）。
- `level=error` → `422 rejected`（附 findings）；UI 同步置灰按钮。

状态优先级仍是"Service 说的算"：窗口重开、Host 重启、页面刷新后，事务结果、last-good、备份列表全部重新从 Service 读，Host 不做本地缓存判定。

新增契约（`/host` 层）：

- `GET /host/config/state` → `service_up / recovery{blocked,reason} / paths{...} / last_tx / backups[] / last_good{exists,bytes,mtime} / busy`
- `POST /host/config/stage {name, content|content_b64}` → `{name, path, bytes, sha256, diagnostics|diagnostics_error}`（**不代表已提交**）
- `POST /host/config/apply {path, verify_seconds, dry_run}` → Service 事务报告；`409 unreachable/blocked/busy`、`400 rejected`、`422 rejected(ERROR)`、`503 diagnostics_unavailable`
- `POST /host/config/rollback {}` → 仍走完整事务，不是文件拷贝

### 8.9 候选快照与 IPC 边界（candfix1）

配置事务的输入不再是"一个路径"，而是"一次事务的不可变快照"：

```
候选目录(Users 可写) --CreateFile SE_SHARE_READ--> SYSTEM 句柄读取 --sha256--> <state>\tx-snapshots(仅 SYSTEM/Admins)
                                                                        |
                          结构校验 / DNS 诊断 / 写活动配置 / 事务 SHA 全部用这份快照
```

- 事务请求带 `sha256`：它是"诊断时那份内容"的指纹。候选被换过 → `FAILED: 候选内容在诊断后发生变化`。
- 快照目录 `icacls /inheritance:r`，Users 无权限；提交/试运行后删快照，失败保留取证。
- 诊断接口与事务走同一条 `readCandidateLocked`（同一把、拒写共享的句柄），不再有"诊断读 A、事务读 B"。

**未收敛（P1-2，待决策）**：IPC 目录 DACL 仍是 Users Modify，Host 变更接口仍以 `X-Siphon-UI` + 页面令牌为准。真实收敛需要 WTS 交互会话 SID 授权 + 会话变更撤销，或把 Host 控制通道换 Named Pipe；这是产品形态决策，不在本轮擅自改动。

### 8.10 双层授权：IPC 与 Host 变更接口（A 方案）

选定 A 方案（保留 HTTP over AF_UNIX，不迁 Named Pipe）后，授权拆成两层，缺一层就等于没授权：

**第一层（Service 侧，内核级）** `control.sock` 与 IPC 目录的 NTFS ACL：
`SYSTEM:F`、`Administrators:F`、`<当前控制台用户 SID>:M`，显式移除 `Users/Everyone/Authenticated Users/INTERACTIVE`。
DACL 回读不符合即失败关闭（IPC 不启动），宁可 GUI 连不上，也不留「任意登录用户可改系统代理」的口子。
会话变化由 SCM `SERVICE_CONTROL_SESSIONCHANGE` 驱动重授权（登录/注销/快速切换）。

**第二层（Host 侧，身份级）** `/host/*` 的变更请求：
`X-Siphon-UI` 与实例令牌只用来挡「浏览器里随便一个网页」，不再当身份。真正判定用
`GetExtendedTcpTable → PID → 进程令牌 TokenUser SID`，只认 Host 自身用户 / SYSTEM / Administrators；
拿不到身份即 403。

**为什么两层都要**：第一层挡住「别的 Windows 用户」，第二层挡住「同一个用户下的恶意本地进程」。
两层都由系统事实（ACL、令牌）判定，不依赖请求头这种可伪造的东西。

**已知边界**：
- 同一用户下被入侵的进程仍可冒充 Host（这是普通用户权限模型的固有边界，需要提权才能突破）。
- 无交互会话（开机未登录）时 IPC 只授 SYSTEM/Admins，桌面 Host 要等用户登录 + 会话变更重授权后才能连。
- 注销/切换会话的实机演练尚未做（见 9.12.5）。


### 8.11 IPC 信任边界（aclx2 收敛后）

**套接字位置**：`%ProgramData%\SiphonGe\ipc\control.sock`。单独一个目录，只对它做精确 DACL；
不放在共享根目录 `%ProgramData%\SiphonGe` 下，避免"收紧套接字顺带切断 candidates/logs 继承链"。

**第一层（Service 侧，系统级）** DACL 整份重建，不用 icacls 打补丁：

| 对象 | SYSTEM | Administrators | 当前控制台用户 |
| --- | --- | --- | --- |
| `ipc\` 目录 | F | F | Traverse + ReadAttributes + Synchronize |
| `ipc\control.sock` | F | F | Read + Write + Synchronize（无 Delete） |

- 继承关闭（`PROTECTED_DACL_SECURITY_INFORMATION`），历史显式 ACE 一律丢弃。
- 写入后必须 `readDACL()` 回读逐条比对：主体在白名单内、权限不超预期、没有 Deny ACE；任一不满足就拒绝开放 IPC。
- 授权主体由 `WTSQueryUserToken(WTSGetActiveConsoleSessionId())` 取控制台用户 SID；会话变化由 `SERVICE_CONTROL_SESSIONCHANGE` 驱动重授权。

**第二层（Host 侧，调用者身份）** `/host/*` 的变更请求：

1. `X-Siphon-UI` + 实例令牌：只挡"浏览器里随便一个网页"，**不是身份**。
2. `GetExtendedTcpTable` 找**客户端那一行**（`LocalPort=客户端端口, RemotePort=Host 端口`）→ `dwOwningPID`；
   查服务端那一行的属主永远是 Host 自己，等于放行所有人（这里踩过，已修）。
3. 取该 PID 的 `TokenUser` SID 和 `ProcessIdToSessionId`：SID 必须是 Host 用户或 Administrators，**且会话号必须与 Host 相同**。
4. 任一步拿不到身份（打不开进程、查不到连接）都按 403 处理，失败关闭。

会话门的作用：Core 以 SYSTEM 跑在 session 0，本产品自己的 17890 混合端口随时能把"某个用户的请求"转发到
127.0.0.1。没有会话门，这种转发会让 Host 看到一个 SYSTEM 连接而放行。

**数据面（与授权无关的部分）**

| 路径 | 主体 |
| --- | --- |
| `%ProgramData%\SiphonGe`（根） | SYSTEM/Admins F，Users R |
| `candidates\` | SYSTEM/Admins F，Users M（GUI 要落候选文件） |
| `logs\` | SYSTEM/Admins F，Users R |
| `config\`、`state\` | SYSTEM/Admins F，Users R |
| `tx-snapshots\`、`ipc\` | SYSTEM/Admins F（+ ipc 目录对用户最小遍历权） |

**残余风险**

- R-06：同一交互用户下被入侵的进程可以冒充 Host 调用变更接口（普通用户权限模型的固有边界）。
- R-07：TCP 表查 PID 到取令牌之间存在 PID 复用窗口；用"四元组 + 会话号 + SID"三重收窄，未彻底消除。
- R-08：无交互会话（开机未登录）时只授 SYSTEM/Admins，Host 必须等用户登录并收到 session change 后才能连。



### 8.12 调用者判定的失败关闭（修订 8.11）

8.11 的判定链补充三条硬规则，任何一条不满足都返回 403：

1. **四元组匹配**：只认 TCP 表里 `Local=客户端地址/端口, Remote=Host 地址/端口` 且 `ESTABLISHED` 的行；
   去重后必须恰好一个 PID。0 条（查不到）或多条（端口/地址碰撞）都当"身份未知"，拒绝。
2. **会话必须已知且相等**：调用者会话号与 Host 会话号都必须 ≥ 0 且相等。任一为 -1（取不到）即拒绝。
   旧实现把 -1 当匹配，等于给"查不到身份"开了后门；已修正。
3. **SID 必须已知且在名单内**：名单 = Host 自身用户 + Administrators（SYSTEM 不再默认放行，
   因为 Core/Service 在 session 0，过不了第 2 条）。

**Service 侧会话重授权的降级策略**

| 状态 | DACL |
| --- | --- |
| 无交互会话（SID 为空且稳定） | SYSTEM + Administrators |
| 当前控制台用户稳定 | SYSTEM + Administrators + 该用户（目录只遍历读属性，套接字读写） |
| 5 轮读数都不一致（不稳定） | 立即收紧为 SYSTEM + Administrators，打 `session_acl_unstable` 日志，后台 2s×5 重新核对，稳定后再授权 |
| ACL 重建/回读失败 | 保持收紧状态并记录错误，不退回宽松 ACL |

**故障注入（只更严格，不放松）**

`SIPHONGE_HOST_FAULT=peer-pid,peer-sid,peer-session,own-session` 让 Host 在取身份的各步"人为失败"，
用来在真实 HTTP 层证明 403。它不能放宽任何判定，正式运行不设置。

**残余风险（不变）**

- R-06：同一交互用户下被入侵的进程可以冒充 Host。
- R-07：TCP 表查 PID 与取令牌之间的 PID 复用窗口；四元组 + 会话 + SID 三重收窄，未彻底消除。
- R-08：无交互会话时 Host 必须等用户登录 + session change 后才能连。

