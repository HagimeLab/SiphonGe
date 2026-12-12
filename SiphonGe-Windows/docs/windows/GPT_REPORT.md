# 阶段 0 / 阶段 1 / 阶段 2（部分）执行汇报

汇报对象：架构方案提出方（ChatGPT）
仓库：`https://github.com/HagimeLab/SiphonGe`，分支 `main`
提交范围：`0fb9cd7..249ab2f`（4 笔：阶段 0 文档、P0 修复、打包截图、阶段 2 窗口）

---

## 0. 先报偏差：方案里的三处前提与仓库现实不一致

| 方案假设 | 实测 | 处置 |
| --- | --- | --- |
| `SiphonGe-Windows/core`（Windows 侧内核工程） | 不存在；内核是 monorepo 根的 `core/`（Go），Windows 侧只有 `app/` + `webui/` | 不新建 Windows 内核工程，沿用根 `core/` |
| 可直接做 C# / .NET + Named Pipes | 机器上 `dotnet --list-sdks` 为空，无 WiX，无 `go` 工具链（只有预编译 exe） | 宿主先用 Python 换壳，语言迁移留作后续，不动 IPC 协议 |
| Service 由新建 C# 服务承载 | `siphonge-svc.exe`（Go，7.66 MB）**已经存在**，已实现 SCM 生命周期 + 控制 socket + `installService` | 直接复用，零重编译 |

因此本轮走的是"**先用现有 Go Service + 现有 Python 宿主，把阶段 0/1 做实，阶段 2 先换窗口壳**"的路线，架构分层（Desktop → Service → Core）不变。

---

## 1. 阶段 0：审计与五份文档

读取的真实代码：`app/webui_host.py`（1110 行全文）、`app/core_proc.py`、`app/main.py`、`core/cmd/siphonge-svc/{ipc.go,status.go,main.go}` 关键段、`build/build.ps1`。

产出（`SiphonGe-Windows/docs/windows/`）：
`WINDOWS_PRODUCT_ARCHITECTURE.md`、`WINDOWS_CODE_AUDIT.md`（P0/P1/P2 带 `文件:行`）、`WINDOWS_MIGRATION_PLAN.md`、`WINDOWS_TEST_PLAN.md`、`WINDOWS_TASK_BREAKDOWN.md`（W-001…W-505，12–17 天）。

### P0 修复与实测证据（不是"应该没问题"）

| # | 问题 | 修复 | 实测 |
| --- | --- | --- | --- |
| 1 | `core_proc.py` 用 `sys` 未导入；`taskkill /IM siphonge-core.exe` 会误杀同镜像名的其它实例 | `_tasklist_pids` + `QueryFullProcessImageNameW` 取镜像完整路径，按路径匹配；停进程改 `taskkill /PID n /T /F` 且先校验路径 | 造同名不同路径样本 `%TEMP%\sg-fake\siphonge-core.exe`（ping.exe 改名），`tasklist` 可见 1 个，`core_pids()` 返回 `[]`，未被误杀 |
| 2 | 静态资源用 `startswith` 前缀校验，可越界 | 改 `is_relative_to` + `unquote`，越界 403 | `/../webui_host.py` → 403；`/%2e%2e/webui_host.py` → 403；`/`、`/bridge.js` → 200 |
| 3 | 宿主控制面 `/host/*` 无认证 | 启动生成 `HOST_TOKEN`（`token_urlsafe(24)`，32 字符），注入 `index.html` 的 `<meta name="siphon-token">`；变更类请求必须带 `X-Siphon-Token`，`hmac.compare_digest` 比较 | 无 token POST → 403；带 token → 200；页面无占位符残留 |
| 4 | 提权子进程窗口闪现 | `_shell_runas` 改 `SW_HIDE` | 打包版启动无黑框 |
| 5 | 打包入口错（`main.py`）、只读资源路径错、把真实配置打进包 | 入口改 `app\webui_host.py`、`--add-data "app\webui;webui"`、`_MEIPASS`/`APP_DIR` 双根；默认只带 `bin\config.template.yaml`（671 B） | 打包版可离线起界面（`alpha0-packaged-ui.png`，94,732 B）；`-WithLocalConfig` 会打印"含订阅凭证，禁止分发"告警 |

---

## 2. 阶段 1：Service 接管系统控制面

**协议事实**：`ipc.go` 是 **AF_UNIX socket 上的 HTTP**（`GET /status`、`POST /sysproxy/enable|disable`、`/core/restart`、`/core/tun`、`/service/stop`、`GET /configs`），`grantUsersAccess` 给 Users 组 `M` 权限；`main.go` 服务启动即 `startCoreLocked()` → `waitCorePortLocked` → `applyProxy`，停止时 `restoreProxy` + 杀自己记录的 core。

**关键坑**：CPython on Windows **没有 `socket.AF_UNIX`**（`AttributeError`），直连不可行。

**处置**：`app/service_client.py` 改成调 `siphonge-svc.exe -ctl <verb>`（8 条白名单动词），`status_cached(ttl=4)` 防 2.5 s 轮询把进程起爆；宿主侧 `sysproxy_state/apply/restore` 优先走服务，返回 `owner:"service"`；`restore_sysproxy_on_exit()` 只在 `owner=="host"` 时动手——**关窗不停代理**。

**安装**：`build/install-service.ps1`，服务与宿主共用 `dist\bin\config.yaml`（`-IsolateConfig` 才复制到 `ProgramData`），`-ipc %ProgramData%\SiphonGe\control.sock`、`-tun-state %ProgramData%\SiphonGe\state\tun.state`、`StartType=demand`。

**实测**（服务已安装）：
- `-ctl status` → `core.running=true`，`pid=36304`，`mixed_port=17890`，`sysproxy{enable:1, ours:true}`
- `curl -x 127.0.0.1:17890 https://www.gstatic.com/generate_204` → **204**
- 无 token `POST /host/kernel/stop` → 403 且服务仍在跑；带 token → 200，服务 STOPPED，`HKCU ProxyEnable=0`（代理已还原）
- 界面证据 `stage1-service-ui.png`（153,232 B）

---

## 3. 阶段 2：桌面窗口换壳（已完成，正在收尾）

**原状**：`run_tray()` 用 `msedge.exe --app=http://127.0.0.1:17999` 起外部浏览器窗口——本质是"网页加壳"，不是桌面应用（有地址栏痕迹、独立进程、关窗语义不可控）。

**现值**：PyQt6-WebEngine（Chromium 6.140）内嵌 `QWebEngineView`，与托盘同进程；`closeEvent` → `hide()` + 托盘提示，代理继续跑；`--edge-app` 保留回退，`--shot` 作为自查入口。

**打包实测**（`dist\SiphonGe`，544 MB，含 QtWebEngine 运行时）：
- 打包版窗口直接连 Service：`内核在线 19ms`、`系统代理 :17890`、节点 `sg新加坡2 361ms`、`70 节点`、6 个策略组全渲染
- 证据 `stage2-native-window.png`（194,580 B，打包产物 + 服务运行态，不是源码态）

---

## 4. 尚未覆盖 / 需要拍板

未验证（不敢声称通过）：
1. **TUN 开启**经 `/host/service/tun` 未实测——开 TUN 会改写路由，当前靠这条线路做远端推送，断网即失去远程操作能力，留到有本地兜底时验证。
2. **宿主内 `sc start`（UAC 弹窗路径）**未点过，目前服务由脚本外部启动。
3. 服务 `StartType=demand`，未改 Automatic（方案要求开机自启）。

已知设计债：
4. Service 的 **sysproxy 快照文件落在 svc.exe 同目录**而非 `%ProgramData%`——因为 `coreArgs()` 不传 `-state`，改要动 Go。
5. **IPC 仍是 AF_UNIX**，不是 Named Pipes。换 Named Pipes 要装 Go 1.27 重编译（当前机器无 Go）。
6. **宿主仍是 Python**，C#/.NET 8 + WebView2 需要先装 SDK；WebView2 运行时 158.x 已在机。
7. 打包体积 544 MB，后续可用 PyInstaller excludes 砍 QtQml/Qt3D 等未用模块。

需要你（方案方）确认的三件事：
- TUN 与 DNS 的验证顺序：是否接受"先做可回滚的 TUN 冒烟（自动 10 s 回滚）"再谈 DNS 固化？
- Service 快照路径迁移是否值得动 Go（要引入 Go 工具链），还是先接受落 `bin\`？
- 阶段 3 优先级：先补"配置校验/备份/回滚"闭环，还是先补"多实例/多订阅"？

---

## 5. 下一步（拟）

W-301 配置事务（校验 → 备份 → 应用 → 健康检查 → 失败回滚）；W-302 TUN 冒烟 + 自动回滚；W-303 服务 StartType 与恢复策略对齐方案；W-401 普通/高级模式的信息架构（不堆按钮）。验收口径见 `WINDOWS_TEST_PLAN.md` 的 14 条。

---

## 7. 轮次 2 执行记录（状态目录 / TUN 事务 / 配置事务）

前置：本机补装 Go 1.27.4（`C:\go`），`siphonge-svc.exe` 已从源码重编译（7.89 MB，`-trimpath -s -w`）。
构建入口：`SiphonGe-Windows\build\build-core.ps1 [-Core]`。

| 用例 | 命令 | 结果 |
| --- | --- | --- |
| 快照信封往返/篡改/版本超前 | `go test ./cmd/siphonge-svc -run TestSysproxy\|TestSnapshot` | 5/5 PASS |
| 旧状态迁移（不覆盖新文件） | `go test -run TestLegacy\|TestMigration` | PASS |
| TUN 事务前置 dry-run | `siphonge-svc -ctl tun-smoke-dry` | PREPARING/VALIDATING 通过，未改网络 |
| TUN 事务失败自动回滚 | `-ctl tun-smoke`（DNS 未修时） | ROLLED_BACK，适配器消失，proxy 恢复 204 |
| TUN 事务成功提交 | `POST /core/tun/safe {"confirm_seconds":30}` | COMMITTED 8.7s；TUN 下无代理直连 204、DNS 解析真实 IP |
| TUN 事务崩溃恢复 | `go test -run TestRecoverTunTransaction` | PASS（内核启动前重置 tun.state） |
| 配置事务提交 | `-apply-config`（52 万字节订阅配置） | COMMITTED，热重载 45ms，节点 64 / 规则 9263 |
| 配置事务坏 YAML | `-apply-config`（坏 YAML） | VALIDATING 拒绝，文件 sha256 未变 |
| 配置事务内核拒绝 + 回滚 | `-apply-config`（1 条规则配置） | APPLYING 拒绝 → 回滚 4ms/29ms/还原 2 组选择 → 复核出网通过，proxy 204 |
| last-good 回退 | `-ctl config-rollback` | `rolled_back_to_last_good`，proxy 204 |

未验证 / 风险：

1. 服务重启后的"回滚后自动恢复"只在单测里覆盖，未在有真实在途流量的场景下注入断电/强杀。
2. TUN 只在 gvisor + IPv4 + auto-route 组合下验证；IPv6、fake-ip、DNS 接管未测（按计划后置）。
3. 配置事务未覆盖"订阅 provider 远程拉取期间失败"的路径。
4. `source` 当前只支持本地文件路径，尚未接 GUI 的上传流（需要先把上传落盘）。

## 8. 轮次 3 执行记录（恢复安全 / 故障注入 / DNS 诊断）

本轮起因：轮次 2 的审核在源码里指出 5 处恢复安全问题。全部按"写 → 回读校验 → 才清日志"重做，
并补上真实 Windows 故障注入。

| 审核问题 | 修复 | 验证 |
| --- | --- | --- |
| P0 TUN 恢复写失败也删日志 | `recoverTunTransactionAt` 改为写失败即保留 journal + `phase=FAILED`；写成功后回读解析，确认 `enable=false` 才允许删日志；删日志失败降级 `rolled_back_journal_stale` | 单测 3 条：写失败保留、回读校验矩阵、删日志失败 |
| P0 配置恢复无回退也删日志 | 无可信回退（last-good 与备份都不可读）→ 保留 journal、`result=recovery_blocked`、启动不设系统代理、`/status.recovery.blocked=true` | 单测：无回退受阻 / 坏回退受阻 |
| P1 提交忽略关键持久化错误 | 抽出 `persistCommit`：last-good → 回读 sha256 → active.json → 持久化 COMMITTED → 清日志；last-good 失败=关键失败（不报提交），元数据/COMMITTED/清日志失败分别降级 `committed_incomplete` / `committed_journal_stale` | 单测：提交成功 / last-good 写失败 |
| P1 回滚误报 + 备份同名 | `restoreSelections` 返回结构化结果（restored/unchanged/failed/unrecoverable），失败组点名并把结果降级 `rolled_back_partial`；备份文件名改用事务 ID | 单测：结构完整性 + 失败组点名 |
| P1 配置目录 ACL 未收紧 | `ensureConfigDirs`：config 与 backups 与状态目录同等 ACL（SYSTEM/Admins F，Users R），失败直接阻止事务 | 实机：`icacls` 结果 + 事务步骤记录 |

故障注入（真实服务，非 Mock）——`SiphonGe-Windows\build\test-crash-recovery.ps1`：

| 用例 | 动作 | 结果 |
| --- | --- | --- |
| kill-core | 强杀内核 pid | PASS：2s 内重启、新 pid、代理 204 |
| kill-service | 强杀服务 pid | PASS：SCM RESTART 拉起、代理复原后重新接管、204 |
| kill-config-applying | `fault.point=config-apply-hold 8`，APPLYING 中强杀 | PASS：重启回退 last-good，活动配置 sha256 == last-good，journal 已清，204 |
| kill-tun-applying | `fault.point=tun-apply-hold 8`，开 TUN 前强杀 | PASS：`tun.state=false`、`siphonmi` 不存在、204 |
| restart-loop-x3 | sc stop/start ×3 | PASS：三轮均健康、204 |
| respect-user-proxy-change | 停服后用户改代理为 127.0.0.1:9999 | PASS：运行期接管 17890，退出还原 9999（未用旧快照覆盖） |

证据：`docs\windows\crash-recovery-20261212.json`（6/6 pass，含每例最终状态与事务报告原文）。

DNS 自噬检测（`feat(config): detect tun dns bootstrap conflicts`）：

- 触发条件来自轮次 2 的真实故障：`default-nameserver=10.10.1.246` + `tun.dns-hijack=any:53`。
- 诊断在配置事务 APPLYING 之前执行：ERROR 阻止应用，WARNING 随报告返回；
  `GET /config/diagnostics`、`-ctl config-diagnostics` 可随时查；不自动改用户 DNS。
- 实机（现网配置）：`level=ok, tun_on=false, hijack_any_53=true, findings=null`。

本轮未验证（不声称通过）：

1. 真实断电/蓝屏；在途大流量下强杀。测试是进程级强杀。
2. 磁盘满或文件被占用导致的**持续**写失败：路径有单测，未在实机复现。
3. `recovery_blocked` 只验证了单测与状态暴露，未在真实坏配置上启动验证（避免污染现网配置）。
4. IPv6 TUN、fake-ip、DNS 接管后的崩溃恢复。

## 9. 轮次 4 执行记录（提交持久化 / ACL / DNS 归因 / 生命周期）

基线 `main @ 8feaf55`，按轮次 4 指令拆三笔提交：

| 提交 | SHA | 内容 |
| --- | --- | --- |
| fix(service): finalize transaction persistence and dns checks | `8e2fb56` | COMMITTED 先持久化、ACL 递归、DNS 三字段归因 + 端口自指 |
| feat(windows): harden service lifecycle and recovery | `6cc03a7` | 启动门禁、readiness/versions、安全卸载 |
| test(windows): verify service install upgrade uninstall lifecycle | 本提交 | 生命周期脚本 + 证据 + 文档 |

### 9.1 三个审核问题的真实修复

1. **COMMITTED 未真正持久化**：`persistCommit` 现在进门就置 `Phase=COMMITTED/Result=committed`，
   顺序固定为 last-good → 回读 sha256 → active.json → 落 journal → 清日志。单测
   `TestPersistCommitJournalIsCommitted` 拦住 removeFile 让日志留下，回读确认落盘的是 COMMITTED，
   随后 `recoverConfigTransactionAt` 只清理、不回退；`TestRecoverCrashBeforeCommittedJournal`
   覆盖"COMMITTED 落盘前崩溃"（journal 仍 VERIFYING、last-good 已是新配置 → 幂等重放，不丢配置）。
2. **backups 未单独收紧 ACL**：`ensureConfigDirs` 对 config 与 backups 分别 `tightenACL`。
   这里发现并修掉一个更严重的问题：**上一版用 `icacls /T /grant:r "...(OI)(CI)F"` 会把文件写成空 DACL**
   （`(OI)(CI)` 对文件是"仅继承"，叠加 `/inheritance:r` 后文件没有任何生效 ACE），
   实机表现为普通用户连备份都读不了。现改为：目录设可继承 ACL，子项 `/reset /T` 重新继承。
3. **DNS 诊断没用 direct-nameserver**：拆成 `default-nameserver` / `proxy-server-nameserver` /
   `direct-nameserver` 三处独立判定，Finding 的 `affected_field` 就是真实字段；
   自指判定改为主机 + 端口同时比较（listen 1053 对 nameserver :53 不再误报）；
   私网 bootstrap 只有"TUN 开 + 劫持 any:53"才判 ERROR，TUN 开但只劫持内网网段判 WARNING。

### 9.2 实机证据

- Go 单测：`go test ./cmd/siphonge-svc/ -count=1` → **41 PASS**。
- 真实配置事务（同配置重放）：`result=committed`，步骤里出现"提交:持久化 COMMITTED"。
- ACL（普通用户实测，13 个文件：8 份备份 + last-good + active.json + 2 个状态文件）：
  `read_ok=13, write_denied=13`；`icacls config` / `config\backups` 均为 `Users:(OI)(CI)(R)`、
  `Administrators/SYSTEM:(OI)(CI)(F)`。
- 运行态：`readiness.level=ready`、`egress_ready=true`、`proxy_ours=true`、`egress=204`；
  `versions={service:1.2.0, build:458bc5d→重编译后为最终 HEAD, core:v1.19.0-SiphonGe, state_schema:1, ipc:1}`；
  `sc qc` 为 `DEMAND_START`。

### 9.3 生命周期脚本结果（3/3 PASS）

`build\test-lifecycle.ps1`（管理员），证据 `docs\windows\lifecycle-20261212.json`：

| 用例 | 步骤 | 结果 |
| --- | --- | --- |
| T1 GUI 关闭后服务独立运行 | 无宿主进程，直接读 status + 204 | PASS：service/core ready、204 |
| T3 recovery_blocked 启动 | 删 last-good 与全部备份 + 写 APPLYING 日志 → 启服 | PASS：`blocked=true`、`readiness=blocked`、代理未指向本服务；测试后恢复现场 |
| T4 卸载 → 重装 | `-uninstall` 核对服务删除/代理还原/状态保留 → 同参数 `-install` | PASS：代理已还原、状态目录保留、重装后 ready + 204 |

### 9.4 StartType 建议（本轮不改）

保持 **demand**。理由与证据：

- 已部署环境就是 demand，SCM 恢复策略（3s/5s/10s）与"GUI 不在也能跑"都已验证；
- `Automatic` 的收益是"开机即恢复代理"，代价是"无人登录时改系统网络"，且开机阶段网络栈可能未就绪；
- 本轮无法验证真实重启后的开机行为（会中断当前会话），所以不给 Automatic 结论；
- 安装器与代码统一为 demand（`installService` 原来硬编码 Automatic，已改为 StartManual）。

### 9.5 本轮未验证（不声称通过）

1. **真实 Windows 重启**（正常/异常）：需要在可重启的机器上跑，当前会话不能重启。
2. **跨版本升级与升级中断**：仓库没有上一个可安装版本，只验证了"删除服务→重装"和状态目录保留。
3. **MSI 安装器**：仓库仍无 WiX 工程，卸载流程目前是 `siphonge-svc.exe -uninstall`。
4. **卸载失败分支**：只验证了正常卸载；TUN 关闭失败/代理还原失败的中止路径由代码回读核对保证，未实机注入。
5. 旧状态格式不兼容：`stateStore` 对 `Version > stateVersion` 会报错拒绝解读，但没有旧格式样本可测。

### 9.6 真实重启结果（2026-12-12 15:08，delayed-auto）

把服务临时设为 `AUTO_START (DELAYED)` 后真实重启一次（uptime 3.5 分钟时取证）：

- 服务在开机后**自己起来**（pid 10900，`since=15:11:18`），无需登录用户手动操作；
- `readiness=ready`、`core_ready=true`、`proxy_ours=true`、经代理 `egress=204`；
- `config_sha` 与 `last-good_sha` 仍相同（`814F1333…8B8B`），没有残留事务；
- 证据：`docs\windows\reboot-verify-20261212.json`。

**这次重启抓到一个只有真重启才会出现的问题**：

1. 关机阶段（15:07:31）`restoreProxyGuarded` 报
   `Illegal operation attempted on a registry key that has been marked for deletion`——
   关机时用户配置单元正在拆除，`HKCU\Internet Settings` 已被标记删除，还原失败是正常的；
   但旧代码随后仍打印"系统代理已还原"，日志与事实不符。
2. 更严重的是下一次开机：服务以 SYSTEM 起来时**还没有活动控制台会话**，
   `sysproxy.Snapshot()`（需要 impersonate 登录用户）失败，旧代码 `if cerr == nil` 直接跳过残留清理，
   然后把"代理=17890"当成用户的**原始设置**写进 `sysproxy.snapshot`。
   后果是：用户下次退出时会被"还原"到一个没人监听的端口。

修复（`fix(service): protect proxy snapshot from residual after reboot`）：

- `snapshotUserProxy(wait)`：读不到登录用户代理时按 2 秒间隔重试（开机路径 60s、快照路径 30s），
  不再"一次失败就当没问题"；
- 快照写入前再判一次 `IsOurs`：如果代理仍指向本服务（还原失败），**保留旧快照不覆盖**；
- 关机还原失败不再打印成功，日志写"停止时还原系统代理失败（下次启动按快照纠正）"；
- 新增真实用例 `build\test-residual-proxy.ps1`：停服 → 人为把 HKCU 改成 `127.0.0.1:17890` →
  启动服务 → 断言日志出现"检测到上次残留的系统代理，已还原"、快照 `payload.proxy_enable=0`、
  运行态 ready + 204 → 再停服 → 代理 `enable=0`。
  结果 PASS，证据 `docs\windows\residual-proxy-20261212.json`。

**StartType 结论更新**：本轮一次真实重启证明 `AUTO_START (DELAYED)` 能完成"开机→起内核→接管代理→204"，
且开机早期无会话的坑已被上面两条保护覆盖，因此推荐产品默认 **delayed-auto**（不是立即 Automatic：
立即启动会更早撞上网络栈未就绪）。仍只有一次重启样本，睡眠/唤醒、断网开机、多用户切换未验证。

## 9.7 补充任务：delayed-auto 安装策略统一

轮次 4 审核指出两处"证据边界"：`installService()` 仍是 `mgr.StartManual`，而本机 SCM 是
`AUTO_START (DELAYED)`；重启证据的 `build_version` 是 `11e8073`（在 `532ff72` 之前）。本轮补充任务只做
"把策略落进代码 + 把迁移做成显式流程"，不碰其它功能。

### 9.7.1 代码改动

- `service_policy.go`（新增）：`policyDemand / policyAutomatic / policyDelayedAuto` 三个策略常量、
  `startPolicy()` 映射、`describeStart()` 输出（`AUTO_START (DELAYED)` / `DEMAND_START`）、
  `recoveryActions()`（3s/5s/10s、60s 重置）集中一处，安装与修复共用同一份定义。
- `installService()`：`StartType: mgr.StartAutomatic` + `DelayedAutoStart: true`。
  `mgr.CreateService` 对 `DelayedAutoStart` 走 `ChangeServiceConfig2(SERVICE_CONFIG_DELAYED_AUTO_START_INFO)`，
  不是拿普通 Automatic 冒充。
- `-service-repair`（新增控制面动作）+ `-start-type`：唯一允许改动"已存在服务"启动策略的路径。
  **不带 `-start-type` 时不动现有 StartType**，只重投并回读失败恢复动作；只有显式 `-start-type delayed-auto`
  才迁移。步骤固定：`Config()` + `QueryServiceConfig2(FAILURE_ACTIONS)` 读旧值 → 原子写
  `state\service-history.json` 记账 → （迁移时）`UpdateConfig()` → `Config()` 回读校验 → `SetRecoveryActions()`
  → **再次回读恢复动作逐项比对**。记账失败即中止（不留"改过但说不清原来是什么"的状态）；
  任一回读不一致直接报错，不打印"已修复"。
- 普通 GUI 启动/停服路径完全不碰 SCM 配置。

### 9.7.2 防回退闸门

`service_policy_test.go` 用 `go/ast` 解析 `main.go`：`installService()` 的 `mgr.Config` 必须同时含
`StartType: mgr.StartAutomatic` 与 `DelayedAutoStart: true`，且函数体内不得出现 `mgr.StartManual`。
实测把代码改回 `StartManual` 时该测试立刻失败（报出 `main.go:644` 行号），改回后恢复 PASS——
这条闸门不依赖管理员权限，也不依赖某台机器的 SCM 现状。

### 9.7.3 测试口径修正

- `test-lifecycle.ps1` T1：进程数为 0 变成 PASS 的必要条件（旧版只记录数量，证据里还是 1）；
- `test-lifecycle.ps1` T4：去掉 `sc config start= demand`，改为断言"装出来就是 delayed-auto"；
- `test-residual-proxy.ps1` 重写：断言运行中 `build_version == 待验收版本`、快照 `enable=0`、
  只用本次测试的日志字节区间并记录时间窗、结束前必须回到 ready；新增场景 B
  "读不到用户会话"（注入点 `snapshot-unavailable`）断言快照 SHA256 不被改写；
- 新增 `build\test-service-policy.ps1`：T1 全新安装、T2 重装、T3 demand→delayed 迁移 + 记账、
  T4 修复不动 BinaryPathName/last-good/active.json/config、T5 启动并真实出网。

### 9.7.4 实测结果（真实 Windows，2026-12-12 15:24–15:30）

三笔提交：`55e27cd`（策略统一 + 防回退闸门 + 测试口径）、`a3dd01c`（禁用态残留代理字符串）、`e2e9248`（repair 默认不改策略 + 恢复动作回读校验）。
运行中的服务二进制逐笔按提交 SHA 重编译部署，所有用例都在对应版本上跑。

| 项 | 命令 | 结果 |
| --- | --- | --- |
| Go 单测 | `go test ./cmd/siphonge-svc/ -count=1` | **47 PASS / 0 FAIL**（新增：AST 闸门、恢复动作定义、策略映射、非法参数、禁用态清理、恢复动作回读比对） |
| 闸门反向验证 | 手工改回 `StartManual` 后跑闸门 | **FAIL**（准确报出 `main.go:644` 与三处问题），改回即 PASS |
| 安装/迁移 | `build\test-service-policy.ps1` | **5/5 PASS**，证据 `service-policy-20261212-153302.json` |
| 残留/无会话 | `build\test-residual-proxy.ps1 -ExpectBuild e2e9248` | **2/2 PASS**，证据 `residual-proxy-20261212-153316.json` |
| 生命周期 | `build\test-lifecycle.ps1` | **3/3 PASS**，证据 `lifecycle-20261212-153348.json` |

关键实测值：

- T1：`sc qc` = `START_TYPE : 2 AUTO_START (DELAYED)`；`sc qfailure` = `RESTART 3000/5000/10000 ms`、`RESET_PERIOD 60`；
- T3：`sc config start= demand` 后为 `DEMAND_START`；先跑**不带** `-start-type` 的 `-service-repair`，
  `sc qc` 仍为 `DEMAND_START`、历史记录 `target_policy=""`；再跑 `-start-type delayed-auto`，
  输出"当前 DEMAND_START（目标 AUTO_START (DELAYED)）"，`sc qc` 回读 delayed，
  `state\service-history.json` 记录 `old_start_type=DEMAND_START / new_start_type=AUTO_START (DELAYED) / result=ok`；
- T4：`last-good.yaml` = `814F1333…8B8B`、`active.json` = `BDD5F129…9EE5`、`config.yaml` = `814F1333…8B8B`，
  修复前后完全一致；`BINARY_PATH_NAME` 未变；
- T5：`readiness=ready`、`egress=204`、代理 `127.0.0.1:17890`；
- 残留用例：`build_version=e2e9248`（等于待验收版本）；场景 A 快照 `proxy_enable=0`；场景 B 快照 SHA256
  前后一致（`D5DC1DAB…4F0C`），解除注入后重启正常还原；两场景结束均为 `ready + 204`。

### 9.7.5 本轮自己踩到并修掉的一个测试语义问题

`test-lifecycle.ps1` T3 原本断言"代理地址字符串不等于 17890"，但 Windows 关闭代理只改
`ProxyEnable`、保留 `ProxyServer` 字符串——该字符串不生效，断言因此误判失败（实测 `proxy_enable=0`
却被判 FAIL）。这与你在 532ff72 审核里指出的"禁用态 server 字段不构成失败"是同一个语义。处理：

1. T3 改为按"是否生效"判定：`ProxyEnable=0` 即未接管，残留字符串只记录不判错；
2. 服务层新增 `sanitizeDisabledProxy`：`ProxyEnable=0` 且地址恰为本服务端口时，快照按"未设置"保存，
   下次还原不再把 `127.0.0.1:17890` 写回注册表（只在本服务端口时生效，别的值不动，含端口比较）；
3. 实测快照由 `proxy_server:"127.0.0.1:17890"` 变为 `proxy_server:""`，`proxy_override` 原样保留。

两次误判运行都保留在仓库里，不删：`service-policy-20261212-152453.json`（T3 断言行名写错）、
`lifecycle-20261212-152623.json`（T3 比较禁用态残留字符串）。修完断言后的通过证据分别是
`service-policy-20261212-152518.json`、`lifecycle-20261212-152940.json`。

### 9.7.6 未验证（不折算成通过）

- 修复后版本的**真实重启回归**：`verify-after-reboot.ps1` 已改为断言 `build_version == 待验收版本`，
  但需要你再安排一次真实重启才能出证据；
- 睡眠/唤醒、断网开机、多用户快速切换、连续多次重启；
- 跨版本升级与升级中断（无旧版本安装包）、MSI 安装器、卸载失败分支实机注入。

### 9.8 2026-12-12 审核修正（对应 2f37767 四项）

#### 9.8.1 P1-1 安装恢复动作不再忽略错误

`installService()` 原写法 `_ = s.SetRecoveryActions(...)` 已删除。现在统一走
`applyAndVerifyRecovery(set, read, onFail)`：

1. 写入失败 → 安装失败；
2. `queryRecovery()` 回读失败 → 安装失败；
3. 回读与 `recoveryActions()`（3 条 RESTART 3000/5000/10000ms、ResetPeriod=60）不一致 → 安装失败；
4. 失败时调用 `s.Delete()` 删除刚创建的服务（服务刚建、尚未 Start，删掉最干净）；
5. 删除也失败 → 错误文本明确"半安装状态，需要人工 sc delete SiphonGe"，不谎称已回滚。

单测新增：`TestInstallRecoveryFailureBlocksSuccess`（写失败/读失败/不一致三态，均断言清理被调用一次）、
`TestInstallRecoveryCleanupFailureReported`（半安装文案）、`TestInstallRecoverySuccessPath`、
`TestInstallServiceAppliesVerifiedRecoveryGuard`（AST 断言 installService 调用 `applyAndVerifyRecovery`
且不存在 `_ = ....SetRecoveryActions`）。

#### 9.8.2 P1-2 service-history 完整性与防覆盖

- 记录字段扩展为 `at / action / target_policy / old_start_type / old_delayed_auto_start /
  old_binary_path_name / new_start_type / new_delayed_auto_start / new_binary_path_name / result / error`；
  `old_binary_path_name` 直接取 `s.Config().BinaryPathName`（含完整启动参数）。
- `recordServiceHistory()` 读取语义收紧：不存在 → 建新；存在且合法 → 追加；**读取失败或 JSON 无效 → 返回错误**，
  原文件一字不动。迁移流程在 `UpdateConfig` 之前调用它，失败即中止，SCM 不会被修改。
- 单测：`TestRecordServiceHistoryKeepsFullOriginalConfig`（两条追加 + 原始字段完整）、
  `TestRecordServiceHistoryRefusesToOverwriteCorruptFile`（内容不被改写）、
  `TestRecordServiceHistoryReadErrorRefuses`（EISDIR 场景）。
- 实机：`test-service-policy.ps1` 新增 T3d——写坏历史 → 显式迁移命令 exit≠0、`sc qc` 仍 `DEMAND_START`、
  历史原文不变；随后恢复备份历史再迁移成功。

#### 9.8.3 P2 证据补强

- `test-service-policy.ps1`：T1 严格解析 `sc qfailure`（三条延迟逐项等于 3000/5000/10000、RESET_PERIOD=60，
  兼容中文/英文文案），并把 `install_exit / recovery_delays / recovery_reset / recovery_restart_count /
  recovery_strict_ok` 写进证据；T4 改为 repair 前后完整 `BINARY_PATH_NAME` **`-ceq`** 比较，记录
  `binary_path_before / binary_path_after / binary_path_equal`。
- `test-lifecycle.ps1`：顶部注释改为"进程数=0 是 PASS 必要条件"；T1 证据新增
  `gui_process_count / gui_processes / service_state / sc_qc / build_version / readiness / egress_http /
  core_reachable`。`sc.exe` 输出按 OEM(936) 解码，避免中文路径在证据里变乱码。
- `test-residual-proxy.ps1`：场景 A 增加 `snapshot_server_empty` 断言（sanitize 后 `payload.proxy_server`
  必须为空），运行态是否生效仍以 `ProxyEnable` 为准。
- `main.go` 注释纠正："代理快照保护已有故障注入验证；当前版本真实重启回归仍待完成"，不再暗示已重启验证。

#### 9.8.4 本轮实测（运行版本 `p11fix`）

| 项 | 结果 | 证据 |
| --- | --- | --- |
| Go 单测 | **57 PASS / 0 FAIL** | `go test ./cmd/siphonge-svc/ -count=1 -v` |
| 服务策略（T1/T2/T3/T3d/T4/T5） | **6/6 PASS** | `service-policy-20261212-154315.json` |
| 残留代理（A/B） | **2/2 PASS**（`build=p11fix`） | `residual-proxy-20261212-154419.json` |
| 生命周期（T1/T3/T4） | **3/3 PASS** | `lifecycle-20261212-1550.json` |

关键值：T1 `install_exit=0`、`sc_qc START_TYPE=2 AUTO_START (DELAYED)`、`recovery_delays=[3000,5000,10000]`、
`reset=60`；T4 `binary_path_equal=true`；场景 A 快照 `proxy_enable=0 / proxy_server=""`；
T1 `gui_process_count=0 / build_version=p11fix / readiness=ready / egress_http=204`。

过程中保留的失败证据（未删）：`service-policy-20261212-154215.json`（RESET_PERIOD 正则未兼容中文文案）、
`service-policy-20261212-154252.json`（同一问题的第二次误判）。修正后为 `154315`。

#### 9.8.5 仍未验证 / 风险

- **真实重启回归**：`p11fix` 尚未经历一次真实重启，`verify-after-reboot.ps1 -ExpectBuild p11fix` 只在
  非重启态试过；重启证据补齐前不宣称通过。
- `test-lifecycle.ps1` 在 15:44 的一次运行于 T4 之后异常退出（exit 1、未写 JSON、无异常文本），
  紧接重跑 3/3 PASS；原因未定位，暂按"偶发、需观察"记录，不作为通过依据。
- 未覆盖：睡眠/唤醒、断网开机、多用户切换、连续重启、跨版本升级与升级中断、MSI、卸载失败注入。
---

## 9.9 轮次 5 提交 1：出口状态语义与"代理路径就绪 ≠ 网络可用"

### 9.9.1 问题

旧 `/status` 的 `readiness.egress_ready` 实际等价于"代理路径已就绪"（内核可达、端口在位、TUN 或系统代理已接管），
它被 UI 当成"网络正常"显示。真实情况是：路径通不代表出口通（节点挂、DNS 污染、订阅凭证过期都表现为路径 ready 但出网失败）。

### 9.9.2 实现

- 新增 `core/cmd/siphonge-svc/egress.go`：`egressMonitor` 持有 `egressReport{result, checking, last_check_at, last_ok_at,
  age_seconds, latency_ms, http_status, error, checks, fails, target}`。
- **只读快照与主动探测彻底分离**：`snapshot()` 只读缓存，`/status` 永不外呼；`check()` 才发请求，并用 busy 标志做防重入
  （已在跑则返回 `already=true / checking=true`，不排队、不并发）。
- 探测目标 `https://www.gstatic.com/generate_204`，5s 超时，只认 **204**（200 可能是劫持页），固定
  `http.Transport{Proxy: 127.0.0.1:<mixed>, Dial/TLS/ResponseHeader 各 3s, DisableKeepAlives}`。
- 后台 ticker 60s 一轮，**仅当代理路径就绪时**探测；失败只写日志与报告，绝不碰代理、TUN、配置——出口探测不允许任何副作用。
- `verified()` 要求 `result=ok` 且年龄 ≤ 180s（3 个周期），过期即视为"待重新验证"，不把陈旧成功当现状。
- IPC 新增 `POST /health/egress`（同步检测；已在进行返回 202+checking；失败仍 200 并带完整报告），`-ctl egress-check` 同源。
- `/status.readiness` 新增 `proxy_path_ready / egress_verified / state`，`egress_ready` 降级为 `proxy_path_ready` 的别名
  （旧 GUI/脚本零改动仍可读），`level` 保持 ready/degraded/blocked/stopped 四态兼容。
- `readiness.state` 八态：`stopped / blocked / starting / degraded / proxy_path_ready / verifying / egress_verified / egress_failed`。
- 宿主与前端：`webui_host.py` 透出 readiness/egress 并提供 `POST /host/egress`；`bridge.js` 增加出口徽标
  （检测中/未验证/已验证·Nms/未通），`index.html` 仪表盘加"出口"卡片按钮。
- 故障注入点 `egress-fail`：让探测返回"模拟出口不可达"，用于真机复现失败态而不打死节点。

### 9.9.3 验证

| 项 | 结果 | 证据 |
| --- | --- | --- |
| Go 单测（新增 8 条 egress 用例） | 65 PASS / 0 FAIL | `go test ./cmd/siphonge-svc/ -count=1 -v` |
| 出口语义 E1–E5（实机） | 5/5 PASS | `egress-20261212-160932.json` |
| 服务策略 T1–T5 | 6/6 PASS | `service-policy-20261212-160816.json` |
| 残留代理 A/B | 2/2 PASS | `residual-proxy-20261212-160857.json` |
| 生命周期 T1/T3/T4 | 3/3 PASS | `lifecycle-20261212-160722.json` |

关键值：启动后 `state=proxy_path_ready / egress=unknown / checks=0`；`-ctl egress-check` → `ok / http=204 / 243ms`；
连续两次 `status` 后 `checks` 仍为 1（证明 `/status` 不探测）；等 70s 后 `checks=2`；注入 `egress-fail` 后
`result=failed / state=egress_failed`，同时系统代理仍 `1/127.0.0.1:17890`、TUN 仍 false（探测失败不产生副作用）。

### 9.9.4 上一轮"lifecycle 偶发 exit=1"的根因（已定位，非产品问题）

提权包装器 `sg-run-test.ps1` 里写的是 `$Extra = if (...) {...} else { @() }`。`if` 的空数组输出被赋成 `$null`，
而 `& $Script @Extra` 对 `$null` 做 splat 会变成"传入一个 `$null` 参数"，正好绑到第一个位置参数 `-OutFile`，
于是脚本以**空 OutFile** 运行：所有用例照常 PASS，收尾 `Set-Content -LiteralPath ''` 抛
`ParameterBindingValidationException`，`$ErrorActionPreference='Stop'` 直接把脚本打断 → 只有一个 exit=1、没有汇总、没有 JSON。
改成 `$Extra = @(); if (...) { $Extra = @(...) }` 后，同一脚本连续通过并正常落盘。

教训已写进脚本：`Add-Case` 每完成一个用例就落一次"部分证据"，`finally` 再保底写一次，
以后即使再出异常也不会只剩一个退出码。之前 15:44 与 16:03 的两次异常退出均由该包装器引起，
`lifecycle-20261212-1546.json`（乱码）与 `1550` 保留不删。

### 9.9.5 仍未验证 / 风险

- 打包后的 WebView2 原生窗口里"出口"按钮只做了语法检查与 HTTP 层实测，**尚未人工点击**。
- `p11fix / egress1` 的真实重启回归仍未做（发布前门槛）。
- 出口探测依赖外网 204：企业网/强制门户环境下会长期处于 `egress_failed`，此时语义正确但需要在 UI 文案上说明"探测目标不可达 ≠ 代理坏"。

### 9.10 轮次 5 提交 2：YAML 导入 → Service 配置事务（桌面接入）

#### 9.10.1 做了什么

- **Go（build `cfgui1`）**：新增 `config_candidate.go`（候选目录 `%ProgramData%\SiphonGe\candidates`、路径校验、reparse 链拦截、`stageCandidateFromFile`）；
  `ipc.go` 的 `POST /config/transaction` 与 `GET /config/diagnostics?path=` 落库前统一过 `validateCandidatePath`；
  `-ctl` 支持 `config-diagnostics <path>`；`/status` 新增 `paths.{candidates,config,last_good,backups}`。
- **Host**：`/host/config/{state,stage,apply,rollback}` 四条接口；stage 支持 `content` / `content_b64`，落盘用 `.part` + `os.replace`，暂存后立刻调 Service 诊断；不新增任何"Host 直写配置 / 直热重载 / 直复制 last-good"的旁路。
- **WebUI**：代理页"导入订阅与配置"拆成 `订阅链接 / 本地 / 剪贴板` 两页签；本地页只做"暂存为候选"，候选卡展示文件名、大小、sha256、诊断级别与逐条建议；Settings 新增"配置事务（Service 托管）"面板（最近事务 + 11 步流程 + last-good + 历史备份 + 回退按钮）。
  原件（index.html 内联 `renderProfilesBody`）被 `bridge.js` 覆盖，所以本次真正生效的渲染写在 `bridge.js`，内联副本保持原样不动。

#### 9.10.2 新增的门槛：诊断 ERROR 直接拒绝提交

Host 在拿到候选后、进事务前，用 **Service 的** `-ctl config-diagnostics <path>` 复核：

- 诊断拿不到（Service 无返回）→ `503 diagnostics_unavailable`，不允许"看起来成功"。
- `level=error` → `422 rejected`，附完整 `diagnostics`；UI 侧 `应用候选配置` 按钮同时置灰（双重拦截，不靠单点）。

实测（`ui-broken.yaml` = `proxies: [ {`）：

```
POST /host/config/apply → 422 {"result":"rejected","error":"候选配置存在 ERROR，禁止提交",
  "diagnostics":{"level":"error","findings":[{"severity":"ERROR","code":"config_unparsable",
  "message":"配置无法解析…yaml: line 1: did not find expected node content"}]}}
```

#### 9.10.3 实机结果

- Go 单测：73 PASS / 0 FAIL（新增 `config_candidate_test.go` 8 条）。
- `test-config-ui.ps1`：**11/11 PASS**，证据 `docs/windows/config-tx-20261212-163115.json`。
  CFG3 语义随新门槛改写：非法 YAML 现在由 Host 以 422 拒绝（不再进事务），断言改为 `apply_code=422 & result=rejected & 活动配置 sha 不变 & last-good sha 不变`（实测 `sha_equal=True lg_equal=True`）。
- 界面人工验证（17998 实例，`--no-open --no-tray`）：
  - 候选成功：`docs/windows/cfg-candidate-ok.png`（216 B / sha256 前缀 / `OK` + 1 条 INFO "dns.enable=false" / "候选已载入 ≠ 配置已提交"）。
  - 诊断 ERROR：`docs/windows/cfg-candidate-error.png`（红色 ERROR 块 + 按钮置灰）。
  - 事务面板：`docs/windows/cfg-transaction-panel.png`（显示 `cfg-rollback-…` → `COMMITTED · rolled_back_to_last_good`、`回退:写入 last-good 522348 字节 4ms`、`回退:验证 mixed_port=17890 317ms`、last-good 510 KB、20 条历史备份）。

#### 9.10.4 未验证 / 风险

- 打包后的 **WebView2/PyQt 原生窗口**只验证到 HTTP 层与浏览器访问的 `--no-open` Host，**原生窗口里的候选卡尚未人工点过**（与 9.9.5 的"出口"按钮同一类待办）。
- 候选目录继承 `C:\ProgramData\SiphonGe` 的 `Users:(OI)(CI)(M)`：**任何本机用户可替换候选文件内容**。服务端能保证"路径在候选目录内、非 reparse、是普通 .yaml"，但**不能保证来源可信**；候选进入事务后仍要过内核解析 + 真实出网验证 + 失败回滚，故定为残留风险而非阻塞项。
- `recovery_blocked` 分支仍只有代码路径与 UI 展示，未人为制造未完成事务做真机复现（风险高，留待发布前专项）。

### 9.11 提交 2 安全修复（candfix1）

#### 9.11.1 已修（已验证）

**P1-1 候选文件 TOCTOU。** 之前 `validateCandidatePath` 校验完、事务再 `os.ReadFile`，中间候选目录是 Users 可写，存在"校验 A、执行 B"的窗口。现在：

1. `readCandidateLocked` 用 `CreateFile(... FILE_SHARE_READ, FILE_FLAG_OPEN_REPARSE_POINT)` 打开——别人**不能写、不能删**（共享冲突），只能读；句柄上再做 reparse/普通文件/大小检查。
2. 从同一句柄读完内容，`snapshotCandidate` 落到 `<state>\tx-snapshots`（`icacls /inheritance:r` + SYSTEM/Administrators F，**Users 无任何权限**）。
3. 结构校验、DNS 诊断、写入活动配置、事务 SHA 全部用这份快照；提交/试运行后删快照，失败保留取证。
4. 事务请求新增 `sha256`（Host/UI 传"诊断时那份内容"的 sha），不一致直接 FAILED。

实机（`race-test.yaml` 先在 sha 下暂存、再改内容后应用）：

```
result=failed
detail=候选内容在诊断后发生变化（诊断 sha=cf35c0559291d45d，当前 sha=e836fecada054dc2），拒绝执行
```

**P2 候选名唯一性。** `stage_candidate` 改 UUID4 前缀，禁止覆盖已有候选。
**P2 WebUI HTML 注入。** `cfgDiagList / cfgCandidateHtml / cfgPanelHtml` 全部动态字段经 `esc()` 再进 innerHTML（诊断文案、字段名、建议、事务 id/phase/result/error、步骤名与详情、recovery reason、last-good 路径、备份名/时间、cfg.error）。

测试：Go 单测 72 项全 PASS（新增 sha 不符拒绝、快照落盘一致）；`test-config-ui.ps1` **12/12 PASS**（`config-tx-20261212-164341.json`，新增 CFG11 sha 竞态）；部署 candfix1 后 `-ctl status` 正常。

#### 9.11.2 未修：P1-2 IPC 与 Host 身份（需要拍板）

现状（如实）：`grantUsersAccess` 仍给 IPC 目录 Users 组 Modify；`_trusted()` 只校验可伪造的 `X-Siphon-UI: 1`，实例令牌写在页面里，任何本机进程都能读到。

我**没有**直接改 ACL，原因：Service 的 IPC 必须"无人登录也能独立运行"，而"授权交互用户 SID"需要会话级别的安全设计（WTS 会话变更 → 重新授权/撤销旧会话），改错会把自己锁在门外且当前环境无法验证多用户场景。候选方案：

- Service 启动与 `WM_WTSSESSION_CHANGE` 时用 `WTSQueryUserToken(consoleSession)` 取交互用户 SID，将 IPC 目录/Socket 的 DACL 收敛为 SYSTEM + Administrators + 该 SID；注销/切换时撤销旧 SID、授权新 SID；无交互会话时只保留 SYSTEM/Administrators（Service 照常运行，UI 连不上而已）。
- Host 变更接口不再依赖页面令牌，改为"同用户令牌"：Host 用 `ImpersonateNamedPipeClient` 语义的等价物在 HTTP 层做不到，实际落地要换 Named Pipe（或校验 `GetExtendedTcpTable` 中连接属主 PID 的 SID）。
- 这一步涉及产品形态选择（HTTP+Header 够不够、要不要提前上 Named Pipe），按你的要求先报告，不自行做不可逆决定。

#### 9.11.3 仍未验证

- 打包后 WebView2/PyQt 原生窗口里的候选卡/事务面板仍未人工点击（同 egress1）。
- "诊断文本含 HTML 字符"的 DOM 级回归未做：当前 Service 诊断文案不回显 YAML 内容，候选文件名在 Host 已白名单化，转义按不可信输入处理但无对立样本证据。
- 多用户/注销/快速切换的 IPC 授权撤销：**未实现、未测试**。

### 9.12 P1-2 落地（A 方案：保留 HTTP IPC）+ 三轮补证（candfix2 / ipcacl1）

#### 9.12.1 第一层：IPC 授权收敛到「SYSTEM + Administrators + 当前控制台用户」

改动前实测：`C:\ProgramData\SiphonGe\control.sock` 是 `BUILTIN\Users:(I)(M)`——本机任意登录用户都能调 `/sysproxy/*`、`/config/transaction`，实例令牌拦不住这一层（它只保护 Host 的 HTTP）。

现在（`core/cmd/siphonge-svc/ipc_acl.go`）：
- `WTSGetActiveConsoleSessionId` + `WTSQueryUserToken` 取控制台会话用户 SID（无会话时留空，只授 SYSTEM/Admins，服务照常运行）；
- 目录先 `icacls /inheritance:r /remove:g *S-1-5-32-545 /remove:g *S-1-1-0 /grant:r SYSTEM/Admins F [/grant 用户 M]`，套接字再从已收紧的目录继承，`net.Listen` 后再按文件 ACL 精确重设；
- **回读 DACL 校验**：仍含 `BUILTIN\Users / S-1-5-32-545 / Everyone / Authenticated Users / INTERACTIVE` 或缺 SYSTEM/Administrators → 直接返回错误，IPC 不启动（失败关闭）。

实机证据（ipcacl1，16:54:55）：
```
control.sock  虚空终端\fan:(M)  BUILTIN\Administrators:(F)  NT AUTHORITY\SYSTEM:(F)
服务日志      IPC 就绪：C:\ProgramData\SiphonGe\control.sock（授权 SYSTEM/Administrators/S-1-5-21-2575678244-915807873-3316893827-1001）
```
普通用户 Host 连得上（`service_client.status()` 正常返回、12 项用例全过），Users 组已从 ACL 消失。

会话生命周期：`svc.AcceptSessionChange` + `case svc.SessionChange: refreshIPCAcl()`，登录/注销/快速切换时按新控制台用户重授权（同一 SID 不重复跑 icacls）。

#### 9.12.2 第二层：Host 变更接口按调用者令牌 SID 校验

`webui_host.py` 不再把 `X-Siphon-UI: 1` / 实例令牌当身份：
- `GetExtendedTcpTable` 按 (本地端口, 对端端口) 找到发起请求的 PID → `OpenProcessToken` → `TokenUser` SID；
- 只允许「Host 自身进程 SID / SYSTEM / Administrators」，解析失败一律 403（fail closed）；
- 环境变量 `SIPHONGE_HOST_ALLOW_SID` 仅用于测试/诊断，正式运行不设置。

实测（同机同用户 / 故意把允许列表改成不存在的 SID）：
```
allow-owner  code=200  name=47907c14518d49a8...-sidprobe.yaml
deny-bogus   code=403  {"message":"调用者身份不被允许","detail":"pid=26048 sid=S-1-5-21-...-1001 (不在允许列表)"}
```

#### 9.12.3 sha256 必填 + CFG11 改成真实竞态

- Host `config_apply` 现在要求 `sha256`（64 位十六进制）必填，空值/格式不对直接 400；诊断 ERROR 仍先于 sha 检查返回 422，路径越界仍 400。
- `test-config-ui.ps1` 的 CFG11 重写：暂存 A 记 shaA → **磁盘上把候选覆盖成 B** → 用 shaA 提交 → 断言 `result=failed`、文案含「发生变化」、活动配置 sha 不变。
- 三轮实机回归均 **12/12 PASS**（`config-tx-20261212-164825/165040/165506.json`），CFG11 证据：
  `shaA=2cee4aa809d8 shaB=cf35c0559291 code=200 result=failed sha_equal=True err=候选内容在诊断后发生变化（诊断 sha=2cee4aa809d84462，当前 sha=cf35c0559291d45d），拒绝执行`
- 快照目录 `state\tx-snapshots` 同步加了「显式移除 Users + 回读 DACL」；实测非管理员读该目录已被拒绝（`Access is denied`）。

#### 9.12.4 XSS：DOM 级证据（不是只改代码）

构造能回显到诊断里的恶意值（DNS 加密解析器用域名形式触发 `dns_doh_hostname_without_bootstrap`）：
```
dns.nameserver: https://<img src=x onerror=alert(1)>.example/dns-query
```
真实 UI（17990 控制台，本地/剪贴板页签 → 暂存为候选）渲染结果：
- `document.querySelectorAll('img[src="x"]').length = 0`（未生成元素）
- `document.body.innerText` 含 `<img src=x onerror=alert(1)>.example`（作为文本显示）
- 无弹窗（页面后续交互正常），WARNING 卡仍允许「应用候选配置」（WARNING 需确认，符合设计）
- 截图：`docs/windows/cfg-diag-xss-as-text.png`、`cfg-candidate-warning.png`

#### 9.12.5 仍未验证 / 风险（如实）

- **多用户实机验证缺位**：本机只有 `虚空终端\fan` 一个交互账户，无法用第二个低权账户真实发起连接来验证「被拒绝」。目前证据是 ACL 回读 + 代码路径 + 故意错配允许列表的 403。
- 会话切换只在代码层接了 `SERVICE_CONTROL_SESSIONCHANGE`，**没有做注销/切换的实机演练**（需要真实注销当前用户）。
- 打包后的 WebView2/PyQt 原生窗口里候选卡/事务面板仍未人工点击（同 egress1、candfix1）。
- `recovery_blocked` 真机强制复现仍未做；`-ctl`（管理员 CLI）走 IPC 时依赖 Administrators ACE，只做了 ACL 回读，未单独跑 CLI 用例集。

#### 9.12.6 补证过程中挖出三个真 bug（已修，均在 ipcacl5）

这一轮不是"再加一道检查"，而是有三处代码在**假装防护**，实测才暴露：

1. **`runningElevated()` 对 LocalSystem 返回 false。**
   UAC 的 TokenElevation 只对交互式管理员有意义；服务以 SYSTEM 运行时该值是 0，
   于是 `ensureTxSnapshotDir()` / `store.ensure()` 里"提权才收紧 ACL"的分支被静默跳过。
   实测症状：服务是 SYSTEM，`state\tx-snapshots` 仍是 `BUILTIN\Users:(I)(OI)(CI)(R)`。
   修法：`runningElevated()` 增加"令牌用户 == S-1-5-18 视为提权"。

2. **`store.ensure()` 每次配置事务前执行 `icacls <state>\* /reset /T`，把子目录 ACL 打回继承。**
   快照目录原先放在 `state\tx-snapshots`，前一次收紧过的 ACL 会被下一次事务的 reset 抹掉，
   Users 又能读到失败事务留下的快照（里面是候选配置原文，可能含订阅凭证）。
   修法：快照目录移出 state，改为 `C:\ProgramData\SiphonGe\tx-snapshots`（`txSnapshotDir()` 的父目录取
   `filepath.Dir(store.dir)`），不再受 reset 影响；启动时与每次事务前都收紧并回读校验。
   旧的 `state\tx-snapshots`（含本轮 7 个测试快照）已清理。

3. **Service 侧 `/config/transaction` 之前允许空 sha256。**
   Host 层堵住了，但直连 IPC（管理员 CLI）仍能"诊断 A、执行 B"。现在 Service 也强制要求，
   由 `normalizeTxSHA()` 统一校验（空/长度≠64/非十六进制一律 400），并加了单测 7 组断言
   （`TestNormalizeTxSHA`）。

实机证据（ipcacl5，17:00）：
```
icacls C:\ProgramData\SiphonGe\tx-snapshots   →  Access is denied（非管理员）
icacls C:\ProgramData\SiphonGe\control.sock   →  用户 SID:(M) + Administrators:(F) + SYSTEM:(F)
test-config-ui.ps1                            →  12/12 PASS（config-tx-20261212-170036.json）
Go 单测                                        →  ok（含 TestNormalizeTxSHA / TestSnapshotCandidate*）
```
未验证：IPv6 回环的调用者识别代码路径已写（先 IPv4 表再 AF_INET6 表），但 Host 只监听 127.0.0.1，
没有真实的 ::1 连接可测，标为未验证而不是 PASS。


### 9.12.7 P1-3 收口：精确 DACL + 两个新发现的真问题（aclx2）

**P1-3 已按审核意见改成"整份重建 + 回读逐条校验"，不再用 icacls 打补丁。**

- `setExactDACL()`：`ACLFromEntries` 构造条目 → `SetNamedSecurityInfo(DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION)`。
  旧版本用 icacls 留下的任何显式 ACE（不只是 Users/Everyone）都会被整份丢弃。
- `readDACL()`：`GetNamedSecurityInfo` + `GetAce` 逐条枚举，遇到非 `ACCESS_ALLOWED_ACE_TYPE` 直接判定失败（Deny/审计 ACE 一律不接受）。
- `verifyExactDACL()`：主体必须在白名单内；`mask &^ want != 0` 即"权限超出预期"；缺主体也失败。
- 目录对交互用户只给 `FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE`；套接字只给 `FILE_GENERIC_READ | FILE_GENERIC_WRITE`（不含 DELETE）。
- 快照文件自身也走 `hardenSnapshot()`（写失败就删快照并返回错误），不再只保护父目录。
- 单测 `TestExactDACLWhitelist` 覆盖 5 组：期望通过 / 多一个 Users 主体 / 权限超出 / 缺主体 / 旧补丁遗留显式 ACE 被整份清除；提权下真实 ACL 运行 `--- PASS`。

**新问题 P1-4（真漏洞，已修）：Host 的调用者 PID 查错了方向。**

`_tcp_owner_pid(server_port, client_port)` 按 `LocalPort=17988, RemotePort=客户端端口` 匹配，
命中的是**服务端那一行**——属主永远是 Host 自己（python.exe，SID 就是当前用户），于是
"调用者身份校验"对任何本机进程都放行。实测（临时标准账户 `sgtmp01`）：

```
修复前：GET / = 200，拿令牌后 POST /host/config/stage = 200（真的写进了 candidates）
修复后：POST /host/config/stage = 403
        detail = pid=16596 sid=S-1-5-21-...-1020 session=1 (不在允许列表)
```

修法：查客户端那一行（`LocalPort=客户端端口, RemotePort=17988`），并加**会话门**——
对端进程的 `ProcessIdToSessionId` 必须与 Host 相同。这样即便有人让本机代理
（本产品自己的 17890、Core 以 SYSTEM 跑在 session 0）替他转发到 127.0.0.1，也过不去：

```
经 http://127.0.0.1:17890 转发：403  pid=26552 sid=- session=-1 (无法确定调用者身份)
```

**新问题 P1-5（自己踩出来的）：套接字和共享数据放同一个目录，重建 ACL 会误伤。**

`newIPCServer` 用 `filepath.Dir(sockPath)` 当"要收紧的目录"，套接字原先就在
`C:\ProgramData\SiphonGe\control.sock`，于是整份重建根目录 DACL 时把 `candidates` / `logs`
的继承链一起切断，Host 暂存直接 `400 候选目录不可用（...）：[WinError 5] 拒绝访问`，
`test-config-ui.ps1` 掉到 5/11。

修法：套接字迁到专用目录 `C:\ProgramData\SiphonGe\ipc\control.sock`，只对这个目录做精确 DACL；
共享根目录恢复为 `SYSTEM/Admins F + Users R`，`candidates` 显式 `Users M`（GUI 要写候选）、
`logs` `Users R`。安装脚本、Go 默认值、Host 客户端（含旧路径回退）三处同步。

**实机证据（aclx2，17:09–17:45）**

```
icacls C:\ProgramData\SiphonGe\ipc                 →  Access is denied（非管理员读不到 DACL，但可遍历）
icacls C:\ProgramData\SiphonGe\ipc\control.sock    →  SYSTEM:(F) + Administrators:(F) + fan:(R,W)
Get-Acl ipc 目录，控制台用户                        →  Traverse, ReadAttributes, Synchronize
Get-Acl control.sock，控制台用户                    →  Write, Read, Synchronize（无 Delete）
test-config-ui.ps1                                 →  12/12 PASS（config-tx-20261212-172958.json）
test-crossaccount.ps1                              →  10/10 PASS（crossaccount-20261212-174427.json）
test-session-acl.ps1                               →  10/10 PASS（session-acl-20261212-174510.json）
Go 单测（TestExactDACLWhitelist / TestNormalizeTxSHA）→ PASS
```

`test-crossaccount.ps1` 是入库脚本，自己建/删临时标准账户（随机口令只在内存，不写日志/JSON/仓库），
断言 X1–X10：标准用户身份、IPC 被拒、能开首页拿令牌、带真令牌变更 403、伪造令牌 403、
经本机代理转发 403、原用户同刻正常、账户删除、无 profile/注册表残留、套接字 DACL 无临时 SID。

**仍未验证（不写成 PASS）**

- 真实注销 A → 登录 B / 快速切换 A↔B 的会话事件演练：会中断当前交互会话，必须人工配合。
  `build/test-session-acl.ps1` 已备好，切换后以管理员运行即可核对 S2–S10（当前同会话基线 10/10）。
  `refreshIPCAcl()` 的有界重试（5×300ms，连续两次一致才落盘）本身只有代码与基线证据。
- IPv6 回环（`::1`）的调用者识别路径仍无真实连接可测（Host 只监听 127.0.0.1）。

**已知边界（写清楚，不假装解决）**

- 同一用户下被入侵的进程仍能模拟合法调用者——这是普通用户权限模型的固有边界。
- 实例令牌不是安全身份：它只挡"浏览器里随便一个网页"，真正的身份判定靠套接字 DACL + 对端令牌 SID + 会话号。
- PID 复用竞态：查表到取令牌之间理论上可能被复用；当前用"连接四元组 + 会话号 + SID"三层收窄，残余风险记为 R-07。



### 9.12.8 两个 P1 的失败关闭修复（aclx3）

**P1-A：Host 会话校验的"取不到就放行"已改为失败关闭。**

原实现 `same_session = (sess < 0 or mine < 0 or sess == mine)` 把"会话号取不到(-1)"
当成匹配。现在把判定抽成纯函数 `peer_decision(sid, peer_session, own_session, allowed)`：

```
sid 为空            → 拒绝（无法确定调用者 SID）
peer_session < 0    → 拒绝（无法确定调用者会话）
own_session  < 0    → 拒绝（无法确定 Host 会话）
sid 不在允许列表    → 拒绝
peer != own         → 拒绝
其余                → 允许
```

`caller_sid_allowed()` 只负责取事实（四元组 → PID → TokenUser SID / 会话号），判定全部交给纯函数。
`SIPHONGE_HOST_FAULT=peer-pid,peer-sid,peer-session,own-session` 是**只会更严格**的故障注入，
用来在真实 HTTP 层证明"身份取不到时一定 403"。

单测 `build/test_host_peer.py`：14/14 PASS（7 组纯判定 + 7 组打桩判定链）。

真实 HTTP 层（Host 17988，fan 身份，同一进程不同故障开关）：

```
N0 无故障                        → 200（对照，staging 正常）
F1 合法 SID + Host 会话取不到    → 403 pid=11456 sid=...-1001 session=1 own=-1 (无法确定 Host 会话)
F2 合法 SID + 调用者会话取不到   → 403 pid=11456 sid=...-1001 session=-1 own=1 (无法确定调用者会话)
F3 合法 SID + SID 取不到         → 403 pid=11456 sid=- session=1 own=1 (无法确定调用者 SID)
F4 PID 取不到                    → 403 pid=- sid=- session=-1 own=1 (无法确定调用者 SID)
```

**P1-B：Service 会话 ACL 连续确认失败后不再使用不稳定的 SID。**

`refreshIPCAcl()` 改为：

```go
sid, stable := stableSID(ipcSIDReader, 5, 300*time.Millisecond)
if !stable {
    log.Printf("session_acl_unstable：... 临时只保留 SYSTEM/Administrators")
    sid = ""                       // 不使用"最后一次读到的值"
}
... hardenIPC(..., sid)
if !stable { scheduleSessionRecheck() }   // 后台 2s×5 重新核对，稳定后恢复授权
```

- `stableSID(read, rounds, gap)` 是纯函数（5 轮、每轮读两次、两次一致才采用），
  这样 A,A / A,B,B / A,B,C,D,E / A,空,空 这些时序都能确定性测，不依赖人工快速切换。
- `ipcSIDReader` 是 `activeConsoleUserSID` 的间接引用，测试可替换。
- 不稳定时 DACL 立即收紧为 SYSTEM+Administrators（`hardenIPC(dir, sock, "")`），
  旧用户 ACE 被整份丢弃，不会因为重试失败留在 ACL 里。

`TestStableSID`：5 组时序断言 + 一条真实 ACL 断言（空 SID 稳定 → 目录只有 SYSTEM/Admins 两条 ACE）。PASS。

**任务三：TCP 连接映射加固。**

`_tcp_owner_pid(client_addr, client_port, server_addr, server_port)` 现在要求：

- 匹配 `LocalAddr/LocalPort` = 客户端、`RemoteAddr/RemotePort` = Host（IPv4 用 `inet_aton` 字节比 `struct.pack("<L", dwLocalAddr)`；IPv6 用 `inet_pton` 比 `ucLocalAddr`）；
- `dwState == MIB_TCP_STATE_ESTABLISHED(5)`；
- 匹配结果去重后必须**恰好一个 PID**，0 条或多条都返回 0（拒绝，不猜）。

PID 复用竞态（R-07）保留为已知风险，不宣称"彻底解决"。

**回归（aclx3，17:51–17:55）**

```
test_host_peer.py（unittest）    →  14/14 OK
Go 单测                          →  TestExactDACLWhitelist / TestStableSID / TestNormalizeTxSHA PASS
test-config-ui.ps1               →  12/12 PASS（config-tx-20261212-175229.json）
test-crossaccount.ps1            →  10/10 PASS（crossaccount-20261212-175414.json）
test-session-acl.ps1             →  10/10 PASS（session-acl-20261212-175447.json）
故障注入 N0/F1–F4                →  200 / 403×4（上面原文）
```

**仍未验证（不写成 PASS）**

- 真实注销 A → 登录 B、快速切换 A↔B 的会话事件演练：会中断当前交互会话，需人工配合；
  `stableSID` 的时序已用纯函数覆盖，但"SCM 真的发出 SESSIONCHANGE 且 WTS 状态按预期演进"没有实机录像。
- IPv6 `::1` 的调用者识别：Host 只监听 127.0.0.1，没有真实连接可测（代码路径已按四元组写）。
- 无交互会话（开机未登录）时只授 SYSTEM/Admins：靠代码路径与 `hardenIPC(dir,sock,"")` 的 ACL 断言，
  没有"真实开机未登录"场景的抓取。


### 9.12.9 aclx4（基线 f3e4dd8）：P1-C 失败关闭 + P1-D 代次串行化

**改动**

1. `commitSessionACL(gen, sid)` 成为唯一 DACL 写入入口：`ipcACLMu` 互斥 + `sessionGen` 代次校验，代次过期的任务在写入前被丢弃（`errStaleSessionGen`）。
2. 失败关闭三级：新会话 DACL 写入失败 → 立即尝试收紧为 SYSTEM/Administrators；收紧也失败 → `closeIPCForUsers()` 关闭监听并删除套接字文件；恢复成功且 `verifyExactDACL` 回读通过 → `session_acl_recovered`。
3. 日志三态落地：`session_acl_update_failed` / `session_acl_closed` / `session_acl_recovered`，只有真实回读通过才报 closed/recovered；`lastIPCSID` 不再单独承担"已撤销"的语义。
4. 四个故障注入点：`ipc-acl-dir-fail`、`ipc-acl-sock-fail`、`ipc-acl-dir-read`、`ipc-acl-sock-read`（复用 `fault.point`）。
5. Host 侧抽出 `_row_matches_v4` / `_row_matches_v6` / `select_owner_pid`，TCP 四元组解析补齐独立单测。

**证据**

```
Go 单测（提权）            →  TestExactDACLWhitelist / TestStableSID / TestCommitSessionACLGeneration /
                              TestACLGenerationMonotonic / TestCloseIPCForUsersState / TestNormalizeTxSHA 全 PASS
test_host_peer.py          →  22/22 OK（原 14 + TCP 四元组 8）
故障注入 ipc-acl-dir-fail  →  服务启动 "IPC 启动失败（GUI 将无法控制服务）: 故障注入 ipc-acl-dir-fail"，
                              -ctl status 连接被拒（actively refused）；删除注入重启后 build_version=aclx4、IPC 恢复
test-config-ui.ps1         →  12/12 PASS（config-tx-20261212-180331.json）
test-crossaccount.ps1      →  10/10 PASS（crossaccount-20261212-180542.json）
test-session-acl.ps1       →  10/10 PASS（session-acl-20261212-180543.json）
```

**仍未验证（不写成 PASS）**

- 真实注销 A → 登录 B / 快速 A↔B 的 SCM 事件序列：会中断当前交互会话，仍需人工演练；A→B 旧任务覆盖、A→B→C 等时序由 `TestCommitSessionACLGeneration` 用可注入 ACL 桩确定性覆盖。
- "收紧失败 → closeIPC"分支：单测覆盖状态位与套接字删除，真实 SCM 触发路径无实机录像（启动路径的 `ipc-acl-dir-fail` 注入只证明注入点生效）。
- IPv6 `::1` 真实连接、开机未登录场景：同前，未变。

### 9.12.10 aclx5（基线 28fe149）：P1-E 恢复授权窗口 + P1-F 重试丢失

**改动**

1. **P1-E 先授权、后开放**：`newIPCServer(h, sockPath, userSID)` 改为接收显式 SID，不再自己调 `activeConsoleUserSID()`；`reopenIPCIfClosedLocked(sid)` 只用本轮已确认的 SID。顺序固定为：建目录 → 写并回读目录 DACL → listen → 写并回读套接字 DACL；套接字阶段失败会关监听、删套接字、把目录收回 SYSTEM/Admins。
2. **P1-E 统一入口**：`commitCloseOrReopen` 不再"先开监听再补 ACL"；监听不存在时一律走 `newIPCServer`（已确认 SID），监听已存在时只重写 DACL；全过程持 `ipcACLMu` + generation 校验。
3. **P1-F generation-aware 调度器**：去掉全局 `rechecking` 布尔，改成 `recheckGen` + `recheckRun` 的单一调度器；新代次只更新"最新待处理"，旧任务退出不会吞掉新请求；每轮重试前核对 `sessionGen`，过期立即让位。
4. 新增进程内故障注入开关 `setFaultOverride`（仅测试用），让四种 ACL 故障可以在"会话切换路径"触发，而不只是启动路径。

**证据**

```
Go（提权）→ 全绿：
  TestExactDACLWhitelist / TestStableSID / TestNormalizeTxSHA
  TestCommitSessionACLGeneration / TestACLGenerationMonotonic / TestCloseIPCForUsersState
  TestRecheckOnceRespectsGeneration（A→B→C 只有 C 能写）
  TestRecheckSchedulerKeepsNewestRequest（A 在跑时 B 不丢）
  TestIPCCloseAndReopenRealListener（真实监听：关闭后不可连、重开后立即可连）
  TestSessionSwitchFaultRealIPC（会话切换注入 sock-read：收紧也失败 → 监听关闭、
    套接字被删、目录只剩 SYSTEM/Admins；解除注入后只恢复当前确认 SID，无其它 SID 残留）
Host：test_host_peer.py 22/22
回归：config-tx 12/12（181412）、crossaccount 10/10（181556）、session-acl 10/10（181557）
部署：build_version=aclx5，service RUNNING，IPC 就绪
```

**仍未验证**

- 真实注销 A → 登录 B / 快速 A↔B 的 SCM 事件序列：仍需人工演练（会中断当前会话）。
- IPv6 `::1` 真实调用者、开机未登录场景：同前。

### 9.12.11 aclx6（基线 25fee65）：P1-G 撤权关连接 + P1-H 实例同步 + P1-I 单一事务

**改动**

1. **P1-G**：`closeIPCForUsersLocked` 改用 `ipcSrvRef.srv.Close()`（关 listener + 终止所有活跃 HTTP 连接），不再只关 listener；已建立的连接会立即断开，旧会话无法继续调用接口。
2. **P1-H**：新增 `handler.setIPCServer()`，关闭时把 `h.ipc` 置 nil、重建时指向新实例；`shutdown()` 读到的始终是当前实例，不会关旧实例、删新实例的套接字。
3. **P1-I**：新增 `commitSessionAuthorization(gen, sid)` 作为唯一事务入口——同一把锁 + 同一代次；监听在跑就只写一次 ACL，写/回读失败立即 `closeIPCForUsersLocked`（关监听 + 关连接 + 删文件）；监听不在则按已确认 SID 先授权再 listen。`recheckOnce` 不再先写 ACL 再独立重建（去掉重复写入与"失败不关闭"的路径）。
4. 测试补强：`TestRecheckSchedulerKeepsNewestRequest` 改为同步屏障（A 阻塞在重试中，B 才到达），严格证明旧任务不吞新代次。

**证据**

```
Go（提权）全绿：
  TestIPCCloseAndReopenRealListener → 启动可连、h.ipc 指向实例；
    关闭后文件删除、连接被拒、已建立连接被终止（非超时）、h.ipc==nil；
    重建后可连且 h.ipc 指向新实例
  TestCommitAuthorizationClosesListenerOnACLFault → 运行中注入 sock-read：
    返回错误、监听关闭、套接字删除、不可连接
  TestRecheckOnceRespectsGeneration / TestRecheckSchedulerKeepsNewestRequest（同步屏障）
  其余（ExactDACL / StableSID / CommitSessionACLGeneration / Monotonic /
    CloseIPCForUsersState / NormalizeTxSHA / SessionSwitchFaultRealIPC）全 PASS
Host：test_host_peer.py 22/22
回归：config-tx 12/12（182042）、crossaccount 10/10（182225）、session-acl 10/10（182226）
部署：build_version=aclx6、service RUNNING
```

**仍未验证**：真实注销 A→登录 B / 快速 A↔B 的 SCM 序列（人工演练）；IPv6 `::1`、开机未登录。

---

## 9.12.12 aclx7：P1-J 会话切换轮换实例 + P1-K 停止态不可恢复

**构建**：`build_version=aclx7`，`bin\siphonge-svc.exe` 8,477,184 B，SHA256 `78B1544F451F434FBBB45899BAB8313629898EBA0578BAD83257F47A3E18E74E`。

**改动**

1. **P1-J（会话 SID 变更必须让旧实例与旧连接一起失效）**
   - `commitSessionAuthorization(gen, sid)` 成为唯一授权事务：锁内先查 `serviceStopped()` 和代次；`ipcSrvRef != nil && sid != lastIPCSID` 时先 `closeIPCForUsersLocked()`（`srv.Close()` 关 listener + 终止全部活跃连接 + 删套接字 + `h.ipc=nil`），再由 `reopenIPCIfClosedLocked(sid)` 按**新确认 SID** 重建：先写目录/套接字 DACL 并回读校验，通过后才 `listen`。
   - `refreshIPCAcl()` 主路径改走同一事务（不再直接调用 `commitSessionACL`）；监听关闭状态下也由该事务负责重建，主路径与后台 `recheckOnce()` 共用同一入口。
   - `commitSessionACL` 降级为"只写一次 DACL 的内部原语"，注释明确禁止用于会话切换（生产已无调用方，仅单测验证加锁 + 代次）。
   - 失败语义：ACL 写/回读失败且监听在跑 → 立即关闭监听与连接，不报 `session_acl_recovered`、不更新 `lastIPCSID`；重建失败 → 保持 IPC 关闭，不恢复旧 SID。
   - 同一 SID 且授权未变 → 只幂等写一次 ACL，不轮换实例、不断连接。
2. **P1-K（shutdown 与后台恢复的竞态）**
   - 新增 `ipcStopped`（atomic）+ `serviceStopped()`；`ipcShutdown(reason)`：先置 stopped → `bumpSessionGen()` 作废在跑的代次 → 进 `ipcACLMu` 关闭实例与连接。
   - `shutdown()` 在 `h.mu` 内只置 `stopped=true` 并取 `cmd`/`egress`，**释放 h.mu 后**才调用 `ipcShutdown`，不再持 `h.mu` 等 `ipcACLMu`（锁顺序固定 `ipcACLMu → h.mu`，反向不存在）。
   - `reopenIPCIfClosedLocked()` 入口查 `serviceStopped()`；`setIPCServer()` 改为返回 `bool`，Service 已停止时拒绝注册；`newIPCServer` 成功后若注册被拒，立刻关 listener、删套接字并返回 `errServiceStopped`，不留孤儿 Listener。

**测试（提权，真实 DACL + 真实 AF_UNIX Listener）**

```
TestSessionSwitchRotatesConnections（P1-J，新增）
  同 SID → 实例指针不变（不无故轮换）
  A→B  → 旧实例被替换；A 已建立的连接读操作返回非超时错误（被终止，非仅拒绝新连接）
         新连接可连；套接字 DACL 回读只含 SYSTEM/Administrators/S-1-5-32-545
  B→C  → B 的连接被终止；最终 DACL 只含 SYSTEM/Administrators/当前控制台 SID
TestShutdownBlocksBackgroundRecovery（P1-K 时序一，新增）
  后台 probe 阻塞在同步屏障内 → ipcShutdown → 放行
  断言：ipcSrvRef==nil、h.ipc==nil、套接字文件不存在、新连接失败、shutdown 3s 内返回（不死锁）
TestShutdownDuringReopenNoOrphan（P1-K 时序二，新增）
  后台已持 ipcACLMu 卡在"授权→reopen"之前 → shutdown 先置 stopped 再抢锁 → 放行
  断言：不产生孤儿 Listener、h.ipc==nil、套接字删除、不可连接、不死锁
```

**race detector（本机 gcc 13.2.0 / cgo 可用）**

```
go test ./cmd/siphonge-svc/ -race -run '<14 项 IPC/ACL 用例>'  → ok 3.857s，DATA RACE=0
go test ./cmd/siphonge-svc/ -race -gcflags=all=-d=checkptr=0  → ok 5.829s，DATA RACE=0
```

首次 `-race` 暴露出 14 处竞争，全部落在"测试替换桩变量 ↔ 后台 goroutine 读取桩"：
`hardenIPCFn`、`recheckProbe`、`recheckPause`、`recheckAttempts` 由测试直接赋值，而后台 `recheckLoop` 正在读。
生产路径不写这些变量（只有测试写），但为了让 race 报告干净、并证明后台任务与关闭/重建的同步正确，测试侧引入 `waitRecheckIdle()`：
以 `recheckMu` 的释放-获取作为同步点（loop 退出前最后一次持锁写 `run=false`），替换/恢复桩前后都等待调度器空闲；`TestRecheckSchedulerKeepsNewestRequest`、`TestSessionSwitchFaultRealIPC`、两个停止态用例的 cleanup 先等 idle 再恢复。
**注意**：`-race` 默认开启 `checkptr`，全包跑会在既有 `tun_safe.go:129 adapterExists` 的 unsafe 指针转换上 `fatal error: checkptr: misaligned pointer conversion`（非本轮引入，与 IPC 无关）；因此全包 race 证据使用 `-gcflags=all=-d=checkptr=0` 取得，IPC 子集则用默认 checkptr 跑过。该 unsafe 问题已记录为后续清理项。

**回归（aclx7 已部署，服务 RUNNING）**

```
Go 单测（提权）        14/14 PASS
Host 单测              22/22 OK
config-tx  UI          12/12 PASS  → config-tx-20261212-184300.json
crossaccount           10/10 PASS  → crossaccount-20261212-184249.json
session-acl            10/10 PASS  → session-acl-20261212-184249.json
部署后 -ctl status     service RUNNING / core online / mixed 17890
```

**仍未验证**

- 真实注销 A→登录 B、快速 A↔B 的 SCM 事件序列（会中断当前交互会话，需人工演练）。
- 打包后人工点击验收、TUN 真机、IPv6 `::1`、开机未登录场景。

---

## 9.12.13 aclx8：lastIPCSID 并发安全（P1-L）

**构建**：`build_version=aclx8`，exe 8,476,160 B，SHA256 `9B2BE063D6C63D501E0C50DAAC51D6892E7DDA0E7341A0CC60EF484CC6F34879`。

**问题（GPT 审核 aclx7 指出）**：`refreshIPCAcl()` 里有一处锁外快速判断

```go
if stable && sid == lastIPCSID && ipcListenerAlive() { return }
```

而 `lastIPCSID` 会在 `hardenIPC()` 末尾被写（`lastIPCSID = userSID`）。主路径（SESSIONCHANGE）与后台 `recheckOnce()` 可能同时读写该字段，`ipcACLMu` 并不覆盖这次读取，属于真实数据竞争；aclx7 的 `-race DATA RACE=0` 之所以没暴露，是因为没有用例让两条路径同时触碰该字段。

**修复**

1. **删除锁外快速判断**（采纳 GPT 建议）：省一次幂等 ACL 写入没有收益，"同 SID 不轮换"已由 `commitSessionAuthorization()` 在 `ipcACLMu` 内依据可信实例状态完成；快速判断反而在事务外引入了一个无同步的状态读。
2. **`lastIPCSID` 改为 `atomic.Value`**：新增 `getLastIPCSID()` / `setLastIPCSID()`，`hardenIPC()` 的写入与事务内判断的读取都经这对函数，任意调用顺序都无竞争；会话判断仍只在事务内（持 `ipcACLMu`）进行，不与实例状态分开读。
3. 逐点核对 GPT 列出的 6 个位置：
   - `hardenIPC()`：只在**全部 DACL 写/回读成功后**才 `setLastIPCSID(userSID)`（失败不更新，保持原值），且用户 SID 为空时不写；
   - `refreshIPCAcl()`：不再读 `lastIPCSID`，直接进事务；
   - `commitSessionAuthorization()`：锁内用 `getLastIPCSID()` 判断是否需要轮换实例；
   - `reopenIPCIfClosedLocked()`：不读写 `lastIPCSID`（由 `newIPCServer → hardenIPC` 在授权成功后落值）；
   - `newIPCServer()`：同上，先授权再 listen；
   - 测试：`TestSessionSwitchRotatesConnections` 的 old/new 值改用 getter/setter 保存恢复。

**新增测试**

```
TestSessionStateConcurrentAccess（提权，真实 DACL + 真实 AF_UNIX）
  4 组并发：refreshIPCAcl() 与 recheckOnce(bumpSessionGen()) 同时跑，SID 固定为当前控制台用户
  断言：结束后若实例仍在跑 → 套接字存在、授权等于本轮 SID、且可连接（状态自洽）
  该用例必须在 -race 下运行才有完整意义
```

**证据（提权）**

```
go test ./cmd/siphonge-svc/ -race -run '<15 项 IPC/ACL 用例>'  → ok 4.624s，DATA RACE=0，15/15 PASS
go test ./cmd/siphonge-svc/ -race -gcflags=all=-d=checkptr=0    → ok 6.244s，DATA RACE=0，全包无 FAIL
```

**Windows 实际可运行范围（重要）**

- IPC/ACL 用例必须**提权**运行：`C:\Windows\Temp\pvipc` 被上一轮设成精确 DACL，非提权进程 `bind` 会报 `access permissions forbidden`（本轮实测 3 项失败：TestServiceStopAcksThenStops / TestServiceStopWithoutHook / TestStatusReportsMode），这不是回归，是权限前置条件。
- `-race` 需要 cgo（本机 MinGW gcc 13.2.0）；`-race` 默认开 `checkptr`，全包会在既有 `tun_safe.go:129 adapterExists` 的 unsafe 转换上 `fatal error: checkptr`（非本阶段引入），故全包 race 用 `-gcflags=all=-d=checkptr=0`，checkptr 合规另立任务。

**回归（aclx8 已部署，服务 RUNNING）**

```
Go 单测（提权）        15/15 PASS
Host 单测              22/22 OK
config-tx  UI          12/12 PASS  → config-tx-20261212-185101.json
crossaccount           10/10 PASS  → crossaccount-20261212-185051.json
session-acl            10/10 PASS  → session-acl-20261212-185052.json
```

**仍未验证**：真实注销 A→登录 B、快速 A↔B 的 SCM 序列（人工演练）；打包后人工点击、TUN 真机、IPv6 `::1`、开机未登录；checkptr 合规。

---

## 9.12.14 提交3：index.html 死代码清理（被遮蔽的假实现）

**范围**：只删 `SiphonGe-Windows/app/webui/index.html` 内一段 255 行（12,710 字符）的死代码；`git diff --stat` 显示 `1 file changed, 255 deletions(-)`，无其它改动。

**清理对象与引用检查**

```
$ grep -rn renderProfilesBody
app/webui/index.html:1103  renderProfilesBody(container, tabHeader);     ← 调用点（保留）
app/webui/index.html:1215  function renderProfilesBody(...) { ... }      ← 本次删除（旧内联实现）
app/webui/bridge.js:595    window.renderProfilesBody = function (...) {}  ← 真实实现（Host Bridge 注入）
```

- 内联定义是**完整旧实现**：用 `Math.random()` 造 `nodeCount`、写死 `usedGB/totalGB`、`'p' + Date.now()` 造 id、`triggerHotReload` 只弹提示，不接 Service；即"假导入逻辑"。
- 由于函数声明在当前作用域内优先于 `window` 属性，只要该声明存在，`renderProxies()` 里那个裸调用就永远走假实现，bridge.js 的真实实现（Service 候选/事务/热重载）被遮蔽。
- 引用面检查：`renderProfilesBody` 在 index.html 只有 1 处定义 + 1 处调用；无字符串拼接调用、无 `window.xxx` 动态调用、无事件绑定、无模板内插值；全仓 `.html/.js/.py/.json` 扫过，只有 bridge.js 的 `window.renderProfilesBody` 赋值（未改动）。
- 只删函数本体与其正上方三行注释；未触碰 `state.profileImportTab`、`state.profiles`、`triggerHotReload`、`syncChrome`、`showToast` 等公共状态与工具（均被其它路径使用）。
- 未改 DOM ID、事件绑定、Host Bridge 契约，未改 bridge.js / Go Service / IPC / Core / TUN / 配置事务 / 订阅接口。

**静态检查**

```
抽取内联 <script>（344..1920 行）→ node --check  → rc=0
grep renderProfilesBody → 只剩 1103 行的调用（解析到 window 版本）
```

**人工页面验收（Host 17988 + 服务 aclx8 运行中）**

| 项 | 结果 |
| --- | --- |
| 首页/概览加载 | 正常；系统代理 :17890、sg新加坡3 195ms、策略组 8 组、实时流量图 |
| 系统代理开关 | 点击一次 → 注册表 `ProxyEnable=0, ProxyServer=`；再点一次 → `ProxyEnable=1, ProxyServer=127.0.0.1:17890`，UI 回到"系统代理 :17890" |
| 节点列表 | 正常（70 节点、10 个策略组按钮、测速可用） |
| 订阅与配置 tab | 渲染 bridge 真实实现：「导入并热重载 / 重新拉取 / 上次导入 2026-12-12 02:50:35 · 64 个节点」；不再出现旧实现文案「解析并导入」 |
| 配置事务 UI | 粘贴非法 YAML → 候选卡 ERROR「配置无法解析，无法评估 DNS 依赖」+「应用候选配置」禁用 +「ERROR 禁止提交 · WARNING 需确认」；移除候选后恢复 |
| Activity | 正常（实时连接 1、分流规则 9263、运行日志 59） |
| Settings & WinTun | 正常（深浅主题、内核控制面 PID 15220、WinTun 参数、入站监听、External Controller & DNS） |
| Console Error | 本次会话无新增（`dev.logs` 里仅剩清理前 17998 旧页面的 ERR_CONNECTION_REFUSED 历史记录） |

截图（已入库）：`index-clean-overview.png`、`index-clean-activity.png`、`index-clean-settings.png`、`index-clean-candidate-error.png`。

**说明（如实）**：截图中曾出现 main 区域短暂空白，原因是内置浏览器标签在后台时 CSS `viewFadeIn` 动画被节流（`main.view-enter` opacity 停在 0），并非本次删除导致；把标签激活或去掉动画类后渲染完整，已用概览/Activity/Settings 三页对照确认。

**未验证**：打包版（PyQt6/PyInstaller）内的同一文件未重打包验收；真实订阅导入（网络下载 + 事务提交）本轮未执行（由 config-tx 12/12 覆盖服务端路径）。

### 9.13 WebView2 最小原生桌面壳验证（Rust + wry；未替换 PyQt6 Host）

**边界（按任务书）**：只验证四项 —— 原生窗口创建/显示/关闭、加载现有完整 WebUI、JS Bridge 双向通信、经现有 HTTP IPC 与 Service 通信。不引入 C#/.NET、不引入 WiX、不迁移 Named Pipe、不重写 Go Core、不改 `index.html` / `bridge.js` 业务逻辑、不删不替换 PyQt6 Host（新旧并行）、未实现的宿主写能力必须失败关闭。

**环境探测结论**

| 项 | 实测 |
| --- | --- |
| .NET | 未安装（`dotnet` 命令不可用） |
| WebView2 Runtime | 已装 **158.0.4370.61**（`C:\Program Files (x86)\Microsoft\EdgeWebView\Application`） |
| Rust | cargo 1.97.0；host `x86_64-pc-windows-msvc`，另有 `stable-x86_64-pc-windows-gnu` |
| MSVC | 无（`vswhere` / `cl.exe` / `link.exe` 均不存在） |
| MinGW-w64 | `C:\Program Files\mingw64\bin` |

**选型**：`tao` 0.30（窗口/事件循环）+ `wry` 0.47（WebView2）+ `windows-sys` 0.59（单实例互斥体、前台激活、消息框）+ `serde_json`，用 `stable-x86_64-pc-windows-gnu` 交叉编译。代码在 `SiphonGe-Windows\native\webview2-host\`：`src/main.rs`（窗口/事件/自检状态机）、`src/server.rs`（本地 HTTP 宿主）、`src/ctl.rs`（config 解析 + `-ctl` 调用）、`README.md`。

**两个硬约束（实测踩到）**

1. MinGW `ld` 按 ANSI 代码页处理路径，仓库根含中文（`D:\desktop\代理组件\...`）导致链接失败（`\xb4\xfa\xc0\xed...` 打不开）。解决：`--target-dir` 指向纯 ASCII 目录（`C:\Users\fan\AppData\Local\Temp\sg-shell-target`），源码仍留中文路径。
2. gnu 目标动态链接 `WebView2Loader.dll`（`objdump -p` 可见），缺失时进程静默退出、日志为空。解决：与 exe 同目录放置（165,336 B，取自 `webview2-com-sys-0.33.0\x64\WebView2Loader.dll`）。

**产物**：`siphonge-shell.exe` **835,584 B**（release：`opt-level="s"`、`lto=true`、`strip=true`、`panic="abort"`）。

**宿主实现要点**

- 本地 HTTP 宿主只监听 `127.0.0.1`（随机端口或 `--port`），静态文件从 `--webui` 读取并做 canonicalize 前缀校验防目录穿越；`__SG_HOST_TOKEN__` 替换为本次实例令牌（64 hex），页面从 `<meta name="siphon-token">` 读取。
- `/api/*`：要求 `X-Siphon-UI: 1`，注入 `Authorization: Bearer <secret>` 后反代到 `config.yaml` 的 `external-controller`，HTTP/1.0 语义流式透传，客户端断开即停。
- `/host/*`：GET 只读（ping/info/status/metrics/sysproxy/subscription/config/state），`POST /host/egress` 校验 `X-Siphon-Token`（常数时间比较）；其余写操作一律 **501**，文案说明"系统代理写入、订阅导入、配置提交等仍由 PyQt6 主机承担"。
- 导航白名单 `http://127.0.0.1:<port>`，其它 URL 交给系统浏览器打开并拒绝窗口内导航；新窗口请求同样外开并拒绝。
- 单实例 `Local\SiphonGeShellWebView2`（与 PyQt6 Host 的 `Local\SiphonGeConsole` 独立，可并行）。

**W1–W12 实测**

| 项 | 结果 | 证据 |
| --- | --- | --- |
| W1 窗口创建/显示/关闭 | 通过 | `1) initial iconic=True → 2) minimize iconic=True → 3) maximize zoomed=True 1550x926 → 4) restore 1294x858 → 5) resize 1100x720 @120,80 → 6) WM_CLOSE → 7) process exited` |
| W2/W3 完整 WebUI 渲染 | 通过 | `webview2-shell-overview.png`：`v1.19.0-SiphonGe`、内核在线 19ms、系统代理 :17890、出口已验证 506ms、sc新加坡3 176ms、策略组卡片；深色主题/Tailwind 布局完整 |
| W4 JS Bridge 双向 | 通过 | 日志 `ipc IN {"type":"shell-ping","href":"http://127.0.0.1:5309/","ts":...}`；自检 `bridge pong={"pong":true,"ts":1797074352116,...,"shell":true}` |
| W5 读 API | 通过 | `/api/configs|proxies|connections|memory|rules|providers/*|logs` 全 200 |
| W6 受控写 API | 通过 | `PUT /api/proxies/🚀节点选择 {"name":"🇯🇵日本节点"}` → **204**，`now` 由 `♻️自动选择` 变 `🇯🇵日本节点`；回切 → 204 恢复 |
| W7 订阅页 | 通过 | `webview2-shell-proxies.png`：Proxies & Profiles、7 个策略组 chips、节点卡片真实 Timeout；`/host/subscription` 返回 `configured:true, nodes:64, importedAt:2026-12-12 02:50:35` |
| W8 配置事务面板 | 通过 | `webview2-shell-config-tx.png`：「配置事务（Service 托管）」、`最近一次事务 cfg-20261212-185107-b8043af11e6d FAILED`、`last-good 510 KB`、历史备份 20 条；`/host/config/state` 200 且 `last_good_bytes=522348` |
| W9 reload 后桥接存活 | 通过 | `SELFTEST nav done → reload` → `page loaded` → `SELFTEST reload page loaded → bridge re-probe ok` → 再次 `ipc IN`，`/api/*` 继续成功 |
| W10 关闭壳不影响服务 | 通过 | 关闭后 `-ctl status`：`service.running=True pid=3312`、`core.running=True pid=15220`、`proxy_ours=True server=127.0.0.1:17890`；`shell_procs=0` |
| W11 服务不可用时失败关闭 | 通过 | 伪造 config（`127.0.0.1:19999`）+ `--svc C:\nonexistent\siphonge-svc.exe`：`/host/status` → `running:false, reachable:false, error:"缺少服务二进制…"`；`/api/configs` → **502** `内核未运行或不可达（127.0.0.1:19999）：… (os error 10061)`；界面红字「内核离线」（`webview2-shell-offline.png`） |
| W12 外部导航拦截 + 令牌校验 | 通过 | `nav DENY https://example.com/（仅允许 http://127.0.0.1:5309）`；`SELFTEST nav result {"href":"http://127.0.0.1:5309/","stayedLocal":true}`；无令牌 `POST /host/egress` → **403** `缺少实例令牌（只允许当前控制台窗口操作）` |

**过程中发现并修复的缺陷：启动即最小化**

现象：`Start-Process` 拉起后窗口为 `159x27, iconic=True`（位于 -25600 屏幕外），需外部 `ShowWindow(SW_RESTORE)` 才恢复。

定位：`window.window_handle()` 返回的 hwnd（`854058`）与 `EnumWindows` 枚举到的真实顶层窗口（`1050580`）不是同一个 —— WebView2 子窗口创建后句柄已失效；且首次 `ShowWindow` 发生在 WebView2 初始化完成前，会被随后的窗口调整覆盖。

修复（`src/main.rs`）：改用 `FindWindowW("Window Class", "SiphonGe · WebView2 验证壳")` 按类名+标题定位顶层窗口，并在「页面加载完成」与「2 秒后」各执行一次 `ShowWindow(SW_SHOWNORMAL) + SetForegroundWindow`。

修复后实测：`rect=1294x858, iconic=False`；日志 `force_foreground hwnd=0x1201da prev_visible=24 fg=1` → `retry force_foreground … fg=1`。

**未验证（如实）**：双击 exe 启动路径未单独复核（均为脚本拉起）；高 DPI 缩放未测；未在"移除 WebView2 Runtime"的机器上验证 fatal 分支。

**已知限制**：`/host/metrics` 仍是骨架（未接真实宿主指标）；写操作全部 501，本壳尚不能替代 PyQt6 Host 做主交付；无安装包、无签名、无自动更新。