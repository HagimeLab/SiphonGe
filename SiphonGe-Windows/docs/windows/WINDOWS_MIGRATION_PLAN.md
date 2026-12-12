# SiphonGe Windows 迁移方案（阶段 0）

原则：内核不动、WebUI 不动大手术、入口收敛，先把"能安装、能恢复"做出来，再换壳。

## 1. 模块保留 / 修改 / 废弃

| 模块 | 结论 | 理由 | 动作 |
| --- | --- | --- | --- |
| `core/`（Go Core） | **保留，不改** | 已通过 v2 真实样本与 TUN 验证；无 Go 工具链，改了也编不出来 | 只通过 CLI 参数与 HTTP API 驱动 |
| `core/cmd/siphonge-svc` + `siphonge-svc.exe` | **保留，接为主控制面** | 已具备 SCM、Job Object、AF_UNIX IPC、`-ctl` 八命令 | 不改二进制；宿主与安装器围绕它接线 |
| `app/webui/*` | **保留，作为唯一 UI** | 已修完前后端同步，是当前最高完成度资产 | 只加 token 头、模式开关、少量页面能力 |
| `app/webui_host.py` | **改造** | 认证、路径、进程管理有 P0；未来职责要缩到"窗口 + 静态 + IPC 客户端" | 本轮修 P0；阶段 1 后删除内核/系统代理/订阅执行代码 |
| `app/core_proc.py` | **改造后废弃** | 缺 `import sys`；按映像名杀进程 | 本轮修；阶段 1 后由 Service 接管，模块删除 |
| `app/main.py` / `window.py` / `theme.py` | **冻结，Alpha 1 后删除** | 与 WebUI 重复，且 PyQt6 只用于托盘 | 不再加功能；`webui_host.py` 的托盘复用 PyQt6 即可 |
| `app/core_client.py` | **保留为参考实现** | 内核 API 客户端逻辑清晰 | 阶段 3 把它的调用面搬进 IPC 客户端 |
| `app/monitor_stability.py` | **保留，改为读宿主** | 直连 `/api` 需要 secret | 改走 `127.0.0.1:17999/api/*` + token |
| `build/build.ps1` | **重写** | 入口错、配置泄露、无 add-data | 本轮重写 |
| `start-console.vbs` | **保留** | 无窗口启动的兜底 | 打包后改为启动 exe |

## 2. PyQt6 → WebView2 迁移

不一次性替换，走"共存 → 唯一 → 删除"：

1. **共存（当前）**：两套都能跑，但只对外发布 `webui_host.py` 入口。
2. **唯一（本轮完成后）**：`build.ps1` 只打 WebUI 宿主；PyQt6 界面仅源码保留，不再出现在产物里。
3. **原生窗口（阶段 2）**：
   - 首选 pywebview（Python，宿主语言不变，WebView2 内核，运行时已装）。窗口关闭 = 隐藏到托盘，`--app` 外部 Edge 进程彻底退役。
   - 若评审坚持 C#：RPC 协议已冻结，C# 只实现"窗口 + IPC 客户端 + 托盘 + 开机启动 + 通知"，WebUI 静态资源原样复用。
4. **删除（Alpha 1 后）**：删 `main.py/window.py/theme.py`，`core_proc.py` 随 Service 接管一并删除。

验收：打包产物内只有 `SiphonGe.exe`（宿主）、`bin\siphonge-core.exe`、`bin\wintun.dll`、`bin\config.yaml`(模板)、`_internal\webui\*`；不存在 PyQt6 五页界面入口。

## 3. WebUI Host → Desktop Host 迁移

分三步，每步都能独立回滚：

| 步 | 目标 | 关键改动 | 回滚 |
| --- | --- | --- | --- |
| H1 | 宿主可信化 | 实例 token、`is_relative_to`、精确 PID、路径 `frozen` 化、`SW_HIDE` | 保留旧 `webui_host.py` 副本 |
| H2 | 宿主瘦身 | `/host/kernel/*`、`/host/sysproxy` 改为转发 IPC；`/host/subscription/import` 下沉 Service | 开关 `--legacy-control` 恢复旧路径 |
| H3 | 宿主换壳 | pywebview 窗口 + 托盘合并；C# 可选替换 | 保留 `--edge-app` 启动模式 |

H2 的前置：Service 必须先能稳定托管内核（阶段 1 验收通过）。

## 4. Service 建设方案（基于已有 Go 实现）

不复写，只补齐产品必需项。按优先级：

1. **P0 接线**：确认 `-install` 注册参数（`-f`、`-api`、`-secret`、`-exe`、`-state`、`-tun-state`、`-ipc`）与 `%ProgramData%\SiphonGe` 目录；确认服务账户与 ACL。
2. **P0 状态统一**：`-tun-state` 指到 `%ProgramData%\SiphonGe\state\tun.state`，宿主读同一文件。
3. **P0 恢复**：Service 启动时先读 `sysproxy-state.json` 判断"上次是否由我们接管"，再决定是否恢复/重设；`-cleanup` 用于卸载。
4. **P1 IPC 安全**：AF_UNIX socket 文件 ACL 收紧到 `SYSTEM + Administrators + 当前登录用户`；服务端校验对端 SID；请求带 `version/requestId/timeout`；白名单命令（现有 8 条），禁止任意命令执行。
5. **P1 健康与退避**：`HealthMonitor` 5s 探活，连续 3 次失败按 1/2/4s 退避重启，最多 3 次后进 `failed` 并**停止改写网络**。
6. **P1 日志**：`%ProgramData%\SiphonGe\logs\{service,core}.log`，按 10MB × 5 轮转。
7. **P2 Named Pipes**：仅在装好 Go 1.27 后评估；需同时改 `ipc.go` 与宿主客户端。

> 若后续要改 Service 源码，唯一前置是安装 Go（当前 `go` 不存在）。在装 Go 之前，所有 Service 变更只能通过**安装参数与外部编排**完成。

## 5. 兼容性

| 项 | 策略 |
| --- | --- |
| Windows 10 1809+ / 11 | WebView2 Evergreen 运行时；无则安装器引导安装 |
| 无 WebView2 | 降级到 Edge `--app`（现有能力），功能不减 |
| 无管理员 | UI 可用，代理不可启（明确提示"需要服务未安装"） |
| 已有旧版 portable | 首次安装检测 `dist\` 与旧 `bin\tun.state`，提示迁移并备份 |
| 多用户 | 数据分 `%ProgramData%`（服务）与 `%LOCALAPPDATA%`（偏好），互不覆盖 |
| 之前装过 Clash Verge 等 | 系统代理备份策略必须"先读再写"，禁止盲写覆盖 |

## 6. 与既定架构的冲突（须评审，不自行决定）

1. **IPC 形态**：方案 = Named Pipes；现状 = AF_UNIX socket。改需 Go 工具链。
2. **Desktop Host 语言**：方案 = C#/.NET；现状 = Python，且无 .NET SDK。建议先 Python 换壳，协议冻结后再换。
3. **数据目录**：方案 = ProgramData + AppData；现状 = 全在 `bin/`。迁移会改变用户已有配置位置，需要一次性搬运 + 兼容读旧路径。
