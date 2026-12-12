# SiphonGe Windows 代码审计（阶段 0）

- 审计对象：`main` @ `0fb9cd7`，工作区干净
- 方法：逐文件读源码 + 静态定位 `文件:行` + 可执行复现；不引用历史报告做结论
- 结论：**当前是"能跑通的联调原型"，不是可分发的产品**。7 条 P0 中 5 条是分发前必须修，2 条是打包链路错误

## 1. 现有功能清单与实现位置

| # | 功能 | 实现位置 | 状态 |
| --- | --- | --- | --- |
| 1 | 控制台静态页（离线 Tailwind/Chart.js/Lucide） | `app/webui/index.html` + `vendor/` | 可用 |
| 2 | `/api/*` 反代内核并注入 Bearer | `webui_host.py:718-754` | 可用，流式已处理 10053 |
| 3 | `/host/*` 宿主控制面 | `webui_host.py:758-850` | 可用，**认证过弱** |
| 4 | 内核启停（UAC） | `webui_host.py:602-635`、`core_proc.py:64-79` | 可用，**按映像名杀** |
| 5 | TUN 开关状态落盘 | 参数 `-tun -tun-state bin/tun.state`（`:608`） | 可用，与 svc 文件名不一致 |
| 6 | 系统代理接管/备份/恢复 | `webui_host.py:218-340`（HKCU + WinINet 刷新） | 可用，**与 svc 双 owner** |
| 7 | 订阅导入（下载/拆块/干跑/备份/热重载/回滚） | `webui_host.py:343-598` | 实测可用，7 步完整 |
| 8 | 单实例 + 托盘 | `webui_host.py:853-1020` | 可用（互斥量 + 端口兜底） |
| 9 | 进程内存指标（WS/私有/峰值） | `webui_host.py:135-197`、`:779-785` | 可用，ctypes + 15s PID 缓存 |
| 10 | PyQt6 原生界面（五页） | `app/main.py`、`window.py`(21.6KB)、`theme.py`、`core_client.py` | 可用，**与 WebUI 并行第二套入口** |
| 11 | 打包（PyInstaller 绿色目录） | `build/build.ps1` | **坏的**（见 P0-5/6/7） |
| 12 | 稳定性/延迟监控脚本 | `app/monitor_stability.py`、`dns_relay.py`、`start-console.vbs` | 可用，直连 `/api` |
| 13 | Windows 服务（Go，已编译） | `core/cmd/siphonge-svc/*.go` → `core/bin/siphonge-svc.exe`(7.66MB) | **已具备**：SCM、Job Object、AF_UNIX IPC、`-ctl` 八条命令 |

## 2. 问题清单

严重度定义：P0 = 分发/安全阻断；P1 = 产品能力缺口；P2 = 体验增强。

### P0-1 `core_proc.py` 使用 `sys` 但未导入

- 位置：`app/core_proc.py:37`，`import` 段 `:8-15` 无 `sys`。
- 影响：源码运行与打包运行调用 `app_root()` 立即 `NameError: name 'sys' is not defined`。
- 触发路径：`main.py:57` → `resolve_launch()` → `app_root()`；`webui_host.py` 不经过该模块，所以 WebUI 侧看不出来。
- 修复：`import sys`；补一条 `python -c "import core_proc; core_proc.app_root()"` 冒烟。

### P0-2 静态文件路径用字符串前缀判断

- 位置：`webui_host.py:700-704`
  ```python
  target = (WEBUI / rel).resolve()
  if not str(target).startswith(str(WEBUI.resolve())) or not target.is_file():
  ```
- 影响：`/../webui_host.py` 解析为 `app/webui_host.py`，字符串以 `app\webui` 开头 → **通过校验，源码可读**。同理任何以 `webui` 为前缀的兄弟路径都可读。若将来在 `app/` 下放密钥文件（如 `webui_token.json`），直接泄露。
- 复现：`curl -s --path-as-is http://127.0.0.1:17999/../webui_host.py | head -3`
- 修复：`target.is_relative_to(root)`，越界返回 **403**（不是 404，避免把"存在但禁止"混成"不存在"），并对 `rel` 做一次 `unquote` 后再校验。

### P0-3 用映像名批量杀内核

- 位置：`webui_host.py:626` `taskkill /F /IM siphonge-core.exe`；`core_proc.py:76` 同；`core_proc.py:55-59`、`webui_host.py:115-132` 也用 `tasklist /FI IMAGENAME` 找 PID。
- 影响：同机另一个目录的 SiphonGe（或用户自建的同名内核）会被一起杀掉；多开时 PID 归属不确定。
- 修复：`taskkill /PID <pid> /T /F`；PID 必须来自"镜像完整路径 == 本实例 `bin\siphonge-core.exe`"的校验（`QueryFullProcessImageNameW`），校验失败拒绝操作。

### P0-4 宿主认证边界不足

- 位置：`webui_host.py:657-661`，只校验 `Host` 前缀 + `X-Siphon-UI: 1`。
- 影响：本机任意进程（含低权限恶意程序）都能 `POST /host/kernel/start`（弹 UAC 骚扰）、`POST /host/sysproxy {"enable":true}`（劫持流量到攻击者端口）、`POST /host/quit`（关掉控制台）。
- 浏览器侧风险较低：自定义头会触发预检，服务端无 `OPTIONS`，跨站请求被挡；`Host` 校验也挡住了 DNS rebinding。
- 修复：启动时生成 32 字节随机 token，注入 `index.html` 的 `<meta name="siphon-token">`；所有 `/host/*` 变更类请求必须带 `X-Siphon-Token`，常量时间比较；token 不落盘。

### P0-5 打包把真实订阅打进 dist

- 位置：`build/build.ps1:49` `Copy-Item bin\config.yaml → dist\bin`。
- 现状：`bin/config.yaml` 为 522,351 B、9394 行，含 65 处 `password/uuid`。
- 影响：任何拿到安装包的人都拿到完整机场订阅，等于凭证公开。
- 修复：仓库放 `bin/config.template.yaml`（HEAD 版模板），构建只复制模板；需要带本机配置调试时显式 `-WithLocalConfig`，并在产物里打 `UNSAFE` 标记。

### P0-6 打包入口是 PyQt6 壳，WebUI 未随包

- 位置：`build/build.ps1:37-42` `app\main.py`，无 `--add-data`。
- 影响：打出来的是第二套 UI；即使换入口，`webui/` 不在包里 → 首页 404。
- 修复：入口 `app\webui_host.py`，`--add-data "app\webui;webui"`，`--hidden-import` 不需要（PyQt6 由 hook 处理）。

### P0-7 运行期路径按源码相对定位，打包即失效

- 位置：`webui_host.py:47-52`
  ```python
  ROOT = Path(__file__).resolve().parent.parent
  BIN = ROOT / "bin"
  WEBUI = Path(__file__).resolve().parent / "webui"
  ```
- 影响：PyInstaller 下 `__file__` 在 `_MEIPASS` 内，`BIN` 指向解包临时目录，内核、配置全部找不到。
- 修复：`frozen` 时 `APP_DIR = Path(sys.executable).parent`、`RES_DIR = Path(sys._MEIPASS)`；`BIN=APP_DIR/bin`、`WEBUI=RES_DIR/webui`。

### P1 级

| # | 问题 | 位置 | 影响 |
| --- | --- | --- | --- |
| P1-1 | 两套桌面入口并存（PyQt6 / WebUI 宿主），各有托盘与单实例 | `app/main.py` vs `webui_host.py` | 用户装哪个、谁弹 UAC、谁写系统代理都不确定 |
| P1-2 | 系统代理双 owner | `webui_host.py:305-332` 与 svc 的 SystemProxyManager | 互相覆盖，退出时可能把对方的设置"还原"成错的 |
| P1-3 | TUN 状态文件名不一致 | 宿主 `bin/tun.state`；svc 默认 `siphonge-tun.state` | 切到 svc 后"上次关掉的 TUN"会被重新打开 |
| P1-4 | 内核生命周期归宿主，关闭 UI 后无人监管 | `webui_host.py:602-635` | 内核崩了没人拉起，UI 也不在，用户直接断网 |
| P1-5 | 无崩溃恢复 / 无退避策略 | 全仓无 health loop | 同上 |
| P1-6 | 日志无分级、无轮转 | `_ensure_std_streams` 追加到 `%TEMP%\siphon-console.log` | 长跑占盘，问题定位靠猜 |
| P1-7 | 配置只有单文件，无 profile/持久化模型 | `bin/config.yaml` | 多订阅、切换配置无法支撑 |
| P1-8 | 无安装/升级/卸载 | portable `dist/` | 不符合 Alpha 1 |
| P1-9 | 宿主依赖 `.pylibs`（PyQt6 约 28MB） | `webui_host.py:933-948` | 打包体积与首启时间 |
| P1-10 | 监控脚本硬编码 `X-Siphon-UI` 直连 `/api` | `monitor_stability.py:32` | 认证改造后需同步，否则回归脚本失效 |

### P2 级

批量测速、规则可视化、连接进程归属、开机启动、通知、多配置切换、更新提示、内核资源趋势。

## 3. 风险与依赖（本机实测）

| 依赖 | 现状 | 影响 |
| --- | --- | --- |
| Go 工具链 | **未安装** | Service 不可重编译；IPC 从 AF_UNIX 换成 Named Pipes、加 pipe ACL 都做不了 |
| .NET SDK | **未安装**（`dotnet --list-sdks` 空） | 阶段 2 的 C# Host 无法开工 |
| WiX | **未安装** | 阶段 5 的 MSI 无法开工 |
| WebView2 运行时 | 已装 158.0.4370.61 | pywebview / C# WebView2 都可用 |
| PyInstaller + PyQt6 | `.pylibs` 内可用，Py 3.13.16 | 打包可行 |
| 网络 | 该网络 AWS 系节点全 RST，仅 hy2 可用 | 测速/连通性测试只对 hy2 有意义 |

## 4. 需要评审拍板的三件事

1. Service 的 IPC 形态：沿用现有 **AF_UNIX socket**（零重编译），还是装 Go 后改 **Named Pipes**（更贴方案、ACL 更细）。
2. Desktop Host 语言：方案定 C#/.NET，但当前无 SDK；建议先用**现有 Python 宿主**做窗口壳并冻结 RPC，C# 作为换壳而非重写。
3. 系统代理唯一 owner：建议 Service 独占，宿主 `/host/sysproxy` 在接入后**只读**。
