# SiphonGe WebView2 最小原生桌面壳（验证原型）

本目录是 Windows 原生桌面外壳的技术验证原型，用于回答一个问题：

> 现有完整 WebUI + bridge.js 契约，能否在不改一行前端业务代码的前提下，被一个原生 WebView2 窗口承载，
> 并通过现有 HTTP IPC 与 `siphonge-svc.exe` 通信？

边界（与任务书一致）：

- 不重写 WebUI、不改 `bridge.js` / `index.html` 业务逻辑；
- 不动 Go Core、不改 IPC 协议、不迁移 Named Pipe、不引入 C#/.NET；
- `siphonge-svc.exe` 仍是唯一系统控制面，本壳不直接改系统代理 / 路由 / TUN / DNS；
- 与现有 PyQt6 + QtWebEngine Host 并行存在，互不替换；
- 未实现的宿主写能力一律 **HTTP 501 失败关闭**，不返回"看起来成功"的假结果。

## 技术栈

| 层 | 选型 |
| --- | --- |
| 窗口 / 事件循环 | `tao` 0.30 |
| WebView 宿主 | `wry` 0.47（WebView2 / Edge Chromium） |
| Win32 能力 | `windows-sys` 0.59（单实例互斥体、前台激活、消息框） |
| 本地 HTTP 宿主 | 标准库 `TcpListener`，每连接一线程 |
| 工具链 | Rust 1.97 + `stable-x86_64-pc-windows-gnu` + MinGW-w64（无 MSVC） |

## 目录

```
native/webview2-host/
├── Cargo.toml
├── README.md
└── src/
    ├── main.rs     # 参数解析、单实例、tao 窗口、WebView2 构建、事件循环、自检状态机
    ├── server.rs   # 本地 HTTP 宿主：静态文件 + /api 反代 + /host 只读桥
    └── ctl.rs      # 解析 config.yaml、定位 svc 二进制、调用 -ctl 动词
```

## 构建

前提：Rust（含 `x86_64-pc-windows-gnu` target）、MinGW-w64（`C:\Program Files\mingw64\bin`）、已安装 WebView2 Runtime。

```powershell
cd SiphonGe-Windows\native\webview2-host
$env:PATH = "C:\Program Files\mingw64\bin;$env:PATH"
$env:HTTP_PROXY='http://127.0.0.1:17890'; $env:HTTPS_PROXY='http://127.0.0.1:17890'   # 首次拉依赖需要
cargo +stable-x86_64-pc-windows-gnu build --target x86_64-pc-windows-gnu --release `
      --target-dir C:\Users\<you>\AppData\Local\Temp\sg-shell-target
```

两个已知的硬性约束：

1. **`--target-dir` 必须是纯 ASCII 路径**。MinGW `ld` 用 ANSI 代码页处理路径，仓库根目录含中文（`D:\desktop\代理组件\...`）会链接失败。
2. **`WebView2Loader.dll` 必须与 exe 同目录**。gnu 目标是动态链接它（`objdump -p` 可见 `DLL Name: WebView2Loader.dll`），缺失时进程静默退出、不留日志。可从 `%USERPROFILE%\.cargo\registry\src\...\webview2-com-sys-0.33.0\x64\WebView2Loader.dll` 复制。

## 运行

```powershell
.\siphonge-shell.exe `
  --config D:\desktop\代理组件\SiphonGe\SiphonGe-Windows\bin\config.yaml `
  --webui  D:\desktop\代理组件\SiphonGe\SiphonGe-Windows\app\webui `
  --log    C:\Users\<you>\AppData\Local\Temp\sg-shell.log `
  [--port 5309] [--view dashboard|proxies|network|settings] [--selftest] [--svc <siphonge-svc.exe>] [--devtools]
```

- `--port` 省略时随机端口，只用 127.0.0.1。
- `--view` 在页面加载完成后点击对应侧栏按钮，便于截图。
- `--selftest` 跑三轮自检：JS→Host→JS 双向 ping、外部导航拦截、reload 后桥接可用性。
- 单实例：`Local\SiphonGeShellWebView2`。与 PyQt6 Host 的 `Local\SiphonGeConsole` 互不干扰，可并行运行。

## 对外 HTTP 契约（与 `app/webui_host.py` 对齐）

| 路径 | 方法 | 说明 |
| --- | --- | --- |
| `/`、静态资源 | GET | 从 `--webui` 目录读取；`__SG_HOST_TOKEN__` 替换为本次实例令牌（页面侧从 `<meta name="siphon-token">` 读） |
| `/api/*` | 任意 | 要求 `X-Siphon-UI: 1`，注入 `Authorization: Bearer <secret>` 后反代到 `config.yaml` 的 `external-controller`，流式透传 |
| `/host/ping` | GET | 壳存活探针 |
| `/host/info` | GET | 版本、配置路径、内核路径、API 地址、TUN 参数 |
| `/host/status` | GET | 服务/内核运行态、readiness、egress（`-ctl status`，2s 缓存） |
| `/host/metrics` | GET | 宿主自身指标（骨架） |
| `/host/sysproxy` | GET | 系统代理状态（`owner` 恒为 `service`） |
| `/host/subscription` | GET | 读 `config.yaml` 同目录 `subscription.json` |
| `/host/config/state` | GET | 配置事务：`-ctl status` + `config-last` + `config-backups` 拼装 + last-good 文件元信息 |
| `/host/egress` | POST | 触发出口探测（要求 `X-Siphon-Token`，常数时间比较） |
| 其余 `/host/*` 写操作 | 任意 | **501**，文案说明写能力仍由 PyQt6 主机承担 |

所有 `/api/*`、`/host/*` 路由都要求 `X-Siphon-UI: 1`；导航白名单只放行 `http://127.0.0.1:<port>`，其他 URL 交给系统浏览器打开并拒绝在窗口内导航。

## 自检覆盖（W1–W12）

| 项 | 结论 | 证据 |
| --- | --- | --- |
| W1 原生窗口创建/显示/关闭 | 通过 | 最小化 / 最大化 / 还原 / `SetWindowPos` 改尺寸 / `WM_CLOSE` 后进程退出 |
| W2/W3 加载完整 WebUI | 通过 | `docs/windows/webview2-shell-overview.png` |
| W4 JS Bridge 双向 | 通过 | `ipc IN {"type":"shell-ping"...}` + `SELFTEST bridge pong={"pong":true,...}` |
| W5 读 API | 通过 | `/api/configs|proxies|connections|rules|providers/*` 全 200 |
| W6 受控写 API | 通过 | `PUT /api/proxies/🚀节点选择` → 204，`now` 切换并可回切 |
| W7 订阅页 | 通过 | `docs/windows/webview2-shell-proxies.png` |
| W8 配置事务面板 | 通过 | `docs/windows/webview2-shell-config-tx.png` |
| W9 刷新后桥接存活 | 通过 | `SELFTEST reload page loaded → bridge re-probe ok` |
| W10 关闭壳不影响服务 | 通过 | 关闭后 `-ctl status` 仍 `running=True`，`shell_procs=0` |
| W11 服务不可用时失败关闭 | 通过 | `/host/status` 返回 `running:false` + 具体错误，`/api/configs` 502，界面红字「内核离线」 |
| W12 外部导航拦截 | 通过 | `nav DENY https://example.com/` + `stayedLocal:true`；无令牌 `POST /host/egress` → 403 |

## 安全状态：原型，未放行（审核结论 2026-12-12）

本原型的技术可行性已由审核方确认为通过，但**不授予产品化放行**，代码不得进入正式发布包。已登记的缺陷（保留在此处，供后续复用前必须修复）：

| 级别 | 位置 | 问题 |
| --- | --- | --- |
| P1 | `src/main.rs` 导航白名单 | 用字符串前缀判断，`http://127.0.0.1:5309@evil.example/` 这类带 userinfo 的 URL 可绕过。应改用正式 URL 解析，严格校验 scheme/host/port，禁止 username/password |
| P1 | `src/server.rs` `/api/*` | 只校验固定标记 `X-Siphon-UI: 1`，不是身份认证；本机其他进程可借宿主注入 Core 的 Bearer。`/api/*` 也必须具备实例授权，并明确"页面访问权限"与"系统控制权限"的边界 |
| P1 | `src/main.rs` `random_token()` | 用时间戳/PID/内存地址做 FNV 风格混合，不是 CSPRNG。应使用操作系统 CSPRNG（`BCryptGenRandom`）生成 ≥32 字节 |
| P2 | `src/ctl.rs` | 子进程 stdout/stderr 用管道，但 `try_wait()` 期间未同步读取；输出过大会填满管道导致子进程阻塞 |
| P2 | `src/server.rs` | 请求体 >16 MiB 采取截断而非明确拒绝；每连接一线程且无并发上限 |

**在这三处 P1 修复并被独立审核之前，不要把这个壳接到真实用户环境或发布包。**

## 已知限制（验证阶段，非产品形态）


- 启动时若父进程按 `STARTUPINFO` 把窗口置为最小化，壳会在页面加载完成时与 2 秒后各抢一次前台（`FindWindowW` + `ShowWindow` + `SetForegroundWindow`）；修复后实测启动即为 1294x858 可见窗口，但**双击 exe** 路径未单独复核。
- `/host/metrics` 只是骨架，未接真实宿主指标。
- 写操作全部 501：本壳还不能替代 PyQt6 Host 做产品交付。
- 未做安装包、未做代码签名、未做自动更新。
