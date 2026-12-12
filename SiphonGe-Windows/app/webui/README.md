# SiphonGe 桌面控制台（Web UI）

设计稿（`siphonge.html`）直接落成的可运行控制台：页面本身是纯静态 HTML，`bridge.js` 负责把
设计稿里的演示数据换成内核真实数据，`../webui_host.py` 负责把页面跑起来并代理内核 API。

```
app/
  start-console.vbs  # 双击启动（pythonw，无控制台窗口）
  webui_host.py      # 本地宿主：静态站 + /api 反代 + /host 内核启停 + 托盘 + 单实例
  webui/
    index.html       # 设计稿（保持原样，只加了 bridge 挂载点和一条 tick 回调）
    bridge.js        # 数据桥：轮询/流式/写操作/离线占位
    vendor/          # Tailwind 3.4.17 / Chart.js 4.4.1 / Lucide 0.460 本地副本
```

`vendor/` 里的三个库是从设计稿的 CDN 地址原样抓下来的，页面不再依赖外网。
字体仍走 Google Fonts（Inter / JetBrains Mono），离线时会退回系统字体，不影响布局。

## 启动

双击 `app\start-console.vbs`（推荐，无窗口），或：

```powershell
cd SiphonGe-Windows
python app\webui_host.py            # 托盘 + Edge 应用窗口（--app，无地址栏）
python app\webui_host.py --browser  # 用默认浏览器打开
python app\webui_host.py --no-tray  # 不用托盘，前台跑（Ctrl+C 退出）
python app\webui_host.py --no-open  # 只起服务，http://127.0.0.1:17999
python app\webui_host.py --quit     # 让正在跑的实例退出
```

页头「启动内核」会以 UAC 提权拉起 `bin\siphonge-core.exe -f bin\config.yaml -tun -tun-log -api 127.0.0.1:<port>`；
「停止内核」走提权 `taskkill /F`。宿主退出不会停内核。

**托盘**：左键单击打开控制台，右键菜单可启停/重启内核与退出；提示气泡里实时显示内核 PID。
托盘依赖项目自带的 `.pylibs/PyQt6`，找不到时自动降级成前台模式，不影响页面。

**单实例**：用命名互斥量（`Local\SiphonGeConsole`）+ `GET /host/ping` 双保险；重复启动只会把已有窗口
拉到前面，不会再起第二个服务或第二个托盘图标。

**日志**：`pythonw` 下没有控制台，宿主把输出写到 `%TEMP%\siphon-console.log`。

## 数据怎么来的

| 面板 | 真实数据源 |
|---|---|
| 仪表盘速率/曲线 | `GET /connections` 的累计字节做差分（2 s 一次） |
| 活跃连接 | `GET /connections` |
| 内存 / retained | `GET /memory` |
| 模式切换（规则/全局/直连） | `PATCH /configs {mode}` |
| WinTun 开关 | `PATCH /configs {tun:{enable}}` |
| 节点选择 / 恢复自动 | `PUT /proxies/{group}`、`DELETE /proxies/{group}` |
| 组内测速 | `GET /group/{name}/delay` |
| 断开连接 | `DELETE /connections/{id}`、`DELETE /connections` |
| 分流规则 | `GET /rules`（只读） |
| 订阅导入 | 宿主 `POST /host/subscription/import`：下载 → 合并 → 内核 `-stats` 校验 → 备份 → 热重载 |
| 运行日志 | `GET /logs?level=debug`（NDJSON，非 WS 会先回放环形缓冲） |
| 热重载 | `PUT /configs` |
| 系统代理开关 | 宿主 `POST /host/sysproxy`：写 HKCU `Internet Settings` + WinINet 刷新 |
| 内核 PID / 配置路径 | `/host/info`、`/host/status` |

## 订阅导入

在「节点与策略组 → 订阅与配置」里填链接点「导入并热重载」，宿主会：

1. 下载订阅（用系统自带 curl，限制 8MB；下载期间把内核临时切到 `direct`，
   避免 TUN 把机场域名送进一个可能已经挂掉的节点，导致连订阅都下不下来）；
2. 拆 YAML 顶层块：保留本机的 `mixed-port / socks-port / secret / api / tun / sniffer / dns`，
   用订阅的 `proxies / proxy-groups / rules`（有 `proxy-providers / rule-providers` 也一并带入）；
3. 用内核自己的 `siphonge-core.exe -f <候选> -stats` 编译校验，节点数为 0 或报错就中止；
4. 原配置备份到 `bin/backups/config-<时间>.yaml`（保留最近 10 份）；
5. `PUT /configs {}` 热重载；失败自动把备份写回并再热重载一次。

## 网络环境适配：DNS 被劫持 / 53 端口被拦时

这版内核在 `fake-ip` 下会绕进自己的 `dns-hijack` 死循环（`proxy-server-nameserver 无应答`），
而且本机 `dns.listen 0.0.0.0:1053` 实测"端口在听、不回包"（TCP/UDP、两次重启都复现），
所以 **fake-ip 方案在这版内核上不可用**，只能用 `redir-host` + sniffer 还原域名。

当宿主网络把 UDP:53 与境外 DoH 一起伪造/拦截时（表现：`nslookup` 任何域名都返回同一个
境外 IP，`www.gstatic.com` 被解析到 `211.95.x`、`1.x` 之类），直连和分流都会"地址被篡改"，
节点本身却是通的（`/proxies/{node}/delay` 正常）。此时用下面这套配置：

```yaml
dns:
  enable: true
  listen: 0.0.0.0:1053
  enhanced-mode: redir-host
  respect-rules: true            # DNS 上游连接按 rules 拨 → DoH 走代理出去
  default-nameserver: [10.10.1.246]        # bootstrap：只用来解析 DoH 主机名，直连
  proxy-server-nameserver: [10.10.1.246]   # 解析节点域名，绝不走代理（否则自环）
  nameserver: [https://dns.google/dns-query]
  fallback: [https://cloudflare-dns.com/dns-query]

sniffer:
  enable: true
  override-destination: true
  force-dns-mapping: true        # 关键：即使本地已被污染出映射，也用嗅探域名拨号
  parse-pure-ip: true
```

要点：

- `respect-rules: true` 让 DoH 查询**经节点出去**，拿到落地侧的真实应答；
  `proxy-server-nameserver` 必须留一组"直连能通"的解析器，否则解析节点域名会成环。
- `force-dns-mapping` 是这套方案的第二个支点：应用先用被污染的地址发起连接，
  sniffer 读出 SNI 后把拨号目标换回域名，由节点自己解析，污染就不再影响结果。
- TUN MTU 调成 `1400`：这版 gvisor + hy2 在 1500 下偶尔出现握手阶段被 RST。

### 一个容易误判的坑：Windows SChannel 吊销检查

网络封了 CA 的 CRL/OCSP 之后，`curl.exe`、PowerShell 的 `Invoke-WebRequest` 这类
走 SChannel 的客户端会报 `CRYPT_E_REVOCATION_OFFLINE (0x80092013)` 并直接失败，
看起来像"代理不通"。测试时加 `--ssl-no-revoke` 再判断；浏览器走自己的 CRLSet，不受影响。

### 这张网络里哪些节点能用

同一批订阅里，**CF 前置的 AWS 系节点会在 TLS 握手阶段被 RST**
（日志 `tls: 握手失败: ... 172.64.146.35:443 ... forcibly closed`），
而 `hy2` 专线正常。实测 61 个节点打 Google 只有 5 个能通，全在 hy2 系列。

因此「节点选择」别长时间停在 `🇯🇵日本节点` 这类子分组上（它们默认指向 AWS 节点），
用 `♻️自动选择` 更稳：url-test 会把全 0 的节点排掉，实测自动落到 hy2。
一旦发现"昨天还好、今天全 000"，先跑一遍节点页的测速看是不是选到了死节点。

## 稳定性监控

`app/monitor_stability.py` 每 15 秒采一次内核进程的 WorkingSet/Private/CPU、控制面
`/api/memory`、活跃连接数，并做一次真实外网探测，每 60 秒拉 1MB 流量制造内存抖动：

```powershell
python app\monitor_stability.py --interval 15 --load-every 60 --duration 1800
```

CSV 落在 `docs/monitor/stability-<时间>.csv`，可直接画曲线；内核重启会在 `note` 列留
`kernel_restarted(旧pid->新pid)`。

## 系统代理

内核二进制没有 sysproxy 开关（那部分只在没有产物的 `siphonge-svc` 里），所以宿主自己做：
开代理前把原值存到 `bin/sysproxy-state.json`，再写 `ProxyEnable=1` / `ProxyServer=127.0.0.1:<mixed-port>`；
关闭、停止内核、退出宿主时都按备份还原。端口跟着 `config.yaml` 的 `mixed-port` 走（当前 17890）。

## 明确不支持（界面会直说，不做假动作）

控制面没有对应接口，因此这些按钮点击后只给提示：

- 规则增删改（规则由配置文件决定，编译后只读）
- 出口 IP / ASN / 纯净度（没有 IP 情报服务）
- 网卡名 / MTU / Fake-IP 网段 / IPv6 / API 监听与密钥（启动参数，需重启内核）

## 已知的内核侧问题（UI 已规避或标注）

1. `GET /traffic` 的计数在**连接关闭时**才累加（`internal/inbound/mixed.go` 里 `m.up.Add` 在
   handler 返回后），长连接期间恒 0。控制台改用 `/connections` 的 `downloadTotal` 差分。
2. `/logs` 的 level 是按日志文本关键字猜的，`…失败 0…` 这类正常行会被标成 `error`。
3. 非 WS 的 `/logs` 每次连接都回放全部环形缓冲（最多 2000 条），UI 侧做了去重上限 300 条。

## 前后端同步（2.5s 一条链路，失败自动退避）

界面不再用四个各自为政的 `setInterval`，而是 `bridge.js` 里一条 `tick()`：

```
GET /api/configs ─┐
GET /api/proxies ─┤   并发 → 统一 apply* → 就地 paint（KPI/图表/策略组）
GET /api/memory  ─┤   成功：lastOkAt / rtt / fails=0 → 下一跳 2.5s
GET /api/connections ─┤   失败：fails++ → 5s/10s/15s 退避，goOffline() 清空
GET /host/metrics ─┘
```

几条硬性约束（都是实际踩过的坑）：

- **每个请求都有超时**（`AbortController`，API 5s / 宿主 6s）。以前 fetch 挂住时 `coreTimerBusy`
  永远为 true，轮询直接死掉，界面就停在最后一帧。
- **回来就补一次**：`visibilitychange` / `focus` / `online` 立刻 `tick()`；后台标签页把间隔放慢到 8s。
- **图表实例按画布反查**：`index.html` 里是 `let trafficChartInstance`，顶层 `let` 不挂 window，
  `window.trafficChartInstance` 永远 undefined —— 之前 `paintTraffic()` 每次都直接 return，
  数据在变、canvas 一次都没重绘。现在用 `Chart.getChart(canvas)`，并在初始化后挂到 window。
- **内存口径**：KPI 显示 `/host/metrics` 的内核**进程工作集**（任务管理器同值，~110MB）；
  Go 堆 inuse（~15-20MB）只放在 tooltip 里。此前只报堆，和系统对不上，看着像"假数据"。
- **速率口径统一**：`/api/connections` 的 `downloadTotal/uploadTotal` 差分，KPI 自适应 B/s、KB/s、MB/s，
  不再固定两位小数的 `0.00 MB/s`。
- **TUN 不做假开关**：`PATCH /configs` 不支持热改 `tun`，点了会先翻再被轮询翻回来。现在点它只提示
  "由启动参数 -tun 决定"。
- **其它页不再每 2.5s 重建 DOM**：改成 5s + `renderKeepScroll()`，列表不会弹回顶部。

同步健康度看顶栏：`内核在线 · 7ms` 是最近一次整批请求的往返耗时；超过 3 个轮询周期没成功
会变成 `内核在线 · 数据滞后 Ns`（琥珀色）。现场排查在控制台执行 `SG.debug()`。

## 安全边界

- 只监听 `127.0.0.1`，并校验 `Host` 与自定义头 `X-Siphon-UI: 1`（挡住跨站表单/其他页面 CSRF）。
- **变更类 `/host/*` 还要带实例令牌**：宿主每次启动生成 32 位随机串，只注入 `index.html` 的
  `<meta name="siphon-token">`，不落盘、不进 URL；`bridge.js` 自动带上 `X-Siphon-Token`。
  本机其它进程即使知道端口，也调不动启停内核 / 系统代理 / 订阅导入。
- 静态文件用 `Path.is_relative_to` 判边界，`/../webui_host.py` 与 `/%2e%2e/...` 一律 403。
- 停内核只按 PID，且校验镜像完整路径等于本实例 `bin\siphonge-core.exe`；不再 `taskkill /IM`。
- `secret` 只在宿主侧注入 `Authorization: Bearer`，页面里拿不到明文。
