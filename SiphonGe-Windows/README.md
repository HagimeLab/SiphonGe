# SiphonGe · Windows 桌面端

Windows 完全体分支：内核 + PyQt6 桌面壳 + 打包链路。
内核与 UI 分离部署 —— 换内核不用重打 UI，这是这一份和"单 exe 全家桶"最大的区别。

![dashboard](docs/screenshots/dashboard-dark.png)

## 目录

```
SiphonGe-Windows/
├── Windows-core/           Windows 内核（本端自有，构建源）
├── app/                    桌面端源码
│   ├── main.py             入口：单实例 / 托盘 / 主窗口
│   ├── core_client.py      控制面 REST + SSE 客户端（纯标准库）
│   ├── core_proc.py        内核启停（UAC 提权 + taskkill）
│   ├── window.py           五页主窗口、速率曲线、连接表
│   └── theme.py            深/浅两套色板与 QSS
├── bin/                    运行时：siphonge-core.exe、wintun.dll、config.yaml
├── build/build.ps1         PyInstaller 打包
├── dist/SiphonGe/          打包产物（SiphonGe.exe + _internal + bin）
└── docs/screenshots/
```

## 跑起来

源码直接跑（依赖装在 `.pylibs`，不污染全局环境）：

```powershell
python -m pip install --target .pylibs --proxy http://127.0.0.1:7899 PyQt6 -i https://pypi.org/simple
python app\main.py
```

打包成可以双击的 exe：

```powershell
.\build\build.ps1            # 首次会装 PyQt6 + PyInstaller
.\build\build.ps1 -Run       # 打完直接启动
```

产物 108.7 MB（PyQt6 的 Qt 运行时占大头），启动存活已实测。

## 这一份做了什么

- 无边框圆角窗口，自绘速率曲线（上下行双线 + 渐变填充），1.5 s 轮询 `/configs`、`/connections`，`/traffic`、`/logs` 走 SSE。
- 五页：总览 / 节点 / 连接 / 日志 / 设置。连接表可选中、可单条关闭。
- 系统托盘（显示、启停内核、退出）、深/浅主题切换、出站模式切换。
- 内核按需启动：点"启动内核"才弹 UAC；退出 UI 不会顺手杀掉内核（转发不中断）。
- 内核配置与 API 端口/密钥从 `bin/config.yaml` 读取，不写死在代码里。

## 接口联调实测

不接管 TUN，直接起内核（`siphonge-core.exe -f config.yaml -api 127.0.0.1:19190`），
用 UI 自己的 `CoreClient` 跑了一遍全套接口：

```
alive: True
configs keys: ['allow-lan','bind-address','ipv6','log-level','mixed-port','mode','port','redir-port']  mode=rule
proxies: ['DIRECT','PROXY','REJECT','dummy']
stream counts: {'log': 12, 'traffic': 2}
conns: 0  upTotal: 0  downTotal: 0
mode after patch: global → 恢复 rule
```

这里有个容易写错、已经踩过的点：**`/traffic` 和 `/logs` 都是 chunked NDJSON，不是 SSE**。
`/traffic` 的 `up/down` 是"这一秒的增量"，累计值只能从 `/connections` 的
`uploadTotal`/`downloadTotal` 取。一开始按 SSE（`data:` 前缀）解析，两条流全是静默失败——
曲线永远 0，日志永远空，接口却"连得上"。现在两条流各自一个后台线程按行 `json.loads`。

## 当前边界（别当成已完成）

- **未接系统代理开关**：`internal/sysproxy` 有实现，UI 还没接按钮；目前只有 TUN 一条路径。
- **未做规则编辑页**：`/rules` 有接口，页面没写。
- **未做订阅/配置导入**：设置页只有端口、密钥、模式、主题。
- **设置页的端口/密钥/主题开关是显示态**：改端口不会重启内核，主题开关生效，TUN 开关还没接到 `/configs`。
- **未签名**：没有代码签名证书，SmartScreen 会拦一次；也没有 MSI 安装包（只有绿色目录）。
- **单实例保护缺失**：重复启动会开两个窗口（托盘图标同理）。
- `app/` 未做自动化测试，行为靠离屏渲染 + 打包存活 + 上面的接口联调验证。

## 内核

`Windows-core/` 是 Windows 端自己的内核，直接在这里改，不再有"同步覆盖"。
基线来源与时间记在 `Windows-core/KERNEL-COMMIT`（source / commit / dirty / synced_at），
只作追溯用，不影响构建。

```powershell
.\build\build-core.ps1          # 从 Windows-core 编 siphonge-core.exe 并同步进 dist
```

需要吸收上游 `SiphonGe-core` 的修复时，用三方合并（base = `KERNEL-COMMIT` 里的 commit）合进来，
冲突人工解决，不整目录覆盖。

手工编译等价于：

```powershell
cd Windows-core
go build -trimpath -ldflags "-s -w" -o bin\siphonge-core.exe .\cmd\siphonge-core
```
