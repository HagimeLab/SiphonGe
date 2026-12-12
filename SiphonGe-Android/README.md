# SiphonGe · Android 终端

Android 完全体分支：VpnService 壳 + gomobile 桥 + Compose 首页。
数据面完全在内核，壳只做三件事：建 TUN、把 fd 交出去、换网时换 fd。

## 目录

```
SiphonGe-Android/
├── Android-core/                Android 内核（本端自有，独立演进）
├── bridge/                      gomobile bind 入口（独立 module，replace 到 ../Android-core）
│   ├── bridge.go                Init/AttachFD/Start/ReplaceFD/ResetNetwork/Stop
│   └── go.mod
├── app/
│   ├── build.gradle.kts
│   └── src/main/
│       ├── AndroidManifest.xml
│       ├── java/com/hagimelab/siphon/
│       │   ├── MainActivity.kt         Compose 首页
│       │   └── SiphonVpnService.kt     VpnService 壳
│       └── res/values/themes.xml
├── build/build-bridge.ps1       生成 app/libs/bridge.aar
├── settings.gradle.kts
└── gradle.properties
```

## 桥接层的真实状态（重要）

`bridge.go` 里六个方法，只有三个是真接上的：

| 方法 | 状态 | 依据 |
| --- | --- | --- |
| `Init(protector, dns)` | ✅ 真实现 | 调 `netx.SetProtect` / `netx.SetDNSServer` |
| `AttachFD(fd)` | ✅ 真实现 | 调 `tun.AttachFD` |
| `Version / LastError / UpstreamDNS` | ✅ 真实现 | — |
| `Start(cfg, fd)` | ❌ 返回 `ErrEntryMissing` | 内核没有可复用 Run 入口 |
| `ReplaceFD(fd)` | ❌ 同上 | `(*tun.Tun).ReplaceFD` 需要活的 Tun 实例 |
| `ResetNetwork()` | ❌ 同上 | 同上 |

**卡点只有一个**：`cmd/siphonge-core/main.go` 是一个 600 行的 `main()`，直接装配
config/router/dns/api/tun。桥接要 `Start(cfgPath, fd)`，必须先把这段抽成
`internal/core.Run(ctx, opts)`，让 CLI 和 gomobile 共用。

在这一步做完之前，`Start` 会显式失败而不是假装成功——这是有意的。

## 编译前提（本机当前不满足）

- JDK **17+**：本机只有 1.8，AGP 8.7 编不了。
- Gradle：未安装（可用 wrapper 拉，但需要网络）。
- Android NDK + `gomobile`：AAR 由 `gomobile bind` 生成，依赖 cgo，所以 **AAR 不是"纯 Go 零 CGO"**。
- Android SDK：本机 `%LOCALAPPDATA%\Android\Sdk` 存在，但 platform 35 / build-tools 未确认。

```powershell
go install golang.org/x/mobile/cmd/gomobile@latest
gomobile init
$env:ANDROID_NDK_HOME = "...\ndk\26.x"
.\build\build-bridge.ps1
gradle wrapper --gradle-version 8.9   # 仓库里没有 wrapper，先自己生成一次
.\gradlew assembleDebug
```

`bridge` 包本身已用 `GOOS=android GOARCH=arm64 go build ./...` 和 `go vet` 验证过（exit 0）。

## 壳的关键约定

- `establish()` 拿到的 `ParcelFileDescriptor` 必须 `detachFd()` 后再交给内核，**不要**再 `close()`。
- `addDisallowedApplication(packageName)`：不放行自己，内核的上游拨号会被自己抓回去。
- 换网判断按 `LinkProperties.interfaceName`：名字没变只 `resetNetwork()`，变了才 `replaceFD()`。
- `onRevoke()` 必须收尾：`Bridge.stop()` + 关 fd + `stopForeground`，否则系统会留下黑洞路由。
- 前台服务类型 `specialUse`（vpn 子类型），Android 14 起强制。

## 现状边界

- Compose 首页只有开关与状态，没有流量曲线、没有节点列表。
- 没有订阅导入、没有规则编辑。
- 没有 release 签名配置。
- 全部 Kotlin 代码**未编译验证**（JDK 17 缺失），只做了设计与 API 对齐。
