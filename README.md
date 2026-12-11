# SiphonGe

一个 Go 写的代理内核，以及围绕它的三份平台工程。

```
SiphonGe/
├── core/                 # 内核本体：数据面、规则、DNS、控制面 API
├── SiphonGe-Windows/     # 桌面端：PyQt6 壳 + 打包链路（可运行）
├── SiphonGe-Android/     # 移动端：gomobile 桥 + VpnService + Compose
├── SiphonGe-Linux/       # Linux 端：占位（未开工）
└── tools/
    └── sync-kernel.ps1   # core/ → 各平台 kernel/ 的单向同步
```

## 分支模型

内核只有一份真源：`core/`。三份平台工程各自带一份 `kernel/` 只读副本，
用 `tools/sync-kernel.ps1` 从 `core/` 单向刷下来，每次同步在副本里写
`KERNEL-COMMIT`（source / commit / dirty / synced_at）。

平台层只依赖内核的公开面（控制面 REST、`tun`/`netx` 的接入点），不反向改 `kernel/`。
要改内核逻辑，改 `core/`，再同步。

```powershell
.\tools\sync-kernel.ps1                # 三份全同步
.\tools\sync-kernel.ps1 -Only Windows
```

## 各份构建

内核：

```powershell
cd core
go build -trimpath -ldflags "-s -w" -o bin\siphonge-core.exe .\cmd\siphonge-core
go test ./...
```

Windows 桌面端（详见 `SiphonGe-Windows/README.md`）：

```powershell
cd SiphonGe-Windows
.\build\build.ps1 -Run
```

Android（详见 `SiphonGe-Android/README.md`，需要 JDK 17 + NDK + gomobile）：

```powershell
cd SiphonGe-Android
.\build\build-bridge.ps1
gradlew assembleDebug
```

## 状态

| 份 | 状态 |
| --- | --- |
| core | 全量测试通过，QUIC v1/v2 嗅探已实机验证 |
| SiphonGe-Windows | 桌面端可运行、可打包（108.7 MB），接口联调通过 |
| SiphonGe-Android | Go 桥编译+vet 通过；Kotlin 层未编译（缺 JDK 17） |
| SiphonGe-Linux | 只有 README，代码未动 |
