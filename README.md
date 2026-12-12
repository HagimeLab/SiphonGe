# SiphonGe

一个 Go 写的代理内核，以及围绕它的三份平台工程。

```
SiphonGe/
├── SiphonGe-core/        # 上游内核：数据面、规则、DNS、控制面 API（补丁来源）
├── SiphonGe-Windows/     # 桌面端：PyQt6 壳 + 打包链路（可运行）
│   └── Windows-core/     # Windows 端内核（本端自有）
├── SiphonGe-Android/     # 移动端：gomobile 桥 + VpnService + Compose
│   └── Android-core/     # Android 端内核（本端自有）
└── SiphonGe-Linux/       # Linux 端：占位（未开工）
    └── Linux-core/       # Linux 端内核（本端自有）
```

## 分支模型

三端各自持有**自己的内核**（`Windows-core` / `Android-core` / `Linux-core`），
按各系统的适配与优化直接在该端修改、独立演进，互不覆盖。

`SiphonGe-core/` 是共用的上游内核，只当**补丁来源**：它修好的通用问题要吸收时，
以 `KERNEL-COMMIT` 里的 commit 为 base 做三方合并（base / 本次平台改动 / 新上游），
冲突人工解决。没有"整目录同步覆盖"这回事。

## 各份构建

各端只编自己的内核：

```powershell
.\SiphonGe-Windows\build\build-core.ps1     # Windows-core → bin\siphonge-core.exe
.\SiphonGe-Android\build\build-bridge.ps1   # bridge（replace ../Android-core）→ app\libs\bridge.aar
```

上游内核单独验证时：

```powershell
cd SiphonGe-core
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
