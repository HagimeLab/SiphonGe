# 许可证与第三方代码声明

## 本项目

Copyright (C) 2026 HaGime <<https://github.com/HagimeLab>>

SiphonGe 整体以 **GNU General Public License v3.0** 发布，全文见仓库根目录的 `LICENSE`。

选 GPL-3.0 不是偏好，而是被依赖决定的：本仓库包含从 mihomo（GPL-3.0）逐字节移植的代码
（见下一节），分发含这部分代码的二进制时，整个作品必须按 GPL-3.0 授权。
想改用 MIT / Apache 之类的宽松协议，前提是先把 `internal/congestion` 与 `internal/congestionv2`
换成自研实现或换掉依赖的 quic-go fork。

对应源码：<https://github.com/HagimeLab/SiphonGe>（与二进制同版本的完整源码即在该仓库）。

## internal/congestion 与 internal/congestionv2

这两个包是**移植代码**，不是 SiphonGe 原创：

- 直接来源：MetaCubeX/mihomo v1.19.34 的 `transport/tuic/congestion` 与 `transport/tuic/congestion_v2`
  （<https://github.com/MetaCubeX/mihomo>）
- 更上游：Google quiche 的 BBR / CUBIC sender（C++）
  （<https://quiche.googlesource.com/quiche>、<https://github.com/google/quiche>，Apache-2.0）

mihomo 整体以 **GPL-3.0** 分发，因此这两个包按 GPL-3.0 进入 SiphonGe，并由此决定本仓库的整体协议。

相对 mihomo v1.19.34 的改动只有两处：

1. 包路径改为 `github.com/HagimeLab/SiphonGe/internal/congestion` 与
   `github.com/HagimeLab/SiphonGe/internal/congestionv2`，后者包名同步改为 `congestionv2`
2. 删除 `minmax_go120.go`（SiphonGe 要求 Go ≥ 1.27，`//go:build !go1.21` 的分支永远不会编译）

其余文件逐字节未改。两个包各带一份 `staticcheck.conf`，只关掉 `U1000` / `S1008` / `S1023` / `S1019` / `ST*`
（上游保留的死字段与 quiche 风格命名不改），SiphonGe 自己的代码仍按默认检查集全量过。

接线代码在 `internal/outbound/congestion.go`（SiphonGe 自写）。

## 其他第三方依赖

见 `go.mod`，主要几项：

| 依赖 | 许可证 |
|---|---|
| `github.com/metacubex/quic-go`（fork） | MIT |
| `golang.org/x/crypto`、`x/sys`、`x/net`、`x/exp` | BSD-3-Clause |
| `gopkg.in/yaml.v3` | MIT / Apache-2.0 |
| `github.com/gorilla/websocket` | BSD-2-Clause |
| `github.com/klauspost/compress`（zstd） | BSD-3-Clause |
| `github.com/metacubex/http` | MIT |
| `golang.zx2c4.com/wireguard/wintun`（仅 TUN） | MIT |
| `gvisor.dev/gvisor`（仅 TUN，netstack） | Apache-2.0 |
