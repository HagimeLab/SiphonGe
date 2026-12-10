# 第三方代码声明

## internal/congestion 与 internal/congestionv2

这两个包是**移植代码**，不是 SiphonGe 原创：

- 直接来源：MetaCubeX/mihomo v1.19.34 的 `transport/tuic/congestion` 与 `transport/tuic/congestion_v2`
  （<https://github.com/MetaCubeX/mihomo>）
- 更上游：Google quiche 的 BBR / CUBIC sender（C++）
  （<https://quiche.googlesource.com/quiche>、<https://github.com/google/quiche>，Apache-2.0）

mihomo 整体以 **GPL-3.0** 分发，因此这两个包按 GPL-3.0 进入 SiphonGe。
SiphonGe 其余代码的许可证不因此自动改变，但**分发包含这两个包的 SiphonGe 二进制时需要遵守 GPL-3.0 的传染性要求**
（最典型的一条：必须向接收方提供完整的对应源码）。

相对 mihomo v1.19.34 的改动只有两处：

1. 包路径改为 `github.com/HagimeLab/SiphonGe/internal/congestion` 与 `github.com/HagimeLab/SiphonGe/internal/congestionv2`，后者包名同步改为 `congestionv2`
2. 删除 `minmax_go120.go`（SiphonGe 要求 Go ≥ 1.27，`//go:build !go1.21` 的分支永远不会编译）

其余文件逐字节未改。

接线代码在 `internal/outbound/congestion.go`（SiphonGe 自写），依赖 `github.com/metacubex/quic-go`（MIT）。
