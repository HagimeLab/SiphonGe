# SiphonGe · Linux 终端（搁置）

这份目录只是占位：内核副本已同步，平台层**尚未开工**。
用户在 2026-12-12 明确表示"Linux 具体使用操作还没想好，先搁置"。

## 已具备的地基

内核里有三块平台无关的现成件，Linux 接上即可：

| 位置 | 说明 |
| --- | --- |
| `Linux-core/internal/tun/tun_fd.go` | `newFDDevice(fd)`，无 build tag，吃任意 fd |
| `Linux-core/internal/tun/tun_swap.go` | `(*Tun).ReplaceFD(fd)` |
| `Linux-core/internal/tun/external_fd_other.go` | 当前 `ExternalFD = false` |

## 开工时必须动的地方

1. `internal/netx/bind_other.go` 的 build tag 从 `!windows && !android` 收紧为
   `!windows && !android && !linux`，新增 `bind_linux.go`：
   `SO_MARK` 打 `0x100`，`Dialer`/`ListenUDP`/`ListenUDP6` 的 `Control` 里设；
   `Resolve` 保留 `NoteSelfHost`。
2. 新增 `internal/tun/tun_linux.go`：`/dev/net/tun` + `TUNSETIFF(IFF_TUN|IFF_NO_PI)`
   → `newFDDevice(fd)`，路由用独立 table（`2022`）+ 两条 `ip rule`，
   关闭时**先删 rule（pref 200 → 100）再删 table 路由再关设备**。
3. `external_fd_other.go` 要让 Linux 走 `ExternalFD = true`（fd 由外部提供），
   否则 `/tun/fd` 在 Linux 上会被拒。
4. DNS：`resolvectl` 不是通用件（Alpine / 容器没有 systemd-resolved），
   必须有开关和"什么都不做"的回退。
5. 桌面 UI：未定技术栈（PyQt6 复用 Windows 那份 / GTK / 纯 CLI 都可能）。

## 不要照搬的东西

父目录 `D:\desktop\代理组件\0X-*.md` 那批早期设计稿是 Rust 方案（pv-* crates / tokio / egui / MSI），
和现在的 Go 实现不是一回事，只能当思路参考，不能当规划。
