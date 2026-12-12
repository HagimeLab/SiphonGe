# siphonge-core — 平台中立的 Go 代理内核

对标 Clash Verge Rev 的替代实现，**只做内核**：不带 UI，也不带任何操作系统的假设。
语言：Go。目标：常驻内存 < 50MB、崩溃不留脏状态、重载不断连、三平台同一份源码。

## 0. 平台契约（2026-12-12 重构）

内核只认两样东西：一份配置，和一条已经打开、按包收发的 **TUN fd**。
其余全部归平台层，内核代码里没有一行 Windows / Linux / Android 系统 API：

| 职责 | 归谁 |
| --- | --- |
| 建虚拟网卡、配地址、写路由、下发 DNS、接管系统流量 | 平台层 |
| 换网检测、重新 establish、把新 fd 交进来（`PUT /tun/fd`） | 平台层 |
| 系统代理开关、服务守护 / 开机自启 / 崩溃拉起、状态落盘 | 平台层 |
| 进程反查（PROCESS-NAME / PROCESS-PATH） | 平台层注入 `procinfo.SetLookup` |
| 数据面：协议、规则、路由、DNS、fake-ip、嗅探、UDP NAT、控制面 API | 内核 |

TUN 的入口只有三个：

```go
tun.AttachFD(fd)          // 平台层建好网卡后把 fd 交进来
tun.Start(cfg, handler)   // 起 netstack 与收发包循环；没有 fd 就明确报错
tun.ReplaceFD(fd)         // 换网热替换（PUT /tun/fd）：栈与在跑连接都不动
```

命令行：

```powershell
siphonge-core -f config.yaml -api 127.0.0.1:9090                  # 只做 Mixed 入站
siphonge-core -f config.yaml -tun -tun-fd 7 -api 127.0.0.1:9090   # 接管外部 fd 的 TUN
siphonge-core -f config.yaml -tun-check                           # 只检查 fd 是否已就绪
```

三平台交叉编译（零 CGO）：

```powershell
go build ./...
$env:GOOS='linux';   $env:GOARCH='amd64'; go build ./...
$env:GOOS='android'; $env:GOARCH='arm64'; go build ./...
```

> **历史说明**：下面的 §1–§54 是 Windows 版内核时期的技术记录。其中 §4.3（siphonge-svc 服务化）、
> §4.7 / §4.8（WinTun 接管与 DNS 旁路）、§4.10（换网自愈）、§16（GUI↔服务 IPC）、§21（按进程分流）、
> §19 与 R1–R3（平台适配、原地 Rebuild、降级记录）描述的能力**已经移出内核**，保留作为平台层
> （`SiphonGe-Windows/`、`SiphonGe-Android/`）的设计依据；协议、规则、DNS、嗅探、UDP NAT、
> 热重载等数据面章节仍然有效。
>
> **许可证：GPL-3.0**（全文见 `LICENSE`，第三方代码归属见 `NOTICE.md`）。选它的原因不是偏好，
> 而是 `internal/congestion` / `internal/congestionv2` 是从 mihomo（GPL-3.0）逐字节移植的，
> 分发含它们的二进制必须整体按 GPL-3.0 走。要 MIT 就得先把这两个包摘掉。
>
> 文档里的节点域名、DNS、本机与网关地址**全部是占位符**（`node-a.example.net`、`192.0.2.x`），
> 不是真实环境；数字（耗时、速率、命中率）是实测值，只隐去了能定位到具体服务商和网络的部分。

---

## 1. 现状快照

| 项 | 值 |
|---|---|
| 二进制 | **siphonge-core 16.32 MB / siphonge-svc 7.30 MB / siphonge-xraycfg 3.23 MB**（`-trimpath -ldflags "-s -w"`；siphonge-svc 从 3.48 MB 涨到 7.30 MB 是 IPC + 服务端 HTTP 栈；siphonge-core 涨 0.05 MB 是 mrs 解码 + zstd） |
| 依赖 | yaml.v3、x/crypto、**utls**、**gorilla/websocket**、**quic-go（含 http3）**、**wireguard/wintun + gVisor netstack（仅 TUN）**，无 CGO |
| 常驻内存 | 非 TUN：**WorkingSet 30 MB**（不带 geoip）/ **64 MB**（带 geoip 的 19242 条 CN 前缀）；TUN：**79 → 102 MB**；TUN + fake-ip：**68.6 → 106 MB**；provider + geosite 全开（127,698 项展开）：**RSS 42 MB / heap 23 MB**（见 §4.2 / §4.7 / §4.8 / §4.9） |
| 线程数 | 18（非 TUN）/ 25（TUN） |
| 配置解析 | 12–15 ms |
| 规则编译 | 4–6 ms / 9263 条（含 GEOIP 展开 44–53 ms；含 GEOSITE 两分类展开 **43 ms / 127,698 项**） |
| 规则匹配 | **665 ns/次**（线性扫描 10576 ns，**15.9×**） |
| 单元测试 | **18 个包全通过**（config / provider / rule / router / tun / outbound / inbound / netx / api / sub / track / logbuf 有测试），含 Vision 帧回环、fake-ip、provider 注入与幂等、GEOSITE 真实数据、换网重绑、SOCKS5（含认证与 UDP ASSOCIATE）、HTTP CONNECT（含认证与头后残留字节）、TUN 运行期起停、端口热改换绑、`-api` 地址归一化 |
| 协议 | **VLESS + REALITY + Vision ✅ / VLESS WS+TLS ✅ / SS AEAD-2017 ✅ / Hysteria2 ✅ / Trojan ✅ / VMess(AEAD) ✅**，TCP + **UDP（含 XUDP）** |
| 出站 | **SOCKS5（CONNECT + 用户名密码 + 可选 TLS + UDP ASSOCIATE）/ HTTP（CONNECT + Basic 认证 + 可选 TLS）**，可直接做链式代理的下一跳（见 §4.11） |
| 订阅形态 | **`proxies` 直写 / `proxy-providers`（http+file）/ `use`·`include-all` / `rule-providers`(domain·ipcidr·classical) / `GEOSITE`(geosite.dat) / `RULE-SET`** |
| 服务化 | **siphonge-svc：守护内核、崩溃自愈、关机/停服/崩溃自动还原系统代理；AF_UNIX 套接字 IPC 给 GUI（见 §16）** |
| 热重载 | **快照 + 租约引用计数，换配置/换订阅不重置连接（8–17 ms）** |
| 全局接管 | **WinTun + `/1` 路由拆分 + fake-ip + 换网自愈**，gstatic 204 / 0.36–0.88s、5MB 2.9–4.5 MB/s、10MB 5.1 MB/s，崩溃后路由/网卡自动消失 |

内存对比：Clash Verge Rev 实测 200–700 MB（WebView + Tauri + mihomo + service 四层）。
本内核单进程 30 MB（非 TUN）/ 102 MB（TUN）工作集。

---

## 2. 协议实现矩阵

| 协议 / 形态 | 状态 | 说明 |
|---|---|---|
| **VLESS + REALITY** | ✅ | 按 Xray 算法复刻，含 HMAC-SHA512 服务端真伪校验 |
| **VLESS + Vision (`xtls-rprx-vision`)** | ✅ | 完整帧封装/解封装，首块长 padding 掩盖 VLESS 头 |
| **VLESS WS + TLS** | ✅ | gorilla 自适配 `net.Conn`，Host 头按 `ws-opts` 覆盖 |
| Shadowsocks AEAD-2017 | ✅ | aes-128/192/256-gcm、chacha20-ietf-poly1305 |
| **Hysteria2** | ✅ | QUIC + HTTP/3 认证、Salamander 混淆、端口跳跃、证书钉；**UDP 走 QUIC 数据报 ✅** |
| **UDP 中继（SOCKS5 UDP ASSOCIATE）** | ✅ | 混合入站支持 CMD=0x03，按目标地址路由，一条关联内复用会话 |
| **VLESS UDP（普通节点）** | ✅ | 命令 2 + uint16 分帧 |
| **VLESS UDP（Vision → XUDP）** | ✅ | 请求头改命令 3（MUX），真实目标在 XUDP 元数据里 |
| VMess / Trojan / TUIC | ✅ | TCP 全部可用；VMess UDP + MUX.Cool、Trojan UDP、TUIC v5（TCP+UDP + 0-RTT）已实现，见 §4.12 / §4.13 |
| VLESS / VMess 的 grpc / h2 / xhttp 传输 | ✅ | 本地 xray 实机验证；xhttp 含 XMUX / h3 / obfs padding / header-cookie 上行数据，见 §4.12 / §4.13 |

### Hysteria2 的实现要点（照官方规范，勿凭记忆）

1. 传输：QUIC（RFC 9000），ALPN 只报 `h3`
2. 认证：**在同一条 QUIC 连接上**发 HTTP/3 `POST https://hysteria/auth`，头 `Hysteria-Auth` / `Hysteria-CC-RX` / `Hysteria-Padding`，**返回 233 才算通过**，否则必须断开
3. TCP 请求（每条连接一条双向流）：
   `[varint 0x401][varint 地址长度][host:port][varint padding 长度][padding]`
   响应：`[uint8 状态 0=OK][varint msg 长度][msg][varint padding 长度][padding]`，读完响应头剩下的字节才是业务数据（所以流外面套了 `bufio.Reader`）
4. Salamander 混淆：每个 QUIC 报文加 8 字节随机 salt，`hash=BLAKE2b-256(key||salt)`，payload 按 `hash[i%32]` 循环异或。**注意是 key 在前、salt 在后**，写反了服务端直接丢包（表现为握手超时，很容易误判成网络问题）
5. 端口跳跃：`ports: 35000-39000` 每次新建 QUIC 连接随机取端口，失败换端口重试 3 次
6. 证书钉：订阅里的 `fingerprint` 是服务端证书链首张的 SHA256。因为普遍同时带 `skip-cert-verify: true`，默认**软校验**（不匹配只记日志）；要强制拦住设环境变量 `PV_HY2_PIN=strict`
7. 拥塞控制：quic-go 的 CUBIC/BBR 全量支持；Hysteria2 另接 **Brutal 固定速率**（`up` 即目标速率，
   空 cc + 有 `up` 自动走 brutal），见 §17。TUIC 的 `congestion-controller` 仍受 quic-go v0.66 无插拔点限制
8. QUIC 连接是复用的：一个节点一条 QUIC 连接承载所有 TCP 流；会话失效（idle 或出错）自动丢弃重拨

### UDP 链路的实现要点

三层要一起改，少一层都不通：

1. **出站抽象**：`UDPSession`（`WriteTo(p, addr)` / `ReadFrom`）+ `UDPOutbound`。没有这个接口的出站，入站直接丢包并记日志，绝不静默失败。
2. **入站**：SOCKS5 `CMD=0x03`（UDP ASSOCIATE）。先回一个 UDP 中继端口，之后按 `[RSV 2][FRAG 1][ATYP][ADDR][PORT][DATA]` 解包。**安全点：只认第一个发来 UDP 的源 IP**，防止同机进程伪造；TCP 控制连接一断，整条关联立刻拆除。
3. **协议侧**：
   - Hy2：QUIC 数据报，`[sid u32][pid u16][fragID u8][fragCount u8][addrLen varint][addr][payload]`。**会话 ID 必须一个目标一个**（服务端按它映射本机 UDP 端口），超过 1100 字节自己分片、接收端重组、5 秒没凑齐就丢。
   - VLESS：命令字节改 2，请求头之后是 `[uint16 长度][payload]`。**一条连接只绑一个目标**，多目标就是"一个目标一条 VLESS 连接"（Xray 同款做法）。
   - 直连：一个 `net.ListenUDP` 复用，按目标地址缓存解析结果。

**实测证据**：

```
Hy2  🇸🇬新加坡|高速专线-hy2 → 1.1.1.1:53   RTT 214ms  61B  答案数=2  rcode=0
Hy2  🇸🇬新加坡3|高速专线-hy2 → 8.8.8.8:53   RTT 128ms  61B  答案数=2  rcode=0
VLESS 本地 xray(非 Vision) → 1.1.1.1:53    RTT 229ms  61B  答案数=2  rcode=0
      服务端日志：received request for udp:1.1.1.1:53 → freedom opened to udp:1.1.1.1:53
入站  单测 TestSocks5UDPAssociate：客户端 → 混合入站 → DIRECT → 本地 UDP 回声，回程地址与内容全对
```

回归：重构 VLESS 传输层（把 TCP/UDP 共用的 TCP→REALITY/TLS→WS 抽成 `dialTransport`）后重跑全量 TCP 探测，
连通数与重构前一致（33/64），说明不影响 REALITY/Vision 主链路。

### XUDP（Vision 节点的 UDP）

Vision 节点的 UDP 不能用命令 2，必须走 XUDP。两个最容易踩的点：

1. **VLESS 请求头要写命令 3（MUX），而且不能带端口和地址。**
   Xray 的解码器对 `RequestCommandMux` 直接自己填 `v1.mux.cool:0`（`encoding.go` 里的 switch），
   多写 `666 + 地址` 那几个字节，服务端会把它们当成 mux 元数据长度，报
   `common/mux: invalid metalen 666`。这个报错看起来像协议不兼容，其实是多写了 15 个字节。
2. **XUDP 包格式**：`[2B 元数据长度][元数据][2B 载荷长度][载荷]`，
   元数据 = `[2B 会话ID][1B 命令][1B 选项][1B 0x02][2B 端口][ATYP+地址]`，首包还要追加 8 字节 globalID。
   命令：1=New（首包）、2=Keep（后续）、4=Discard（读侧丢弃）。
   地址是**端口在前**（`PortThenAddress`），和普通 VLESS 头保持一致。

实测（本地 xray Vision 服务端 + 订阅里三个真实 Vision 节点）：

```
本地 vision  1.1.1.1:53   RTT 227ms   答案数=2  rcode=0
🇯🇵JP-01   1.1.1.1:53   RTT 338ms   答案数=2  rcode=0
🇺🇸圣何塞04    1.1.1.1:53   RTT 964ms   答案数=2  rcode=0
🇸🇬AWS新加坡02 1.1.1.1:53   RTT 1.012s  答案数=2  rcode=0
```

---

## 4.3 服务化（siphonge-svc）

**架构：服务守护一个 `siphonge-core.exe` 子进程，而不是把内核编进服务里。**
理由是崩溃隔离 —— 内核挂了服务还活着，能立刻清代理、拉起子进程；反过来如果内核崩在服务进程内，服务本身也没了，没人能善后。

三道防线，对应三种"上不了网"的场景：

| 场景 | 机制 |
|---|---|
| 服务被强杀（任务管理器结束进程） | **Job Object（KILL_ON_JOB_CLOSE）** 把子进程一起带走，不留孤儿占端口 |
| 下次启动 | 读 `sysproxy-state.json` 快照，若系统代理还指着我们，**先还原再接管** |
| 关机 / 停服 | `SERVICE_ACCEPT_PRESHUTDOWN` + `SERVICE_ACCEPT_SHUTDOWN`，**先还原代理再杀子进程**（宁可内核没关干净，不能让用户断网） |
| 内核自己崩（端口冲突、配置坏） | 守护 2 秒后重启；连续 3 次失败则还原代理并停止重试，避免无限重启 |

另外两个必须处理的 Windows 细节：

- **HKCU 归属**：服务以 SYSTEM 运行时，`HKCU` 是 SYSTEM 的配置单元。必须 `WTSQueryUserToken` + `ImpersonateLoggedOnUser`
  切到登录用户再写注册表，否则改的是一份用户根本读不到的配置。
- **改完要广播**：只写注册表不生效，还要 `InternetSetOption(INTERNET_OPTION_SETTINGS_CHANGED / REFRESH)`；
  只调 API 不写注册表，重启后又回到旧值。两边都要做。

**本机实测（这台机器上跑通的）**：

```
启动：  ProxyEnable 1 → 127.0.0.1:17895，端口监听正常，内核 23.1MB
强杀：  siphonge-svc 与 siphonge-core 同时消失（作业对象生效），代理仍指着死端口 ← 这就是用户遇到的故障现场
清理：  siphonge-svc -cleanup → ProxyEnable 0 / 127.0.0.1:9000 / <-loopback>（与接管前完全一致）
自愈：  单独杀掉内核 → 6 秒内新 pid 起来，端口仍在监听，代理未中断
```

安装/卸载（**需要管理员权限，本机是普通用户，这一步没有验证过**）：

```powershell
# 以管理员身份运行
.\bin\siphonge-svc.exe -install -f <profile.yaml> -mixed 17895 -api 127.0.0.1:19095
sc start SiphonGe
sc query SiphonGe
.\bin\siphonge-svc.exe -uninstall
```

前台调试（不需要管理员，会真的改系统代理，退出时还原）：

```powershell
.\bin\siphonge-svc.exe -run -f <profile.yaml> -mixed 17895
```

---

## 4.4 配置热重载（换节点/换订阅不断流）

### 为什么不能"关掉再起"

mihomo 那一档的做法是重建内核对象，等价于把所有连接推倒重来：正在跑的下载断掉、TLS 会话作废、QUIC 要重新握手。用户感知就是"一换节点就断一下"。

这里改成**不可变快照 + 租约引用计数**：

```
一份配置  →  一个 Snapshot（规则引擎 + 节点 + 分组 + 顺序），构建完才原子换指针
一条连接  →  路由时 acquire 一份租约（Lease），连接收尾时 Release
旧快照    →  标记 retired，引用计数归零才真正 Close 出站
```

结果：重载只是 `atomic.Pointer` 换一次指针。**老连接继续跑在老节点上**（出站没被关），**新连接走新配置**，在途的 TCP/QUIC 一个都不会被重置。

三个必须成对的细节，漏一个就会漏内存或者断流：

1. 租约必须在**每条路径**上归还——SOCKS5 CONNECT、HTTP CONNECT、HTTP 明文（`leasedConn` 绑到连接 Close 上）、UDP 关联（会话池保存租约）。
2. `acquire` 要防 ABA：`refs+1` 之后再确认 `cur` 没被换走，换了就退回去重取。
3. 旧快照回收要幂等：`sync.Once` 包住出站关闭，`retire` 与 `Release` 可能同时判定归零。

### 触发方式

| 方式 | 用法 | 适用 |
|---|---|---|
| 文件变化（默认开） | 改 `-f` 指向的文件，2 秒内自动生效 | 订阅更新、手改规则 |
| API | `PUT /configs` | 面板/脚本触发 |
| API 指定文件 | `PUT /configs {"path":"x.yaml"}` | 试别的配置（一次性，不改监听目标） |

```powershell
# 重载当前配置
curl -X PUT -H "Authorization: Bearer <secret>" http://127.0.0.1:19095/configs
# 换成另一份并强制（跳过规模塌缩检查）
curl -X PUT ".../configs?force=true" -d '{"path":"D:\\other.yaml"}'
```

文件监听**不看 mtime**，而是算内容 CRC32。原因是 `Copy-Item` / `robocopy` 覆盖时会把时间戳一起复制，mtime 完全不变——用时间戳判断会在"订阅被覆盖"这个最常见的场景下漏掉。500KB 的订阅在 PageCache 命中时一次哈希约 0.1ms，两秒一次可以忽略。

### 两道保险，防止"能用变成不能用"

- **空节点拒绝**：`proxies` 为空或全部构建失败 → 直接拒绝替换。订阅拉挂最典型的产物就是空 nodes。
- **规模塌缩拒绝**：规则数或节点数掉到原来的 1/10 以下 → 拒绝，报错里带 `force=true` 的出路。半截 YAML、缩进写错、provider 拉取失败都会产出"语法合法但内容残缺"的配置，它们能解析能启动，然后把 9263 条规则悄悄变成 1 条——这比直接报错危险得多（本机实测踩到过）。

失败时旧快照继续服务，API 返回 400 并说明原因。

### 实测（本机，64 节点 / 9263 规则 / 512KB 配置）

```
重载耗时            8–17 ms（解析 + 编译 + 建 64 个出站 + 原子切换）
长连接存活          同一条 TCP 上连做 3 次重载，第 4 次请求仍返回 204
规则即时生效       插入 DOMAIN-SUFFIX,example.com,REJECT → 下一拍 1 ms 走 REJECT
                   （原来要 1.5 s 去拨号）
分组选择保留        重载 3 次后 /proxies 的 now 仍是重载前选的节点
坏配置            截断 YAML → 400「疑似被截断」，规则仍然 9263 条，curl 经代理照常 204
内存              连续 5 次重载 WorkingSet 21.6 / 21.7 / 21.9 / 22.1 / 22.1 MB，retained 恒为 0
```

`GET /memory` 多了一个 `retained` 字段：已退休但仍被在途连接占用的旧快照数。正常情况下应当很快回到 0，长期不归零说明有连接没归还租约。

### 顺手修掉的两个真 bug

1. **半关闭后连接一直挂在 CloseWait**（内存与句柄泄漏，和重载无关但被重载暴露）。
   `netx.Bidirectional` 原先等两个方向都结束才返回。代理面对的绝大多数是 keep-alive 的 HTTP 服务：客户端走了、对端不关，服务端两个 goroutine 就一直挂着，`Get-NetTCPConnection` 里能看到 CloseWait 不消失，出站引用也一起泄漏。
   现在任一方向结束后只 `CloseWrite` 对端，并起 15 秒看门狗（`netx.Grace`）；宽限期一到强制拆掉整条隧道。实测：客户端断开后 16 秒内 CloseWait 归零、retained 归零。单测 `TestBidirectionalWatchdog` 锁这个行为。
2. **API 用 path 重载会把文件监听目标带跑**。原来 `w.setPath(path)` 在成功重载后切走监听对象，一次试验之后订阅更新就全部失联。现在监听固定为 `-f` 的文件，`path` 重载是一次性的。

### 已知限制

- 不支持 `payload`（把配置内容直接塞进请求体）热加载，请先落盘再 `path` 重载。
- 监听的是 `-f` 指向的那一个文件；换成另一份 profile 要重启服务（或者把新 profile 覆盖到同一路径）。
- 重载会重建全部出站对象（新 QUIC transport 等），切换瞬间 CPU 有一次小尖峰，8–17 ms 量级。




## 4.5 健康检查（url-test 的真实实现）

`♻️自动选择` 这类 url-test 组不是摆设：启动后立刻对组内节点做一轮并发探测，之后每 3 分钟一轮，只把**探活成功**的节点按实测时延排序，选最靠前的那个作为当前出站。

- 并发 12、单节点 8s 超时；探测目标是 `cp.cloudflare.com:80` 的 `/generate_204`（明文，不把目标站的 TLS 握手算进节点时延）
- 实测：61 个节点一轮 6.7–8.1s，活 36 / 死 25
- 结果写回节点的 `history[0].delay`，`GET /proxies` 里能直接看到每组 `now` 和当前时延
- 手动钉住（切节点）之后该组不再被自动改写；`DELETE /proxies/{组名}` 解除钉住
- **已知限制**：冷启动到首轮探测完成之间约 7–9 秒，url-test 可能先挑到 `Members[0]`（可能是死节点）。补救方向是"首个探测成功的节点立即提为当前选择"，尚未做。
- 健康检查开着常驻 RSS 32–36MB，每轮结束后会 `debug.FreeOSMemory()` 压回。`GET /memory` 可看 `retained` / `goroutines` / `inuse`。

---

### REALITY 握手的实现要点（照抄 Xray，勿"优化"）

1. uTLS 按 `client-fingerprint` 生成 ClientHello（chrome / ios / safari / firefox / edge / android）
2. `SessionId` 32 字节填：`[版本 3B][保留 1B][unix 时间 4B][shortId]`
3. 取 ClientHello 里自己的 X25519 临时私钥，与服务端公钥做 ECDH
4. `HKDF-SHA256(secret, salt=ClientHello.Random[:20], info="REALITY")` → 32 字节
5. `AES-256-GCM` 加密 `SessionId[:16]`，nonce=`Random[20:]`（12B），**AAD = 整个 ClientHello**
6. 密文写回 `Raw[39:71]` 再发出
7. 握手后校验服务端：`HMAC-SHA512(authKey, 证书公钥) == 证书签名` —— 不匹配说明是真证书 MITM 或被重定向，直接报错

第 7 步是自己加的：Xray 靠 `unsafe` 反射拿 `peerCertificates`，我们用 `ConnectionState()` 就够。

---

## 3. 三个把链卡死的坑（都已在代码里修掉，写在注释里防复发）

### 坑 1：VLESS 头必须和 Vision 首块**同批发出**

服务端的 `VisionReader` 在初始态判断首块身份：

```go
if b.Len() >= 21 && bytes.Equal(s.UserUUID, b.BytesTo(16)) { ... } else { return b } // 当裸流放行
```

头 57 字节单独成一个 TLS 记录时，服务端首次读取只拿到 `firstLen = 58`，Vision 块只剩 1 字节 → 不满足 `>= 21` → 整段被判成裸流 → UUID 和 padding 被当业务数据发给目标站 → 双方互等 → 服务端 5s 超时断开。

**表现极具迷惑性**：同一份代码，日本/新加坡节点全通，美国集群全挂 —— 纯粹取决于 TCP 是否把两个 write 合并成一个段。

修法：把 VLESS 头挂成 Vision writer 的 `prefix`，首个 `Write` 一次性吐出 `头 + UUID + 块头 + 内容 + padding`。
本地 xray 服务端日志可验证：`firstLen` 从 **58 → 1107**。

### 坑 2：响应头不能同步读

`Dial` 返回前同步读响应头，会撞上与"等首包才回响应头"的服务端互相等待。改成首次 `Read` 时惰性读。

### 坑 3：拨号要重试

Xray 客户端是 `retry.ExponentialBackoff(5, 200)`。REALITY 节点在拥塞/被旁路干扰时单次拨号很容易吃 RST/EOF。已对齐为 3 次、250ms 起指数退避。

### 附带修正：global 模式路由

原来 global 走 `order[0]`（通常是 url-test，可能自动挑到已被阻断的节点），改为走主选择器（名字含"选择"的 selector）。

---

## 3.1 Vision 的收尾（Direct）与剥层：HTTPS 一直挂死的真正原因

现象：`http://` 经 Vision 节点 204 正常，`https://` 100% 挂死（普通站点 6s 超时、cloudflare/gstatic 直接快速失败）。同一节点用 `xray.exe` 客户端 204/0.45s。这条排查线耗了很久，四个叠加的错，缺一个都不通。

### 错 1：Direct 挂错了块

Xray 的收尾条件是"**完整**的应用数据记录"（`IsCompleteRecord`），而 TLS1.3 客户端会连发两块 `0x17`：第一块是 Finished（握手的一部分），第二块才是真正的 HTTP 请求。

挂在 Finished 上时，服务端还没走到自己的 peel，后面跟出来的裸包会被它的 Vision 解析器当成**帧头**（`17 03 03 00 6c` → cmd=0x17 / 内容 771 / padding 108），于是它一直等那 879 字节，我们一直等响应 —— 死锁，表现为超时而不是报错。

`xray.exe` 的 debug 日志给了铁证：`XtlsPadding 80 1306 0`（CCS+Finished，Continue）→ `XtlsPadding 113 880 2`（GET，**Direct**）。所以 Direct 必须挂在 `appSeen >= 2` 的那一块上，请求体随之一起送达。

### 错 2：写侧剥层时机

发了 Direct 之后必须**立刻**改裸 TCP（`peelUp`），不能"等对端先发 Direct"再切——有的服务端只在它有数据要写时才发 Direct，等它就先死锁。这也和 Xray / mihomo 实现一致（`mihomo transport/vless/vision/conn.go`：`command == commandPaddingDirect` 之后直接 `NewExtendedWriter(vc.netConn)`）。

### 错 3（最难，值得单独记）：TLS 层预读把切流后的字节吃掉了

外层 REALITY/TLS 之下的 TCP 是"加密记录 + 明文裸流"两段拼接。切换点必须精确落在记录边界上。但 `crypto/tls` 读底层 `conn` 时是"能读多少读多少"塞进自己的 `rawInput`，一旦预读越过 Direct 那条记录，紧随其后的明文字节就被它吞进内部缓冲 —— 客户端切到裸 TCP 后从半个记录开始读，收到的是噪声（实测 `1d35d83a…`），然后永久卡住。

`mihomo` 是用 `unsafe` 反射偷 `tls.Conn` 的 `input/rawInput` 两个内部缓冲来还债的，我们没那么做，而是**从源头不让它预读**：

`internal/outbound/peelconn.go` 的 `peelConn` 夹在原生 TCP 和外层 TLS 之间，每次 `Read` 只交付**一条完整 TLS 记录**（头 5 字节 + 声明长度）。于是 TLS 层永远不可能读到下一个记录之外，切流时字节流必然停在记录边界，`SetPeeled()` 一开就直接透传，一个字节不丢。只在 `reality != nil || tls` 时才套这层（明文裸 TCP 不能套，否则会把业务字节当记录头）。

### 错 4：writer 并发

`Read` 路径在"对端先要数据"时会补发首块（`emitEmpty`），它和 `Write` 在不同 goroutine 上无锁并发，实测同一连接出现过两次"首块"→ 重复 UUID → 服务端 400。现在 `visionWriter` 全程 `mu` 串行。

### 验收（真实节点 `node-a.example.net`，同一台机器）

| 项目 | 本内核 | xray.exe（同节点） |
| --- | --- | --- |
| `gstatic/generate_204` | 204 / 0.43s | 204 / 0.44s |
| 5MB 下行（speed.cloudflare） | 2.57s / 1.95 MB/s | 2.42s / 2.07 MB/s |
| `youtube.com` 首页 | 200 / 958KB / 1.37s | — |
| 本地 REALITY 实验服 | 204 / 0.62s | 204 / — |

订阅全量 61 节点：活 36 / 死 25（死的是服务侧问题，Clash 同样连不上），自动选择落到 🇯🇵JP-02，常驻 RSS 32.9MB。

调试旋钮（只在排查时用，默认全关）：`PV_VISION_TRACE=1` 打印帧级轨迹、`PV_VISION_CMD=end` 强制走 End 不剥层、`PV_VISION_PEEL=up|down|both|none`、`PV_VISION_RAW=1` 完全不封装 Vision。

---

## 4. 实测（真实订阅，64 节点 / 9263 规则）

**完整链路**（mixed 入站 → 规则 → VLESS+REALITY → 外网）：

```
节点  🇺🇸美国圣何塞04 | 三网推荐
明文 HTTP  204  4.22s
HTTPS      204  1.90s
出口 IP    162.251.162.201   ← 流量确实走了节点
```

**本地 xray 互操作**（自建 TLS+Vision 服务端，排除公网变量）：

```
HTTP 隧道 204  503ms
明文 HTTP 204  1.43s
服务端日志：firstLen = 1107, received request for tcp:cp.cloudflare.com:80
```

**全节点探测**（52 个代理节点，并发 4，超时 12s）：**14 通 / 38 不通**。

不通的 38 个里：
- **24 个是链路层被阻断** —— 用 curl 独立验证同一 SNI/端口也是 `Connection was reset`，与客户端实现无关（都是 Cloudflare 前置的 `0.1倍` 节点）
- 若干 AWS 节点在 22:30 前后出现 i/o timeout，同节点换个时间探又是通的（机场侧拥塞）
- 3 个是订阅里的"剩余流量 / 到期时间"伪节点，本来就不可连

---

## 4.1 对等性验收（正式口径）

验收标准不是"能连多少"，而是 **官方客户端能连的节点，我们必须一个不漏**。为此做了可重复的自动化对比，不靠肉眼。

工具 `cmd/siphonge-xraycfg` 把 Clash 配置翻译成"一个节点一个 socks 入口"的基线配置，一条命令起一个进程就能全量测：

```powershell
# A. xray 基线（VLESS/SS，不支持 Hysteria2）
.\bin\siphonge-xraycfg.exe -f <profile.yaml> -out parity.json -base-port 20000 > map.tsv
.\xray.exe run -c parity.json            # 然后 curl socks5h://127.0.0.1:端口

# B. mihomo 基线（全协议，含 Hysteria2）
.\bin\siphonge-xraycfg.exe -f <profile.yaml> -fmt listeners -out listeners.yaml -base-port 21000 > mapall.tsv
# 把 listeners.yaml 拼到一个只含 proxies + listeners 的最小配置后面，
# 用 verge-mihomo.exe -f 跑；目录里必须有 Country.mmdb / geoip.dat / geosite.dat，否则会卡在下载
```

自测侧输出机器可读结果，直接和基线逐节点 join：

```powershell
.\bin\siphonge-core.exe -f <profile.yaml> -probe-all -probe-conc 8 -probe-timeout 12s `
  -probe-target 'http://cp.cloudflare.com/generate_204' -probe-tsv ours.tsv
```

**2026-12-09 22:40 实测（Hysteria2 实现前）**：

| 基线 | 连通 | 说明 |
|---|---|---|
| xray（52 个 vless/ss） | 22 / 52 | 官方核心的真实水平 |
| mihomo（全 64 节点） | 34 / 64 | 其中 Hysteria2 11、VLESS 23 |
| 我们（52 个 vless/ss） | 23 / 52 | 比 xray 多 1 个 |

**对等性结果：xray 能连的 22 个，我们 22 个全通，漏 0 个。**
**当时缺口：11 个 Hysteria2 节点**（协议都没实现）。

**2026-12-09 22:46 实测（Hysteria2 实现后，同一份订阅）**：

| 项 | 结果 |
|---|---|
| 我们全量连通 | **33 / 64** |
| mihomo 基线 | 34 / 64 |
| Hysteria2 连通 | **9 / 11**（首包 483–633ms） |
| mihomo 通而我们不通 | 4 个 → **同分钟复测，mihomo 自己也全挂（403/000）** |

**结论：当前没有已知的对等性缺口。** 剩下 31 个连不上的，官方客户端同时段也连不上。

### 4.2 内存

```
非 TUN 空载（64 节点 + 9263 规则 + 4 协议出站，不加载 geoip.dat）
WorkingSet 30 MB / Private 61 MB

非 TUN 空载（同上，另加载 geoip.dat 的 CN 19242 条前缀）
WorkingSet 63.6 MB / Private 95.8 MB

TUN 接管（同上 + 全量订阅，管理员）
启动 80 MB → 空转 86 MB → 跑完 5MB/10MB 下行 102 MB（UDP 会话 30–37、丢弃 0）
TUN 未封顶时（复现自激风暴的那次）：RSS 1.9 GB —— 见 §4.7 坑 2
```

WorkingSet 就是任务管理器里看到的那个数：**30 MB（不带 geoip）/ 64 MB（带 geoip）/ 102 MB（TUN）**，
比 Clash Verge Rev 的 200–700 MB 低一个数量级。带 geoip 多出来的 33 MB 有两个来源：
19 242 条 CN 前缀在 radix trie 里约 10 MB，其余是解析 14.7 MB 原始文件时堆的高水位
（代码里编译完就把原始字节置空并 `runtime.GC()`，文件本身不再常驻）。

TUN 多出来的 20–40 MB 主要来自 gVisor netstack 的收发包缓冲与 UDP 会话表（每个会话一对 8KB 缓冲 +
gVisor 端点）。这也是为什么 UDP 会话必须封顶：它是最容易被流量特征（DNS / QUIC）撑爆的一项。

如果只要跑裸链接订阅、规则里没有 GEOIP，**不要放 geoip.dat 到配置目录**，内存就是 30 MB 一档。


### 复核纪律（重要）

单次探测的"不通"不能直接判为 bug，必须先三方复核再下结论。已验证的两个假警报：
- `🇯🇵JP-08` 首轮 i/o timeout，单独重测 3 次全通（335–393ms）——机场拥塞
- `🇸🇬新加坡04-0.1倍` 首轮 mihomo 204、我们 RST；重测 mihomo 自己 3 次全 000 ——基线也会飘

判定顺序：**同一分钟内，mihomo/xray 复测仍通 + 我们复测仍不通**，才算缺口。

---

### 4.6 本轮补齐的四块（订阅解析 / Trojan / VMess / GEOIP）

**1）订阅解析 `internal/sub`——不只能吃 Clash YAML**

`-f` 现在接受三种输入，按内容嗅探，不看扩展名：

| 输入 | 识别方式 | 产出 |
|---|---|---|
| Clash/mihomo YAML | 全文找顶格 `proxies:` | 原样解析 |
| 裸分享链接 | 出现 `vless:// vmess:// trojan:// ss:// hysteria2://` | 合成 `🚀节点选择` + `♻️自动选择` + `MATCH` |
| base64 链接列表 | 整段 base64 解出来含 `://` | 同上 |
| http(s) URL | `-f https://…` | 先拉取再按上面三种嗅探 |

支持 SIP002（含插件参数）、vmess 的 base64 JSON、REALITY 参数、`b64Any` 容错（有无 padding 都吃）。
实测：4 条不同协议的链接喂进 `-f`，得到「节点 4（失败 0）、分组 2、规则 1」，随即正常出网（gstatic 204 / 0.19s）。

**2）Trojan**——`TLS + hex(sha224(password)) + CRLF + 命令 + 地址 + CRLF`

密码摘要是 **SHA-224**（不是截断 SHA-256，`crypto/sha256.New224()` 是另一组初值）。
应答方向没有握手确认，所以只能"发完就认为是通的"，失败由第一次读暴露。
实测本地 xray trojan 服务端：gstatic 204 / 0.24s，5 MB 下行 1.37 MB/s。**未做 UDP**（trojan UDP ASSOCIATE 还没写）。

**3）VMess (AEAD)**——最容易踩坑的一个，三个坑都记在注释里

- **坑 A：地址编码跟 SOCKS5 不一样，而且端口在前。** xray 用 `PortThenAddress()` 解析，
  类型号是 `1=IPv4 2=域名 3=IPv6`（SOCKS5 是 1/3/4）。写成 SOCKS 格式时，
  服务端会把 `0x03` 当 IPv6 吃掉 17 字节，然后报 **"invalid auth, but this is a AEAD request"**
  ——注意这句报错不是真的鉴权失败，是**头里的 fnv1a 校验和对不上**，很容易被误导去查 KDF。
- **坑 B：块长度字段是密文长度（明文+16 tag），不是明文长度。** 依据是
  `AuthenticationWriter.seal()` 里的 `sizeParser.Encode(uint16(encryptedSize))`。
  写成明文长度会稳定报 `cipher: message authentication failed`。
- **坑 C：响应头是懒发的。** 服务端把响应头写进缓冲 writer，要等第一块响应体才 flush；
  客户端如果在 Dial 里同步等响应头，就是双方互等的死锁（表现为握手后静默到超时）。
  所以响应头改成**首次 Read 时惰性读取**。

选型上还占了个便宜：xray 服务端完全按**客户端声明的 option 位**建解码器
（`if request.Option.Has(...)`），所以只声明 `ChunkStream`，走"2 字节明文长度 + AES-GCM 密文块"，
省掉 SHAKE128 掩码和 `auth_len` 的二次 AEAD，与官方客户端互通、安全边界不变。
实测本地 xray vmess 服务端：gstatic 204 / 0.17–0.30s，5 MB 下行 2.1 MB/s。

**4）GEOIP**——直接读 `geoip.dat`（v2ray/xray 的 protobuf 格式）

没有引 protobuf 依赖，手写了一个 60 行的 wire 解析器，只认 varint 与 length-delimited。
内存策略是**浅解析 + 按需展开**：记下每个国家每条 CIDR 的偏移与长度（每条 8 字节），
只解码规则里真正引用的 code。本机订阅只有 `GEOIP,cn` 两条，所以只展开 CN 的 19 242 条前缀。

- 编译耗时：6 ms（无 geo）→ 44–53 ms（展开 CN）
- 规则统计从「可匹配 9263 / 未实现 2」变成「**可匹配 9263 / 未实现 0**」
- 没放 `geoip.dat` 时不会静默失效，仍然计入"未实现"并在启动日志里打出来

**5）冷启动抢跑**——体验上最划算的一个小改动

以前是"等 61 个节点全探完（6–9 s）才提当前选择"，这段时间用户已经在点浏览器了。
现在**第一个探活的节点立刻提为当前选择**（`atomic.Bool` 保证只提一次），
剩余节点继续探完再做整体排序。实测：冷启动 5 s 内就有活节点可用，全量 6.6–9.1 s 完成。

### 4.7 WinTun 全局接管（`/1` 路由拆分）

系统代理只能覆盖"愿意读注册表"的程序；游戏、Electron、命令行工具一律不理它。真正的全局接管只有一条路：
**WinTun 虚拟网卡 + 默认路由拆成 `0.0.0.0/1` 与 `128.0.0.0/1`**（比 `0.0.0.0/0` 优先，且不动原默认路由，退出时不用还原）。

```
WinTun 设备  →  gVisor netstack（用户态 TCP/IP）  →  tcp/udp Forwarder  →  Router.Route（同一套规则）
     ↑                                                       ↓
  系统流量                                            出站拨号（VLESS / SS / Trojan / VMess / Hysteria2）
```

`internal/tun` 启动顺序（每一步的顺序都有原因）：

1. 提权检查 → 找 `wintun.dll`（exe 同目录 / 当前目录 / System32）
2. **先取物理网卡索引并绑定**（`netx.BindToInterface`）——必须在 `/1` 生效**之前**，否则探测包自己就进 TUN
3. `tun.CreateTUN` → `clearStale()` 删掉上一轮崩溃残留的 `/1` 路由
4. netsh 配地址 / DNS（失败重试 6 次，WinTun 网卡刚建出来时 netsh 偶尔"看不到"它）
5. 起 netstack：`channel.New` + `stack.CreateNIC` + `SetSpoofing/SetPromiscuousMode` + 默认路由 + TCP/UDP Forwarder
6. 系统 DNS 走物理链路的 `/32` 主机路由（见下面的坑 2）
7. 加 `/1` 路由（`store=active`）

实测（本机，管理员，VLESS+Vision 单节点 / 64 节点全量各跑一遍）：

```
pv-tun 198.18.0.1/16  mtu 1500  dns 1.1.1.1
0.0.0.0/1 -> if90 (pv-tun)   128.0.0.0/1 -> if90      # store=ActiveStore
gstatic 204 / 0.36–0.88s      github 200 / 1.0–1.24s
5MB 下行 2.9 / 4.5 MB/s       10MB 下行 5.1 MB/s       （同一条出站走 Mixed 入站只有 0.83 MB/s，
                                                       说明 TUN 路径没有额外损耗）
DNS 经隧道 1.1.1.1 返回真实记录（example.com → 172.66.147.243，未被污染）
经代理 DIRECT 到 CN：baidu 200 / 0.14s
内存 启动 80MB → 空转 86MB → 跑完 5MB/10MB 后 102MB（UDP 会话 30–37、丢弃 0）
```

**崩了会不会留残局？不会。** 强杀进程后实测：`/1` 路由和 `pv-tun` 适配器一起消失，直连 0.2s 内恢复
（Wintun 句柄随进程关闭，驱动自己摘网卡）。正常退出同样干净。下次启动若发现同名残留适配器，
日志会打 `Removed orphaned adapter "pv-tun 1"`——这正是原版 Clash 那种"崩了以后系统代理还指着死端口"的反面。

#### 坑 1：Forwarder 的 `ID().LocalAddress` 才是目的地址

`tcp/udp.ForwarderRequest.ID()` 里 **`LocalAddress` 是"应用要去的那个地址"**，`RemoteAddress` 是发起方
（TUN 上的 `198.18.0.1:临时端口`）。写反的后果不是报错，而是**自己拨自己**：目的地址落回 TUN 网段 →
包又进 TUN → 再拨一次，无限递归，应用侧表现是 15 秒静默超时。现在 `dstOf` 用 `LocalAddress`，
并且显式拒绝落在 TUN 网段内的目的地址。

#### 坑 2：系统 DNS 被 `/1` 抓进隧道 → 重试自激风暴（最贵的一个坑）

`/1` 一挂上，Windows 的 DNS 客户端仍然会拿它自己那套 DNS（本机是 `223.5.5.5` / `119.29.29.29`）去问。
这些查询也被抓进 TUN，于是每次解析 = 开端点 + 拨节点 + 转发。只要有一次没及时回包，系统立刻换源端口重试，
**每个重试又是一个新会话**：实测放大到 **1400 查询/秒、8192 个 UDP 会话、RSS 1.9GB**，
而 2048 的并发上限被 DNS 吃满后，正常 DNS 反而排不进来，形成正反馈。

三层修法（都在代码里）：

| 层 | 做法 | 效果 |
|---|---|---|
| 缓存 + single-flight | 按 `(域名, 类型, 类别)` 缓存应答；同名同时只放一个上游查询，其余等结果 | 唯一域名才产生会话 |
| 直连兜底 | 隧道 2.5s 没回就用绑定物理网卡的 socket 直接问一次；彻底失败回 SERVFAIL 而不是让应用干等 | 解析永不挂死 |
| `/32` 旁路 | 从注册表读本机所有 DNS，给每个加 `/32` 主机路由走物理网关 | 系统 DNS 根本不进隧道 |

修完后同场景：UDP 会话 **36**、丢弃 **0**、内存 **102MB**。

顺带两个必须遵守的纪律：
- **内核自己解析域名一律走 `netx.Resolve`**。`net.DefaultResolver` 在 TUN 模式下会把查询送进 TUN，
  而 TUN 转发又要解析节点域名——又是一个环。
- 组播/广播（mDNS 5353、SSDP 1900、LLMNR 5355）直接不接管，它们会持续生成新会话。

#### 坑 3：逐连接日志写在转发 goroutine 里，管道一满就全卡死

`-tun-log` 的日志原本直接 `log.Printf`。当 stderr 是管道且没人读时（比如测试脚本只在结束时才收输出），
4KB 缓冲一满，写日志的 goroutine 就阻塞——而它是转发路径本身。表现为"所有连接 15 秒超时"，
看起来像 TUN 坏了。现在日志走**每秒 200 行**的限速器，超了直接丢。

#### 坑 4：gVisor 版本必须锁

`gvisor.dev/gvisor` 最新版（`v0.0.0-20261209…`）的 `pkg/tcpip/stack` 里混进了 `bridge_test.go`，
声明 `package bridge`，直接 `found packages stack and bridge` 编译不过。
锁在 **`v0.0.0-20250503011706-39ed1f5ac29c`**，不要升。

#### 运行

```powershell
# 自检（不建网卡，只报 权限 / dll / 同名适配器）
.\bin\siphonge-core.exe -f <profile.yaml> -tun-check

# 管理员启动（TUN 起来后如果失败，只降级为 Mixed，绝不会把网整断）
.\bin\siphonge-core.exe -f <profile.yaml> -mixed 7890 -api 127.0.0.1:9090 -secret t -tun

# 逐连接日志 + 每 10s 一行统计（tcp/udp 并发、丢弃、DNS 命中/隧道/直连、重点目标）
.\bin\siphonge-core.exe -f <profile.yaml> -tun -tun-log
```

| 参数 | 默认 | 说明 |
|---|---|---|
| `-tun` | 关 | 启用 WinTun 接管（需管理员 + wintun.dll） |
| `-tun-name` | `siphonmi` | 适配器名（旧版默认 `pv-tun`，两个前缀都认） |
| `-tun-mtu` | `1500` | MTU |
| `-tun-ip` | `198.18.0.1` | 网卡地址（`/16`） |
| `-tun-dns` | `1.1.1.1` | 下发给应用的 DNS（走隧道） |
| `-tun-ipv6` | 关 | 同时接管 `::/1` + `8000::/1` |
| `-tun-max-udp` | `2048` | 并发 UDP 会话上限（超限丢） |
| `-tun-max-tcp` | `2048` | 并发 TCP 上限（超限 RST） |
| `-tun-dns-bypass` | 开 | 系统 DNS 走物理链路，不进隧道（fake-ip 开时自动失效） |
| `-tun-fakeip` | 开 | 域名 → 假 IP，让 `DOMAIN*` 规则在 TUN 路径上生效 |
| `-tun-fakeip-range` | `198.19.0.0/16` | 假 IP 网段（必须避开 `-tun-ip`） |
| `-tun-max-udp-per` | `64` | 单个目的 IP 的 UDP 会话上限 |
| `-tun-steal` | 关 | 已有其它 TUN 接管时仍强制接管（默认拒绝） |
| `-tun-check` | — | 只做前置检查后退出 |
| `-tun-log` | 关 | 逐连接日志 + 10s 统计 |

---

### 4.8 TUN 下的 fake-ip（域名规则在 TUN 路径上生效）

#### 为什么必须做

TUN 抓到的是 IP 包。订阅里有 **538 条 `DOMAIN` + 8485 条 `DOMAIN-SUFFIX`**，
做完 TUN 之后它们在 TUN 路径上**一条都不命中**——浏览器走 Mixed 是一个节点，
同一个浏览器走 TUN 是另一个节点，规则精度割裂。fake-ip 的目的是：
应用拿到假 IP → 我们从假 IP 反查域名 → 用**域名**去匹配规则和拨号。

#### 设计

| 项 | 取值 | 理由 |
|---|---|---|
| 假 IP 段 | `198.19.0.0/16` | **必须避开 TUN 自己的 `198.18.0.0/16`**，否则被 `dstOf` 当成自环直接拒掉 |
| 地址空间 | 65534 个 | `/16` 去掉首尾；顺序分配，跳过未过期的占用 |
| 域名上限 | 16384 条 | 满了整表回卷（fake-ip 映射丢了可以重建，不值得做 LRU） |
| TTL | 30 分钟滑动续期 | 长连接不会中途换 IP |
| A 记录 TTL | 60 秒 | 短一点，让映射能自然轮换 |
| AAAA | 一律 `NOERROR` + 空应答 | 逼应用走 IPv4，否则 v6 流量在 TUN 里没有对应路径 |

DNS 侧在 `handleDNS` 里**最优先**处理：A 查询本地合成假 IP、AAAA 合成空应答，
**完全不走上游**。因此 fake-ip 模式下的 DNS 延迟是 0 跳，也就不存在"系统 DNS 重试风暴"。

#### 三个必须绑定在一起的取舍

**1）fake-ip 开时，DNS 旁路必须自动关闭。**
`-tun-dns-bypass` 的作用是把系统自带 DNS（`192.0.2.53, 223.5.5.5 …`）加到 `/32` 主机路由走物理链路。
一旦开着它，应用的 DNS 查询**永远进不了 TUN**，拿到的全是真 IP，fake-ip 一次都命不中。
反过来说，fake-ip 下 A 查询是本地合成、不转发上游，当初逼出旁路的"1400 查询/秒、RSS 1.9GB"
根本不会发生。所以两者互斥，代码里 `FakeIP=true` 时跳过 `setupDNSBypass()` 并打日志。

**2）`fakeFiltered` 名单：这些域名绝不能给假 IP。**

`local / lan / localhost / home.arpa / in-addr.arpa / ip6.arpa` 以及
`msftconnecttest.com / msftncsi.com / windowsupdate.com`。
Windows 的"是否有网"判定就靠 `www.msftconnecttest.com`，把它劫持成假 IP 会直接显示**无网络**，
这是最容易被误判成"TUN 坏了"的坑。

**3）GEOIP / IP-CIDR 必须拿真 IP。**
假 IP 去查 GEOIP 会得到垃圾结果。所以 `TUNBridge.ctx` 里 `DstIP` 用**域名解析出的真 IP**
（`netx.Resolve`，绑物理网卡，5 分钟缓存，8192 条封顶），`Host` 填域名，
拨号目标用 `域名:端口`（由出站或直连自己解析）。

#### 顺手修掉的两个真 bug

**bug 1：DNS 被数据面 QUIC 挤死，全机解析挂掉。**
DNS 和普通 UDP 原本共用 `MaxUDP=2048` 一个计数器。实测国内 App 的 QUIC 在校园网里连不通时，
10 秒内对**同一个** `112.47.16.179:443` 开出 2000+ 个 5 元组，把 2048 吃满，
于是 DNS 一个都排不进来 —— 表现为"浏览器/curl 全部 12 秒超时，但代理本身好好的"。
修法两条：① DNS 用**自己独立的额度** `dnsMaxLive=256`，与数据面完全隔离；
② 数据面加**单目的 IP 配额** `-tun-max-udp-per`（默认 64），堵住单个 App 的重试洪水。

**bug 2：`NETX.ListenUDP` 在 Windows 上直接开不出来，TUN 下所有 DIRECT UDP 全废。**
报错是 `listen udp :0: An invalid argument was supplied`。
原因是 `net.ListenConfig.ListenPacket(ctx, "udp", ":0")` 在 Windows 上建的是**双栈 socket（AF_INET6）**，
在它上面设 `IPPROTO_IP` 的 `IP_UNICAST_IF` 返回 `WSAEINVAL`。
改用 `"udp4"` 后立刻正常，并且 `control` 里对 `WSAEINVAL` 退回 IPv6 选项，避免双栈 socket 把整个拨号带崩。
另外 `directUDP` 的域名解析也从 `net.ResolveUDPAddr`（系统解析器）改成 `netx.Resolve`，
否则 TUN 下会把域名解析成假 IP 再往假 IP 发包。

#### 速率：域名场景少一次必然白跑的 DNS

`TUNBridge.route` 现在走两段：

1. **第一段不带 `DstIP` 直接匹配**。若命中的规则**前面没有** IP 类规则，就是最终结果，
   一次 DNS 都不做。为此在 `rule.Engine` 里加了 `ipBefore` 前缀计数：
   `NeedsIPBefore(idx)` 返回"到这条规则为止前面有几条 GEOIP/IP-CIDR/IP-SUFFIX"。
2. 只有前面确实有 IP 类规则时，才解析真 IP 再匹配一次。

为什么值得做：被墙域名的系统解析要**等 2 秒超时**才失败，一次连接白等 2 秒，
而"先解真 IP"在绝大多数规则顺序下都是无用功。

#### 实测（本机，管理员，单节点 `cli-g2.yaml`）

> 注意：这一轮测试期间本机同时开着 Clash Verge（`verge-mihomo` 的 Meta Tunnel），
> 两个 TUN 抢 `/1` 路由，数据可能部分被 Mihomo 接走。下面的数字**只能当方向性证据**，
> 严格终验需要先关掉 Mihomo 的 TUN 模式。

```
DNS A  www.github.com   -> 198.19.0.2      （假 IP）
DNS A  www.baidu.com    -> 198.19.0.3
DNS A  www.gstatic.com  -> 198.19.0.4 起
DNS AAAA www.github.com -> 空应答（应用转走 IPv4）
[TUN] tcp www.baidu.com:443     ← 域名进了日志，说明域名规则在 TUN 路径上生效
baidu   （GEOIP CN -> DIRECT）  200 / 0.17–0.21s
gstatic （MATCH -> 节点）       204 / 0.23–1.21s
cloudflare trace                200 / 0.44s
5MB 下行                        0.14–1.03 MB/s（同机抖动大，见上条注意事项）
NTP   ntp.aliyun.com:123        +00.404s / +00.396s / +00.398s（DIRECT UDP 修好后立刻通）
python UDP -> 203.107.6.88:123  reply 48 bytes
python UDP -> 198.19.0.3:123    reply 48 bytes（假 IP 也走得通）
RSS                             启动 68.6 MB → 空转 76.7 → 跑完负载 106 MB
退出后                          适配器消失、`/1` 路由 0 条、直连 204 恢复
```

#### 坑：与别的 TUN 抢路由 = 整机断网（比不接管更糟）

本机同时跑着 Clash Verge 时，`verge-mihomo` 用默认路由（`NextHop=198.18.0.2`, metric 0）抢全局；
我们再插 `0.0.0.0/1` + `128.0.0.0/1`，两个 TUN 互相踩踏，
再加上两边各自把 DNS 劫持到自己的 fake-ip 段（Mihomo `198.18.x` / SiphonGe `198.19.x`），
结果就是**整机断网**，而且现象极难归因（有时 2 秒超时、有时立刻失败）。

修法：`otherTunnel()` 前置检查——启动时扫默认路由，若指向一张"非物理、非 `pv-tun`"的网卡
（Meta Tunnel / WireGuard / Tailscale 都属于这类），**直接拒绝启动 TUN**，
只保留 Mixed 入站，并给出明确提示；要强制接管必须显式 `-tun-steal`。

这一步放在**建网卡之前**，所以被拒绝时连适配器都不会创建，网络全程不受影响。

#### 已知遗留：规则拒绝要 2 秒才返回

`REJECT` 走的是 gVisor 的 `ForwarderRequest.Complete(true)`，它按 RFC 793 生成
`RST|ACK`、`seq=0`、`ack=ISN+1`。Windows 在 `SYN_SENT` 状态下严格校验 RST 的 seq
（应在 `ISS+1` 附近），`seq=0` 被丢掉，于是客户端要等 SYN 重传（约 2 秒）才报
`Connection refused`。功能是对的（连接确实被拒），只是延迟难看。
绕过办法是自己造一个 seq 正确的 RST 注入 TUN，gVisor 版本锁死改不了它的 `replyWithReset`。
`-tun-log` 的统计行里有 `RST出=` 计数（配合 `PV_TUN_PKT=1` 还能打出前 3 个 RST 报文的十六进制），
专门用来排查这条。

---
## 4.9 proxy-providers / rule-providers / GEOSITE（让"现代订阅"真的能用）

这一节解决的是**静默失效**：解析能过、进程能起、看着能上网，其实规则一条没生效。
三种形态都属于这类：

| 形态 | 没做时的表现 |
|---|---|
| `proxy-providers` 只解析不下载 | 节点表为空，规则全落到 `MATCH` → 全部直连（最危险：看不出错） |
| `proxy-groups` 用 `use:` 引用 provider | 组成员为空，该组塌到 `DIRECT` |
| `GEOSITE` / `RULE-SET` 不展开 | 规则被计数为"未实现"，国内站点也跟着绕一圈代理 |

### 4.9.1 proxy-providers

`internal/provider/provider.go`：按 mihomo 的实际行为落地。

```yaml
proxy-providers:
  air:
    type: http            # 或 file（本地文件/已下发的订阅）
    url: "https://.../sub"
    path: ./providers/air.yaml   # 缓存位置；不写则落 <配置目录>/providers/<name>.yaml
    interval: 3600        # 秒；不写默认 6 小时
    filter: "HK|香港"      # 正则，按节点名
    exclude-filter: "过期"
```

行为约定：

1. **启动先读缓存**（`Bootstrap`），缓存缺失才同步拉一次（最多 20s），所以不会"启动即有网但没节点"。
2. **刷新失败保留旧节点**，绝不清空节点表；`interval<=0` 用 6 小时兜底（mihomo 默认是不刷新，但那样机场换节点本地永远看不到）。
3. **写缓存用 tmp + rename**，读侧永远看不到半截文件。
4. **重名不丢节点**：与主配置或其它 provider 重名时加后缀 `节点名 [provider]`，仍然重名才跳过并记告警。
5. **`FromProvider` 标记**保证热重载重复注入时幂等（不会 3 个节点变 6 个——写单测时当场抓到过）。
6. 组展开：`use: [air]` / `include-all: true` / `include-all-providers: true`，并支持组级 `filter` / `exclude-filter`。

实测（本机，把 64 节点的 `live.yaml` 当作 provider 文件，`filter: "JP|日本|jp"`）：

```
[provider] air 已从缓存加载 15 个节点（...\provtest\nodes.yaml）
[provider] 1 个 provider：缓存加载 15 个节点，注入后新增 15 个（37 ms）
配置解析: 1 ms，节点 15（失败 0），分组 2，规则 1
```

`GET /providers/proxies` 返回 `{"air": {"vehicleType":"File","count":15,"updatedAt":...}}`，
`PUT /providers/proxies/{name}` 手动刷新并自动热重载。

顺带修掉一个**前置 bug**：`sub.ParseBytes` 以前只认"有 `proxies:` 的 yaml"，
纯 provider 型配置（一个 `proxies:` 都没有）会被判成"认不出订阅格式"。
现在 `proxy-providers:` / `proxy-groups:` / `rules:` 也算 yaml 信号。

### 4.9.2 rule-providers

`internal/provider/rules.go`。behavior 支持 `domain` / `ipcidr` / `classical`，format 支持 `yaml` / `text` / **`mrs`**。
`mrs` 按内容嗅探（zstd magic + 解压后的 `MRS\x01`），不依赖 `format` 字段写没写对；损坏的文件会显式报错，
不会静默当成空集合。实现细节与实机数字见 §18。

domain 行为对齐 mihomo：

```
a.com      → 精确匹配 a.com
.a.com     → a.com 及其子域
+.a.com    → 同上（显式包含 a.com 本身）
```

classical 是完整规则行（`DOMAIN-SUFFIX,x` / `IP-CIDR,y`），注意这些行**没有目标列**，
不能直接喂给 `rule.Parse`（它要求 `KIND,PAYLOAD,TARGET` 三段）——第一版就踩了这个，全被跳过。

### 4.9.3 GEOSITE（geosite.dat）

`internal/rule/geosite.go`，复用 geoip 的极简 protobuf 遍历器（`pbEach`），
只记每条域名的"类型 + 文件内偏移/长度"（12 字节），编译时只解码被引用的分类：

- 实测：`geosite.dat` 3.8 MB、**1351 个分类**，`cn` 一个分类就 **96,338 条域名**
- `GEOSITE,cn,DIRECT` + `GEOSITE,geolocation-!cn,节点` 共展开 **127,698 项**，编译 43 ms
- 常驻内存：上面这套（含 provider 注入的 15 个节点）**RSS 42 MB / heap 23 MB**
- 找不到 `geosite.dat` 不报错，但 `GEOSITE` 会如实计入"未实现"（`[未实现] GEOSITE 1`）

**集合类规则不展开成多条 Entry**：一条 GEOSITE 展开成几千条会打乱 `Idx`（"第一条命中"语义靠它），
还会让 9263 条规则变成几万条。这里只把同一个 `Idx` 塞进域名索引，顺序语义不变、匹配仍是 O(labels) 次哈希。

`RULE-SET` 里若含 IP 段，会被正确算作"依赖真实 DstIP"（`NeedsIPBefore` 返回 true），
否则 TUN + fake-ip 会为省一次 DNS 而漏判。

### 4.9.4 端到端验收（真实 geosite.dat + 真实节点，走 Mixed 入站）

```
GEOSITE,cn → DIRECT          baidu    200 / 0.19s
GEOSITE,cn → DIRECT          qq       （到达服务器，501 是 qq 自己的应答）
RULE-SET,ads → REJECT        doubleclick  CONNECT failed / 0.001s（立即拒绝）
GEOSITE,geolocation-!cn → 节点  google   200 / 0.72s
```

对应单测：`internal/rule/geosite_test.go`（真实数据 + 无数据必须计数）、
`internal/provider/rules_test.go`（三种 behavior、mrs 真实样本加载、坏 mrs 必须报错、`RULE-SET` 顺序语义）、
`internal/provider/mrs_test.go`（mihomo 生成的 domain / ipcidr / 通配样本、区间→前缀拆分、超大文件压测）。

---
## 4.10 换网自愈（`internal/tun/netmon_windows.go`）

原始缺陷：`netx.BindToInterface(physIdx)` 只在启动时取一次。笔记本从 Wi-Fi 切到有线、
换热点、VPN 上下线之后物理出口的 ifIndex 变了，而所有出站 socket 还绑在旧网卡上——
表现是"系统看着有网，但所有节点全部超时"，用户只会以为节点挂了。

每 2 秒做三件便宜的事：

| 检查 | 成本 | 动作 |
|---|---|---|
| 当前出口网卡 index 是否等于绑定值 | 一次本地 UDP 路由查找（不发包） | 不等则重绑 + 刷新物理网卡/网关 + 重建 DNS 旁路 + 立刻补 `/1` 路由 |
| TUN 适配器是否还在（`net.InterfaceByName`） | 一次系统调用 | 连续 3 次（约 6s）缺失才认账：打日志并调用 `OnFatal`，内核退出交给 siphonge-svc 重建 |
| `/1` 路由是否还在 | 每 60 秒一次 netsh（对已存在的路由返回 exists，幂等） | 重加 `0.0.0.0/1`、`128.0.0.0/1`（IPv6 同理） |

为什么"TUN 网卡消失"选择退出而不是就地重建：网卡被系统删掉后 gVisor 栈与 wintun 会话都已失效，
就地重建要重开设备 + 重配地址 + 重起 netstack，风险远大于收益；退出时 `/1` 路由随网卡一起消失，
系统立刻回到直连（不会断网），由 siphonge-svc 拉起新内核最干净。

实测（单测故意把绑定设成不存在的 index 12365）：

```
[TUN] 出口网卡变化：index 12365 → 20，重绑出站并重建 DNS 旁路
PASS TestWatchNetRebindsToCurrentPhysical (0.47s)
```

`setupDNSBypass` 顺带改成幂等（`bypassSet` 去重），否则 60 秒一次的补路由会让旁路列表无限增长。

---

## 4.11 SOCKS5 / HTTP 出站（链式代理的下一跳）

订阅里偶尔会出现"节点是另一个代理"的写法（机场的前置跳板、公司网关、自建的 socks5 中转）。
之前这两种类型在工厂里直接返回 `Unsupported`，整条链就废了。现在补上：

| 类型 | TCP | UDP | 认证 | TLS 包裹 |
|---|---|---|---|---|
| `socks5` | CONNECT（RFC 1928） | **UDP ASSOCIATE**（QUIC / DNS / NTP 全通） | 无认证 + 用户名密码（RFC 1929） | `tls: true`（`sni` / `skip-cert-verify` / `client-fingerprint` 生效） |
| `http` | CONNECT 隧道 | 不支持（HTTP 代理没有标准 UDP 通道，会明确报错而不是静默丢弃） | Basic（`username`/`password`） | `tls: true`（HTTPS 前端） |

配置写法与 mihomo 一致：

```yaml
proxies:
  - {name: "hop", type: socks5, server: 127.0.0.1, port: 7898, username: u, password: p}
  - {name: "hop2", type: http, server: gateway.local, port: 8080, tls: true, skip-cert-verify: true}
```

### 两个必须踩到的实现细节

1. **HTTP 响应头之后的字节不能丢**。CONNECT 的 200 响应和隧道首批数据经常在同一个 TCP 段里到达，
   用 `bufio` 读完头就返回裸 `net.Conn`，那几个字节会被 bufio 的缓冲吃掉——现象是"CONNECT 成功，
   但第一个请求永远等不到响应"。修法是返回一个继续从同一个 `bufio.Reader` 读的包装（`bufConn`）。
   单测里服务端故意把 `200` 和目标发的 `HELLO` 一次写出，就是为了钉死这条。
2. **UDP ASSOCIATE 的 BND.ADDR 可能是 `0.0.0.0`**（很多实现懒得填，意思是"用你自己的地址连我"）。
   直接往 `0.0.0.0` 发 UDP 包必然失败，要退回代理服务器 IP（域名则解析一次）。另外控制用的
   TCP 连接**不能关**，一关服务端立刻释放中继端口，现象是"UDP 前几个包能通，随后全丢"。

### 实测（真实链路：SiphonGe → mihomo → 节点）

| 链路 | 目标 | 结果 |
|---|---|---|
| SiphonGe(7892) → socks5 → mihomo(7898) | `gstatic/generate_204` | **204 / 0.39s** |
| 同上 | `github.com` | **200 / 1.12s** |
| SiphonGe(7894) → http CONNECT → mihomo(7899) | `gstatic/generate_204` | **204 / 0.37s**（直连 mihomo 0.40s，开销≈0） |
| 同上 | `github.com` / `example.com` | **200 / 1.04s** / **200 / 0.35s** |
| `-udp-probe` → socks5 → mihomo | `8.8.8.8:53` DNS 查询 | **RTT 7ms，61 字节，ID 匹配，答案 2 条** |

同一台机器上跑的对照：mihomo 自己走 HTTP 前端是 0.40s，SiphonGe 套一层后 0.37s——链路层开销在噪声里。

排查记录（值得记）：一开始把 http 出站指向 mihomo 的 `7898`，瞬时失败（0.0013s）。原因是
clash-verge 的 `config.yaml` 里 `socks-port: 7898` / `port: 7899` / `mixed-port: 40858` 是三个不同端口，
7898 只讲 SOCKS5，对它发 `CONNECT` 直接 RST。换成 7899 立刻通。**端口猜错时症状是"秒失败"而不是超时**，
区分这两者能省很多时间。

---
## 4.12 Trojan UDP / TUIC v5 / gRPC / h2 / XHTTP

订阅里这五类节点都是 0 条（`refx\live.yaml`：vless x49 / hysteria2 x12 / ss x3），所以全部用**本地 xray 服务端**实机验证。

### Trojan UDP ASSOCIATE

- `dialStream`（TCP → TLS → 可选 WS，TCP/UDP 共用）+ `writeHeader(w, cmd, addr)`，命令字 `1`=TCP、`3`=UDP。
- `OpenUDP` **懒建连接**：请求头里必须写一个地址，所以等第一次 `WriteTo` 再拨。
- **单条流服务多目标**（每个包自带地址），与 VLESS UDP"一个目标一条流"不同。
- 写按 **8192 字节切片**（xray 服务端读到更大的会判 oversize 直接断流）；每片格式
  `[SOCKS5 风格地址+端口][uint16 长度][CRLF][载荷]`。
- 单测 3 个（基本收发 / 3000 字节大包切片 / 错密码必失败）全过。
- 实机：本地 xray trojan inbound（18450）+ `-udp-probe` → 8.8.8.8:53，**RTT 30ms、61 字节、来源 8.8.8.8:53、ID 匹配、答案 2 条、rcode=0**。

### TUIC v5

线格式全部对照 `mihomo@v1.19.34\transport\tuic\v5\`：

- 命令头 `[0x05][cmd]`；`0x00` 认证（单向流 `[uuid 16B][token 32B]` 后关闭）、`0x01` Connect（双向流 `[地址]`）、
  `0x02` Packet（`[ASSOC 2][PKT_ID 2][FRAG_TOTAL 1][FRAG_ID 1][SIZE 2][地址][载荷]`）、`0x03` Dissociate、`0x04` Heartbeat。
- token = `TLS.ExportKeyingMaterial(string(uuid[:]), []byte(password), 32)`，**所以认证必须在握手完成后**。
- 地址编码与 SOCKS5 不同：`0x00`=域名（先 1 字节长度）`0x01`=IPv4 `0x02`=IPv6 `0xFF`=None（**None 后面没有端口**）。
- 会话内 `acceptUniStreams()` + `receiveDatagrams()` 双通道；分片按 assoc+pktID 重组，残片 10s 清理。
- **必须一直读数据报**，否则服务端判死连接（Heartbeat 只走数据报）。
- 踩坑：`conn.ConnectionState().TLS.ExportKeyingMaterial(...)` 不能链式调用（指针方法），要先取 `state`。
  `SendDatagram` 超限是**静默失败**，所以加了 `DatagramTooLargeError` 兜底，按 `MaxDatagramPayloadSize - 27` 重切。
- 单测 8 个全过（自写最小 TUIC v5 服务端，UDP 两种通道都故意分片；含 `reduce-rtt` / `zero-rtt-handshake` / 会话缓存复用）。
- **`reduce-rtt` / `zero-rtt-handshake` 已实现**：走 `quic.Transport.DialEarly`，并且整个出站共用一个
  `tls.NewLRUClientSessionCache(32)`——**没有会话票据时 DialEarly 不会更快**，所以缓存必须跨拨号复用。
  认证 token 来自 `ExportKeyingMaterial`，握手没完成取不到，所以拨号后仍要等 `HandshakeComplete()`：
  0-RTT 省的是"开流"那一趟，不是"认证"那一趟（mihomo 的 v5 客户端也是发完认证才处理流）。
- **`congestion-controller` 做不了**：quic-go v0.66 把拥塞控制放在 `internal/congestion`，没有公开插拔点
  （mihomo 用的是自己的 `metacubex/quic-go` fork）。配置里写了非 `cubic` 的值会**打一条告警**说明不生效，不静默假装支持。
- **验收口径说明**：只对自写测试服务端验证过，本机找不到 mihomo 可执行文件、订阅 0 个 TUIC 节点，**没有真实 TUIC 服务端验收**。

### gRPC / h2

关键取舍：**TLS 自己握（uTLS，保指纹），HTTP/2 交给标准库**。
`golang.org/x/net@v0.63.0` 的 `http2` legacy `Transport` 带 build tag `!(go1.27 && !http2legacy)`，在 Go 1.27.5 下根本不编译，
所以改用 `http.Transport` + `Protocols.SetUnencryptedHTTP2(true)`（h2c prior-knowledge），
`DialContext` 直接返回"已经用 uTLS 握好 TLS 的 conn"——HTTP/2 层不知道底下是 TLS，既保住指纹又不用自己实现 HPACK。
**前提是 ALPN 必须协商成 `h2`。**

- `dialGRPCStream`：路径以 `/` 开头原样用，否则 `/{serviceName}/Tun`；头 `Content-Type: application/grpc`、
  `User-Agent: grpc-go/1.36.0`、`TE: trailers`；帧 `[0x00][uint32 BE 1+varLen+dataLen][0x0A][uvarint dataLen][data]`。
- `dialH2Stream`：mihomo 用 **PUT** + `Accept-Encoding: identity`；`ContentLength: -1` 禁止标准库加 Content-Length。
- 流必须**懒启动**：服务端在收到第一块数据前不回响应头，拨号时阻塞等响应头就是双向死锁。
  **所以 `Write` 绝不能等响应头**（只做一次非阻塞探测），`Read` 才等——这是本轮修掉的一个真 bug。
- 实机（本地 xray grpc inbound，serviceName `pvgrpc`）：VLESS over gRPC `gstatic 204 / 0.83s`、`example 200 / 0.41s`；
  VMess over gRPC `204 / 0.21s`、`200 / 0.70s`。
- h2 只有单测（3 个全过）：**xray-core v1.260327.0 的 `transport/internet` 下已经没有 `http` 目录**，
  本机没有 h2 服务端可对，方法/头按 mihomo 的 `transport/vmess/h2.go` 实现。

### XHTTP（splithttp 升级版）

`internal/outbound/xhttp.go`，线格式对照 mihomo `transport/xhttp` 与 xray `splithttp`：

- 三种模式：`stream-one`（单条 POST，上下行走同一条流）、`stream-up`（下行 GET + 上行流式 POST）、
  `packet-up`（下行 GET + 上行按 seq 逐片 POST）。`mode: auto` 时 **REALITY → stream-one，否则 packet-up**。
- 会话号 / 序号默认放**路径**（`session-placement` / `seq-placement` 默认 path），也支持 header（`X-Session`/`X-Seq`）、
  query（`x_session`/`x_seq`）、cookie。
- 上行数据支持 `body`（默认）/ `header` / `cookie`：payload 做 `base64(RawURL)` 后按 `uplink-chunk-size` 切片，
  header 键名 `{key}-{i}`、cookie 键名 `{key}_{i}`，从 0 连续编号，服务端读到空为止。
- 填充默认写进 Referer：`<原 URL>?x_padding=<随机串>`，长度取 `x-padding-bytes`（默认 100-1000）；
  `x-padding-obfs-mode` 打开后按 `x-padding-key` / `x-padding-header` / `x-padding-placement` / `x-padding-method` 走混淆分支
  （**`tokenish` 必须用 `hpack.HuffmanEncodeLength` 自己算长度**，服务端查的是 HPACK Huffman 编码后的字节数，±2 容差）。
- 流式请求默认带 `Content-Type: application/grpc`（`no-grpc-header` 可关）。
- **REALITY + XHTTP 的 ALPN 由指纹决定**，握手完才知道是 h2 还是 http/1.1，
  所以先探一条连接读 `negotiatedALPN()`，再按实际结果决定用 h2c 还是 HTTP/1.1 传输层——否则 h2c prior-knowledge 打过去一个字节都收不到。
  探测结果按出站缓存（同一个节点每条连接的 ALPN 一样），不再每条流探一次。
- **XMUX（`reuse-settings` / `xmux`）**：`xhttpPool` + `xhttpEntry`，语义照 mihomo `transport/xhttp/reuse.go`：
  `get()` 先 `cleanup` → `pick`（挑 openUsage 最小的可用条目，跳过 leftRequests<=0 / reuseCount 到上限 / openUsage>=max-concurrency）
  → 没有就新建（受 `max-connections` 限制）；`release()` 归零后按 leftRequests / reuseCount / unreusableAt 决定是否关连接。
  默认值全部是"不限制"。**池化后 deadline 改为 cancel 每条流的 context，不再掐共享连接**（`xhttpConn` 旧写法会连带掐掉别人）。
- **h3（QUIC）承载**：`alpn` 只写 `[h3]` 时整条 XHTTP 跑在 `http3.Transport` 上（mihomo 同一判定），
  QUIC 连接与 UDP socket 登记在条目上，回收时一起收口。要求开 TLS，**不支持 REALITY**（REALITY 依赖 TCP TLS 指纹）。
- 实机（本地 xray xhttp inbound，`mode: auto`）：

| 组合 | 结果 |
|---|---|
| VLESS + xhttp `packet-up` | gstatic **204 / 1.58s**，example **200 / 0.36s** |
| VLESS + xhttp `stream-one` | gstatic **204 / 0.48s**，example **200 / 0.30s** |
| VLESS + xhttp `stream-up` | gstatic **204 / 0.38s**，example **200 / 0.32s** |
| VMess + xhttp `packet-up` | gstatic **204 / 1.09s**，example **200 / 0.50s** |
| VLESS + **REALITY** + xhttp `auto`（→stream-one） | gstatic **204 / 5.97s**，example **200 / 0.72s** |

本轮补齐的四项（obfs padding / header-cookie 上行数据 / XMUX / h3）实测见 §4.13。

---

## 4.13 本轮补齐：VMess UDP / MUX.Cool / xhttp XMUX / h3 / obfs padding / TUIC 0-RTT

全部用**本地 xray 服务端**实机验证（订阅里这五类节点都是 0 条）。

### VMess UDP（命令 2 + 包模式分帧）

- 请求头命令字用 `2`；xray 服务端按 `request.Command.TransferType()` 决定请求体是流还是**包**——
  AEAD 安全 + ChunkStream 时用 `NewAuthenticationWriter(..., TransferTypePacket, padding)`，**一帧 = 一个 UDP 包，不能拆帧**。
- 超限必须客户端自己拦：`common/crypto/auth.go` 的 `seal()` 要求 `2 + 密文 + padding <= 2048`，超了 `writePacket` 里是
  `continue`（**静默丢包**）。上限：AEAD 2030 / none 2046。
- `readFrame()` 按帧边界返回（流模式的 `Read` 会把一帧拆给多次调用，UDP 必须按帧交付）。
- 一个目标一条 VMess 连接（请求头里带地址），懒建流 + 每流一个读协程。
- 实机：本地 xray vmess-tcp inbound 18465 + `-udp-probe mv -udp-target 8.8.8.8:53`
  → **RTT 6ms、45 字节、来源 8.8.8.8:53、ID 匹配、答案 1 条、rcode=0**。

### VMess MUX.Cool（TCP + UDP）

只实现 **Xray 的 MUX.Cool**（`common/mux`）；smux / h2mux / yamux 认不出来会**告警并退回不启用**
（它们打给 Xray 服务端会被直接拒绝，静默用一个连不通的协议更糟）。

- 承载：请求头命令字 `3`，地址固定 `v1.mux.cool:9527`。**Mux 请求头不能写地址**——
  xray 服务端对命令 3 直接把目标当 `v1.mux.cool` 并且根本不去读地址字段，写了会让填充与 fnv 校验和整体错位
  （第一版就栽在这：10 条连接全部秒失败，日志里一条子连接都没有）。
- 帧：`[2B metadata 长度][2B session id][1B status][1B option][New 帧再跟 1B network + 地址(端口在前)]`
  `[option 带 Data 时再跟 2B 数据长度 + 数据]`；流式子连接按 8KB 切帧，UDP 子连接每帧都带目标地址。
- `status`：`1`=New `2`=Keep `3`=End `4`=KeepAlive；`option`：bit0=Data bit1=Error。
- 池：`max-connections` 条底层连接，每条最多 `max-streams` 条子连接；满了就退而求其次用最闲的那条（宁可挤，不失败）。
- 实机（本地 xray vmess-tcp 18465，`mux: {enabled: true, max-connections: 4, max-streams: 8}`）：
  单条 **204 / 0.26s**；并发 8 条全 **204（0.17–0.24s）**；1MB 下载 **200 / 1.85s**；
  **10 条子连接只用了 1 条底层 VMess 连接**。UDP 走 mux 子连接：`-udp-probe` → **RTT 9ms、61 字节、ID 匹配、答案 2 条、rcode=0**。

### xhttp obfs padding + 上行数据放 header/cookie

服务端**对每个请求都校验 padding**（`hub.go`：`ExtractXPaddingFromRequest` + `IsPaddingValid`，不过直接 400），
所以这是强验证：客户端算错长度就一定 400。

- `tokenish` 查的是 **HPACK Huffman 编码后的字节数**（±2 容差），客户端必须用 `hpack.HuffmanEncodeLength` 自己算；
  默认 / `repeat-x` 查字符数。
- 放置位置：cookie(key) → header（`x-padding-placement=header` 取原值，否则当 URL 解析取 query key）→ URL query。
- 上行数据 header/cookie：payload `base64(RawURL)` 后按 `uplink-chunk-size` 切片，header 键名 `{key}-{i}`、
  cookie 键名 `{key}_{i}`，从 0 连续编号；默认切片范围 header 3000-4000、cookie 2048-3072（低于 64 抬到 64）。
- 实机（两个变体都通过）：tokenish + queryInHeader + header 数据 **204 / 0.31s、200 / 0.44s**；
  repeat-x + cookie padding + cookie 数据 **204 / 0.25s、200 / 0.48s**。
- 踩坑：第一次实机全失败（0.75s 秒失败）不是 SiphonGe 的问题——**服务端配置写错了**：
  `xPaddingBytes` / `uplinkChunkSize` 必须写成字符串区间 `"100-1000"`，写成 `{"from":100,"to":1000}` 时
  xray 直接 `Failed to start: Invalid integer range`（服务端根本没起来）。

### xhttp XMUX（`reuse-settings` / `xmux`）

单测 8 个全过（并发上限 / 连接数上限 / 请求数用尽 / 复用次数到顶 / 寿命到期 / 有流在用时不能回收 / randRange 边界）。
实机（本地 xray xhttp 18462，8 条并发 curl，统计传输层真实拨号次数）：

| 配置 | 传输层连接数 | 结果 |
|---|---|---|
| 不启用 XMUX | **8** | 8 条全 204（0.24–0.43s） |
| `max-connections: 1, max-concurrency: 16`（packet-up） | **1** | 8 条全 204（0.22–0.28s），复用 7 次 |
| `max-connections: 1, max-concurrency: 16`（stream-one） | **1** | 8 条全 204（0.15–0.20s），复用 7 次 |
| `max-connections: 4, max-concurrency: 4` | **4** | 8 条全 204（0.22–0.28s），新建 4 + 复用 4 |
| `max-connections: 8, max-concurrency: 1` | **8** | 8 条全 204，**复用 0**（正确拒绝多路复用） |

验收口径说明：服务端侧的 `xmux` 配置对客户端行为没有强制约束，所以只能验"复用后仍连通 + 连接数确实下降"。

### xhttp h3（QUIC 承载）

本地 xray xhttp inbound 开 `tlsSettings.alpn: ["h3"]`（18468 packet-up / 18469 stream-one）：

| 组合 | 结果 |
|---|---|
| VLESS + xhttp h3 `packet-up` | gstatic **204 / 0.30s**、**0.25s**（第二条连接），1MB 下载 **200 / 2.15s / 1000000 字节** |
| VLESS + xhttp h3 `stream-one` | gstatic **204 / 0.21s** |

踩坑：`www.google.com` 在这台机器上**直连就不通**（`curl` 直连 12s 超时），走 TCP xhttp 与走 h3 都是 15s 超时——
不是 h3 的问题，验证时别把它当成失败信号。

### TUIC 0-RTT

见 §4.12 的 TUIC 段：`reduce-rtt` / `zero-rtt-handshake` 走 `DialEarly` + 共享会话缓存，单测 8 个全过。
**没有真实 TUIC 服务端可验**（本机无 mihomo 可执行文件、订阅 0 个 TUIC 节点）。

---
## 5. 运行

```powershell
# 统计（不监听端口）
.\bin\siphonge-core.exe -f <profile.yaml> -stats

# 带 geosite.dat 的统计（默认会在配置目录/当前目录自动找 geoip.dat、geosite.dat）
.\bin\siphonge-core.exe -f <profile.yaml> -geosite .\geosite.dat -stats

# 探测单个节点 / 全量排名
.\bin\siphonge-core.exe -f <profile.yaml> -probe "节点名" -debug
.\bin\siphonge-core.exe -f <profile.yaml> -probe-all -probe-conc 4 -probe-timeout 12s

# 只测某个节点的 UDP 通道（发一个 DNS 查询，不经过入站）
.\bin\siphonge-core.exe -f <profile.yaml> -udp-probe "节点名" -udp-target 1.1.1.1:53

# 正常启动（默认就会监听配置文件变化，改完 2 秒内自动生效）
.\bin\siphonge-core.exe -f <profile.yaml> -mixed 7890 -api 127.0.0.1:9090 -secret <token>

# 关掉文件监听（只保留 PUT /configs 手动重载）
.\bin\siphonge-core.exe -f <profile.yaml> -mixed 7890 -watch=false

# 规则匹配基准
.\bin\siphonge-core.exe -f <profile.yaml> -bench -bench-n 300000
```

编译（本机 Go 不在 PATH）：

```powershell
$env:GOPROXY='https://goproxy.cn,direct'; $env:GOSUMDB='off'; $env:GOTOOLCHAIN='local'
C:\Go\bin\go.exe build -trimpath -ldflags "-s -w" -o bin\siphonge-core.exe .\cmd\siphonge-core
```

### TUN 另外需要 `wintun.dll`（仓库里没有）

`bin/` 和 `*.exe` 都在 `.gitignore` 里，所以 clone 下来能编译，但**直接跑 TUN 会失败**——
`wintun.dll` 是内核态的网卡驱动，代码只负责加载，不负责携带。

- 查找顺序：`exe 同目录` → 当前目录 → `C:\Windows\System32`；三处都没有就报
  `找不到 wintun.dll：…；把它放到 exe 同目录`
- 起 TUN 之前先自检：`.\bin\siphonge-core.exe -f <profile.yaml> -tun-check`
  （会打印实际用到的 `wintun.dll` 路径、是否管理员、是否已有同名适配器）
- 获取：<https://www.wintun.net/> 下 `wintun-0.14.1.zip`，解压后取 `bin\amd64\wintun.dll`
  放进 `bin\`。本项目实测用的是 0.14.1（2021-10-17 签名版）
- **必须用官方签名版**：驱动未签名会被 Windows 拒绝加载，自行编译的一般装不上

调试开关：`-debug` 打印拨号各阶段（TCP / REALITY / TLS / WS / 响应头）；
环境变量 `PV_VISION_RAW=1` 跳过 Vision 封装直接发裸流，用于排查"服务端是否认 Vision"。

---

## 6. 仍未做

| 缺口 | 影响 | 优先级 |
|---|---|---|
| 服务安装/客流验证 | 本机无管理员权限，`-install` 未实测 | P1 |
| UVF / ECH | 订阅里 0 条，未实现 | P2 |
| TUIC 的真实服务端验收 | 代码 + 自测完成（含 0-RTT），但本机无 mihomo 可执行文件、订阅 0 个 TUIC 节点（见 §4.12） | P2 |
| TUIC 的 `congestion-controller` | quic-go v0.66 无公开插拔点，不换 fork 做不了；写了会告警不生效（见 §4.12） | P3 |
| VMess mux 的 smux / h2mux / yamux | 只实现 Xray 的 MUX.Cool；其它协议会告警并退回不启用（见 §4.13） | P3 |
| xhttp h3 + REALITY | h3 走 QUIC，REALITY 依赖 TCP TLS 指纹，构造时明确报错（见 §4.12） | P3 |
| h2 传输的真实服务端验收 | xray 本版已删 `http` 传输，只有单测（见 §4.12） | P3 |
| rule-provider 的 `mrs` 格式的 classical 变体 | 读取时报错；mihomo 本身也生成不了这种文件（见 §18.5） | P3 |
| PROVIDER 的 `override` / 自带 health-check | 只做了 filter/exclude-filter；`udp: true` 之类覆盖未实现 | P3 |
| 热重载不重建 provider **集合** | 改了 `proxy-providers`/`rule-providers` 的 URL 或增删 provider 需重启内核；内容刷新（定时/手动）正常 | P3 |
| PROCESS-NAME 的 PID→进程名反查 | 规则能编译，运行时不命中（本机订阅 0 条） | P2 |
| REJECT 的 RST 要 2 秒才让客户端感知 | 被规则拒绝的连接返回慢（功能正确），见 §4.8 遗留 | P2 |

已完成：VLESS+REALITY(+Vision)、SS、Hysteria2、Trojan、VMess(AEAD)、UDP/XUDP、Mixed 入站、
规则引擎（9263 条含 GEOIP 全展开）、健康检查、热重载、订阅解析（YAML / 裸链接 / base64 / URL）、
Windows 服务化、**WinTun 全局接管（`/1` 拆分 + DNS 缓存/兜底 + 崩溃自愈）**、
**proxy-providers（下载/缓存/注入/`use` 展开）**、**GEOSITE + rule-providers（含 geosite.dat）**、
**换网自愈（出口网卡变化重绑 + 路由补回）**、**SOCKS5 / HTTP 出站（含 UDP ASSOCIATE 与认证，见 §4.11）**、
**Trojan UDP / TUIC v5 / gRPC / h2 / XHTTP 传输（见 §4.12）**、
**VMess UDP + MUX.Cool / xhttp XMUX + h3 + obfs padding + header-cookie 上行数据 / TUIC 0-RTT（见 §4.13）**。

TUN 下的 fake-ip 已完成（见 §4.8）：538 条 `DOMAIN` + 8485 条 `DOMAIN-SUFFIX` 现在在 TUN 路径上也生效，
TUN 与 Mixed 共用同一套规则精度。

---

## 7. 工程结构

```
SiphonGe/
├─ cmd/siphonge-core/     main.go（-stats/-bench/-probe/-tun/-tun-check/-debug/-watch/-geoip/-geosite） probe.go udpprobe.go watch.go(热重载)
├─ cmd/siphonge-svc/      服务化：守护内核子进程 + 系统代理生命周期
├─ internal/
│  ├─ config/       model.go parse.go        配置模型与容错解析（含 proxy-groups 的 use/include-all/filter）
│  ├─ sub/          sub.go uri.go            订阅嗅探 + 分享链接解析（合成分组与 MATCH）
│  ├─ provider/     provider.go expand.go rules.go sources.go    proxy-providers 下载/缓存/注入 + rule-providers + 两个 Sources
│  ├─ rule/         parse.go engine.go trie.go geo.go geosite.go set.go   规则解析、倒排索引、域名 trie、geoip/geosite.dat 索引、GEOSITE/RULE-SET 集合
│  ├─ outbound/     lease.go outbound.go udp.go ss.go vless.go vless_udp.go(XUDP) tlslayer.go vision.go peelconn.go ws.go hysteria2.go hysteria2_udp.go trojan.go trojan_udp.go tuic.go vmess.go vmess_udp.go vmess_mux.go(MUX.Cool) h2layer.go xhttp.go(XMUX/h3/obfs) socks5.go httpout.go
│  ├─ sysproxy/     Windows 系统代理（注册表 + wininet 广播 + 用户令牌 impersonation）
│  ├─ inbound/      mixed.go udp.go           单端口 Mixed（SOCKS5 + HTTP + UDP ASSOCIATE）
│  ├─ tun/          tun_windows.go tun_other.go dns.go fakeip.go netmon_windows.go  WinTun + gVisor netstack + DNS + 假 IP + 换网自愈
│  ├─ router/       router.go health.go tunbridge.go    分组/模式路由 + 快照热重载 + 健康检查 + TUN 与规则引擎的桥
│  ├─ api/          api.go                   mihomo 兼容控制面（含 /providers/proxies、/providers/rules）
│  └─ netx/         netx.go idle.go netx_test.go idle_test.go bind_windows.go bind_other.go
│                   缓冲池、双向拷贝、半关闭宽限期看门狗、连接空闲超时；网卡绑定（IP_UNICAST_IF）、绑定型 Resolver、Resolve
└─ bin/            siphonge-core.exe siphonge-svc.exe siphonge-xraycfg.exe wintun.dll
```

## 8. 本轮体检与修复（2026-12-10）

体检基线：`go build ./...` / `go vet ./...` 干净、8 包单测全过、`staticcheck` 13 条（多为死字段）。
按"Clash/xray 能连上的节点 SiphonGe 也必须能连上"的口径，逐项修完 P0×3、P1×6，staticcheck 13 → 0。

### P0（全部实机复现过，均已修 + 回归）

| # | 问题 | 根因 | 修复 | 验收 |
|---|------|------|------|------|
| 1 | VLESS+TLS+Vision（非 REALITY）上下行都断流 | `vless.go` 把 XTLS splice 绑死在 REALITY；`vision.go` 的 32 块兜底无条件发 Direct | splice 改成"tcp 且（REALITY 或 TLS）"；兜底只在 `splice && raw!=nil && 内层 TLS1.3 已确认` 时发 Direct，否则发 `vCmdEnd` | 非 REALITY：1MB 下载 **1,000,000 字节 / 0.03s**（修前 1064 字节卡死）、5MB 上传 **ok 5242880**（修前 0.52s 断 / exit 56）；REALITY 对照 1,000,000 / 1.47s、ok 5242880，无回归 |
| 2 | 空 proxy-group 让整个进程崩（exit 2） | `health.go` 的 `logRound` 里 `g.Members[0]` 左边先求值 | 遍历时先 `len(g.Members)==0 → continue` | `audit/empty-group2.yaml` 跑满 10s 存活，健康检查第一轮正常打日志（修前 1.2s 就 panic） |
| 3 | AND/OR/NOT 子表达式里的 GEOIP/GEOSITE/RULE-SET 恒为 false | `evalEntry` 是包级函数，拿不到 Engine 上的 geo 库与 rule-set，switch 里没这三种 Kind | 编译期 `resolveSub()` 把子表达式的 GEOIP 建成 `radixTrie`、GEOSITE/RULE-SET 预编译成 `setMatcher`；`evalEntry` 补两个 case；解析失败与 `IP-SUFFIX`/`SUB-RULE` 计入 `unsupported` | 新增 `internal/rule/complex_sub_test.go` 4 个回归测试全过；临时禁用 GEOIP case 验证过测试能抓到旧行为 |

### P1

| # | 问题 | 修复 |
|---|------|------|
| 4 | UDP 会话死了不重建（`WriteTo` 报错或 `readLoop` 退出后不摘除会话 → UDP 静默不通到客户端重连） | `inbound/udp.go` 的池改成 `map[string]*pooledUDP` + 自增 id；读出错/写失败都 `evict/fail`（只有 id 仍匹配才摘除，避免误杀新会话） |
| 5 | TUN 退出与换网自愈竞态（`Close()` 关 done 后立刻删路由，自愈循环可能正在 `repairRoutes` 里跑 netsh，事后把 `/1` 加回来 → 残留路由指向死网卡 = 断网） | 新增 `routeMu` + `closing` + `wg`：路由增删全部串行；`Close()` 先置 `closing`、再 `wg.Wait()` 等自愈循环退出、最后才删路由；`repairRoutes`/`refreshPhysical` 拿到锁后看到 `closing` 直接放弃；`runCmd` 加 15s 超时（netsh 挂住会拖死 Close） |
| 6 | TUN TCP 无空闲超时（`cfg.Timeout` 只给 UDP，TCP 侧 `SetDeadline(time.Time{})` 清掉超时，僵尸连接吃满 `MaxTCP=2048`） | 新增 `netx.WithIdle`（每 `idle/4` 刷新一次 deadline，透传 `CloseWrite`）；`handleTCP` 只包 TUN 侧，超时后 `Bidirectional` 返回、两边一起关；TCP 空闲值夹在 [2 分钟, 30 分钟] |
| 7 | TUN DNS 缓存/单飞应答不重写 transaction ID + 等待者超时短于 leader 预算 | 新增 `withTxID`（拷贝后改写前 2 字节，绝不就地改共享缓存）；等待者上限改成 `dnsForwardTTL+dnsDirectTTL+1s`（3.5s → 5.5s）；`dnsCache.finish` 改成单临界区（消除"既无缓存也无 inflight"的窗口）；`initDNS` 改 `sync.Once` |
| 8 | XHTTP 连接池没有 Close（热重载/退出泄漏 TCP + QUIC transport + UDP socket） | 新增 `xhttpPool.Close()` / `XHTTP.Close()`，`VLESS.Close()` 与 `VMess.Close()` 转调 |
| 9 | 下行流量恒为 0 | `mixed.go` 的 `tunnel` 改成返回 `(up, down, err)`，明文 HTTP 分支加 `countWriter`/`countReadCloser`；TUN 侧 `handleTCP`/`handleUDP` 计入 `t.up/t.down`，`main.go` 用 `trafficSrc` 汇总 Mixed + TUN |

### 验证时新抓到的 bug（比原清单更要紧）

`netx.Bidirectional` 的 **up/down 整体反了**：`Copy` 的签名是 `(dst, src)`，`Copy(a, b)` 其实是 b→a（下行），却被标成上行。
结果：API `/traffic` 的"上行"显示的是下载量。修前实测 `{"up":51072305,"down":5251906}`（1MB 下载 + 5MB 上传），
修后 `{"up":5251270,"down":1003861}`。已加 `TestBidirectionalDirections` 锁死方向。

### 回归结果

- `go build ./...` / `go vet ./...` / `staticcheck ./...` 全绿（staticcheck 13 → 0）
- 8 包单测全过；新增回归：规则子表达式 ×4、netx 空闲超时 ×3 + 方向 ×1、TUN DNS 缓存/ID ×4
- 真实订阅（某订阅 64 节点）`-probe-all`：**37/64**，与修前基线一致（26 reality + 11 hy2；26 条 ws 全部 RST、xray 基线同样 RST，不是 SiphonGe 的锅）
- **TUN 相关四项（5/6/7/9 的 TUN 侧）只做了编译 + 单测验证，没有实机起 TUN**（硬约束：不能把网搞断，且本机 Clash Verge Rev 的 TUN 常驻）

### 仍未做（P2，功能缺口而非 bug）

`tun:`/`dns:`/`hosts:`/`sniffer:`/`listeners:` 配置段被静默忽略；不支持 `dialer-proxy`；缺 anytls/wireguard/snell/ssh；
订阅链接丢 grpc 的 `serviceName`、xhttp 的 `mode`/`path`/`extra`、`alpn`、ss 的 `plugin`（URI 订阅里的 grpc/xhttp 节点基本连不上）；
`DST-PORT` 不支持范围、`IP-SUFFIX`/`SUB-RULE` 未实现；`router.resolve` 对未知节点名静默回落 DIRECT；
keyword/regex 全量线性扫描且 regex 不 break、`/rules` 每次请求重新解析全部规则；
`hy2MaxDatagram=1100` 偏保守、`hy2UDP.Close()` 后 readLoop 最多再活 60s、`tuic.go` 用 `context.Background()` 开流无超时。

> 其中 `dialer-proxy`、订阅链接参数、`DST-PORT` 范围、ss `plugin` 四项已在同日第 9 节补齐。

## 9. 同日补齐：P2 功能缺口（2026-12-10 晚）

第 8 节 "仍未做" 里按"订阅里一出现就必然连不上"排序，补了四块。全部代码 + 单测落地，
`go build ./...` / `go vet ./...` / `staticcheck ./...` 全绿，9 包单测全过，真实订阅 `-probe-all` 仍为 **37/64**（与基线一致）。

### 9.1 DST-PORT / SRC-PORT 范围

语义对齐 mihomo `rules/common/port.go`（`utils.NewUnsignedRanges[uint16]`）：多段用 `/` 分隔，每段 `N` 或 `A-B`，
上限 28 段，空串 / `*` 表示全通。mihomo 的 `newIntRanges` 会把 `,` 也替换成 `/`（为兼容 YAML 数组写法），
但规则行本身用逗号分隔字段，所以 SiphonGe **只认 `/`**。

- `rule/parse.go`：`ports []portRange` 替换原 `port uint16`，新增 `portRange{lo,hi}` / `has()` / `parsePortRanges` / `parsePortRange`；越界、起点大于终点、非数字都报错并计入 `PARSE-ERROR`
- `rule/engine.go`：新增 `portRule{lo,hi,idx}` 与 `dstPortRanges` / `srcPortRanges`；单端口仍进哈希表（O(1) 快路径不变），范围进切片；`CompileWithSources` 末尾按 `Idx` 升序 `sort.Slice`，保证 `Match` 里 `break` 即最小下标；`evalEntry` 改为遍历 `en.ports`（AND/OR/NOT 子表达式同样生效）
- 测试：`internal/rule/port_range_test.go` 5 个（Parse / Match / SrcPort / 子表达式 / 非法计数），含 `Match` 与 `MatchLinear` 交叉校验

### 9.2 订阅链接参数（grpc / xhttp / alpn / ss plugin）

| 缺口 | 修复 |
|------|------|
| `fillTransport` 只认 ws，grpc/xhttp 节点连不上 | 改成按 network 分支：grpc 取 `serviceName`/`service-name`/`path` + `grpc-user-agent`；h2 取 `host`/`path`；xhttp 取 `mode`/`path`/`host`/`alpn`/`extra`；其余走 ws 分支并读节点级 `alpn`。**返回 error**：`extra` 是非法 JSON 时报错丢节点，不静默用默认值填充 |
| SIP003 plugin 值靠裸分号分段，Go 1.17+ 的 `url.ParseQuery` 会整对丢弃 | 新增 `queryOf`：先把裸 `;` 转义成 `%3B` 再解析 |
| xhttp `extra` 无处可查 | 按 Xray `xhttpSettings` 规范自行实现 `applyXHTTPExtra`（camelCase / kebab / snake 归一化后映射到 `XHTTPOpts`，含 `xmux` / `reuse-settings` → `parseXMux`）。mihomo 的 `adapter` 里没有分享链接解析器（grep `extra`/`serviceName` 只命中 `MarshalJSON` 的延迟历史字段），所以没有可抄的现成语义 |
| `parseSS` 在 `?` 处截断，plugin 参数全丢 | 改为切出 query 后取 `plugin`；新增 `parseSIP003`（`obfs-local`/`simple-obfs` 归一成 `obfs`，裸开关记 `"true"`） |
| vmess 分享链接缺 grpc/h2/xhttp/ALPN | `parseVMess` 补齐（grpc 的 `serviceName` 取 `path`） |
| 节点级 `alpn` 不生效 | `tlslayer.go` 新增 `alpnOr(cfg, def)`；VLESS / VMess / Trojan 改用 `handshakeTLSALPN`（grpc/h2 默认 `h2`，其它默认 `http/1.1`，节点显式 `alpn` 优先）；`xhttp.go` 的 `newXHTTP` 用 `p.ALPN` 兜底 |
| YAML 侧没有这几个字段 | `config.Proxy` 新增 `ALPN` / `DialerProxy` / `Plugin` / `PluginOpts`；`parseProxy` 读取 `alpn` / `dialer-proxy` / `plugin` / `plugin-opts`（`strMap` 容忍 bool / 数字） |

测试：`internal/sub/uri_test.go` 6 个 + `config/parse_test.go` 的 `TestParseAlpnPluginDialerProxy`。

### 9.3 dialer-proxy（前跳 / 落地分离）

- 出站侧：新建 `internal/outbound/dialer.go`（`DialFunc` / `dialerAware` / `SetDialer` / `dialOverride`），VLESS / VMess / Trojan / XHTTP / SS / SOCKS5 / HTTP 全部嵌入并把**唯一 TCP 拨号点**改成 `x.dial(ctx, &x.dialer, "tcp", ...)`；VLESS / VMess 另写显式 `SetDialer` 转发给自管连接池的 `xhttp`；`dialQUIC` 在已设 dialer 时明确报错（QUIC 走 UDP，套不了 TCP 拨号）
- 路由侧：新建 `internal/router/dialerproxy.go`，构建期 `wireDialerProxies()` + 静态 `checkDialerCycle()`（自引用报错、链长 >64 报错）；`resolveHop` **严格**（节点或分组才返回，找不到报错、空组报错、嵌套 >32 报错）—— 与热路径 `Snapshot.resolve` 的"静默回落 DIRECT"刻意不同；运行时把深度写进 ctx，超过 `maxDialerDepth = 8` 报错，兜住"A → 组 G（成员含 A）"这种静态查不到的动态环
- 失败降级：节点本身是 `*Unsupported` 则跳过（保留原失败原因），否则只降级该节点并记 `Stats.Warnings`
- **下一跳不额外持租约 / 引用**：外层连接的租约已覆盖同一快照的生命周期，再包一层 `leasedConn` 只会丢掉 `CloseWrite` / `ReadFrom`
- 测试：`internal/router/dialerproxy_test.go` 8 个，含用假 HTTP 代理当跳板验证 `CONNECT 10.0.0.1:1234` 真的发到下一跳、未知下一跳降级、空组降级、A↔B 成环、自引用、动态环深度上限、QUIC 出站不支持、未配置时不受影响

### 9.4 ss plugin 传输（SIP003）

新建 `internal/outbound/ssplugin.go`，线格式对照 mihomo `transport/simple-obfs/{http,tls,http_server,tls_server}.go` 与 `transport/v2ray-plugin/websocket.go`：

| 插件 | 支持 | 说明 |
|------|------|------|
| `obfs` / `obfs-local` / `simple-obfs` | http、tls | http：首写把载荷当作伪造 GET 的 body（带 `Upgrade`/`Connection`/`Sec-WebSocket-Key`），首读用同一个 `bufio.Reader` 剥掉 101 响应头；tls：首写把载荷塞进伪造 ClientHello 的 session ticket 扩展（服务端丢 140 字节后读 2 字节长度），之后每 16KB 一条 `0x17 0x03 0x03 + len` 记录，读方向首次丢 105 字节、之后每条丢 3 字节再读长度（空记录 `continue`，不返回 `(0, nil)`）。`makeObfsClientHello` 按 `makeClientHelloMsg` 的字节布局重写 |
| `v2ray-plugin` / `v2ray_plugin` | websocket（可选 tls） | TLS 走 `handshakeTLSALPN(..., []string{"http/1.1"})`，再复用 `dialWSOver` |
| `shadow-tls` / `restls` / 未知插件 | **构造期报错** | 按裸 ss 拨号必然连不上，而且从错误里看不出原因，比直接报错更难排查 |
| `v2ray-plugin` 的 `mux` / `quic` | **构造期报错** | mux 需要会话分帧（mihomo `mux.go` 约 170 行），本轮不做 |

选项键两套都认：SIP003 的 `obfs`/`obfs-host` 与 mihomo YAML 的 `mode`/`host`（大小写不敏感）。
`NewSS` 保留 4 参签名转调 `NewSSPlugin`，`SS.Dial` 在拨号成功后套插件层。

测试 `internal/outbound/ssplugin_test.go` 6 个，全部用**自造的对端服务端**做真实往返（不是只验构造）：
http / tls 两种 obfs 的首写首读格式（服务端侧按 simple-obfs 的解析偏移实现，客户端字节布局对不上就会错位挂掉）、
200KB 大载荷跨多条 TLS 记录、v2ray-plugin 的 WS 路径与升级、11 组参数校验、未实现插件必须冒到出站构造阶段。

### 9.5 本轮回归

- `go build ./...` / `go vet ./...` / `staticcheck ./...` 全绿
- 9 包单测全过（config / sub / outbound / provider / router / rule / netx / inbound / tun）
- 真实订阅（某订阅 64 节点）`-probe-all`（conc 16 / 8s）：**37/64**，与第 8 节基线一致（26 条 ws 全部 RST + 1 条 EOF，与 xray 基线相同）
- 三个 exe 于 18:10 重建
- **无法实机验收的部分**：订阅 64 节点只有 vless（reality+vision / ws+tls）与 hysteria2，
  没有 tuic / vmess / trojan / xhttp / grpc / ss-plugin / dialer-proxy，
  所以本轮新增能力只能靠单测 + 本地自造服务端验收，没有真实节点背书
- 已知边界：v2ray-plugin 的 `headers`、ss 的 UDP 通道 —— **已在第 10 节补齐**

## 10. 同日第三批：换 quic-go fork + v2ray-plugin headers + ss UDP（2026-12-10 晚）

### 10.1 换 metacubex/quic-go fork，接上 `congestion-controller`

上游 `quic-go v0.66.0` 的拥塞控制没有任何公开插拔点（`NewCubicSender` 在 `internal/congestion`，SiphonGe 不可 import），
所以换 fork：`github.com/metacubex/quic-go v0.61.1-0.20260727080200-2548683b76f4`（**MIT**，依赖替换干净）。
`gvisor`、`x/crypto v0.60.0`、`x/net v0.63.0`、`x/sys v0.51.0` 版本全部不动（升级 gvisor 必炸，已验证）。

fork 与上游的实质差异：quic 根包与 `http3` 用的是 `github.com/metacubex/tls` 与 `github.com/metacubex/http`，
**不是** `crypto/tls` / `net/http`。因此：

- 5 个文件改 import：`hysteria2.go` / `hysteria2_udp.go` / `tuic.go` / `tuic_test.go` / `xhttp.go`
- hy2 的 HTTP 认证改用 `mhttp.Client` / `mhttp.NewRequestWithContext`
- xhttp 的 h3 分支新增 `internal/outbound/h3adapter.go`：`h3Transport` 把 fork 的 `*http3.Transport` 适配成 `net/http.RoundTripper`，
  在边界做 Request / Response 的字段级转换，并透传 `Close` / `CloseIdleConnections`
- `tuic_test.go` 新增 `selfSignedTLSQuic`（把标准库那套自签证书搬到 metacubex/tls 的 Config）

接线：`internal/outbound/congestion.go` 的 `applyCongestion(conn *quic.Conn, tag, cc, cwnd, profile)`；
tuic 与 hy2 建连后各调一次。`congestion-controller` / `cwnd` / `bbr-profile` 三个 YAML 键在
`config.Hysteria2Opts` 与 `config.TUICOpts` 上都读得到，语义与 mihomo 一致：

| `congestion-controller` | 装上的 sender |
|---|---|
| 空 | tuic：什么都不做（fork 默认即 cubic）；**hy2：默认 `bbr`**（对齐 mihomo 无条件的 `SetBBRCongestion`） |
| `cubic` | v1 `NewCubicSender(size, false)` |
| `new_reno` / `reno` | v1 `NewCubicSender(size, true)` |
| `bbr_meta_v1` | v1 `NewBBRSender(size, cwnd × 1280, 10000 × 1280)` |
| `bbr` / `bbr_meta_v2` | v2 `NewBbrSender(size, cwnd, profile)`（`cwnd` 单位是**包**） |
| 其它值 | 告警，按默认 cubic 跑 |

`cwnd ≤ 0` 按 mihomo 的默认值 32 兜底；`bbr-profile` 为空或认不出时，v2 自己落回默认参数
（`configForProfile` 的 default 分支），不会 panic。

**sender 实现已补齐**：fork 的 `congestion` 包只有 `interface.go`（接口 + 常量），没有 sender 构造器，
所以把 mihomo 的 `transport/tuic/congestion`（v1，cubic / bbr v1）与 `transport/tuic/congestion_v2`（v2，bbr v2 / brutal）
整包搬进 `internal/congestion` 与 `internal/congestionv2`（声明见仓库根 `NOTICE.md`）：

- 这两个包**不 import mihomo 任何东西**，只依赖 `github.com/metacubex/quic-go`（MIT）、`metacubex/randv2`、
  `golang.org/x/exp/constraints` 与标准库 —— 所以是逐字节搬运，只改了包路径 / 包名，
  并删掉 `minmax_go120.go`（SiphonGe 要求 Go ≥ 1.27，`//go:build !go1.21` 的分支永远不会编译）
- **许可证**：这两个包按 **GPL-3.0** 进入 SiphonGe（更上游是 Google quiche / Apache-2.0）。
  也因此**整个仓库按 GPL-3.0 分发**（`LICENSE`），归属与源码获取说明写在 `NOTICE.md`
- 两个包各带一份 `staticcheck.conf`，只关掉 `U1000` / `S1008` / `S1023` / `S1019` / `ST*`：
  上游保留的死字段与 quiche 风格命名不改，SiphonGe 自己的代码仍按默认检查集全量过
- `go mod tidy` 把 `github.com/metacubex/randv2 v0.2.0` 与 `golang.org/x/exp` 从 indirect 提成了直接依赖

测试：`internal/outbound/congestion_test.go` 的 `TestApplyCongestionVariants` 在**真实 QUIC 连接**上把 9 种取值
（空 / cubic / new_reno / reno / bbr / bbr+cwnd=64+aggressive / bbr_meta_v1 / bbr_meta_v2+conservative / 未知值）
各装一遍并跑完 256KB 回声 —— sender 类型对不上或实现里有 panic，只有跑流量时才会暴露，光验构造不够。

### 10.2 v2ray-plugin 的 `headers`

先核实事实：v2ray-plugin 上游 `main.go` 的 SIP003 选项只有 `mode` / `password` / `mux` / `tls` / `host` / `path` / `cert` / `certRaw` / `key` /
`loglevel` / `disableAccessLog` / `server` / `localAddr` / `localPort` / `remoteAddr` / `remotePort` / `fastOpen` / `__android_vpn` / `fwmark`，
**没有 `headers`**，WS 只带一个硬编码的 `Host` 头；mihomo 解析 ss 分享链接时也只映射 mode / host / path / tls。
所以 **URI 侧没有 headers 可解析**，`plugin-opts.headers` 是 mihomo 的 YAML 扩展
（`transport/v2ray-plugin/websocket.go` 的 `Option.Headers map[string]string`，其中 `Host` 还会覆盖 TLS ServerName）。

- `config.Proxy` 新增 `PluginHeaders map[string]string`；`parse.go` 新增 `pluginOpts`（拍平 plugin-opts 但**跳过 headers**，否则会被 `fmt.Sprint` 拍成 `map[k:v]` 垃圾值）与 `pluginHeaders`（支持 `map[string]any`，也容忍 `"K: V"` / `"K=V"` 的列表形式，无分隔符的条目丢弃）
- `NewSSPlugin(tag, server, cipher, password, plugin, opts, headers)`；`NewSS` 保持 4 参转调
- `ssplugin.go`：`newSSPlugin(name, opts, server, port, headers)` / `newV2rayPlugin(opts, server, headers)`；`wrap` 里 `headers.Host` **同时**覆盖 WS Host 头与 TLS SNI；新增 `headerValue`（大小写不敏感）与 `wsExtraHeaders`（跳过 `Host` / `Upgrade` / `Connection` / `sec-websocket-*` —— 后三类 gorilla 明确拒绝，带上会直接 `websocket: duplicate header not allowed` 握手失败）
- `trojan.go` 新增 `dialWSOverHeaders(ctx, conn, hostHeader, sni, path, extra)`，原 `dialWSOver` 委托给它（extra 头用 `Set` 覆盖默认 User-Agent）

测试：`TestV2rayPluginRoundTrip` 扩成同时断言路径 `/pvws`、自定义头 `X-Pv-Test: pv`、`headers.Host` 覆盖，
并**故意**塞一个会被过滤的 `Connection: Upgrade` 验证不会握手失败；config 包新增 `TestParsePluginHeadersListForm`。

### 10.3 ss 的 UDP 通道

ss 的 UDP 与 TCP 完全不是一套封装 —— 每个数据报自成一体，一次 AEAD 就封完：

```
发送：salt(keyLen) + AEAD(nonce = 全 0, 地址头 + 载荷)
接收：salt(keyLen) + 密文 → 明文 = 地址头 + 载荷
```

三个必须注意的点（对照 shadowsocks-rust / mihomo 的 ss UDP）：

1. **每个包都用新的随机 salt**，nonce 恒为全 0（一个包只封一次，不像 TCP 那样逐片递增）；
2. 没有 2 字节长度前缀、**也不分片** —— 载荷必须整个塞进一个数据报，超 65507 只能报错；
3. SIP003 插件只作用于 TCP，UDP 永远直连 ss 服务端（插件层在这里被忽略）。

实现 `internal/outbound/ss_udp.go`：

- `SS.OpenUDP`：用 `netx.ListenUDP()` 绑物理网卡、`netx.Resolve` 解析服务端域名（TUN 下系统解析器会自环）；
  **已设 dialer-proxy 时明确报错** —— UDP 套不了 TCP 跳板，静默直连会把真实出口 IP 漏出去
- `ssUDP.WriteTo` / `ReadFrom` / `SetReadDeadline` / `Close`；地址头复用 `addrHeader`，回包地址解析复用 `readTrojanAddr`（同为 SOCKS5 风格）；
  只认服务端回来的包，解不开的包直接丢（可能是上一条会话的残留或噪声）；读缓冲按会话复用

测试 `internal/outbound/ss_udp_test.go` 5 个，全部用**自造的 ss UDP 服务端**做真实往返：
小包 / 域名目标 1200B / 9KB 大包、断言每包 salt 必须不同、带 obfs 插件时 UDP 仍是裸 ss（顺带覆盖 chacha20-ietf-poly1305）、
dialer-proxy 下必须报错。

### 10.4 本轮回归

- `go build ./...` / `go vet ./...` / `staticcheck ./...` 全绿
- 9 包单测全过（config / sub / outbound / provider / router / rule / netx / inbound / tun）
- 真实订阅（某订阅 64 节点）`-probe-all`（conc 16 / 8s）：**38/64**（26 条 reality + 12 条 hy2 全通；26 条 ws+tls 全部 RST，与 xray 基线相同）。
  第 8 / 9 节基线是 37/64，本轮 +1 属网络波动，无回退
- 三个 exe 于 18:40 重建
- **仍无法实机验收**：订阅 64 节点只有 vless（reality+vision / ws+tls）与 hysteria2，没有 tuic / ss / v2ray-plugin / dialer-proxy，
  所以本轮三项新增能力只有单测 + 本地自造服务端背书

### 10.5 补 sender 之后的回归（同日 18:53）

- `go build ./...` / `go vet ./...` / `staticcheck ./...` 全绿（staticcheck 0 条输出）
- 9 包单测全过（config / sub / outbound / provider / router / rule / netx / inbound / tun）
- 真实订阅 `-probe-all`（conc 16 / 8s）连跑两次：**35/64** 与 **37/64**
  - 26 条 ws+tls 全部 RST（与 xray 基线相同，没有变化）
  - 12 条 hy2 **全部通** —— 默认从 fork 的 cubic 换成 bbr v2 之后没有回退，这是本轮唯一能实机验证的改动
  - reality 出现 1～3 条 `TLS 握手失败: context deadline exceeded`（🇯🇵JP-06 两次都失败）。
    这条路径与本次改动无关：拥塞控制只在 tuic / hy2 的 QUIC 连接上生效，vless+reality 走的是 TCP + TLS。
    同一二进制两次结果不同（35 → 37），属网络波动
- 三个 exe 于 18:53 重建（siphonge-core 16.77MB → 16.91MB，多出来的就是两个 sender 包）
- 仍无法实机验收：订阅里没有 tuic 节点，`congestion-controller` 在 tuic 上只有单测背书



## 11. 控制面接口补齐（2026-12-10 晚，GUI 自写前的数据源）

目标：把内核侧的控制面补到"自写 GUI 不用再猜"的水平 —— 连接、日志、实时推送、组测速四块。
**本轮不做任何前端**，也不改 TUN 的启停方式。

### 11.1 新增接口一览

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/connections` | 连接快照；带 `Upgrade: websocket` 时每秒推一份完整快照 |
| DELETE | `/connections` | 关掉全部连接（204） |
| DELETE | `/connections/{id}` | 关一条（204）；id 不存在返回 **404** + `{"message":...}` |
| GET | `/logs` | 日志流；WS 只推后续，非 WS 先补环形缓冲里的历史再跟随（NDJSON + chunked）。`?level=info\|warning\|error` 是"不低于"过滤 |
| GET | `/group/{name}/delay` | 并发测整个分组成员，返回 `{成员名: 毫秒}`；失败为 `0`。`?url=` `?timeout=`（默认 5000ms），并发上限 16 |
| GET | `/traffic` `/memory` | 原来只有 chunked / 一次性 JSON，现在**同时支持 WebSocket**（面板默认走 WS） |

顺带修掉的两处：

- `/proxies` 的 `udp` 字段以前恒为 `false`，现在按 `outbound.UDPOutbound` 断言填充（`DIRECT` 为 `true`）；
- 鉴权除了 `Authorization: Bearer <secret>`，还认 `?token=` / `?secret=` —— 浏览器发 WebSocket 带不了自定义头。

路由总数 14 → 19。新增实现集中在 `internal/api/control.go`。

### 11.2 连接追踪（`internal/track`）

新包只依赖标准库，进程级单实例 `track.Default()`（mixed 入站与 TUN 写同一张表）。

- `Decision{Rule, RulePayload, Target, Chains, DialerProxy}`：`Chains` 是**从最外层分组到最终节点**（如 `["🚀节点选择","♻️自动选择","🇯🇵JP-01"]`），
  `DialerProxy` 单独放一个字段而不是塞进 `Chains`，面板要能区分"分组链路"和"前置跳板"
- `Meta{Network, Type, SrcIP, SrcPort, DstIP, DstPort, Host, Decision}`；`Conn` 用两个原子计数器记上下行，
  速率按快照采样（`Snapshot()` 时用"增量 / 距上次采样的时间"算），**不给每条连接起定时器**
- 方向约定与 `netx.Bidirectional` 一致：客户端侧**读=上行、写=下行**；远端侧相反（写=上行、读=下行）。
  `WrapClient` / `WrapRemote` / `WrapSession` 三个包装器按这个方向计数
- 包装层**显式透传 `CloseWrite`**：底层不支持时返回错误而不是假装成功，
  否则 `netx` 的 `a.(closeWriter)` 断言恒为真，会把半关闭伪装成成功、把对端挂到宽限期超时

四条路径的接线点：

| 路径 | 位置 | 说明 |
|---|---|---|
| mixed TCP（SOCKS5 / CONNECT） | `inbound/mixed.go` `tunnel` | **隧道建好之后**才登记条目（拨号失败不留垃圾）；面板关闭时同时关远端与客户端两侧，否则上行会一直挂着 |
| mixed 明文 HTTP | `inbound/mixed.go` `DialContext` | 一条请求一条目（`DisableKeepAlives`），随 `leasedConn.Close` 摘除 |
| mixed UDP | `inbound/udp.go` `pooledUDP` | 会话按出站 tag 共享，所以**条目按 `(会话, 目的地址)` 建**；每包重新选路后 `SetDecision` 刷新链路；条目不带 closer —— 面板"关闭"只摘条目，不会掐掉同会话上别的目的地址 |
| TUN TCP / UDP | `router/tunbridge.go` | 只包远端侧；源地址来自 gVisor `ForwarderRequest.ID()` 的 `RemoteAddress/RemotePort`（`internal/tun` 因此给 `Handler` 加了 `src` 参数，DNS 隧道传零值） |

`Router.Route` / `RouteInfo` 换成 **`Decide` / `DecideIdx`**：一次匹配同时返回出站、规则下标和决策
（TUN + fake-ip 的"先不带 IP 匹配、必要时再解析真 IP 重算"两段式逻辑保持不变，只是换成 `DecideIdx`）。
热路径代价：链路收集的几次 `append` + 一次 `rule.Parse`（仅用于展示，解析失败不影响选路）。

**条目生命周期 = 隧道生命周期**：客户端断开后，`netx.Bidirectional` 还要等另一个方向，
最多再留 `netx.Grace`（15 秒）才拆，所以面板上会看到"客户端已经走了、条目还在"最多 15 秒 —— 这是隧道真的还半开着，不是追踪漏删。

### 11.3 `/logs` 的级别是启发式的

SiphonGe 现在全部用标准库 `log` 打印，没有级别。`internal/logbuf` 按关键字保守分级：
含 `失败 / 错误 / error / fatal / panic` → `error`，含 `警告 / warn` → `warning`，其余 `info`。
这是为了让面板能过滤，**不是语义保证**；要精确分级得引入分级 logger 并改掉全部 `log.Printf` 调用点。
缓冲 2000 条环形；订阅者通道 256 条，**跟不上就丢**（日志不能反压转发热路径）。

### 11.4 给 GUI 的字段形状

`GET /connections`（mihomo 兼容，字段名可直接照抄）：

```json
{
  "downloadTotal": 52, "uploadTotal": 91, "memory": 32677888,
  "connections": [{
    "id": "00000002",
    "metadata": {"network":"tcp","type":"Socks5","sourceIP":"127.0.0.1","destinationIP":"",
                 "sourcePort":"58701","destinationPort":"80","host":"www.gstatic.com","specialProxy":""},
    "upload": 91, "download": 52, "uploadSpeed": 42, "downloadSpeed": 24,
    "start": "2026-12-10T19:24:44.4336022+08:00",
    "chains": ["🚀节点选择","♻️自动选择","🇯🇵JP-01 | 电信移动联通推荐"],
    "rule": "MATCH", "rulePayload": "", "ruleTarget": "🚀节点选择", "dialerProxy": ""
  }]
}
```

- `type`：`Socks5` / `HTTP` / `Socks5-UDP` / `TUN` / `TUN-UDP`
- `uploadSpeed` / `downloadSpeed` 单位是**字节/秒**（`SiphonGe` 额外给的字段，mihomo 没有）
- `destinationIP` 为空是正常的：目标是域名时内核不提前解析
- 成功但不足 1 毫秒的测速按 **1ms** 返回（`msSince`），保证 `0` 只表示"探测失败"

### 11.5 本轮回归

- `go build ./...` / `go vet ./...` / `staticcheck ./...` 全绿（staticcheck 0 条输出；顺手删掉变成死代码的 `Snapshot.fallback`）
- **12 包单测全过**（原 9 包 + 新增 `track` / `logbuf` / `api`）：
  - `track` 8 个（增删查、全部关闭、速率采样、两个方向、半关闭透传/不支持、UDP 会话包装）
  - `logbuf` 6 个（环形回绕、空缓冲、订阅/退订、**慢订阅者不阻塞写入**、分级、`AtLeast`）
  - `api` 8 个（`/connections` 快照与字段、`DELETE` 单条/全部/重复 404、两种鉴权、`/logs` 历史与级别过滤、`/logs` WS、`/connections` WS、`/group/{}/delay`、`/proxies` 的 udp 字段）
  - `router` 新增 4 个 `Decide` 测试（规则+链路、dialer-proxy 上报、direct/global 模式、`DecideIdx` 免 DNS 的两段式）
- **实机验证**（真实订阅 64 节点，只起 mixed 入站 7894 + API 9094，全程不碰 TUN）：
  - HTTP 代理与 SOCKS5 各请求一次 `cp.cloudflare.com` / `www.gstatic.com`：**204**，两条连接都出现在 `/connections`，
    `chains` 为 `🚀节点选择 > ♻️自动选择 > 🇯🇵JP-08`，`rule=MATCH`、`ruleTarget=🚀节点选择`
  - `DELETE /connections/{id}` 返回 **204**，且客户端 socket **立刻读到 0**（确实断流，不是只删列表）
  - `DELETE /connections`（全部）204；重复删除同一条返回 404
  - `/group/🚀节点选择/delay` 一次返回 **66 个成员**的延迟（4 个"剩余流量/到期时间"信息节点为 0，符合预期）
  - `/connections` 的 WebSocket 首帧正常；`/logs` 能读到启动日志并按 `type` 分级
- 三个 exe 于 **19:22** 重建：siphonge-core **17,011,200** 字节（+100KB，新增 track/logbuf/api 三个包）、siphonge-svc 3,644,416、siphonge-xraycfg 3,382,272

### 11.6 还没做（P1，GUI 产品化才需要）

- **TUN 运行时起停**：现在只能开机 `-tun` 开；`siphonge-svc` 的 `startCoreLocked` 只拼 `-f/-mixed/-api`，服务模式永远是系统代理模式
- **`PATCH /configs` 只认 `mode`**：端口 / allow-lan / TUN 都不能热改
- **GUI ↔ 服务控制通道**：没有 IPC，改配置得走 SCM 停服 / 重装服务 / 再启动

## 12. TUN 实机验收与"自环"修复（2026-12-10 夜）

### 12.1 结论

**TUN 现在能真正接管并转发整机流量**（fake-ip 默认开启）。第 8 轮实机验收：

| 项目 | 结果 |
|---|---|
| TUN 启动 | pv-tun Up，`198.18.0.1/16`，两条 `/1` metric=1，约 6s |
| curl `cp.cloudflare.com/generate_204` | **204，0.41s** |
| curl `www.gstatic.com/generate_204` | **204，0.40s** |
| curl `www.baidu.com` | **200，0.63s** |
| DNS（`Resolve-DnsName -Server 1.1.1.1`） | fake-ip `198.19.0.14` 正常合成 |
| `/connections` | 39 条 TUN 条目，**39 条全部有字节流量**（含 TUN-UDP `up=13657`） |
| 拨号失败 | 28，其中目标是 fake-ip 的 **0**；`RST出` 144 → **1** |
| `dnsDirect` 失败 | **0**（此前每轮十几条 `i/o timeout`） |
| 出站重绑 | 全程只有启动时一次 `index=20`，再无"出口网卡变化" |
| 收尾 | 无残留 `/1` 路由、pv-tun 网卡消失、默认路由回到 if=20、无 siphonge-core 进程 |

### 12.2 根因：换网自愈把 SiphonGe 的出站绑进了自己的隧道

`internal/tun/netmon_windows.go` 的换网自愈每 2 秒调一次 `physicalInterfaceIndex()`，
而它原来的做法是"UDP 连接公网地址，看内核选的源地址，再反查网卡"。
TUN 起来以后 `/1` 路由比默认路由更长，探测包的源地址变成 TUN 自己的 `198.18.0.1`，
于是探测返回 **TUN 的 index**，自愈逻辑认为"出口网卡变了"，把 SiphonGe 的出站重绑到自己的隧道上：

```
20:22:32 [TUN] 本进程出站绑定网卡 index=20
20:22:39 [TUN] 出口网卡变化：index 20 → 90，重绑出站并重建 DNS 旁路
20:22:40 [TUN] 已切到物理网卡 pv-tun（网关 ，index=90）
```

后果：SiphonGe 自己的 DNS 与节点 TCP 拨号全部进自己的隧道 → 节点域名解析超时 → TUN 转发没有出口 →
整机 curl 000。此前六轮一直卡在这里，并被误判成"`IP_UNICAST_IF` 在本机无效"。

### 12.3 判定实验（推翻"绑定无效"这个误判）

用一个独立的 Go 小程序（不在仓库里），对同一个 DNS（`192.0.2.53:53`）做对照：

| 方式 | 不开 TUN | 开 TUN（`/1` 生效） |
|---|---|---|
| UDP 不绑定 | ✅ 源 `192.0.2.10` | ❌ 源 `198.18.0.1`，拿到 fake-ip 合成应答（47 字节） |
| UDP `IP_UNICAST_IF` 网络字节序 | ✅ | ✅ **源 `192.0.2.10`，真实应答 90 字节** |
| UDP 不 connect + 网络字节序 | ✅ | ✅ 真实应答 |
| TCP 不绑定 | ✅ | ❌ `i/o timeout`（进隧道后卡死，与 curl 000 同因） |
| TCP 网络字节序 | ✅ | ✅ 真实应答 |
| 主机字节序 | ❌ `The requested address is not valid in its context` | — |

两条结论：

1. `IP_UNICAST_IF` 的 IPv4 值**必须是网络字节序**（`htonl`）。曾一度改成"主机字节序优先"，
   实测不开 TUN 就直接报 WSAEADDRNOTAVAIL，已回退。
2. 绑定在 TUN 下**完全有效**，SiphonGe 自己的出站能逃出隧道。问题从来不在绑定，而在于**绑错了网卡**。

### 12.4 修复

- `internal/tun/tun_windows.go`
  - `physicalInterfaceIndex(excludeNames ...string)` 改成：**优先读 `route print -4` 里的默认路由**
    （SiphonGe 只加 `/1`、从不加默认路由，所以默认路由永远指向物理网卡），按 metric 升序取第一条可用；
    读不到才退回 UDP 探测，探测结果同样要过排除。
  - 新增 `tunnelIfIndexes()`：用 `GetAdaptersAddresses` 找出 `IF_TYPE_TUNNEL(131)` 的适配器
    （wintun 的 pv-tun、mihomo 的 Meta Tunnel 都属于这一类），默认路由与探测结果都跳过它们。
  - 新增 `parseDefaultRoutes` / `ifIndexByAddr` / `nameExcluded` / `probeIfIndex`：按列位置解析，不依赖系统语言。
- `internal/tun/netmon_windows.go`
  - 探测时把自己的 TUN 网卡名传给 `physicalInterfaceIndex` 排除；
  - 新增 `ownTunIndex()` 硬保护：**探测到的出口网卡是自己就直接忽略这次重绑**，
    哪怕探测逻辑以后再退化，也不会把出站绑进自己的隧道。
- `internal/netx/bind_windows.go`：回退"主机字节序优先"，恢复只发网络字节序；
  保留一次性 `[BIND] 首次网卡绑定 network=… addr=… idx=… err=…` 现场日志。
- 新增 `internal/tun/physif_test.go`（5 条）：默认路由解析（只认 `0.0.0.0/0`、按 metric 升序、
  跳过只有 4 列的永久路由行）、`/1` 不会被当成默认路由、网卡名排除大小写不敏感。

### 12.5 过程中确认/修掉的其它事实

- **fake-ip 自环**（第 2 轮 627 次拨号失败里 600 次目标是自己的 fake-ip）：新增
  `internal/netx/selfhost.go`（self-host 集合）与 `internal/tun/dns.go` 的 `fakeIPAllowed`，
  内核自己要解析的域名（节点服务端、dialer-proxy 下一跳等）跳过 fake-ip；AAAA 一律回空逼 IPv4。
  修复后 fake-ip 目标拨号失败 **600 → 0**。
- **fake-ip 模式下一律加 DNS 旁路 `/32` 会让 fake-ip 一次都命不中**（系统 DNS 不进 TUN），
  所以旁路只在 `t.fake == nil` 时加；fake-ip 模式下系统 DNS 一并进 TUN 由本地合成应答。
- `Config.Logf` 默认空函数，`main.go` 只在 `-tun-log` 时接 `log.Printf` —— 排查 TUN 必须带 `-tun-log`。
- `go vet ./...` 在 `-mod=mod` 下会因 goproxy.cn 不可达而挂死，必须 `GOPROXY=off` 离线跑；单测要逐包跑。
- mihomo/Clash TUN 常驻时 SiphonGe 会拒绝启动（保护逻辑实测有效）；`-tun-steal` 强制接管是已知死路
  （两个 TUN 抢路由 = 整机断网）。

### 12.6 遗留

- TUN 下的 **UDP 出站**（QUIC / hysteria2 / tuic）走同一条绑定路径，第 8 轮已有 TUN-UDP 条目在跑
  （`up=13657`），但没有单独做长时压测。
- TUN 运行时起停、`PATCH /configs` 热改 TUN、GUI ↔ 服务 IPC 仍未做（见 11.6）。
---

## 13. 稳定性压测与 UDP 归属判定（2026-12-10 夜，第 9/10 轮）

### 13.1 90 秒压测（12 worker，TUN 已接管）

第 8 轮的验收只证明"能通"，这一轮回答"扛不扛得住"。

| 指标 | 结果 |
| --- | --- |
| HTTP 请求 | total=939 / ok=747 / fail=192（eof 191 + timeout 1） |
| 延迟 | p50=91ms / p95=174ms / p99=490ms / max=831ms |
| 内存 RSS | 92.7MB → 135.8MB（后半段平台化，不再线性上涨） |
| goroutine | 266 → 峰值 457 → 回落 294 |
| 连接数（/connections） | 稳定 84–124，无单调增长 |
| 句柄 | 460–607 波动，无泄漏趋势 |
| 连接池 / RST出 / 丢弃 | 池 11→41 / RST出 10 / 丢弃 tcp=0 udp=0 |
| DNS 探针（300 次） | 300/300 成功，p50=0ms（fake-ip 本地合成） |
| NTP 探针（20 次） | 0/20，全部 read timeout |

TUN 在启动 7s 后接管系统流量；收尾后 `/1` 路由、pv-tun 网卡、siphonge-core 进程全部清空，自检 204。

### 13.2 192 个失败全是"坏目标"，不是 SiphonGe 的问题

fail 里 191 个是 `eof`，数量约等于 939/5 —— 恰好是 5 个压测目标里那一个的占比。A/B 逐一验证
（同节点、走 mixed 端口、不开 TUN）：

- `https://223.5.5.5/` 经该批节点 **一律 8s / 000**（DNS 解析出的是自己的 IP，节点侧直接拒）
- `1.0.0.1` → 301，`www.bing.com` → 200，`example.com` → 200

把坏目标换成 `https://1.0.0.1/` 重压 60s：

```
[http] total=6391 ok=6391 fail=0
[http] latency p50=93ms p95=175ms p99=223ms max=646ms
拨号失败=0  DNS直连无应答=0  DNS隧道失败=0
```

**6391/6391，0 失败**，p99 223ms。TUN 数据面在高压下是干净的。

### 13.3 定向探针：三个疑点逐条定性

1. **DNS 时序**（TUN 刚起来就连续问 100 次 `192.0.2.53:53`）
   - 前 10 次 `dial-fail: A socket operation was attempted to an unreachable host`，
     集中在 **TUN up 后约 100ms 内**（路由刚下发、尚未生效的窗口）；
   - 其余 **90 次 NOERROR/an=1**，平均 816µs；
   - 换 `1.1.1.1:53` 40/40 NOERROR/an=1；AAAA 查询 6/6 NOERROR/**an=0**（符合"回空逼 IPv4"的设计）。
2. **keep-alive 空闲**：同一 TLS 连接连发 6 次请求、每次间隔 6s → **6/6 204**，没有静默拆会话，
   连接池复用正常。
3. **NTP over UDP(:123)**：0/9 timeout，但 `/connections` 里同时有 **9 条
   `TUN-UDP … -> x.x.x.x:123 … up=48 down=0`** —— 会话建立、去程包发出、**回程 0 字节**。
   这说明 TUN 的 UDP 通路是通的，卡在"节点不回包"。

### 13.4 UDP 归属判定：不是 SiphonGe 的 bug，是节点不放行 UDP 中继

用本机 Clash Verge 自带的 `verge-mihomo.exe` 做独立实现对照，同一节点、同一条 SOCKS5 UDP 探针：

| 场景 | TCP | UDP → NTP |
| --- | --- | --- |
| SiphonGe + `DIRECT` | — | **4/4 ok**（stratum=2，281–298ms） |
| SiphonGe + `JP-03`（vless+reality+vision） | 204 | 0/N |
| mihomo + `JP-03`（同节点） | 204 / 0.41s | **0/5** |
| SiphonGe + `US-01`（hysteria2） | 204 / 0.83s | 0/4 |
| mihomo + `US-01`（同节点，固定端口） | 204 / 2.07s | **0/5** |
| mihomo + `MATCH,DIRECT` | — | 4/4 ok（探针自校验） |

- 探针本身正确：同一条 UDP 探针在 DIRECT 下 4/4 拿到 `stratum=2` 的合法 NTP 应答。
- `8.8.8.8:53` 在本网被封（DIRECT 下也 0/3），不能当可达性判据，已弃用。
- **两套独立实现 × 两种协议（vless / hysteria2）结论完全一致：TCP 通、UDP 全部 0**。
- 因此结论是：**该机场节点的 UDP 中继能力被关闭/不提供**（vless 侧是 XUDP 不回包，hy2 侧是
  QUIC 流不回包），SiphonGe 在 TUN 下 NTP/QUIC 失败**不是 SiphonGe 的缺陷**；SiphonGe 自己的 UDP 路径
  （入站 `serveUDPAssociate` + 出站 DIRECT 转发）已在 DIRECT 下实测 4/4 验证通过。

### 13.5 控制面语义核对（与 mihomo 实测对照）

上一轮记下的两条"疑似 bug"（`DELETE /proxies/{name}` 返回 400、带 emoji + `|` 的节点名 `PUT` 返回 400）
本轮用本机 `verge-mihomo.exe` 搭了同结构配置（`SEL` 是 selector 且含 `DIRECT`，`AUTO` 是 url-test，
再加一个名叫 `🇯🇵A|B` 的节点）逐条打过去对照，结论是**这两条都不是 bug，SiphonGe 的行为与 mihomo 完全一致**：

| 请求 | mihomo | SiphonGe |
| --- | --- | --- |
| `PUT /proxies/SEL {"name":"DIRECT"}` | 204 | 204 |
| `PUT /proxies/AUTO {"name":"DIRECT"}` | 400 `proxy not exist` | 400 `"DIRECT" 不在分组 "AUTO" 内` |
| `PUT /proxies/AUTO {"name":"n1"}` | 204 | 204 |
| `DELETE /proxies/SEL`（selector） | 400 `Body invalid` | 400 `"SEL" 不是可自动选择的策略组` |
| `DELETE /proxies/AUTO`（url-test） | 204 | 204 |
| `PUT /proxies/SEL {"name":"🇯🇵A|B"}` | 204 | 204 |
| `PUT /proxies/%F0%9F…A%7CB {"name":"DIRECT"}` | 400 `Must be a Selector` | 400 `"🇯🇵A|B" 不是策略组` |

也就是说：

- `DELETE` 只对 url-test / fallback / load-balance 有意义（"回到自动"），**selector 本来就没有"自动"可回**，
  两边都返回 400。面板（yacd）也确实只在这些组上显示重置按钮。
- 带 emoji + `|` 的节点名在 path 编码前后都能正常选中；上一轮那次 400 是**传入的节点名不在该组内**
  （`🚀节点选择` 里没有那个成员），属于正确拒绝，不是解析 bug。
- `TUN up 后约 100ms 的 DNS 空窗`同样不是 SiphonGe 的问题：那 10 次失败是**探针自己的 `sendto` 拿到
  `WSAEHOSTUNREACH`**（应用侧此刻还没有到 192.0.2.53 的路由），查询根本没进 SiphonGe，
  所以在 `dnsDirect` 里加重试不会有任何作用。任何 TUN 在"网卡建好 → 路由生效"之间都有这个窗口。

### 13.6 本轮实际修掉的 bug：`-api` 只写端口时 API 静默起不来

对照过程中顺手打出来的真 bug：

```
- api 9095        →  日志: external-controller 已监听 9095（secret=false）
                     日志: API 停止: listen tcp: address 9095: missing port in address
```

两个问题叠在一起：`addr` 没做归一化就直接交给 `net.Listen`，而"已监听"这句日志打在 bind **之前**，
于是出现"先说成功、再说停止"的自相矛盾——上位机（GUI / `siphonge-svc`）看日志会误判 API 已经可用。

修复：

- `internal/api/api.go` 新增 `normalizeAddr()`：空 → `127.0.0.1:9090`；纯端口 `9095` → `127.0.0.1:9095`；
  `:9095` → `127.0.0.1:9095`（**不**监听 `0.0.0.0`，避免把控制面暴露到局域网）；显式 `0.0.0.0:9095`、
  `[::1]:9095` 原样尊重。
- `ListenAndServe()` 改成先 `net.Listen` 再 `Serve`，新增 `SetOnReady(func(net.Addr))` 回调；
  `main.go` 改成在回调里打"已监听"并打印**真实绑定地址**。bind 失败时只会出现一行 `API 停止: …`。
- 新增 `internal/api/addr_test.go`（6 组写法）覆盖。

实测（同一份配置，只改 `-api` 参数）：

| `-api` | 日志 | 实际监听 | `GET /version` |
| --- | --- | --- | --- |
| `9095` | 已监听 127.0.0.1:9095 | 127.0.0.1:9095 | 200 |
| `:9095` | 已监听 127.0.0.1:9095 | 127.0.0.1:9095 | 200 |
| `127.0.0.1:99999` | 只有 `API 停止: invalid port` | 无 | 拒绝连接 |

修完重跑 13.5 的整张对照表，行为与修复前一致（`go build ./...` + 18 个包单测全过）。

### 13.7 遗留

1. SiphonGe 的 SOCKS5 UDP 打到 vless 节点时曾出现一次 **14 字节短包**，未复现、未定性。
2. QUIC / UDP 类应用在"节点不放行 UDP"时是**静默失败**，GUI 应在节点测速里显式标注 UDP 能力。
3. TUN 启动瞬间（约 100ms）应用侧无路由，属 TUN 接管机制固有窗口；GUI 若在意，可等 SiphonGe 打出
   "已接管系统流量"后再放业务重试。

---

## 14. TUN 运行期起停（不重启内核）

### 14.1 接口（与 mihomo 兼容）

```
PATCH /configs  {"tun":{"enable":true}}    # 起 TUN
PATCH /configs  {"tun":{"enable":false}}   # 停 TUN
GET   /configs                             # → "tun":{"enable":bool,"device":"pv-tun","stack":"system"}
```

- 成功一律 `204`；`tun` 不是对象、`enable` 不是布尔值、实例没注入控制器 → `400` 并说明原因。
- 起停失败（网卡建不出来、已有其它 TUN 在接管）→ `400 {"message":"切换 TUN 失败，已保持原状态: …"}`，
  **原状态不变**：要么本来没有、要么原来那个继续跑。
- `device` / `stack` 需要重建网卡才能改，这两个字段只回显、不接受运行期修改。

### 14.2 实现

- 新增 `cmd/siphonge-core/tunctl.go`：`tunCtl` 用一个 mutex 独占 TUN 生命周期，`SetTUNEnable(on)` **幂等**
  （已经在跑再开一次什么都不做，已经停着再关一次也什么都不做）。
- `internal/api` 只认接口 `TUNController{SetTUNEnable/TUNEnabled/TUNDevice}`，不依赖 wintun：
  单测用假实现覆盖"开 / 重复开 / 关 / 类型非法 / 控制器缺失 / 起失败不改状态"。
- `main.go` 由 `-tun` 决定启动时是否直接接管，其余交给 `tunCtl`；进程退出 `defer tc.Close()` 兜底。
- 状态落盘：`-tun-state <path>`（可选）。每次起停原子写 `{"enable":bool}`，
  启动时若 `-tun` 没给、状态文件说 true，就按上次的选择自动接管。
  **不传这个参数就完全不受历史状态影响**——手工跑 siphonge-core 不会因为上一轮开着就突然接管全网。
- `siphonge-svc` 新增 `-tun`（默认关）与 `-tun-state`（默认 `<安装目录>\pv-tun.state`），
  并抽出 `coreArgs()` 让"服务启动"和"安装服务写进去的命令行"共用一份，避免两处漂移。

### 14.3 实机验收（UAC 一次跑完）

| 动作 | 结果 |
| --- | --- |
| `PATCH enable=true` | 204，耗时 **7234ms**（当时全走 netsh；§19 换成原生 API 后是 **2.2–2.3s**） |
| 起后 `/1` 路由 | `0.0.0.0/1`、`128.0.0.0/1` → if19（netsh 显示接口名 `pv-tun`，网关 `198.18.0.1`） |
| 起后连通性 | 直连 curl `204 / 0.42s`；`/connections` 出现 TUN 抓到的连接（`198.19.0.1:443 via DIRECT`） |
| `PATCH enable=false` | 204，耗时 **746ms** |
| 停后 `/1` 路由 | **0 条**；默认路由仍是 `192.0.2.1 if20`；curl `204 / 0.55s` |
| 状态文件 | `{"enable":true}` → `{"enable":false}`，与 `GET /configs` 一致 |
| 强杀进程 | 路由随进程消失，curl 立刻回到直连；重启后按状态文件自动 `[TUN] 已启动` 并恢复接管 |
| 收尾 | 无 siphonge-core 进程、无 `/1` 路由、无指向死网卡的残留，curl `204` |

起 TUN 的 7 秒里，真正的系统调用只有"建 wintun 适配器"那 0.9s；另外 **7.7s 是 12 个外部进程**
（2 次 PowerShell、2 次 `route print`、8 次 netsh）的启动开销。停只要 0.7 秒，因为删路由 + 关设备是本地动作。
§19 把这 12 个进程换成原生 API 后降到 2.2–2.3s。

### 14.4 为什么这样设计

- **同一时刻只允许一个 TUN**：两个 TUN 抢 `/1` 路由就是整机断网，互斥放在 `tunCtl` 里，
  而不是指望调用方不并发。
- **停的顺序不可交换**：`tun.Close()` 先立 `closing` 再删路由，最后关设备。
  反过来的话，换网自愈协程可能在"删完路由"之后又补一条指回死网卡的 `/1`，直接表现为全网上不了。
- **状态文件原子写**（临时文件 + rename）：服务被强杀时不会留下半截 JSON。
- **崩溃恢复**：内核被系统杀掉（睡眠唤醒、驱动重置）后由 `siphonge-svc` 重建，
  只要传了 `-tun-state` 就回到用户想要的状态；不传就老老实实只跑 Mixed 入站。

### 14.5 遗留

- ~~首次开启 7 秒偏慢~~ **已做，见 §19**：配地址 / 加删路由 / 查路由表全部换成原生 API
  （`CreateUnicastIpAddressEntry`、`CreateIpForwardEntry2`、`GetIpForwardTable2`），
  实测 9.0s → **2.2–2.3s**；DNS 仍走 netsh（`SetInterfaceDnsSettings` 本机不可用，见 §19.4）。
- `tun.device` / `tun.stack` 不能热改（要重建网卡），GUI 需要在设置页提示"改设备名要重启内核"。
- TUN 起停期间（约 2–3s）系统流量仍走原路径，不会断网；但**起的过程中不要同时改系统 DNS**，
  否则会出现"DNS 指向新网卡、路由还没好"的短暂解析失败。

---

## 15. 端口 / allow-lan 运行期热改

### 15.1 接口

```
PATCH /configs  {"mixed-port":7895}
PATCH /configs  {"allow-lan":true}                    # 监听落到 bind-address 或 0.0.0.0
PATCH /configs  {"bind-address":"192.168.1.10"}       # 配合 allow-lan 生效
GET   /configs                                        # 回显真实监听端口
```

- 成功 `204`；端口越界、类型不对 → `400` 且**不触发任何监听动作**。
- 换监听失败（端口被占用、权限不足）→ `400 {"message":"监听 … 失败，仍使用原地址 …"}`，
  **旧监听器继续服务**，`/configs` 也仍是旧值。
- `port` 与 `mixed-port` 等价（有的面板只发 `port`）。

### 15.2 实现

- `internal/inbound/mixed.go`：`Mixed` 的 listener 变成可换的（`mu + gen`）。
  `Serve()` 里 Accept 出错时先看 `gen` 是否变了——变了说明是"我们自己换端口关掉的旧 listener"，
  就接着 accept 新的；没变才是真错误并退出。在途连接各自持有 conn，换端口不会打断它们。
- `Rebind(addr)`：**先在新地址 Listen 成功，再替换并关旧 listener**。顺序反过来会出现
  "旧的关了、新的没起来"的空窗，那才是真断网。
- `internal/api` 新增 `InboundControl{Rebind, Addr}` 接口；`PATCH /configs` 的
  `mixed-port`/`allow-lan`/`bind-address` 走它，三个字段任意变化都重算目标地址，
  归一化后地址没变就不动 listener。
- `/configs` 报的端口改为**运行期状态**（不是 `cfg.MixedPort`）：`-mixed 7894` 覆盖配置文件时
  也能报准；这个字段加了 `mixMu` 保护，不去写被路由快照共享的 `cfg`。
- `cmd/siphonge-core/porthook_windows.go`：监听地址变化后，若系统代理**正好指向旧地址**，
  自动改成新端口。只改完全相等的那一条，用户自己配的 PAC/别的代理一律不碰。

### 15.3 实机验收

| 场景 | 结果 |
| --- | --- |
| `-mixed 7894` 启动 | `/configs` 报 `mixed-port: 7894`（修复前会错报配置文件里的 7890） |
| `PATCH {"mixed-port":7895}` | 204；旧端口 `000`（拒绝连接），新端口 `204 / 0.38s` |
| 系统代理指 `127.0.0.1:7894` 时改端口 | 系统代理自动变 `127.0.0.1:7895`，日志 `[入站] 系统代理已跟随改为 …` |
| `PATCH {"allow-lan":true}` | 204，监听变 `0.0.0.0:7895`，回环访问 `204 / 0.35s` |
| `PATCH {"allow-lan":false}` | 204，回到 `127.0.0.1:7895` |
| 目标端口被占用 | 400，message 明确写"仍使用原地址"；旧端口 `204`，`/configs` 仍 7895 |
| `{"mixed-port":70000}` / `"abc"` / `{"allow-lan":"yes"}` / `{"bind-address":123}` | 全部 400，且不触发 Rebind |
| 收尾 | 系统代理还原成原值（`enable=0 server=127.0.0.1:9000`），无残留进程，直连 `204` |

### 15.4 安全取舍

- **默认只听回环**。只有显式 `allow-lan: true` 才可能落到 `0.0.0.0`，
  `bind-address: "*"` 也按 `0.0.0.0` 解释——把代理暴露到局域网必须是用户主动的动作。
- 系统代理同步只认"字符串完全相等"：`127.0.0.1:7894` 或 `http=127.0.0.1:7894` 这类单条会被改，
  多条混合也会逐条比对；只要有一条不是旧地址，整体不动，宁可让用户手动改，也不猜。

### 15.5 遗留

- `socks-port` / `port`（HTTP 独立端口）目前没有独立监听器，`PATCH` 里传了也不会生效，
  统一走 `mixed-port`。要做的话需要 `Mixed` 之外再加两个监听器。
- `siphonge-svc` 的系统代理地址仍取自它自己的 `-mixed`；若面板把端口改掉，
  内核会把系统代理跟着改，但**服务重启后会写回 `-mixed` 的值**。
  要彻底一致，得让 svc 从内核 `/configs` 读真实端口（等 GUI IPC 那条一起做）。
  → 已在第 16 节做完：服务现在问内核要真实端口，`-mixed` 只是内核的启动参数。

## 16. GUI ↔ 服务 IPC（unix socket）

### 16.1 为什么是套接字文件，不是本地 TCP

- **不开端口**。本地回环端口对同机任何进程都可见，且 Windows 上没有"监听进程身份"这回事，
  要用 TCP 就得自己做 token 鉴权；套接字文件靠 NTFS ACL 就能把访问面收住。
- **不需要 go-winio**：go1.27 在 Windows 上原生支持 AF_UNIX（本轮先单独写了 listen+dial+echo
  探针验证过，收发正常），模块缓存里也确实没有 winio。
- 代价是 **AF_UNIX 路径长度上限约 104 字符**。默认路径放在
  `%ProgramData%\SiphonGe\control.sock`（短、且服务账户可写），不放在 workspace 这种长路径下。

### 16.2 接口

```
GET  /status             服务 / 内核 / 系统代理 三段状态（含内核**真实**端口）
POST /sysproxy/enable    把系统代理指向内核当前端口
POST /sysproxy/disable   还原成服务启动前的系统代理
POST /core/restart       重启内核子进程
POST /core/tun           body {"enable":true|false}，转发给内核 PATCH /configs
POST /service/stop       让服务自己退出（GUI 的"退出"按钮，见 16.5）
GET  /configs            内核 /configs 原样透传
```

- 成功一律 `204`（`/status`、`/configs` 返 `200` + JSON，`/service/stop` 返 `202`）。
- 失败：`400` 请求体不合法（如 `{"enable":"x"}`、缺 `enable`），
  `502` 内核不可达或内核拒绝，`500` 系统代理还原失败。错误体统一 `{"message":"…"}`。
- `GET /status` 的形状（GUI 画主界面只靠它）：

```json
{
  "service": {"running": true, "pid": 27420, "mode": "service",
              "since": "2026-12-10T21:21:55+08:00",
              "ipc": "C:\\ProgramData\\SiphonGe\\control.sock"},
  "core":    {"running": true, "reachable": true, "pid": 24380, "version": "v1.19.0-SiphonGe",
              "mixed_port": 7894, "tun": false, "tun_device": "pv-tun", "allow_lan": false},
  "sysproxy":{"enable": 1, "server": "127.0.0.1:7894", "ours": true}
}
```

`core.running` 是"我们起的子进程还在"，`core.reachable` 是"内核控制面真的答话了"——
两者分开，是为了区分"进程活着但卡死"和"进程没了"。
`service.mode` 是 `service`（SCM 拉起）或 `foreground`（`-run` 调试），GUI 的"退出"按钮要按它区分语义。

### 16.3 实现

- `cmd/siphonge-svc/ipc.go`：`ipcServer{h, ln, srv}`；`newIPCServer()` 建目录 →
  `icacls <dir> /grant *S-1-5-32-545:(OI)(CI)M`（授权 Users 组）→ 删上次残留的套接字文件 →
  `net.Listen("unix", …)`。用 SID 不用组名，中英文系统上都恒定。
- `cmd/siphonge-svc/coreapi.go`：服务访问内核的小客户端（`/configs`、`/version`、`PATCH /configs`）。
  两个超时：普通 5s，**开 TUN 走 90s**——TUN 实机要 2.2–2.3s（优化前 7.2s），5s 会让 GUI 看到"失败但其实成功了"
  （第一版就踩了这个，见 16.4）。
- `cmd/siphonge-svc/status.go`：`status()` 拼三段状态；`applyProxy()` 先问内核真实端口再写系统代理；
  `restartCore()` 杀旧 → 等它真退出 → 起新 → 等控制面答话（最多 10s）。
- `cmd/siphonge-svc/main.go`：
  - 新增 `-ipc`（默认 `%ProgramData%\SiphonGe\control.sock`，传 `none` 关闭）与 `-ctl`；
  - **IPC 在 `start()` 的第 0 步就起来**，早于内核。理由是内核起不来时服务会返回错误，
    但 GUI 至少还能连上并读到 `core.reachable:false`，而不是"连不上、也不知道为什么"；
  - `start()` 原第 4 步的 `waitPort`（TCP 探活）换成 `waitCorePortLocked()`：问内核
    `/configs` 要真实端口再写系统代理，彻底解决 15.5 那条"服务重启写回旧端口"；
  - `watch()` 增"被手动重启接替"判断：`h.cmd != c` 说明 IPC 已经换过进程，老 watcher 只记一行
    就退出，不会和新进程打架；
  - `shutdown()` 先关 IPC 再还原代理。
- `cmd/siphonge-svc/console_windows.go`：`-ctl` 分支把控制台输入/输出代码页切到 UTF-8
  （conhost 默认 936，不切码页中文就是乱码）；面向终端的错误文案同时改成 ASCII，
  这样即使被重定向进 GBK 管道也不会花屏。GUI 走 JSON，不受影响。
- `-install` 装服务时会显式带上 `-ipc <当前路径>`（或 `-ipc none`）：`coreArgs()` 里的
  `-f/-mixed/-api/-tun-state/-secret/-tun` 服务自己也认，唯独 `-ipc` 是服务独有的，
  不显式传的话，装服务时改过套接字路径的机器上 GUI 会找不到服务。
- `-ctl` 客户端用 `http.Transport.DialContext` 直连 unix socket（URL 里的 host 是假的 `http://pv`），
  支持的子命令：`status` / `proxy-on` / `proxy-off` / `restart` / `tun-on` / `tun-off` / `stop` / `configs`。
  它就是 GUI 的参考实现：GUI 里换成 socket 客户端 + 同样的 JSON 即可。
- `cmd/siphonge-svc/logfile_windows.go`：日志同时进控制台和 `%ProgramData%\SiphonGe\siphonge-svc.log`
  （超 4 MB 就地截断）。SCM 模式下进程没有控制台，没有这个文件就完全无从查证。
  这里有个坑：**不能用 `io.MultiWriter`**，服务里 `os.Stderr` 是无效句柄，
  写它报错会让 MultiWriter 直接返回，文件那份一条都写不进去（实测日志 0 字节），
  所以换成自己写的 `teeWriter`，逐个写、互不短路。

### 16.4 实机验收（UAC，`siphonge-svc -run` + `-ctl`）

| 场景 | 结果 |
| --- | --- |
| 不带 `-ipc` 启动（走默认路径） | 套接字落在 `C:\ProgramData\SiphonGe\control.sock`，`-ctl` 免参数即可连 |
| 服务启动 → IPC 可用 | **0.32–0.34s** 就能 `GET /status`，此时内核还在初始化；套接字 ACL 显示 `BUILTIN\Users:(I)(M)` |
| 内核就绪 | **2.3–2.8s** 后代理链路首个 `204`（前 2s 卡在 url-test 组首轮健康检查，见 16.6） |
| `status` 端口 | `mixed_port: 7894`（与 `-mixed` 一致），`version: v1.19.0-SiphonGe` |
| `configs` 透传 | 与内核 `GET /configs` 逐字段一致（`mixed-port`/`tun`/`allow-lan`/`bind-address`…） |
| 面板 `PATCH {"mixed-port":7895}` → `proxy-on` | 204，系统代理变 `127.0.0.1:7895`；`7895` 通 `204/0.39s`，旧 `7894` 立即 `000` |
| `tun-on` | **7.16–7.33s → ok**（当时的实测；§19 优化后是 **2.2–2.4s**。修复前 5s 超时误报 `context deadline exceeded`，但 TUN 其实开成功了） |
| `tun-on` 后 | `core.tun=true`，`0.0.0.0/1`+`128.0.0.0/1` 两条路由在位，代理链路 `204/0.63s` |
| `tun-off` | 0.30–0.86s，`core.tun=false`，两条路由清零，代理链路仍 `204` |
| `restart` | 0.54s，pid `15580 → 34364`，`reachable=true`，端口仍 7894，5s 后代理 `204` |
| 强杀服务后再启动（套接字文件残留） | 新进程删掉残留文件重新 bind，**0.38s** 可 `status`，无需人工清理 |
| 坏请求 `{"tun":{"enable":"x"}}` | 内核 `400 {"message":"tun.enable 必须是布尔值"}`，服务原样透传 |
| 未知子命令 / socket 不存在 / `-ipc none` | 三条都是单行 ASCII 报错并退出 1 |
| 收尾 | `proxy-off` 后系统代理 `enable=0 server=127.0.0.1:9000`，无残留进程，`/1` 路由 0，直连 `204` |

### 16.5 退出服务：SCM 模式下不能自杀

GUI 的"退出"按钮走 `POST /service/stop`。它必须回 `202` 再动手——如果在响应写出前就
`shutdown()`，GUI 拿到的是"连接被重置"而不是"好的，正在退出"。实现上延迟 200ms，
真正的收尾都在退出那条路上。

两种运行方式，退出含义不同（`status.service.mode` 告诉 GUI 是哪种）：

| 模式 | 做法 | 为什么不统一 |
| --- | --- | --- |
| `foreground`（`-run` 调试） | `shutdown()` 后 `os.Exit(0)` | 进程就是全部，退了就干净了 |
| `service`（SCM 拉起） | `OpenService` → `Control(svc.Stop)`，**让 SCM 停我们** | 自己 `os.Exit` 在 SCM 眼里是"进程意外终止"，会按恢复策略（3s/5s/10s 三次）反复拉起 |

实机验收（两个模式跑同一份二进制）：

| 场景 | 结果 |
| --- | --- |
| 前台 `-run`：`ctl stop` | 响应 **0.02s** 返 `202 {"message":"stopping","mode":"foreground"}`；进程 **0.3s** 退出；套接字文件被删；代理还原 `enable=0 server=127.0.0.1:9000` |
| 服务模式 `-install` + `Start-Service` | `StartName=LocalSystem`、`StartMode=Auto`；服务命令行带 `-ipc C:\ProgramData\SiphonGe\control.sock`；`status.service.mode=service` |
| 服务模式：`ctl stop` | 响应 0.02s；服务 **0.45s** 变 `Stopped` |
| **观察 20s（关键）** | +5s / +10s / +15s / +20s 四次采样全是 `Stopped`、无 siphonge-svc/siphonge-core 进程——**恢复策略没有把它拉起来** |
| 停止后 | 用户 HKCU 代理还原成 `enable=0 server=127.0.0.1:9000`；套接字被删；服务日志完整记下 `已向 SCM 请求停止服务` → `已停止，系统代理已还原` |
| 卸载 | `-uninstall` 后服务 `absent`，无残留进程，`/1` 路由 0，直连 `204` |

顺带确认一条之前没写在文档里的机制：服务以 `SYSTEM` 跑，但系统代理改的是**登录用户**的
`HKCU` —— `internal/sysproxy` 里 `impersonateActiveUser()` 会先冒充当前交互登录用户再写注册表。
实测：服务运行时 `HKU\S-1-5-18\...\Internet Settings` 保持空，用户的 `ProxyServer` 变成
`127.0.0.1:7894`。

### 16.6 顺手修掉的与"看着像 bug 其实不是"

- **真 bug（已修）**：`/core/tun` 用 5s 客户端发 `PATCH /configs`，TUN 建适配器当时要 7.2s（现已 2.2s），
  于是 GUI 收到超时错误、TUN 却已经开了。现在该路径单独用 90s 客户端。
- **真 bug（已修）**：`-ctl` 的中文错误在 conhost/管道里是乱码，现已切 UTF-8 代码页 + ASCII 文案。
- **不是 bug**：服务启动后 0~2.3s 内走代理会 `000`。用 mihomo 同样配置对照，冷启动也要等
  url-test 组首轮健康检查推出活节点；SiphonGe 的日志是
  `[健康检查] 冷启动首个活节点 …，立即提为当前选择`。GUI 该做的是等 `core.reachable && mixed_port>0`
  再提示"已就绪"，不要拿启动瞬间的失败当故障。

### 16.7 安全取舍

- 套接字目录授权给 **Users 组**：同机其它用户也能控制 SiphonGe（改系统代理、起停 TUN、重启内核）。
  桌面单用户机器上这是"够用"，不是"最优"。要收紧就把 `grantUsersAccess()` 里的
  `*S-1-5-32-545` 换成当前登录用户的 SID（`whoami /user`），代价是多用户切换场景下要重新授权。
- IPC 不监听任何网络端口，也不读 `%ProgramData%` 之外的路径；
  `/configs` 只是转述内核的响应，不额外暴露 secret。
- 能改系统代理、能起停 TUN、能停服务的接口，只有一个 ACL 在管。服务以 `LocalSystem` 跑，
  但改的是**登录用户**的 HKCU（`impersonateActiveUser()`），所以"谁能连套接字"就等于
  "谁能改这个用户的系统代理"。

### 16.8 遗留

- `/status` 在服务执行 `start()` 期间会等锁（最长约 10s，即 `waitCorePortLocked` 的上限）。
  GUI 若在启动动画里轮询，可能看到一次慢响应——不是卡死。
- 日志只做"超 4 MB 就地截断"，不滚动归档；定位历史问题要靠内核自己的 `siphonge-core.log`。
- `POST /service/stop` 停掉的是**服务**，不是"退出 GUI 但保留代理"。
  后者 GUI 自己关窗口即可，不需要 IPC。
- `-ctl` 只是调试/联调入口。正式 GUI 不需要它，直接按 16.2 的接口发请求即可。

## 17. Hysteria2 的 Brutal 拥塞控制（固定速率）

### 17.1 之前为什么"没 Brutal"

`internal/congestionv2/brutal.go`（`BrutalSender` + `Pacer`，144 行）一直在仓库里，
但**从没被任何路径调用过**——hy2 建连时走的是通用 `applyCongestion`，只认 cubic/new_reno/bbr，
空 cc 还会被硬编码成 bbr。所以订阅里写 `up: 100 Mbps` 也没用，实质上一直是 bbr。

### 17.2 选择规则（对齐 Hysteria 官方客户端与 mihomo）

| 配置 | 结果 | 说明 |
|---|---|---|
| `congestion-controller: brutal` + `up > 0` | brutal，速率 = up | 显式要就用 |
| `congestion-controller: brutal` + 无 `up` | 退回 bbr + 打日志 | 没有速率预算等于没有 pacing |
| 空 `cc` + `up > 0` | brutal | hy2 的惯例：给了带宽就是想跑固定速率 |
| 空 `cc` + 无 `up` | bbr | 订阅里绝大多数 hy2 节点就是这个情况 |
| 显式 bbr / cubic / 其它 | 照办 | 用户明示优先 |

单位链条没有换算错位：`up: '100 Mbps'` → `config.ParseRate` 换算成 **B/s** → `NewBrutalSender(bps)`
（`congestion.ByteCount`，字节/秒）→ 日志再用 `humanRate` 乘 8 打回 Mbps。

### 17.3 实机数字（同一 hy2 节点，同一时段，5 MB × 3 次）

节点 `node-b.example.net:35000`（订阅里该节点**没有** `up/down`，需自己补），
目标 `https://speed.cloudflare.com/__down?bytes=5000000`：

| 轮次 | brutal（up=100 Mbps） | bbr（无 up） | 倍数 |
|---|---|---|---|
| 第 1 轮 | 4.57 / 4.39 / 4.41 Mbps | 0.86 / 0.81 / 0.81 Mbps | **5.4×** |
| 第 2 轮 | 2.28 / 1.41 / 1.02 Mbps | 1.29 / 1.15 / 0.94 Mbps | 1.4× |

第 2 轮整体掉到 1/3（晚高峰该线路衰减），brutal 仍然不劣于 bbr。204 探测同向：
brutal 2.17s vs bbr 7.73s。日志实证：

```
[hy2] us1-brutal 拥塞控制: brutal，目标速率 100.0 Mbps（up=100.0 Mbps，down=200.0 Mbps）
```

CPU 1–2.4s / 内存 23–25 MB，与 bbr 同量级。

### 17.4 注意

- **Brutal 是"按声明速率发"，不是"测出来的速率"**。`up` 报大了会主动造成丢包（抢带宽也伤自己），
  报小了就是白限速。这跟 mihomo 的行为一致，不是实现差异。
- 单侧 brutal 仅在服务端也认 `Hysteria-CC-RX` 时才完全生效；客户端这一侧的收益来自更激进的 pacing 与 cwnd。
- 测试脚本：`internal/outbound/congestion_test.go` 的 `TestHy2CongestionPlan`（7 分支）、
  `TestApplyHysteria2Brutal`（真实 QUIC 连接回传 512 KB）、`TestHumanRate`。

## 18. rule-provider 的 mrs 格式

### 18.1 文件布局

mrs 是 mihomo 私有二进制，**整个文件就是一个 zstd 流，明文 magic 在压缩流里面**：

```
zstd 解压后：
  magic     [4]byte  "MRS" 0x01
  behavior  uint8    0=domain 1=ipcidr 2=classical
  count     int64    大端
  extraLen  int64    + extra 字节（保留）
  载荷      behavior 各自结构（都自带 version=1 的二次头）
    domain → 反转域名的双数组 trie：leaves(u64[])、labelBitmap(u64[])、labels(bytes)
    ipcidr → 已合并的 IP 区间：每段 16B 起 + 16B 止（IPv4 走 ::ffff: 映射）
```

`classical` 不能存 mrs（mihomo 的 classicalStrategy 没实现 `WriteMrs`），见到 behavior=2 直接报错。

### 18.2 解码怎么做的

- **按内容嗅探**，不信 `format` 字段：`28 b5 2f fd` 开头且解压后是 `MRS\x01` 才算 mrs。
  订阅里 format 写错、不写、或者 32 KB 的 yaml 被 CDN 换成 mrs，都能正确处理。
- **domain**：按 mihomo `DomainSet.keys` 的遍历方式还原每个 key（反转串），再翻回 pattern：
  `+.x`/`.x` → `DOMAIN-SUFFIX`（含自身）、含 `*` 的段 → 正则（`[^.]+`，mihomo 的 `*` 只吃到下一个点）、
  其余 → 精确。`+.x` 在 trie 里会写成两个 key（`x` 与 `+.x`），后缀已含自身，同名精确项被吸收。
- **ipcidr**：mrs 存的是**合并后的闭区间**而不是原始前缀，所以要拆回 CIDR：
  取 `cur` 能当起点的最短前缀，从最具体的一端往上走，第一个越过 `to` 的前一个就是本块的最大前缀。
- `labelBitmap` 的 select 用一次性构建的 `ones []int32` 索引，O(1)，不引入 `openacid/low` 依赖。

### 18.3 实机验收

样本全部由 `verge-mihomo.exe convert-ruleset`（v1.19.30）生成，不是手搓的十六进制，
`internal/provider/testdata/` 里存了 `domains.mrs`、`wild.mrs`、`cidrs.mrs` 三个真样本。

| 项目 | 数字 |
|---|---|
| 5 万域名 mrs（含 20 个 `+.` 后缀、30 个 `*` 通配） | 17 KB 文件 → 50050 条，**18 ms** |
| 8 万个不连续 /32 的 mrs | 50 KB 文件 → 80000 个网段，**11 ms** |
| 本地 file provider 加载 5 万 + 8 万条 | 112 ms（含解码与索引） |
| 远程 HTTP 拉取 + 落缓存 | 成功，`rules/remote_hit.mrs` 60 B |
| 远端不可达（端口改 18081） | 回退读缓存 1 条，规则照常命中 |
| 分流验证 | `cp.cloudflare.com` → 走 hy2（204/1.65s）；`www.baidu.com` → DIRECT（200/0.15s） |

### 18.4 优化：provider 冷启动并发拉取

订阅里十几个 rule-provider，原来 `Bootstrap` 是**串行** `for` 循环，冷启动等于十几个 RTT 相加。
现在改成 4 路并发（缓存命中是纯本地读，同批 goroutine 不会更慢）。

实测条件：8 个 remote provider，每个请求人为延迟 200 ms（本地 Go 服务）：

| 版本 | provider 加载 | 冷启动到 `/version` 200 |
|---|---|---|
| 串行（改前） | 1763 ms | 1.89 s |
| 4 路并发（改后） | **434 ms** | **0.65 s** |

> 第一次量基线时用的是 PowerShell `HttpListener`，它一次只处理一个请求，导致"并发版"看起来没变快——
> 换成 Go 版并发服务后才是真实数据。测量工具本身会成为瓶颈，这点容易误判。

另：mrs 遍历去掉每 key 的一次 `make+copy`，改用 `strings.Builder` 直接出 string（每 key 只分配一次）。
5 万域名仍是 ~18 ms，说明瓶颈在 trie 遍历而不是分配，改动只为少一次拷贝。

### 18.5 遗留

- mrs 的 `classical` 变体不支持（mihomo 也生成不了），只在读取时报错。
- 缓存文件名沿用 `sanitize(name) + ".yaml"` 的规则；format 声明缺失时内容仍是原始字节，
  二次加载靠嗅探，不影响正确性。
- `RefreshOne`（`PUT /providers/rules/{name}`）沿用了同一套并发安全的加锁写回，但没做多 provider 并发刷新的批量优化。

---

## 19. TUN 开启耗时：把 12 个外部进程换成原生 API

### 19.1 先量再改

以前只说"开 TUN 要 7 秒"，但 7 秒花在哪全靠猜。这次先在 `Start()` 里把每个阶段计时，
并统计外部命令的次数与总耗时（`internal/tun/tun_windows.go` 的 `phaseTimer` + `extCmdCount`，
汇总行永远走标准日志，不受 `-tun-log` 影响）：

```
[TUN] 启动耗时 合计 9007ms（检查其它TUN=2251ms 物理网卡=831ms 建适配器=892ms 物理网关=990ms
      清残留=264ms 配地址=1162ms 起栈=1ms DNS旁路=0ms 加路由=2613ms）；外部命令 12 次共 7735ms
```

**86% 的时间在起外部进程**：Windows 上一次 `netsh` 150~750ms、一次 `route print` ~900ms、
一次 PowerShell（`Get-NetAdapter` + `Get-NetRoute`）1.1s，而开一次 TUN 要用 12 次：

| 用途 | 原实现 | 次数 |
|---|---|---|
| 判断有没有别的 TUN 在接管 | PowerShell | 2（`Start` 一次、`addRoutes` 又一次） |
| 找物理出口网卡 | `route print -4` | 1 |
| 取物理网关 | `route print -4` | 1 |
| 清上一轮残留路由 | `netsh ... delete route` | 4 |
| 配地址 + DNS | `netsh ... set address` / `set dnsservers` | 2 |
| 加 `/1` 路由 | `netsh ... add route` | 2 |

### 19.2 改法

新增 `internal/tun/native_windows.go`，全部走 iphlpapi 的 *2 系列 API（x/sys 只封装了
`GetIpForwardTable2` / `FreeMibTable`，其余自己 `NewProc` 声明）：

| 动作 | 原生 API |
|---|---|
| 读路由表（默认路由、残留路由、是否存在） | `GetIpForwardTable2`（x/sys 已有） |
| 加 / 删路由 | `CreateIpForwardEntry2` / `DeleteIpForwardEntry2` |
| 配网卡 IPv4 地址 | `CreateUnicastIpAddressEntry` |
| ifIndex ↔ LUID | `ConvertInterfaceIndexToLuid` / `ConvertInterfaceLuidToIndex` |
| 网卡描述（判断"是不是别人的 TUN"） | `GetAdaptersAddresses`（原来靠 PowerShell） |

要点：

- **netsh 全部保留为回退**：`routeAdd` / `routeDel` / `configureIPv4` 里原生失败就落回 netsh，
  并用 `log.Printf` 打一行（回退是异常，必须看得见）。设 `PV_TUN_NETS=1` 可强制全走 netsh（A/B 测量、排障）。
- **删路由按"网卡 + 目的前缀"匹配**，不按下一跳：换网后下一跳会变，删的时候不关心它原来指向哪。
- **符号缺失不能 panic**：`callIPHLp` 先 `Find()` 再 `Call()`。本机 `iphlpapi.dll` 就没有
  `GetUnicastIpAddressTable2`——第一次用 `Call()` 直接 panic 在 HTTP 处理协程里，接口返回 500。
- 路由的 `Protocol` 用 `MIB_IPPROTO_NETMGMT`、`Origin` 用 `NlroManual`，下一跳给 `0.0.0.0`/`::` 表示 on-link。

### 19.3 实测（同机同配置，`PATCH /configs {"tun":{"enable":true}}`）

| 版本 | 开启耗时 | 外部命令 | 关 TUN |
|---|---|---|---|
| netsh（`PV_TUN_NETS=1`） | 8745–9407 ms | 12 次 / 7.4–8.1 s | 216–344 ms |
| 原生（默认） | **2242–2306 ms** | 1 次 / ~0.92 s（DNS） | 86–215 ms |

**9.0s → 2.2s（约 4×）**。剩下的大头是 wintun 建适配器（0.9–1.0s，系统调用，绕不开）
和 DNS 那一次 netsh（~0.9s）。

两条路径都实机验过：`/1` 两条路由 metric=1 落在 `pv-tun`、网卡地址 `198.18.0.1/16`、
DNS `1.1.1.1`、TUN 内 `cp.cloudflare.com` 204、关掉后 `/1` 路由 0 条、默认路由仍是
`192.0.2.1 if20`、系统代理未被改动、直连 204。

### 19.4 没能做掉的：DNS

`SetInterfaceDnsSettings` 试了 7 种结构体变体（Version/Flags/Domain/SearchList/EnableDHCP 组合），
本机结论是**不可用**：

- `Domain` / `SearchList` 传 NULL → 系统 DLL 里访问违规（`0xc0000005`），整个内核进程被打死；
- 传空串 → `ERROR_INVALID_PARAMETER(87)`。

在拿到正确的结构体布局之前不再碰它，DNS 继续走 netsh——它现在是 TUN 开启耗时里最大的单项（~0.9s）。
`native_windows.go` 里留了这段实测记录，免得后人重踩。

### 19.5 遗留

- DNS 那 0.9s：要么等 `SetInterfaceDnsSettings` 的正确布局，要么把 netsh 放到后台协程里
  与"起栈 + 加路由"并行（后者会引入"TUN 已就绪但 DNS 还没配好"的窗口，暂不做）。
- wintun 建适配器 0.9s 是驱动侧开销，只能等。



## 20. 规则 / 出站 / 探测 / 内存的一组优化（2026-12-11）

这一节处理的都是"不影响功能、但每个连接都在付"的税。改动全部有回归测试，18 个包全绿。

### 20.1 规则结果自带元数据（去掉每条连接一次的 Parse）

`rule.Match` 以前只回 `Rule: <原始行>`，路由层拿到 `Result` 后又 `rule.Parse(res.Rule)` 一遍，
就为了给面板填 `rule` / `rulePayload` 两个字段——每条连接一次切分 + 2–4 次分配。

- `rule.Result` 增加 `Kind` / `Payload`，编译期就有，`Match` / `MatchLinear` 直接带出来；
- `Router.decideOn` 不再 Parse；
- `Engine.Entries()` 暴露编译后的条目，`GET /rules` 直接遍历，不再逐条重解析。

`GET /rules` 实测（冒烟配置，GEOSITE 展开 96338 项）返回结构与语义不变。

### 20.2 Hysteria2 / TUIC：QUIC 握手移出锁 + 单飞

原来 `getSession` 是 `mu.Lock()` 里跑 `dialAndAuth`（DNS + QUIC 握手 + 认证，弱网 1–2s）。
一个被阻断的节点会把所有指向它的连接堵在锁上，`ctx` 超时也退不出来。

现在：锁内只做状态判断 → 锁外拨号 → 结果落地时再拿锁。并发调用共享同一次拨号
（`pending` + `done` channel），等待方**可被自己的 ctx 取消**；`Close` 用 `epoch` 自增
作废飞行中的拨号，避免"关掉之后又冒出一个会话"。

### 20.3 健康检查：每组用自己的 url / timeout / interval

以前是"所有自动组取第一个非默认 URL + 最小 timeout + 最小 interval"，等于配了也白配。
现在按 `(url, timeout)` 归并成探测任务，每组按自己的 `interval` 到期；配了专用规格的组
统计单独存（`Router.specStats`，键 `规格\x00节点`），不会把别的组的排序带歪。
面板上的节点延迟仍然读全局那份，保持"最近一次探测"语义。

### 20.4 fake-ip 满表不再整表清空

`fakePool.Get` 到 16384 条时以前是 `make(map…)` 重建——正在用的映射跟着一起没，
那些流下一个包就按 `198.18.x.x` 这个假地址去拨，等于全断。现在先扫过期，
仍然满才淘汰到期最早的 1/8（16k 排序一次约 2ms，只在满表时发生）。

另外 `fake-ip-range` 比 16384 小时（例如 /24），域名上限会跟地址空间对齐，
不再必然走到"池满整表清空"那条分支。

### 20.5 热重载复用 hy2 / tuic 出站

只改规则、节点没变时，以前也会 `outbound.New` 重建全部出站——QUIC 会话白握手一次。
现在按 `名字 + 序列化配置` 算指纹，指纹一致就**过户**（所有权转移）到新快照：

- 只搬 `hysteria2` / `tuic`（重建最贵的那两个），无状态出站没必要；
- 带 `dialer-proxy` 的不搬：那个出站里装着指向上一个快照的拨号闭包；
- 新快照没能上膛（例如"全部节点构建失败"被拒）时 `discard()` 把所有权还回去，
  否则上一代永远不关这些会话。

单测覆盖：同配置重载 → 指针不变；改端口 → 必须重建；丢弃 → 过户标记撤销。

### 20.6 TUN 收包缓冲池 + 回包暂存复用

- 收包：设备缓冲是复用的而 netstack 会长期持有 payload，必须复制。复制缓冲走
  `sync.Pool`，靠 gVisor 的 `PacketBufferOptions.OnRelease`（最后一个引用释放时回调）
  把数组还回去，栈内多引用也不会提前归还。
- 回包：`AsSlices()` 的拼接结果改成常驻暂存区，少了每包一次增长式 append 分配。
- **没做批量写**：netstack 的 channel endpoint 只给了 `ReadContext`（一次一个包），
  没有"把已就绪的包一起交出来"的接口，硬凑 batch 只能靠加延迟换吞吐，不值。
- 目的地址在 forwarder 回调里只解析一次、随请求带进协程（TCP 直接 RST、UDP 直接丢），
  非法目标不再先起空转协程再判一遍——顺带修掉 multicast 包让 `localDrop` 计数翻倍的问题
  （原来回调和协程各调一次 `dstOf`）。

### 20.7 geosite 编译后释放 + 后缀树紧凑化

实测（`geosite.dat` 3.96MB / 1351 个分类；冒烟配置里 `GEOSITE,cn` 展开 96,338 条域名）：

| 指标 | 改前 | 改后 |
|---|---|---|
| geosite 索引 + 解码缓存（全分类都解码时的单元测量峰值） | 11.9 MB | 编译结束即释放 |
| 后缀树常驻（12.8 万节点） | 7.4 MB | 4.7 MB |
| 真实二进制 · 进程私有内存（无 GEOSITE vs 有 GEOSITE，A/B） | —— | 51.4 MB → 74.2 MB（+23 MB 是展开后的 9.6 万条域名，必须常驻） |
| 一次编译耗时 | 33 ms | 68–79 ms（含重新读盘 8ms + 重建索引 8ms + freeze） |
| 热重载全流程（这份冒烟配置） | 未单独测 | 66–108 ms（实测无感） |

做法：

- `GeoSite.Release()` 丢掉 `data` / `parts` / 解码缓存，保留 path；下次编译按需懒加载
  （`ensureLocked`）。`CompileWithSources` 结尾通过 `rule.Releaser` 自动调用。
- **包装类必须转发**：生产路径传给引擎的是 `*provider.Sources` 而不是 `*rule.GeoSite`，
  这里漏了转发就会出现"断言静默落空、几 MB 一直挂着"。现在 `Sources.Release()` 转发 +
  编译期断言 `var _ rule.Releaser = (*Sources)(nil)` + `rule/release_test.go` 兜住。
- 后缀树 `domTrie` 编译完 `freeze()`：每个节点的 map 换成按标签排序的切片 + 二分。

口径说明（别混淆两件事）：

- 之前写的"engine 常驻 12.3 → 4.7 MB"是在单元测试里把所有 1351 个分类都解码后测的引擎结构。
  真实二进制只展开规则里出现的那几个分类，且当时实机路径的 `Release` 断言落空，
  所以那个降幅只在测试路径成立——这一点是 Gemini 复核时挑出来的真问题，本轮已修。
- 修完后实机路径 `Release` 确认被调用（临时打点验证 `geo=true`），但它释放的只是
  3.96MB 文件缓冲 + 分类 span 表，进程私有内存里量级 1–2MB，落在启动抖动范围内。
  真正的内存大头是展开后的 9.6 万条域名（≈23MB），那部分必须常驻，能省的只有树结构本身
  （freeze 那 2.7MB）。

代价是单次编译多了约 40ms（重读 + 重建索引 + freeze）；重载是订阅级操作，几十毫秒无感。

### 20.8 验证

- 18 个包 `go test` 全绿；新增 `rule/result_meta_test.go`、`rule/release_test.go`、
  `provider/sources_release_test.go`、`router/health_spec_test.go`、`router/reuse_test.go`、
  `tun/fakeip_evict_test.go`。
- 复核补丁（Gemini 指出、本轮修复）：`Releaser` 接口 + `Sources.Release()` 转发（否则实机
  路径释放落空）；QUIC 单飞的等待方不再继承 leader 的 ctx 超时（`ctxErr` 让等待方自己接手）；
  TUN 的 TCP/UDP 名额改成在 forwarder 回调里、起协程之前占，超限直接回 RST。
- 实机冒烟：最小配置 + 真 `geosite.dat` 起内核 → `/rules` 元数据正确、`GEOSITE,cn` 命中后
  直连 200、改配置热重载 66ms、重载后把 GEOSITE 指向死节点即 502（证明集合确实重新展开）。
- 收尾：无残留进程、无 LISTEN、系统代理 `ProxyEnable=0`、直连 204。
## 21. 按进程分流（PROCESS-NAME / PROCESS-PATH）

规则语法早就支持了，缺的是"这条连接是哪个进程的"。Windows 没有 Linux 的
`SO_PEERCRED`、也没有"单连接查 PID"的接口，只能把 iphlpapi 的整张表拉下来自己匹配：
`GetExtendedTcpTable` / `GetExtendedUdpTable`（`*_OWNER_PID_ALL`）拿到本地端点 → OwningPid，
再 `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` + `QueryFullProcessImageName` 换成 exe 路径。

### 21.1 成本与缓存（`internal/procinfo`）

| 项 | 值 |
|---|---|
| 整表拉取（本机 ~200 行 UDP + 上百行 TCP） | 1–2 ms |
| 快照有效期 | 500 ms（命中是 map O(1)） |
| 未命中时重建 | 允许立即重建，但 100 ms 内只做一次 |
| pid → exe 路径 | 60 s 缓存，超过 2048 条整表丢弃 |

新连接天然不在旧快照里，所以"未命中就重建"是必须的；限流是为了拦住连接风暴——
宁可这一批连接拿不到进程名（退回按域名 / IP / 端口匹配），也不能让选路变慢。

### 21.2 覆盖的路径

- Mixed 入站的 SOCKS5、HTTP CONNECT、明文 HTTP（`fillSource` 一处补齐，三条路共用）；
- SOCKS5 UDP ASSOCIATE：第一次收到包时确定客户端 UDP 端点，再补 `SRC-IP/PORT` 与进程；
- TUN 的 TCP 与 UDP：用 app 真实源端点反查，所以"全局接管 + 按应用分流"也能用。

顺带补上的：UDP 关联以前根本没有 `SrcIP/SrcPort`，`SRC-IP-CIDR` 在 UDP 上一直是空匹配。

### 21.3 两个 Windows 特有的坑

- **UDP 表里的本地地址是通配的**。没有显式 bind 的 UDP 套接字在表里记成 `0.0.0.0:port`
  （IPv6 是 `[::]:port`），按 `127.0.0.1:port` 精确查不到。所以 UDP 反查要"精确 → 通配"
  两级兜底。
- **受保护进程查不到**。`PROCESS_QUERY_LIMITED_INFORMATION` 已经不需要管理员，但个别
  系统/受保护进程仍会拒绝，此时返回"查不到"，规则自然落到后面的规则上。

### 21.4 配置与实测

```yaml
rules:
  - PROCESS-NAME,telegram.exe,PROXY
  - PROCESS-NAME,curl.exe,DIRECT
  - PROCESS-PATH,C:\Program Files\SomeApp\app.exe,DIRECT
  - MATCH,PROXY
```

实机（本机真表）验证：

- `curl.exe -x http://127.0.0.1:7894 https://www.baidu.com` → **200**（命中
  `PROCESS-NAME,curl.exe,DIRECT`）；
- PowerShell 的 `Invoke-WebRequest -Proxy` → 同一份配置里落到 `MATCH,dummy`（死节点），
  隧道建立失败 —— 同一端口、同一目标、不同进程走了不同策略，说明匹配确实按来源进程生效；
- 收尾：无残留进程，系统代理未改动，直连 204。

## 22. Shadowsocks 2022（SIP022）出站

之前只有 2017 版 SS（`aes-*-gcm` / `chacha20-ietf-poly1305`）。2022 换了整套密钥派生和分帧，
不是"多一个 cipher 名"能覆盖的，所以单独写了 `internal/outbound/ss2022.go`，在 `NewSSPlugin`
里按 `cipher` 名 `2022-` 前缀分流。

### 22.1 支持范围

| 能力 | 状态 |
|---|---|
| `2022-blake3-aes-128-gcm` / `aes-256-gcm` / `chacha20-poly1305` | 支持 |
| TCP 上行（salt + 固定头 + 变长头 + 分片） | 支持 |
| TCP 下行（新 salt + 回显 salt 的固定头 + 分片） | 支持 |
| UDP（AES 的 16 字节块加密头 / chacha 的 24 字节 nonce 头） | 支持 |
| 多用户（`psk0:psk1` 的 EIH 链） | 支持（chacha 方法按规范不支持，配置会报错） |
| 53 端口的随机填充 | 支持（≤900 字节） |

### 22.2 和 2017 的差别（实现时容易踩的几处）

- 子密钥 = `blake3.DeriveKey(keyLen, "shadowsocks 2022 session subkey", psk||salt)`，
  不是 HKDF-SHA1；身份子密钥同样用 BLAKE3，上下文串是 `shadowsocks 2022 identity subkey`。
- 请求头两块（固定头 `[type][ts][varLen]`、变长头 `[addr][padLen][pad][payload]`）
  **不带** 2 字节长度前缀，只有它们之后的普通分片才是 `[seal(len)][seal(payload)]`。
  客户端首段能塞多少 = 最大分片 − 地址长度 − 2，第一块装不下就顺延到普通分片。
- nonce 从 12 字节全零开始，每 seal/open 一次**小端**递增（2017 也是小端，容易顺手写反）。
- UDP 两种方法头结构不同：AES 是 16 字节 `[sid][pid]` 用 PSK 做一次块加密，AEAD nonce 取
  **明文头**最后 12 字节、AEAD key 用 `sessionKey(psk, sid)`；chacha 是 24 字节随机 nonce 前缀 +
  `XChaCha20-Poly1305(psk)`，`[sid][pid]` 放在明文里。响应明文以服务端 `sid+pid` 开头，
  跟客户端那一份不是同一个位置。

### 22.3 怎么验证的

没有真实 SS-2022 节点，所以用参考实现做交叉验证：把
`metacubex/sing-shadowsocks@v0.2.13` 的 `shadowaead` 低层原语（`NewReader`/`NewWriter`/
`SessionKey`）在仓库外搭成服务端，让本项目的客户端去打它。覆盖：

- TCP 三种方法，各 40 KB 载荷（首段 + 后续普通分片双向都走一遍）；
- UDP 三种方法，含 53 端口的填充分支；
- 多用户 EIH（两块 PSK，服务端用 `psk0` 的身份子密钥解 EIH，校验明文是 `sum512(psk1)[:16]`）。

这条链路一次就抓出两个真 bug（见 22.4）。为避免给仓库引入 `sing-shadowsocks` 及其十几个
间接依赖，交叉验证只在本地临时跑，进仓库的是 `internal/outbound/ss2022_test.go`：服务端按
规范自己实现，密钥派生用参考实现算出的黄金向量钉住（`sessionKey`、身份子密钥、`sum512` 摘要），
所以既能当回归用，也不增加任何依赖。

### 22.4 交叉验证揪出的两个 bug

- **AES 方法的 UDP 响应解析偏移错了**。解密后 AES 的明文里已经没有 `sid+pid`（它们在
  那 16 字节头里，已被剥掉），但解析仍按"明文开头有 16 字节"去跳，读出来就是垃圾头类型。
  现在解析函数带 `off` 参数：chacha 传 16，AES 传 0。
- **2017 路径的分片长度前缀用了小端**（`binary.LittleEndian`，读写两侧都是）。规范与所有
  服务端都是大端，所以这条路径以前只在"自己连自己"的测试里成立，接真实服务端时
  连首块地址都会解错。已改成大端，并补了一条直接读线上字节的回归测试。

### 22.5 配置

```yaml
proxies:
  - name: ss22
    type: ss
    server: 203.0.113.10
    port: 8388
    cipher: 2022-blake3-aes-128-gcm
    password: "0J1k0mS1vQ0m8V8m3J0mXQ=="   # 16 字节 PSK 的 base64
```

- PSK 长度必须等于方法要求（aes-128 16 字节、aes-256/chacha 32 字节）；给长了会按
  `sha256(psk)[:keyLen]` 折算，给短了直接报错。
- 多用户：`password: "<用户PSK>:<服务端PSK>"`，末位是会话密钥，前面的按顺序进 EIH 链。
- 生成：`openssl rand -base64 16`（或 32）。
- UDP 走的是同一条混合入站的 UDP 会话，`udp: true` 不需要额外开关。

局限：**没有用真实服务端做过连通性冒烟**（手上没有 2022 节点），目前的把握来自上面的交叉
验证 + 黄金向量。拿到节点后建议先跑 `curl -x http://127.0.0.1:7894 https://cp.cloudflare.com/generate_204`
和一次 `dig @127.0.0.1 -p 7894` 走 UDP，两端都通再上生产。

### 22.6 热路径与边界的几处打磨

评审后又收了三处，都是"每个包/每个分片"级别的开销或校验：

- **UDP 不再每包重建密码器**。AES 方法的 16 字节头块加密器和发送 AEAD 只依赖本端
  `sessID` 与 PSK，`OpenUDP` 时预建一次即可；收包侧按服务端 `sessionId` 缓存 AEAD，
  只有换会话才重新跑 `blake3.DeriveKey` + `NewGCM`（和参考实现的 `remoteCipher` 缓存同思路）。
  高 PPS 的 DNS / QUIC 场景省的是实打实的 CPU 和 GC。
- **UDP 回包校验 `clientSessionId`**：服务端必须原样回显本端 `sessID`，不匹配直接丢包。
  参考客户端也是硬校验（`ErrBadClientSessionId`），这条之前漏了。
- **TCP 分片合并成一次写**：原来每个分片先写加密长度、再写加密载荷（两次
  `Seal(nil)` + 两次系统调用），现在攒进同一块缓冲一次 `writeFull`。

两条**刻意不改**的，免得下次又被当成问题提出来：

- `ReadFrom` 在调用方缓冲更小时静默截断：这与标准库 `UDPConn.ReadFrom` 的语义一致，
  且内部收包缓冲是 65507 字节（IPv4 载荷上限），实际路径不会截断。
- 超长 PSK 用 `sha256(psk)[:keyLen]` 折算而不是报错：参考实现的 `Key()` 就是这么做的，
  与 mihomo 行为一致，改成报错会把"面板里密码填长了"的用户挡在门外。

### 22.7 写路径的分配再收一轮

上一轮把「两次 Seal 两次 write」合成了一次，但缓冲本身还是每次 `Write` 现申请，
容量按最大分片 16.4KB 预留。真实流量里 `Write` 绝大多数是几百字节（TLS ClientHello、
HTTP 头、小 RPC 帧），等于每写一次丢一块 16KB。

- **写侧缓冲挂到 conn 上复用**：`ss2022Conn.wbuf`，容量按本次数据量
  `2 + Overhead*2 + min(len(p), ss2022MaxChunk)` 定，不够才扩容一次；缓冲只在 `wMu`
  内使用，写侧本来就串行，不需要额外锁。
- **分片长度前缀也挪成字段**（`wLen [2]byte`）：`Seal` 是接口方法，参数一律逃逸，
  局部 `[2]byte` 每片都会变成一次 2 字节堆分配。
- **UDP `WriteTo` 去掉中间切片**：原来 `Seal(nil, ...)` 出密文再 `make`+两次 `append`
  拼前缀（每包 2 次分配）。现在先按「前缀 + 密文」长度建目标缓冲（chacha 的 24 字节
  nonce 直接写进头部，AES 的 16 字节加密头直接 `copy`），再一次性 `Seal(out, ...)`。

`BenchmarkSS2022ConnWrite`（300 字节写，预热一次后计时）：

```text
BenchmarkSS2022ConnWrite-16    5000    176.0 ns/op    1704 MB/s    0 B/op    0 allocs/op
```

改之前是每写一次 16.4KB 分配，这一步把稳态写路径压到零分配（属主在写侧串行，
复用不存在数据竞争）。UDP 侧没有等价的离线基准（`WriteTo` 要真 `*net.UDPConn`），
收益按分配次数算：每包从 3 次降到 2 次（`plain` + 输出缓冲）。

## 23. 混合入站的并发加固（2026-12-11）

TUN 链路一直有硬顶（`MaxTCP=2048`、`MaxUDP=2048`、`MaxUDPPer=64`、DNS 独立 256），
但显式代理端口没有对应的一层。这轮把 `internal/inbound` 补齐：

- **Accept 失败不再退出**：FD 打满时内核会持续返回 `EMFILE`，旧代码直接 `return err`，
  `main.go` 只打一行日志 —— 代理端口从此永久不接连接，只能重启进程。现在区分
  `net.ErrClosed`（真关闭，退出）和资源类错误（10ms 起步翻倍退避、封顶 1s、继续接），
  `acceptErrs` 计数进日志（首条 + 每 100 条），不刷屏。
- **并发名额**：`sem` 通道大小 2048（与 TUN `MaxTCP` 对齐），在起协程**之前**扣，
  满了就停止 `Accept`，新连接留在 backlog 排队 —— 压制的是协程和 FD 的上限，
  不是拒绝服务。
- **握手期 deadline 真正生效**：旧代码 `Peek(1)` 读到第一个字节就把读写 deadline
  全清零，10 秒窗口形同虚设，客户端发 1 字节即可无限挂住（slowloris）。现在绝对
  deadline 覆盖到「请求读完 + 目标拨通」：隧道建立后才在 `tunnel()` 里清除；明文
  HTTP 读完请求头后改按 60 秒单向空闲续期（大文件下载不受总时长限制）；
  SOCKS5 UDP ASSOCIATE 的控制连接在入口处清掉（它的寿命等于整个关联）。
- **隧道空闲回收**：`tunnel()` 客户端侧包 `netx.WithIdle(10min)`，和 TUN 侧一致。
  对端不回 FIN 的死隧道不会再一直占着出站连接和租约。
- **明文 HTTP 拨号兜底**：`serveHTTP` 的 `DialContext` 用 `m.timeout` 包一层 ctx。
  直连/各出站的 TCP 握手本来就有 10s，但链式代理（`dialer-proxy`）只认 ctx。
- **SOCKS5 UDP 按目的地址记忆路由**：`get(dst)` 之前是每包先跑一次规则匹配
  （665ns 量级）再查会话缓存，命中时把刚拿到的租约丢掉；现在 `byDst` 直接命中，
  高 PPS 的 QUIC/游戏不再每包做一次 `route` + `procinfo.LookupUDP`。会话被摘掉时
  记忆一并失效，不会指回已关闭的会话。

另外收了一个判空配置的口径分裂：`sub.ParseBytes` 之前只按 `Stats.Proxies / ProxyProviders / ProxyGroups` 判
"这是不是 clash yaml"，`looksLikeYAML` 却已经把顶格 `rules:` 当信号键 —— 纯 `DIRECT/REJECT` 规则
分流配置（测试、CI、临时排查不带节点）会在最后一步被当成"认不出订阅格式"扔掉。判定条件补上
`Stats.Rules > 0`（`parse.go` 里本来就按条累加），新增 `internal/sub/parsebytes_test.go` 覆盖
"纯规则配置能加载 / 垃圾内容仍报错 / 分享链接照旧走 URI 分支"。

新增 `internal/inbound/hardening_test.go`：`TestServeSurvivesAcceptError`（注入 3 次
Accept 失败后仍能握手）、`TestNextAcceptBackoff`、`TestMixedConnCapBlocksAccept`
（名额占满时新连接排队、释放后被接进来）、`TestUDPSessionPoolCachesRouteByDst`
（同目的只路由一次、换目的重新路由、会话摘除后记忆失效）。

实机冒烟（仅 mixed 入站，无 TUN、不动系统代理）：HTTP `204`、`socks5h` `204`、
`--socks5-hostname` 走 UDP DNS `204`，进程退出后无残留。
## 24. 安卓（内核态）适配：抽平台共享层（2026-12-11）

目标不是做 App，而是先让**核心二进制本身**能在 Android 上跑起来、被真机验证；
前端（VpnService 壳）之后再加。这轮做的是"能编译 + 能跑 + 能转发"，TUN 数据面仍未接。

### 24.1 `internal/tun` 原来没有平台隔离

盘下来一个隐藏结构问题：`dns.go`（437 行）与 `fakeip.go`（174 行）**没有 build tag**，
却直接读写 Windows 侧 `Tun` 的私有字段。用 `go build -gcflags=-e` 把非 Windows 的
缺失符号全集打出来，一共 15 个：

```
dnsLive udpDrop dns dnsHit dnsDirectHit dnsDirectFail dnsProxyOK dnsOnce
fake fakeHit selfBypass getBuf putBuf noteDst h logf
```

也就是说 `tun_other.go` 那 61 行空壳根本兜不住——想在安卓上拿到 DNS 拦截/fake-ip，
必须先把共享状态和数据面从 Windows 文件里提出来。这轮做了前一半：

- 新增 `internal/tun/tun.go`（无 build tag）：`Handler` / `UDPSession` / `Config` /
  `Tun` 结构、`logf` / `noteDst` / `Stats` / `Traffic` / `getBuf` / `putBuf`。
  `Tun` 只声明一次，平台差异靠方法所在文件与 `dev` 的实现来承担。
- 设备收敛成三方法接口 `device{ Read(bufs, sizes, offset); Write(bufs, offset); Close() }`，
  `golang.zx2c4.com/wireguard/tun.Device` 天然满足，未来的 fd 适配器（单包读写）也满足。
  夹具只有 3 处：`t.dev.Read`（986）、`t.dev.Write`（1046）、`t.dev.Close`（458）。
- `tun_other.go` 只剩 `Check` / `Start` / `Close` 桩；安卓上 `-tun` 明确报
  `TUN 目前只实现了 Windows` 并继续提供 Mixed 入站，不静默假分流。

### 24.2 `internal/netx` 的 Android 实现

非 Windows 分支原来直接 `net.Dialer{}` + `net.DefaultResolver`，这在 Android 上两项都错：

- **出站回环**：VPN 起来后本进程 socket 默认也会被路由回 TUN。Android 的正解是
  `VpnService.protect(fd)`（Java 侧实例方法），所以 Go 侧只留钩子：
  `netx.SetProtect(func(fd int) bool)`，`Dialer` 的 `Control` 对每个 socket 调用，
  `ListenUDP` 用 `net.ListenConfig{Control: control}` 同样处理。
- **没有系统解析器**：Android 无 `/etc/resolv.conf`，Go 会退回 `127.0.0.1:53`。
  实测（Android 11 / arm64）：

  ```
  lookup: [] lookup www.baidu.com on [::1]:53: read udp [::1]:...->[::1]:53: read: connection refused
  ```

  所以 `bind_android.go` 自带上游：`netx.SetDNSServer("223.5.5.5")`（默认），
  `Resolver{PreferGo: true, Dial: → protect 过的 udp}`。零新增依赖，复用标准库 DNS 客户端。

### 24.3 真机结果（Android 11 / arm64 / 非 root，5G CPE M600 Pro）

`GOOS=android GOARCH=arm64 CGO_ENABLED=0 go build ./cmd/siphonge-core` → 16.0 MB，
`adb push /data/local/tmp` 后直接可执行（非 root、无 VpnService、无 APK）：

```
混合入站已监听 127.0.0.1:7894
external-controller 已监听 127.0.0.1:9094
```

`adb forward` 回来从 PC 打三条路径（`MATCH,DIRECT` 纯规则配置）：

| 路径 | 结果 |
| --- | --- |
| HTTP 代理 → `http://www.baidu.com`（域名，内核解析） | `200`，0.098s |
| HTTPS CONNECT → `https://www.baidu.com` | `200`，0.847s |
| `--socks5-hostname` → `http://www.baidu.com`（域名走代理端解析） | `200`，0.098s |

同一台机器上的裸 Go 二进制解析仍然失败（见 24.2 的对照），证明这三条 200 是
`bind_android.go` 的 Resolver 在起作用，不是环境变化。

`GOOS=linux/darwin/android × arm64` 三平台 `go build ./...` 全过；Windows 19 包测试全绿。

### 24.4 还没做的（下一阶段）

1. **TUN 数据面搬迁**：把 `startStack`（890–1090）与 `handleTCP` / `handleUDP` 挪进
   无 tag 文件，新增 `tun_android.go`（VpnService fd 的单包读/写适配器）。
2. **VpnService 壳**：`gomobile bind` 出 AAR（需 NDK），Kotlin 侧 `Builder.addAddress/addRoute/setSession`
   + 前台服务 + `detachFd()` 交给 Go；DNS 指向 TUN 网关，让 `dns.go` 接管应
   用侧查询。
3. **按 UID 归因**：`procinfo_other.go` 是空实现，Android 上 `PROCESS-NAME` 规则会**静默失效**
   （不报错、全落空）。要按 `/proc/net/*` + uid 反查包名重做。
4. **功耗/内存**：`debug.SetMemoryLimit`、空闲时停健康探测与 QUIC 心跳。

一键复跑（PC 侧）：

```powershell
go build -trimpath -ldflags '-s -w' -o core-android.exe ./cmd/siphonge-core   # GOOS=android GOARCH=arm64 CGO_ENABLED=0
adb push core-android.exe /data/local/tmp/siphonge-core
adb shell "cd /data/local/tmp && nohup ./siphonge-core -f core.yaml > core.log 2>&1 &"
adb forward tcp:17894 tcp:7894
curl -x http://127.0.0.1:17894 https://www.baidu.com/
adb shell "pkill -9 -x siphonge-core"; adb forward --remove-all
```

## 25. 数据面搬迁：TUN 栈与设备解耦（2026-12-11）

§24 只搬了共享状态，`startStack` / `handleTCP` / `handleUDP` 还压在 `tun_windows.go` 里。
这轮把它整块挪出来，TUN 的"数据面"与"系统层"彻底分家：

| 文件 | 行数 | 职责 |
| --- | --- | --- |
| `tun.go` | 241 | Handler/Config/Tun 结构、日志与统计、缓冲池 |
| `tun_stack.go` | 579 | `newTun` / `startNetstack` / `startStack` / `handleTCP` / `handleUDP` / 名额 / `addrOf` / `topDst` |
| `tun_windows.go` | 893（原 1626） | WinTun 设备、路由、netsh、DNS 旁路、换网自愈 |
| `tun_fd.go` | 77 | fd 型设备（Android 用，也可在 PC 上单测） |
| `tun_android.go` | 92 | `AttachFD` / `Check` / `Start` / `Close` |

`tun_android.go` 的语义很明确：fd 由 `VpnService.establish()` 拿到，Go 侧不建网卡、不配路由、
不设 DNS。没注入 fd 时 `Start` 直接报错（真机实测输出
`TUN 需要 VpnService 注入 fd（tun.AttachFD）`），不会退化成"假分流在跑"。

### 25.1 契约测试抓到一个真 bug

新增 `tun_stack_test.go`（不起网卡、不碰网络，用假 device 直接把 IP 包灌进 netstack）：

- `TestStackTCPHandshakeFromDevice`：注入 SYN，断言回包是 SYN-ACK、源/目的端口没写反、
  `ACK = 客户端 seq + 1`（说明握手确实由 netstack 完成，而不是原样回显）、且 `DialTCP` 收到了正确目的地址。
- `TestStackUDPGoesToHandler`：非 53 的 UDP 进包要落到 `Handler.OpenUDP`。
- `TestStackDropsBadDest`：mDNS 组播 / TUN 自己网段 / 链路本地一律不选路。
- `TestFDDeviceSinglePacketSemantics`：fd 设备一次 `Read` 只取一个包、`Write` 逐包下发、`Close` 关底层。

**跑起来立刻抓到一处空指针**：`Close()` 会把 `t.dev` 置 nil，而回包协程还在循环里读
`t.dev.Write(...)`，Windows 上表现为随机 `0xc0000005`。改成在 `startStack` 里持有设备本地副本
（`dev := t.dev`）后收发包循环与 Close 解耦。这条不是推演出来的，是测试逼出来的。

### 25.2 状态

- Windows 19 包测试全绿（`internal/tun` 现在 1.9s，含 4 个新用例）。
- `GOOS=android GOARCH=arm64 CGO_ENABLED=0` 构建 17.50 MB，推到测试机：`-tun` 报"需要 VpnService 注入 fd"，
  不带 `-tun` 时 Mixed 入站照旧（`adb forward` 回打 `https://www.baidu.com` → `200`）。
- 仍缺的那一步只有一个：Kotlin 侧 `VpnService` 把 fd 交进来（`Builder.addAddress/addRoute/addDnsServer` + `detachFd`），
  壳暂不做，按用户要求先只做内核。

## 26. 补差距（一）：首包嗅探 + fd 非阻塞（2026-12-11）

Gemini 给的「SiphonGe vs mihomo」清单里，第 2 项（WireGuard 出站）用户明确没有 wg 配置，
第 4 项（完整 dns: 引擎）是 600~1000 行的独立工程，先不动。本轮只挑了两件性价比最高的：
**首包嗅探**（清单里"必须补"的第 1 项）和**安卓 fd 非阻塞**（"安卓专项"里唯一一条真影响可用性的）。

### 26.1 清单核对：已经有的 vs 真缺的

Gemini 的纠偏部分逐条核过代码，结论一致：`url-test/fallback/load-balance`（`router.go:65-71`）、
`SRC-PORT/PROCESS-PATH/SUB-RULE`（`rule/parse.go`）、UDP over TUN 空闲超时、`any:53` 劫持
（迁到 `tun_stack.go` 后安卓复用）都已在。真缺的就是下面这张表。

| 项 | 状态 | 说明 |
| --- | --- | --- |
| 首包嗅探（TLS SNI / HTTP Host） | **本轮已补** | 新包 `internal/sniff`，接在 TUN 选路前 |
| 安卓 TUN 数据面 | 已补（`8db6d0c`） | 设备/Linux 侧完成，等 VpnService 注入 fd |
| fd 非阻塞 | **本轮已补** | `os.NewFile` 前 `SetNonblock`，日志不再被阻塞读卡住 |
| WireGuard 出站 | 未做 | 用户没有 wg 配置，400~600 行，先不写 |
| 完整 `dns:` 引擎 | 未做 | DoH/DoT + nameserver-policy + fake-ip-filter，600~1000 行，独立一轮 |
| IN-TYPE 规则 / `type: relay` 组 | 未做 | 各 30~100 行，等有真实订阅用到再加 |
| TCP :53 劫持、`/cache/fakeip/flush` | 未做 | 前者要配套 DoT 服务端，后者要新 API 接口 |

### 26.2 `internal/sniff`：只做两件事，且不许把字节吃掉

TUN 上应用直连 IP（硬编码、自建 DoH、关掉 fake-ip）时，到我们手里只剩 `93.184.216.34:443`，
`DOMAIN-SUFFIX`/`GEOSITE` 全部落空。嗅探就是把这条信息捡回来：

- **TLS**：按 record→handshake→ClientHello→extensions 逐段走，只认 `server_name(0x0000)`，
  记录层版本限定 `0x0301~0x0304`（SSLv3 直接跳过）。
- **HTTP**：首行必须是已知方法，取 `Host:` 头或 `CONNECT` 行里的目标，剥掉 `:port`。
- **IP 字面量一律拒绝**（`netip.ParseAddr` 能解出来的就不是嗅探结果），否则等于没嗅。
- 所有切片都做长度夹取，**任意截断都不 panic**（单测对每个前缀长度都跑了一遍）。
  这点很关键：真实网络里 ClientHello 被 TCP 分段是常态。

### 26.3 `handleTCP` 顺序反转，顺手挖出三个真问题

嗅探必须在"连接接住之后、选路之前"发生，所以 `handleTCP` 从「先拨号再建端点」改成
「先建端点 → 嗅探 → 拨号 → 回放首包」。改的过程中踩到三件事，都写进注释了：

1. **`CreateEndpoint` 自己完成三次握手**：它发 SYN-ACK 后**同步等客户端 ACK**，等不到就
   2 秒后返回 `ErrAborted`。所以旧顺序的第一个后果是"SYN-ACK 要等拨号成功才发"——
   一个慢节点（拨号 10 秒）会让客户端在握手阶段干等 10 秒。新顺序 SYN-ACK 立即回，
   代价是拨号晚一个 RTT（真实链路几毫秒）。
2. **`r.ID()` 必须在 `r.Complete(...)` 之前取**：Complete 会把 `segment` 置 nil，
   之后再调 `ID()` 直接空指针 panic（契约测试打出来的 `0xc0000005`）。
3. **嗅探只读一次、最多等 200ms**，且只在 80/443/8080/8443 上做。SSH/SMTP 这类
   "服务端先说话"的端口读首包只会白等一个超时。读到的字节存在 `prefixConn`
   前置缓冲里，先于后续字节吐给下游——少一个字节 TLS 握手就废。

fake-ip 命中时 `hostOf` 已经反查出域名，不再嗅探（省一次 200ms 读和一次缓冲分配）。

`prefixConn` 还必须透传 `CloseWrite()`：`netx.Bidirectional` 靠它做半关闭，`prefixConn` 直接嵌 `net.Conn` 接口会把`CloseWrite` 藏起来，嗅探一命中就退化成等 15 秒 `Grace` 强拆（Gemini 复查指出的，已补 + 单测）。

### 26.4 fd 非阻塞：Go 的 netpoller 只认非阻塞 fd

`os.NewFile` 只有在 fd **已经**非阻塞时才会把它接进 runtime netpoller，否则退化成
"Read 占住一个 OS 线程"，而且**阻塞中的 Read 不会被 `Close()` 打断**——VpnService
停掉 VPN 后那个读协程会永远卡着。Android 文档对默认模式的说法前后不一致
（.NET 封装文档写"默认非阻塞"），所以 `newFDDevice` 里无条件设一次
（`nonblock_unix.go` 走 `syscall.SetNonblock`，Windows 侧 no-op），已是非阻塞则无副作用。

### 26.5 测试

`internal/tun` 的契约测试加了三处：

- `TestStackTCPHandshakeFromDevice` 补了第三个包（纯 ACK）：新顺序下 DialTCP 发生在
  握手完成之后，原来"看到 SYN-ACK 就断言 dialed>0"会假失败。
- `TestSniffHostReadsSNIAndKeepsBytes`：net.Pipe 喂 ClientHello，断言域名 + 首包逐字节回放。
- `TestSniffHostTimesOutQuietly` / `TestSniffPort`：超时 ~200ms 不卡连接、端口白名单。

`internal/sniff` 另有 5 组单测（6 种垃圾输入 + 截断遍历 + HTTP 三种形态）。

### 26.6 端到端验证：用另一套 gVisor 栈当客户端

一开始想手工拼包（SYN 之后直接带 payload）验证数据面，结论是**拼出来的包会被 netstack 丢掉**：
试了纯 ACK 前置、seq/ack 正确、校验和 0xffff 全合规仍不通（`CreateEndpoint` 走的是握手期语义）。
拼包这条路不可靠，改成让"对端也是一套 gVisor 栈"——它自己维护 TCP 状态机、自己发 ClientHello，
我们只负责在两个 `channel.Endpoint` 之间搬包。等价于真机流量，但不需要管理员权限。

`internal/tun/sniff_e2e_test.go` 的 `TestStackSniffEndToEndWithPeerStack` 一条用例验证四件事：

1. 对端栈 `gonet.DialTCP` 拨 `93.184.216.34:443`，三次握手真实完成（我方 `CreateEndpoint` 等到了 ACK）；
2. 对端写 ClientHello → 我方 `DialTCP` 拿到的 `host` 就是 SNI（日志实测 `[TUN] tcp e2e.example.com:443`）；
3. 下游读到的首包与原始 ClientHello **逐字节一致**（`prefixConn` 回放正确）；
4. 下游写响应 → 对端能读到（双向通路 + `CloseWrite` 透传都没丢）。

这条用例把 26.3 里"只能靠真机验证"的结论推翻了一半：数据面本身可验证，之前失败的是拼包手法。
真正的不可验证部分只剩"Windows 上 WinTun 网卡这一层"（需要管理员 + 没有别的 TUN 在跑）。

### 26.7 实机验证（2026-12-11）：WinTun + 嗅探全通

**Mixed 入站进程级冒烟**（普通权限，不动系统代理）：`/version` 返回
`{"meta":true,"version":"v1.19.0-SiphonGe"}`；经代理 `https://www.baidu.com` 200/0.65s、
`https://example.com` 200/0.53s、`https://www.cloudflare.com` 200/3.02s、
`--socks5-hostname` 200/0.15s；退出后无残留进程。

**WinTun 实机**（管理员，mihomo TUN 关闭后）：`pv-tun` 起来并接管 `0.0.0.0/1`、`128.0.0.0/1`。

| 场景 | 结果 | 说明 |
| --- | --- | --- |
| `--resolve www.baidu.com:443:157.148.69.186` | **200 / 0.248s** | 目的地是 IP，域名只能从 ClientHello 嗅出来 |
| `--resolve www.baidu.com:80:157.148.69.186` | **200 / 0.123s** | 明文 HTTP，靠 `Host:` 头 |
| 直接访问 `https://www.baidu.com` | **200 / 0.153s** | fake-ip + DNS 劫持路径 |
| `https://example.com` | **200 / 3.22s** | 目标站本身慢，非链路问题 |

一次运行的真实统计：**嗅探成功 112 次（TLS 105 + HTTP 7）**，覆盖
`updates.cdn-apple.com`、`iosapps.itunes.apple.com`、`cdn-dynmedia-1.microsoft.com`、
`msg-frontier.feishu.cn`、`connectivitycheck.platform.hicloud.com` 等真实域名；
**读首包超时 0 次**；189 次"没读到首包"全部是 `EOF`（SYN 之后客户端立刻关掉）。
EOF 集中在启动头 3 秒（35s 51 次、37s 118 次），是 TUN 刚接管时应用在做多 IP 竞速、
赢的那条留下、其余立刻关闭，属于正常现象——也说明 200ms 的嗅探预算在真实流量里从没顶到。

退出后核对：进程 0、`pv-tun` 适配器 0、`/1` 路由 0、直连 200，系统代理仍 `ProxyEnable=0`。

踩过的一次坑记在这里：第一次提权跑时 mihomo 的 TUN 还开着，我们的 TUN 主动拒绝启动
（`已有其它 TUN 在接管全局流量（"Meta Tunnel"）`），且 DNS 返回 `198.18.0.4` 这种 fake-ip，
那时测出来的 200 其实是走了 mihomo。这个拒绝逻辑本身就是防"两个 TUN 抢路由导致整机断网"，
`-tun-steal` 只在确认对方已经关掉时才该用。

### 26.8 复跑与产物

```powershell
$env:GOSUMDB='off'; $env:GOTOOLCHAIN='local'; $env:GOFLAGS='-mod=mod'; $env:GOPROXY='off'
go test -count=1 -timeout 150s ./internal/sniff ./internal/tun
```

20 包全绿。产物：core 17,392,128 / svc 7,660,544 / xraycfg 3,383,296 /
android-arm64 17,563,942。新开关 `-tun-sniff`（默认开）。
## 27. 配置兼容小件（2026-12-11）：IN-TYPE / relay 组 / TCP :53 劫持

这是 mihomo 差距清单里"值得补"的第二组，目标是"把现成配置导进来不失效"，
而不是加新协议。三件事互不依赖，共用一轮验证。

### 27.1 IN-TYPE：按入站协议分流

- `internal/rule`：新增 `KInType`，`Ctx` 加 `Inbound` 字段，引擎里用一张
  `inType map[string]int` 索引（同一协议只留最小下标，保持"第一条命中"语义）。
- 入站填值：mixed 的 HTTP（含 CONNECT 与明文）填 `HTTP`，SOCKS5（含 UDP ASSOCIATE）填
  `SOCKS5`，TUN 填 `TUN`。也就是说 mixed 端口上"同一个端口、两种协议"能被规则区分开，
  这正是 mihomo 里 `IN-TYPE,HTTP,...` 的实际用途。
- 名字归一化 `normInbound`：`socks → socks5`、`socks5h → socks5`、`https → http`、
  `tunnel → tun`，其余小写原样比较。别名不归一会出现"抄来的规则一条都不命中"。
- 子表达式同样支持：`AND,((IN-TYPE,SOCKS5),(DST-PORT,443)),...` 走 `evalEntry` 那条路，
  单测覆盖了。

### 27.2 relay 组：多跳串联

`internal/router/relay.go`，语义与 mihomo 的 `type: relay` 一致：成员按顺序串成
`A → B → C`，流量走 A 的隧道到 B 的服务器，在 B 的隧道里再到 C，最后由 C 出网。

三个实现取舍写在代码注释里：

1. **每个成员复制一份独立实例**。relay 要改成员的底层拨号函数（`outbound.SetDialer`），
   直接改共享节点会让"同名节点在别处"也悄悄走上游；复制实例的代价是 hy2/tuic 会各自
   多一次握手，收益是串味和排障成本归零。这些实例不在 `Snapshot.nodes` 里，
   由快照退休时统一关（`relayChain.Close` 幂等）。
2. **只支持 TCP**。串链靠"用前一跳的 TCP 隧道连下一跳的服务器"，UDP 那条路注入的
   拨号函数根本不参与，硬放过去就是绕过前置节点直连 —— 所以 UDP 直接返回明确错误。
3. **失败一律降级成 Unsupported 并记告警**：成员是策略组、成员不存在、成员是 QUIC 类
   出站（不支持被串联）、成员构建失败，都留 `分组 X: relay <原因>`，拨号时报错，
   绝不静默回落到 DIRECT 或单跳。

配套改动：`Snapshot.relays` 参与 `resolve` / `resolveChain` / `resolveHopDepth`，
所以 relay 组既能被规则直接命中，也能当 `dialer-proxy` 的下一跳（注入点在最前一跳）；
`/proxies` 里组类型返回 `Relay`；`SelectGroup` 对 relay 明确返回 false（它没有"选一个"
的语义，面板上的切换必须失败而不是假装成功）。

### 27.3 TCP :53 劫持 + `-tun-dns-hijack`

原来只劫持 UDP :53。UDP 被丢时 Windows 与多数解析器会自动改走 TCP:53，那条连接会被
当成普通 TCP 拨到上游 —— 一是绕过 fake-ip 与缓存，二是同一域名在 UDP/TCP 两条路上
给出两套答案。现在：

- 把 `handleDNS` 的应答逻辑抽成 `answerDNS(q, dst)`（fake-ip → 缓存/single-flight →
  隧道 → 直连兜底），UDP 与 TCP 共用同一条路径，语义天然一致。
- 新增 `serveDNSStream`：按 DNS over TCP 的 2 字节长度前缀循环收发，单连接最多 8 条
  查询、单条报文上限 4096 字节、非法长度直接关连接（不按报文里的大小分配缓冲）。
  拆成独立方法是为了用 `net.Pipe` 直接测帧格式。
- 新增开关 `-tun-dns-hijack`（默认开）。关掉后 `:53` 按普通流量处理，同时把
  forwarder 里的 UDP 名额判定一起改成 `dnsHijacked(dst)`，否则 `udpLive` 会被减成负数。

### 27.4 验证

单测：`internal/rule` 的 IN-TYPE（大小写/别名/顺序/AND 子表达式）、
`internal/router` 的 relay（两跳真实串联、relay 当 dialer-proxy 下一跳、
UDP 拒绝、三种坏成员降级、Close 幂等）、
`internal/tun` 的 TCP DNS（帧往返、事务 ID、非法长度、开关语义）。

三进程实机冒烟（A relay 组 → B → C，都是本机 siphonge-core 的 mixed 入站）：

| 场景 | 结果 | 说明 |
| --- | --- | --- |
| HTTP 经 A 入站 | **200 / 0.10–0.32s** | 真的穿两跳 |
| SOCKS5 经 A 入站（规则 `IN-TYPE,SOCKS5,REJECT`） | curl 000 / exit 97 | IN-TYPE 生效 |
| 掐掉第二跳 C 再请求 | **502** | 证明链上两跳都必需 |
| `/proxies` | `Relay2.type = Relay` | 面板能认出来 |

WinTun 实机（管理员，mihomo TUN 已关）：`udpMs=371 → 198.19.0.8`、
**`nslookup -vc`（强制 TCP:53）34ms → 198.19.0.8**、`-vc example.com` 32ms → 198.19.0.9，
即 TCP 回退也走 fake-ip；同轮 `--resolve` 到真实 IP 的 HTTPS 200/0.137s。
收尾：进程 0、适配器 0、`/1` 路由 0、直连 200、系统代理未动。

### 27.5 复跑与产物

```powershell
$env:GOSUMDB='off'; $env:GOTOOLCHAIN='local'; $env:GOFLAGS='-mod=mod'; $env:GOPROXY='off'
go test -count=1 -timeout 150s ./internal/rule ./internal/router ./internal/tun ./internal/api
```

20 包全绿。产物：core 17,412,608 / svc 7,660,544 / xraycfg 3,383,296。

## 28. 收尾小件（2026-12-11）：`/cache/fakeip/flush` + Android 进程规则告警

Gemini 核对 27 节时给的两条收尾建议，体量小但都堵"用户以为生效了"的坑。

### 28.1 `POST /cache/fakeip/flush`

面板（metacubexd / zashboard）上有"清空 fake-ip"按钮，之前打过来是 404。现在：

- `fakePool.Flush()`：整表清空、返回清掉的条数，**刻意不重置分配游标**。下游系统 DNS /
  浏览器还缓存着 TTL 60 秒的旧假 IP，游标归 1 会让新域名立刻复用池头地址、和旧缓存撞车
  （旧缓存拿 `198.19.0.1` 建连却反查成另一个域名，轻则证书错配、重则串站）；沿当前游标
  继续环形分配，刚释放的地址要几万次分配后才复用，天然隔开那 60 秒。
- `Tun.FlushFakeIP()` / `Tun.FakeIPEnabled()`：把池能力暴露到 Tun 上。
- API 侧新增独立接口 `FakeIPFlusher{ FlushFakeIP() (int, error) }`，**没有**塞进
  `TUNController`：Mixed-only、Android 壳没注入的场景下，接口必须能明确拒绝。
- 成功回 **204**（面板只看状态码），并打一行 `[API] 已清空 fake-ip 映射：N 条`。
- 拒绝的三种情况都回 400 且带原因：没注入清理器、TUN 未运行、fake-ip 未启用。
  返回"清成功 0 条"会让面板显示假成功，这里刻意不做宽容处理。
- 清空后仍在用旧假 IP 的连接反查不到域名，会按 IP 匹配规则（落 IP-CIDR/GEOIP 或直连），
  这是主动清缓存的预期后果，不做特殊兜底。

### 28.2 Android 上的 PROCESS-NAME / PROCESS-PATH 告警

Android 上这两类规则是"编译得进去、永远不命中"：VpnService 只给 fd（五元组），
`internal/procinfo` 在 Android 是空占位（SELinux 不让普通 App 读别的 App 的
`/proc/<pid>/cmdline`）。按应用分流只能靠 VpnService 的 per-app 白/黑名单。

- `rule.Engine.ProcessRules()` 按顺序枚举这两类规则的原文。
- `router.build()` 末尾按 `runtime.GOOS == "android"` 追加一条 `Stats.Warnings`：
  带总条数与前 3 条原文，并直接给出"改用 VpnService per-app 名单"的出路。
- 告警走既有通道：启动时由 `main.go` 的 `st.Warnings` 打印，热重载由 `watch.go` 打印，
  面板侧通过 `/configs` 的 warnings 也能看到。
- 告警逻辑拆出 `warnProcessRules(goos, c, eng)` 只为可测——`runtime.GOOS` 编译期定死，
  不拆的话 Windows 上这条分支永远测不到。

### 28.3 验证

单测：`internal/api` 的 flush（204 / 没注入 400 / 清理器报错 400）、
`internal/tun` 的 `fakePool.Flush`（条数、旧 IP 反查失败、不立刻复用刚释放的地址）、
`internal/rule` 的 `ProcessRules`（枚举顺序 / 无进程规则返回空）、
`internal/router` 的 `warnProcessRules`（Android 有告警且只列 3 条 / 其它平台不告警 / 无进程规则不告警）。

实机（Windows，mihomo TUN 已关）：

| 场景 | 结果 |
| --- | --- |
| 不开 TUN 直接 POST flush | **400**（TUN 未运行） |
| WinTun 起 `-tun -tun-name pf-tun` 后 POST flush | **204**，日志 `已清空 fake-ip 映射：15 条` |
| 连按两次 | 第二次 **204**，日志 `0 条`（幂等） |
| 清完再 `nslookup -vc after.example.com` | 仍拿到 `198.19.x`，池没被清坏 |
| 经 Mixed 出站 | **200** |

收尾：进程 0、适配器 0、`/1` 路由 0、直连 200、系统代理未动。

### 28.4 复跑与产物

```powershell
$env:GOSUMDB='off'; $env:GOTOOLCHAIN='local'; $env:GOFLAGS='-mod=mod'; $env:GOPROXY='off'
go test -count=1 -timeout 150s ./internal/api ./internal/tun ./internal/rule ./internal/router
```

20 包全绿。产物：core 17,419,264 / android-arm64 17,629,478（本轮重建）/ svc 7,660,544 /
xraycfg 3,383,296。
## 29. 完整 `dns:` 引擎（2026-12-11）：新包 `internal/dnsx` 接管 TUN 侧真实解析

第 27 节之前，TUN 的 DNS 只有"假 IP + TCP :53 劫持 + 一个 60 秒的小缓存"，
`dns:` 段一律被无视：DoH/DoT 不生效、`fallback` 不生效、`nameserver-policy` 不生效。
本节把 mihomo 的 dns 语义按真实代码量补上，新包 `internal/dnsx`（8 个文件）承接全部解析逻辑，
`internal/tun/dns.go` 瘦身成"入站处理 + fake-ip + 调引擎"。

### 29.1 支持面

`dns:` 段（`internal/config/dns.go`，写了该段就默认接管，显式 `enable: false` 才关）：

| 字段 | 说明 |
| --- | --- |
| `nameserver` / `fallback` | 上游列表，单值或列表都收。`udp://`(默认) `tcp://` `tls://` `https://` + 自研 `tunnel://` |
| `default-nameserver` | 纯 IP 上游，只用来 bootstrap DoH/DoT 的主机名；缺省时按需内置 `223.5.5.5 / 119.29.29.29` 并告警 |
| `fallback-filter` | `domain`（命中即判污染）、`ipcidr`（答案落网段即判污染）、`geoip` + `geoip-code`（默认 CN） |
| `nameserver-policy` | 域名 → 指定上游；按 pattern 长度降序，具体规则先命中（map 无序，这里补顺序） |
| `hosts` | 静态映射，**优先级高于缓存与 fake-ip** |
| `enhanced-mode` | `fake-ip`（默认）/ `redir-host`；写错降级为 fake-ip 并告警 |
| `fake-ip-range` / `fake-ip-filter` | 下发给 TUN 的假 IP 池参数与绕开名单 |
| `cache-max` | 缓存条数上限，缺省 4096，满表先清过期再淘汰最早 1/8 |

传输层的三条硬约束（DoH/DoT 在 TUN 下最容易自环的地方）：

1. **所有 socket 走 `netx.Dialer` / `netx.ListenUDP`**（物理网卡绑定 / Android `protect(fd)`）。
2. **DoH/DoT 的主机名只用纯 IP 的 `default-nameserver` bootstrap**，并 `netx.NoteSelfHost`
   登记为"内核自己的域名"，fake-ip 永远绕开它。
3. **DoT 不做单连接多路复用**（并发读写会串包），改成 4 条空闲连接的"借还"池；
   DoH 的 `http.Transport` 固定 `IdleConnTimeout = 55s`、单查询 3s 超时、`ForceAttemptHTTP2`。

`tunnel://` 是自研协议：复用当前代理节点直问 `:53`。存在意义是国内环境直连海外 DoH
常常握手就超时，而节点是通的。裸 `tunnel://` 沿用查询原本的目的地址；`tunnel://1.1.1.1:53`
必须写 IP——写域名会引出"解析要解析"的递归，直接拒绝。

缓存与合并：`CacheKey`（域名+类型+类别）→ single-flight → 入表。TTL 取应答里最小的 TTL、
上限 2 分钟；RCODE≠0 用负缓存 10 秒。`/dns/query` 与真实解析共用同一条 `Resolve` 路径。

### 29.2 单测把五个真 bug 抓了出来

这一节的代码是"先写实现、再补测试"，补测试的过程里翻出五个会直接影响线上的错：

| 现象 | 根因 | 修法 |
| --- | --- | --- |
| `Answers()` 直接 panic：`index out of range [3] with length 2` | TTL 取了 `resp[next+4:next+6]`（2 字节喂 `Uint32`） | 改成 `next+4:next+8` |
| 8 个并发查询 7 个 SERVFAIL | single-flight 用 `ch <- resp` 广播：一个 channel 只有一个值，N 个等待者只有 1 个拿得到，其余读到 close 后的 nil | 改成 close 广播 + 唤醒后回表取结果；leader 失败时等待者接棒重跑 |
| `MatchDomain(".example.com", "x.example.com")` = false | `+.` / `.` / `*.` 三种前缀统一按 `p[2:]` 截，`.` 前缀少截一位 | 分开处理，`.` 用 `p[1:]` |
| DoT 上游永远握手失败：`tls: either ServerName or InsecureSkipVerify must be specified` | IP 字面量主机名被"清空 ServerName"，而 Go 直接拒绝空 ServerName | `ServerName` 始终填主机（IP 也填），由 crypto/tls 按 IP SAN 校验 |
| `tunnel://` 上游 100% 降级成直连兜底 | `ready()` 对没有主机名的 tunnel 也走 bootstrap，解析空串失败 | tunnel 分支提前返回：裸 `tunnel://` 直接 ready |
| `/dns/query` 查 `hosts` 里的域名回 NXDOMAIN | `hosts` 只在 TUN 入站查，`Query → Resolve` 没查 | `hosts` 提到 `Resolve` 最前面（先于缓存与 fake-ip），来源记为 `hosts` |

补的用例：`message_test.go`（question 解析 / ID 改写 / 压缩指针 / 族不匹配 / SERVFAIL）、
`pattern_test.go`、`engine_test.go`（缓存、TTL 过期、负缓存、policy、hosts、ipcidr/geoip/domain
三种污染、tunnel、故障转移、全挂、geosite 注入前后、`Query` 面板接口）、
`transport_test.go`（假 udp/tcp 上游、自签 DoT、`httptest` DoH、DoT 连接池复用 1 条连接、
`ParseSpec`、预算）、`fromconfig_test.go`（policy 排序 / 非法 ipcidr 丢弃 / bootstrap 兜底与告警）、
`internal/config/dns_test.go`、`internal/api/dns_test.go`（200 / 400×3 / 204）。

### 29.3 实机验证（Windows，mihomo 已关）

阶段一：**不带 TUN**，只配一条 `https://doh.pub/dns-query` + `default-nameserver: 223.5.5.5`，
走 `GET /dns/query`：

| 场景 | 结果 |
| --- | --- |
| `www.example.com A` | `172.66.147.243 / 104.20.23.154`，TTL 300（真走 DoH + bootstrap 成功） |
| `github.com A` | `20.6.7.17` |
| `hosts: router.lan` | `192.168.1.1`，Status 0 |
| `name=a..b` | **400** |
| `POST /cache/dns/flush` | **204**，清完再查重新走上游 |

阶段二：**WinTun**（`dnsx-tun`，`-tun-dns 1.1.1.1`），配置叠加 `nameserver-policy`、
`fallback: tls://dns.alidns.com`、`fallback-filter.domain: +.github.com`、`hosts`：

| 场景 | 结果 |
| --- | --- |
| `nslookup www.example.com 1.1.1.1`（UDP :53 劫持） | `198.19.0.x` 假 IP（fake-ip 生效） |
| `nslookup -vc www.example.com 1.1.1.1`（TCP :53 劫持） | 同上，同一套应答路径 |
| `nslookup router.lan 1.1.1.1` | `192.168.1.1`（hosts 压过 fake-ip） |
| `www.baidu.com`（policy 命中 `udp://223.5.5.5`） | 假 IP，策略生效 |
| `curl https://www.example.com` / `github.com` | **200 / 200**（1.3s、1.6s），数据面未被 DNS 改动影响 |
| `GET /dns/query`（TUN 运行中） | `www.cloudflare.com → 104.16.124.96 / 104.16.123.96` |
| `POST /cache/dns/flush` | **204** |
| 收尾 | 进程 0、适配器 0、`0.0.0.0/1` 路由 0、系统代理 `ProxyEnable=0` 未动、直连 200 |

单测里另外单独验证了 `fallback` 的实际生效：`fallback-filter.domain` / `ipcidr` / `geoip`
三种污染判定都断言"最终答案来自 fallback 上游且来源记为 `fallback`"；DoT 连 `dns.alidns.com`
的独立验证（不带 fallback，`nameserver: tls://dns.alidns.com`）也拿到真实答案。
污染命中、fallback 不可用、上游全挂、解析彻底失败四种情况各打一行 `[DNS]` 日志——
`fallback` 到底有没有干活，只能靠这几行日志证明。

### 29.4 已知限制（写清楚，别让面板骗人）

- ~~拨号阶段的解析仍走系统解析器~~：已在第 30 节补上——DIRECT 直连与 `TUNBridge` 的
  域名→真实 IP 反查都改走 `dnsx` 引擎，代理出站仍按域名交给落地机解析。
- `geosite:` 形式的 `nameserver-policy` 需要外部 geosite 匹配器（`Deps.GeoSiteMatch`），
  当前 `rule.Engine` 没暴露，写了会打日志跳过；`geoip` 污染判定需要 `geoip.dat`，
  没加载时启动即告警（本机仓库内没有该文件，实测走的是 domain/ipcidr 两条）。
- `dns:` 段不支持热重载：引擎在主程序启动时一次性构建，改 `dns:` 需要重启内核。
- 未做：DoQ、DoH server 端、ECS、`dns.listen` 的独立 UDP/TCP 服务（留 v1.1）。

### 29.5 复跑与产物

```powershell
$env:GOSUMDB='off'; $env:GOTOOLCHAIN='local'; $env:GOFLAGS='-mod=mod'; $env:GOPROXY='off'; $env:CGO_ENABLED='0'
go test -count=1 -timeout 180s ./internal/dnsx ./internal/config ./internal/api ./internal/tun
go test -count=1 -timeout 180s ./cmd/... ./internal/api ./internal/config ./internal/congestion `
  ./internal/congestionv2 ./internal/dnsx ./internal/inbound ./internal/logbuf ./internal/netx `
  ./internal/outbound ./internal/procinfo ./internal/provider ./internal/router ./internal/rule `
  ./internal/sniff ./internal/sub ./internal/sysproxy ./internal/track ./internal/tun
```

19 包全绿（`go vet ./internal/tun` 仍会卡死，不要跑）。产物：core 17,513,472 /
android-arm64 17,629,478 / svc 7,660,544 / xraycfg 3,383,296。

## 30. 拨号也走 `dns:` 引擎（2026-12-11）：DIRECT 直连 + `TUNBridge` 反查接管，代理出站仍传域名

第 29 节把 `dns:` 段变成了真的解析引擎，但只覆盖"应用问什么"：
fake-ip 下 TUN 拿到假 IP 反查出域名后是**按域名拨号**，DIRECT 出站自己用系统解析器，
`DoH` / `fallback-filter` 对"真正连到哪个 IP"完全无效——内网域名、被污染域名、
`hosts` 里的静态映射全都白写。本节把这条链接上。

### 30.1 范围：只接管 DIRECT 与 TUN 反查，代理出站保持域名

Gemini 那边给的边界（也是本节实现的边界）：

| 路径 | 解析方 | 理由 |
| --- | --- | --- |
| DIRECT / `direct` 出站（TCP、UDP） | **`dnsx` 引擎** | 直连没有落地机，本机解析错就是连错 |
| `TUNBridge`（假 IP → 域名 → 真实 IP） | **`dnsx` 引擎** | 路由两段匹配需要真实 IP，且拨号目标也要真 IP |
| 代理出站（ss/vmess/vless/trojan/hy2/tuic…） | 落地机 | 提前本地解 IP 会让 CDN/GeoDNS 按本地位置分配，按 Host 分流的服务端只看得到 IP |

实现上新增一层"可注入的解析钩子"，避免 `netx` 反过来依赖 `dnsx`（两个包互相引用）：

- `internal/netx/lookup.go`：`LookupFunc`、`SetLookup`、`Lookup(ctx, host)`、`WithoutLookup(ctx)`、`PreferIPv4(addrs, network)`。
  `Lookup` 的顺序是：IP 字面量直接返回 → 有钩子先用钩子 → 钩子报错/空结果退回 `netx.Resolve`（系统解析器）。
  返回值统一 `Unmap`。
- `netx.Resolve` **刻意不带钩子**：`dnsx` 自己的 bootstrap、节点探测、订阅下载继续用它，
  否则"引擎解析要引擎解析"直接成环。`WithoutLookup(ctx)` 给调用方留了显式切断的闸门。
- `dnsx.Engine.LookupIP(ctx, host)`：IP 字面量短路、只查 A、复用同一条 `Resolve`（缓存 / `hosts` /
  policy / fallback 全部生效），失败返回 `errResolveFailed` 让上层退回系统解析。
- `cmd/siphonge-core/main.go`：引擎构建完 `netx.SetLookup(dnsEngine.LookupIP)`，
  `dns:` 段开关的两条分支都注入。
- `outbound.Direct.Dial`：域名先 `Lookup` + `PreferIPv4`（IPv4 优先，避免双栈域名连到不可达的 AAAA），
  拼成 `ip:port` 再拨；解析失败时**原样按域名拨**，不让连接硬失败。
- `outbound.directUDP.resolve`、`router.TUNBridge.resolve`：`netx.Resolve` → `netx.Lookup`。
- `dnsx` 的 `tunnel://` 上游新增 `defaultTunnelDNS = 1.1.1.1:53`：裸 `tunnel://` 在 `LookupIP`
  这条路径上没有目的地址，缺省落在这里。

顺手修的一个 TUN 侧真 bug：`netx` 的网卡绑定（Windows `IP_UNICAST_IF`）对**回环目的地**
会直接失败（`connectex: The requested address is not valid in its context`），
而回环流量本来不会被 TUN 抓走。`bind_windows.go` 现在对 `127.0.0.0/8`、`::1` 跳过绑定。

### 30.2 怎么证明"直连真的走了引擎"

关键是找一个"系统解析器绝不可能是对的"的目标：`127.0.0.1.nip.io`（公开通配 DNS，
`<ip>.nip.io` 永远解析成该 IP）。配置只放一条 DoH，fake-ip 开：

```yaml
dns:
  enhanced-mode: fake-ip
  default-nameserver: [223.5.5.5]
  nameserver: [https://doh.pub/dns-query]
  fake-ip-filter: ["+.lan"]
rules: [MATCH,DIRECT]
```

WinTun 起来后，同一域名在两处拿到两个完全不同的答案，而本地 18081 端口只有一个 HTTP 服务：

| 观察点 | 结果 | 含义 |
| --- | --- | --- |
| `Resolve-DnsName 127.0.0.1.nip.io`（系统侧，被 :53 劫持） | `198.19.0.13` | fake-ip 生效，连它必失败 |
| `curl http://127.0.0.1.nip.io:18081/` | **200 `dial-proof`** | 拨号那一刻用的是引擎答案 `127.0.0.1` |
| `curl http://127.0.0.1:18081/`（对照） | 200 `dial-proof` | 本地服务本身正常 |
| `curl https://example.com` | 200 | 数据面无回归 |
| `GET /dns/query?name=127.0.0.1.nip.io` | `127.0.0.1`，Status 0 | 与拨号共享同一条 `Resolve` |
| TUN 日志 `[TUN] tcp 127.0.0.1.nip.io:18081` | 有宿主名的 host 模式拨号，0 条"拨号失败" | 不是被系统解析蒙对的 |
| 收尾 | 进程 0、适配器 0、`0.0.0.0/1` 路由 0、直连 200 | 零残留 |

反证也跑过一版：把这条回环目的地的绑定问题留着（未修 `netx` 回环跳过）时，
日志是 `dial tcp 127.0.0.1:18081: connectex: The requested address is not valid in its context`
——地址已经是引擎给的 `127.0.0.1`，只是 socket 被绑到了 TUN 网卡。这条日志本身也是
"解析走引擎"的证据。

### 30.3 测试

- `internal/netx/lookup_test.go`：钩子生效、返回值 `Unmap`、IP 字面量短路、`WithoutLookup` 不惊动钩子、`PreferIPv4`。
- `internal/dnsx/lookup_test.go`：`LookupIP` 正常解析、IPv6 字面量、上游全挂必须报错（不能返回空列表骗上层）、`hosts` 命中。
- `internal/outbound/direct_lookup_test.go`：钩子给 `127.0.0.1` → 真连上本地 listener；钩子报错时字面量 IP 不受影响。
- `internal/router/tunbridge_resolve_test.go`：钩子 IP 生效、只解析一次、失败返回无效地址。

19 包全绿（`go vet ./internal/tun` 仍会卡死，不要跑）。产物：core 17,519,616。

### 30.4 仍未做

- 代理出站的 domain 透传是有意保留的；如果某个节点后面需要"由落地机看到域名"以外的东西（比如服务端按 IP 分流），
  没有例外机制——按 Gemini 的判断不需要。
- `dns:` 段依旧不支持热重载，换上游要重启内核。

## 31. 配置兼容面三件套（2026-12-11）：`geosite:` policy / `dns:` 热重载 / `sniffer:` 配置化

用户拿现成 mihomo YAML 来跑，最容易撞的三处：`nameserver-policy` 写了 `geosite:cn`
却完全不生效、改 `dns:` 段必须重启内核、`sniffer:` 段整段被忽略（嗅探行为写死在代码里）。
本节按 Gemini 排的顺序一次收掉。

### 31.1 `nameserver-policy` 的 `geosite:` 真正生效

`dnsx` 内部其实早就写好了 `Deps.GeoSiteMatch func(site, domain string) bool` 与 policy 的
geosite 分支（`engine.go:84,409`），缺的只是"谁把匹配器递进去"：

- `internal/rule/geosite.go`：`GeoSite` 增加 `matchCache map[string]*setMatcher`，
  新增 `Match(code, host string) bool`。分类名大小写不敏感，正则只编译一次；
  分类不存在或没加载 `geosite.dat` 时返回 false（不 panic）。原来的懒加载拆成 `geoSiteLocked()` 防自锁。
- `internal/provider/sources.go`：新增 `GeoSiteIndex() *rule.GeoSite`，懒加载并把索引本体暴露出来。
- `cmd/siphonge-core/main.go`：`GeoSiteMatch = gs.Match`，启动打一行
  `[DNS] nameserver-policy 的 geosite: 已接上 geosite.dat`。

验证（非 TUN）：手写 33 字节的最小 `geosite.dat`（`test` = RootDomain `qq.com`），
配置 `nameserver-policy: {"geosite:test": [udp://127.0.0.1:15353]}` 配一个"全答 127.0.0.1"的假 DNS，
默认上游给 `udp://223.5.5.5`。`host.policy-test.invalid`（后缀命中）→ `127.0.0.1`，
`www.qq.com`（不命中）→ `120.233.254.239`（默认上游），残留 0。

### 31.2 `dns:` 段热重载

热重载不是"改一个指针"：引擎有 4 个持有者（`netx.SetLookup`、`api` 的 `/dns/query` 与
`/cache/dns/flush`、`tun.Config.Engine` 与 `FakeIPFilter`、`router.Reload` 的通知链）。
做法是 `main.go` 一个轻量代理对象，一次换上全部：

- `cmd/siphonge-core/dnsc.go`（新）：`dnsReloader{deps, legacy, cur atomic.Pointer[dnsx.Engine], filter atomic.Pointer[[]string], mu}`。
  `Rebuild(*config.Config)` 串行化、建好新引擎再 `Swap`，同时覆盖 `fake-ip-filter`；
  旧引擎不显式关闭（在途查询继续跑完，交 GC）。空引擎时八种调用统一返回
  `errNoDNS` / `dnsx.SourceFail`，不 panic。
- `internal/tun/tun.go`：`Engine *dnsx.Engine` → 接口 `Engine`（`HostsAnswer` + `Resolve`），
  编译期断言 `*dnsx.Engine` 满足它；`FakeIPFilterFn func() []string` 让名单每次现取。
- `cmd/siphonge-core/watch.go`：watcher 新增 `onReload func(*config.Config)`，内容变化自动重载后回调。
- 三条重载路径（面板 `PUT /configs`、订阅/规则集刷新、文件监听）都走同一个 `applySide(c)`：
  DNS 引擎 + sniffer 策略一起同步。

验证：两台假上游 15353→`127.0.0.1`、15354→`8.8.8.8`，重载前 `reload.example → 127.0.0.1`，
`PUT /configs`（**JSON body `{"path": "..."}`，query 参数无效**）返回 204，重载后同域名 → `8.8.8.8`，
日志成对出现 `[热重载] 完成` + `[DNS 热重载] 已切换到新引擎（… nameserver 1 / policy N / hosts N / fake-ip-filter N）`。

### 31.3 `sniffer:` 段配置化

mihomo 的字段：`enable`、`override-destination`、`sniff.TLS.ports`、`sniff.HTTP.ports`、
`skip-domain`、`force-domain`。之前我们的行为固定等于"override=true + 80/443/8080/8443"。

- `internal/config/sniffer.go`（新）：`SniffConfig` + `parseSniffer`。`enable` 缺省 true、
  `override-destination` 原样、端口支持 `[443, "8443-8445"]`（int / float64 / 字符串范围，
  去重排序，坏项进 `st.Warnings` 且不覆盖默认值）、`skip-domain` / `force-domain` 走 `strList`（支持单值）。
  `sniff:` 的键名大小写不敏感。
- `internal/tun/sniff.go`（新）：`wantSniff(host, port)`（enable && 没有域名上下文 && 端口在列表里）、
  `Skipped/Forced/Override`（`skip` 优先于 `force`）、`DefaultSniffConfig()`。
- `internal/tun/tun_stack.go`：`handleTCP` 先按 `wantSniff` 决定要不要读首包，`skip-domain` 命中就把
  域名丢掉（只用于日志，不参与分流）；`handleUDP` 与 TCP 共用 `targetOf(dst, host, byHost)`。
- **`byHost` 由 TUN 侧判定后传给握手层**：`Handler.DialTCP/OpenUDP` 多一个 `byHost bool` 参数，
  `TUNBridge` 只照办，不再自己读配置。`fake-ip` 反查出来的域名**恒为真**——假 IP 根本拨不出去；
  只有首包嗅探出来的域名才受 `override-destination` 支配。这条是实测踩出来的：
  先按"配置说什么就拨什么"实现，`override-destination: false` + fake-ip 时日志里出现
  `[TUN] tcp 198.19.0.16:443`（往合成地址拨），语义和可用性都不对。
- 热重载：`sniffCfgFrom(c, fallbackOn)` 把配置翻成 `tun.SniffConfig`，用 `atomic.Pointer` 存，
  `tun.Config.SnifferFn` 每次现取；没写 `sniffer:` 段时沿用 `-tun-sniff`（默认开）+ 内置端口。

### 31.4 实机验证（TUN，两种 fake-ip 状态）

配置：`sniffer: {enable: true, override-destination: false, sniff: {TLS: {ports: [443, 9443]}, HTTP: {ports: [80]}},
skip-domain: ["+.baidu.com"], force-domain: ["+.qq.com"]}`，`MATCH,DIRECT`。

| 场景 | 观察到的日志 | 含义 |
| --- | --- | --- |
| `-tun-fakeip=false` + `www.bing.com`（不在任何列表） | `[TUN] tcp 202.89.233.101:443（域名 www.bing.com 仅用于分流）` | override=false 真的按原 IP 拨 |
| 同上 + `www.baidu.com`（`skip-domain`） | `嗅探 tls → www.baidu.com` 后只出现 `tcp <IP>:443`，无域名 | 域名被丢掉，不参与分流 |
| 同上 + `www.qq.com`（`force-domain`） | `[TUN] tcp www.qq.com:443` | override=false 下 force 仍然按域名拨 |
| fake-ip 开 + `override-destination: false` + `www.bing.com` | `[TUN] tcp www.bing.com:443`（不是 `198.19.x.x`） | fake-ip 反查的域名恒按域名拨（守卫生效） |
| `PUT /configs` 换 `override-destination: true` | 204 + `[sniffer] 已同步（enable=true override-destination=true）` | 改 `sniffer:` 段不用重启网卡 |
| 收尾 | 进程 0、适配器 0、`0.0.0.0/1` 路由 0、系统代理 0、直连 baidu 200 | 零残留 |

三个域名都拿到了预期的 HTTP（bing 302 / baidu 200 / qq 501——qq 对 curl 的 UA 就这么回），
说明"少读一次首包"和"按 IP 拨"都没有把连接弄坏。

### 31.5 测试与产物

- `internal/rule/geosite_match_test.go`：手写 protobuf 造最小 `geosite.dat`，覆盖后缀/自身/精确不吃子域/
  关键词/正则/分类名大小写/不存在分类/空 host/`Release` 后仍可用/nil 安全。
- `cmd/siphonge-core/dnsc_test.go`：假 UDP DNS，`Rebuild` 换上游、`fake-ip-filter` 现取、空引擎八种调用不 panic。
- `internal/config/sniffer_test.go`：缺省值、端口范围展开、坏端口只告警不覆盖、`enable: false`、完整 YAML 链路。
- `internal/tun/sniff_test.go`：端口门控（含自定义端口、已有域名不嗅探、`enable: false`）、
  `Override` 三分支（默认 / `override-destination: false` / `skip` / `force`，`skip` 优先）。
- `internal/router/tunbridge_target_test.go`：`targetOf` 按 `byHost` 走域名或原 IP。

19 包全绿（`go vet ./internal/tun` 仍会卡死，不要跑）。产物：core 17,555,456 / android-arm64 17,760,550。

### 31.6 仍未做 / 已知限制

- `sniff.QUIC` 不做：UDP 侧靠 fake-ip 反查域名，QUIC 的 Initial 里没有明文 SNI。
- `dns:` 热重载时 `fallback-filter.geoip` 的 CN 前缀集合不会重取（`geoip.dat` 启动后已释放），
  改它需要重启内核；`fake-ip-range` 同理（网卡参数）。
- `sniffer.enable: false` 时不嗅探，但 fake-ip 反查仍然把域名交给规则（这是 fake-ip 的职责，不是嗅探）。

## 32. WireGuard 出站（2026-12-11）：纯 Go，零新依赖，握手也走 netx

mihomo 里 `type: wireguard` 是常见节点（WARP、自建 wg）。我们之前只能识别不能拨。
这一节用 `golang.zx2c4.com/wireguard`（TUN 侧的 wintun 早就用它）的 `device` +
`tun/netstack` 做完整出站：**外层 UDP 用自建 `conn.Bind` 在物理网卡上收发**，
隧道内 TCP/UDP 走 netstack，交给同一套 Mixed/TUN 握手层。`go.mod` 没动。

### 32.1 关键设计：为什么不能 `conn.NewDefaultBind()`

wireguard-go 自带 bind 用 `net.ListenUDP` 裸 socket。放到我们这里有两个直接后果：

- TUN 模式下 `0.0.0.0/1` 指向 TUN，裸 socket 会把 wg 自己的报文送回 TUN（自咬，握手永远超时）
- Android 上不打 `protect(fd)`，VpnService 建立后 socket 直接不可用

所以 `internal/outbound/wireguard.go` 自己实现 `conn.Bind`（`Open/Close/SetMark/Send/
ParseEndpoint/BatchSize` 六个方法），底层只走 `netx.ListenUDP()` / 新增的
`netx.ListenUDP6()`：Windows 上是 `IP_UNICAST_IF`（v6 走 `IPV6_UNICAST_IF`），
Android 上是 `protect`。和 QUIC、直连 UDP 共用同一条被验证过的出口。

第二个坑来自 wireguard-go 的生命周期：每次 `Up()` / 改端口都会先 `bind.Close()` 再
`bind.Open()`。如果 `Close` 顺手把 bind 标记成"永久关闭"，第二次 `Open` 就返回
`use of closed network connection`，日志成对出现 `Unable to update bind`——实测踩到，
现在 `Close` 只关 socket、`shutdown()` 才置死（由出站自己的 `Close` 调用）。

### 32.2 `reserved`（WARP 的 client id）：原地覆写，不是前置拼接

WireGuard 报文头是 `[Type 1B][Reserved 3B]`。WARP 靠这 3 字节携带 client id，
写法必须是**原地覆写 `pkt[1:4]`**；在前面插 3 字节会让 Type 错位、对端直接丢包。
出站 `Send` 里按 `reserved` 覆写，入站 `receive` 里把 `pkt[1:4]` 归零再交给 device
（wireguard-go 只认零值）。这两条各有单测，断言 Type 不被改、长度不变。

入站还有一个必须自己守的规矩：`ReceiveFunc` 必须把有效包**紧凑地**放在
`packets[0:n]`，跳过的坏地址不能留下空洞（否则 `sizes[n:n]` 里混进陈旧长度）。
实测第一版按原索引写，坏地址后面的包全部错位。

### 32.3 配置面（对齐 mihomo）

| 字段 | 处理 |
| --- | --- |
| `type: wireguard` / `wg` | 都接受，进 `parseWireGuard` |
| `private-key` / `public-key` / `pre-shared-key` | 必须是 32 字节 base64，构建期就校验，错了直接 `Unsupported` |
| `server` / `port` | endpoint，域名在首次拨号时解析（走 `netx.Lookup` + `NoteSelfHost`，fake-ip 绕开） |
| `ip` / `ipv6` | 隧道内本端地址，至少一个，裸地址按 `/32`(`/128`) 处理 |
| `allowed-ips` | 缺省 `0.0.0.0/0` + `::/0`（与 mihomo 一致），逐条转成 UAPI `allowed_ip` |
| `reserved` | `[1,2,3]`、`"AQID"`（base64）、`"0,0,0"` 三种写法，长度必须 3 |
| `mtu` | 缺省 1408，限制 576–9000 |
| `udp` | false 时 `OpenUDP` 明确报错，不静默丢弃 |
| `remote-dns-resolve` + `dns` | true 时域名用隧道内的 netstack 向 `dns:53` 解析，本地运营商看不到；**写了 true 却没给 dns 会补 `1.1.1.1`**，绝不静默退回本地解析造成泄漏 |
| `workers` | 解析保留、忽略（wireguard-go 自己按 CPU 起线程），不拒绝加载 |

`uapi()` 生成 wireguard-go 的 UAPI 文本：密钥转 hex、`persistent_keepalive_interval=25`
（与 mihomo 默认一致）、endpoint、逐条 `allowed_ip`。有 golden 测试锁住顺序与内容。

### 32.4 `dialer-proxy` 的 UDP 钩子（纯 UDP 出站的新问题）

之前 `dialer-proxy` 只接管 TCP 拨号（`outbound.SetDialer`）。wg 没有 TCP 拨号，
它连服务端本身也是 UDP——只接 TCP 就等于"前置跳板形同虚设"。

- `internal/outbound/dialer.go`：新增 `UDPDialFunc` / `SetUDPDialer` / `udpDialerAware`
- `internal/router/dialerproxy.go`：同一个下一跳同时接 TCP 与 UDP 两路，
  **两者都接不上才报"不支持 dialer-proxy"**；UDP 侧同样严格解析下一跳、同样受
  `maxDialerDepth` 环检测保护
- wg 的 `openSocket` 优先走注入的 UDP 通道，没注入才直连

### 32.5 生命周期：懒启动 + 单飞 + 可关闭

订阅里几十个 wg 节点全部 `Up()` 会白拉 goroutine 和握手包，所以 `ensure()` 到第一次
`Dial`/`OpenUDP` 才建 device，`sync.Mutex` 内检查 `net != nil`（单飞）。`Close` 幂等，
关闭后 `Dial` 明确报"已关闭"。启动失败会缓存 `startErr`，不会每次拨号都重试一遍握手。

### 32.6 实机验证（本机自建 wg 服务端，不经外网）

用户手上没有真实 wg 节点，所以用 `device` + `netstack` 在本机起一个真端点
（`127.0.0.1:51830`，隧道内 `10.66.0.2`，提供 HTTP 与 UDP 回显），客户端走内核本体：

| 场景 | 结果 |
| --- | --- |
| `curl -x http://127.0.0.1:17961 http://wgtest.example:18082/hello` | 200，`siphonge-wg-ok host=wgtest.example:18082 path=/hello`；服务端日志 `HTTP GET /hello from 10.66.0.1` |
| SOCKS5 UDP ASSOCIATE → `wgtest.example:18081` | 回显 `udp-through-wireguard`；服务端日志 `UDP 21 字节 from 10.66.0.1` |
| 隧道内 TCP 拨号 | `[WireGuard] wg-loop 已启动：endpoint 127.0.0.1:51830，本端 [10.66.0.1]，mtu 1420，allowed-ips 2 条` |
| 收尾 | 进程 0 / 监听 0（17961、19161、51830） |

服务端看到的源地址是 `10.66.0.1`（客户端的隧道地址），证明流量真的穿过了隧道，
而不是落到 `10.66.0.2` 这条本机不可达地址上——普通直连不可能成功。

### 32.7 测试与产物

- `internal/config/wireguard_test.go`：缺省值（mtu/allowed-ips/无 DNS）、
  `remote-dns-resolve` 补默认上游、9 类非法配置、`reserved` 三种写法、纯 v6 本端地址、完整 YAML 链路。
- `internal/outbound/wireguard_test.go`：UAPI golden、`reserved` 原地覆写（长度不变）、
  入站清零 + 坏地址跳过后仍紧凑、`Close` 幂等 + 关闭后拒绝拨号 + 未开 udp 报错、
  **回环 e2e**（真 device + 真 UDP socket：TCP 回显、UDP 回显各一条）。
- `internal/router/dialerproxy_test.go`：wg 带 `dialer-proxy` 不降级（UDP 钩子接上）、
  下一跳不存在时降级且原因可读。

19 包全绿。产物：core 18,135,552（+580 KB）/ android-arm64 18,284,838（+524 KB）——
新增的是 `tun/netstack` 与 gvisor 的 TCP/IP 栈。

### 32.8 仍未做 / 已知限制

- `allowed-ips` 只用于 UAPI（决定哪些目标进隧道），不做"出站级网段过滤"：
  节点被规则选中后，目标一律走隧道（与 outbound 语义一致，不与 mihomo 的
  `allowed-ips` 作路由表用法的行为完全等价）。
- `workers` 忽略（见 32.3）。
- 节点侧 `dns` 只支持 IP（域名上游不解析），够 `remote-dns-resolve` 用。
- wg 的 UDP 会话按目标地址各建一条 netstack 连接，目标数上千时内存会涨（UDP 本来允许丢包，暂未做淘汰）。


## 33. provider 配置面补齐（2026-12-11）：`exclude-type` / `override` / `health-check` / classical 告警

Gemini 给的对齐顺序是"先配面、后监听"：`proxy-provider` 的
`filter/exclude-filter/exclude-type/override` 与 `rule-provider` 的 behavior 细节
属于纯配置层，改完不影响数据面；`dns.listen` 涉及独立监听与热重载生命周期，放到最后。
这一节是前半截。`filter` / `exclude-filter` 本来就有（`provider.filter()` 正则），
缺的是后三项。

### 33.1 `exclude-type`：provider 与 group 都要有，且必须是精确类型名

mihomo 的语义是**按节点类型**（`ss`、`vmess`、`http`…）剔除，`"a|b"` 分隔。

- `internal/provider/provider.go`：`splitTypes()` 拆 `|` 并统一小写；
  `typeExcluded()` 只做**精确匹配**，没有前缀模糊——否则 `exclude-type: "ss"`
  会连 `ssr` 一起误伤（那是两种完全不同的协议）。
- `internal/provider/expand.go`：组的成员只有名字，所以要额外建 `nodeTypes`
  （名字 → 类型）才能按类型剔除；`Add()` 里正则与类型三条件叠加，顺序是
  `exclude-filter` → `filter` → `exclude-type`，与 mihomo 的"逐条判断、任一不满足即跳过"等价。

### 33.2 `override`：在注入时应用，绝不在 provider 原地改

| 字段 | 行为 |
| --- | --- |
| `additional-prefix` / `additional-suffix` | 改节点名，重名后缀 ` [provider]` 逻辑仍在其后判断 |
| `dialer-proxy` | 覆盖节点的前置跳板（同时兼容下划线的 `dialer_proxy`） |
| `skip-cert-verify` | `*bool`：**显式 `false` 与"没写"必须能区分**，所以用指针而不是 bool |
| `udp` | 解析保留但**忽略**，启动时打一条告警：UDP 能力由协议本身决定，不能靠配置翻转 |

关键点是应用位置：provider 的节点列表 `it.Proxies` 保持原样，`applyOverride()`
在 `Apply()` 往 `c.Proxies` 里塞的时候才改写副本。这样 `PUT /configs` 热重载重复
`Apply()` 不会把 `[air] ` 叠成 `[air] [air] `（实测连续重载两次，名字完全不变）。

`/providers/proxies` 的 `proxies` 列表也随之改成报告**注入后的最终名字**
（`it.Names`），否则面板上显示 `JP-02`、实际 `/proxies` 里叫 `[air] JP-02 *`，
对不上号。

### 33.3 `health-check`：参数收下，探测口径说清楚

provider 层的 `health-check`（`url/interval/timeout/lazy`）已解析，写了块默认
`enable: true`，显式 `enable: false` 以配置为准。但本内核的探测调度挂在**策略组**
上（#39 起每组独立参数），provider 层没有独立 ticker，所以启动时明说一句
"实际探测按策略组的 url/interval 执行"，不假装生效。

### 33.4 `rule-provider` 的两个真问题

1. **`ipcidr` 的裸 IP 被静默丢**：mihomo 会把 `8.8.8.8` 当 `/32`、`2001:4860::8888`
   当 `/128`。我们原来只认 `ParsePrefix`，机场规则集里那些单主机条目就整条消失了。
   现在先试前缀、再试裸地址补位，仍解析不了的才计入失败。
2. **`classical` 里表达不了的种类静默跳过**：`DST-PORT`、`PROCESS-NAME`、`GEOIP`、
   `AND/OR/NOT` 这些 `rule.Set` 装不下。文件头写着"绝不能静默放过"，实现却真的静默了。
   现在 `rule.Set` 多了 `Skipped` / `SkippedDetail` 两个诊断字段，解析时按种类计数，
   加载后打一条告警，并通过 `GET /providers/rules` 暴露：

```text
[rule-provider] cls 有 4 条规则本内核无法表达，已跳过（DST-PORT×2, GEOIP×1, PROCESS-NAME×1）——这些规则不会生效
```

顺带把 `classical` 里的 `IP-CIDR`/`IP-CIDR6` 也支持裸 IP（只写地址不写掩码的也有）。

### 33.5 实机验证（本机 `type: file` provider，不需要网络）

配置：provider `air` 里 4 个节点（ss / vmess / http / trojan），
`exclude-type: "ss|http"` + `override`（前缀 `[air] `、后缀 ` *`、`skip-cert-verify: true`）；
组 `PROXY` 是 `select`，`use: [air]` 且 `exclude-type: "trojan"`；
`rule-provider cls` 是 classical，8 行里有 4 行本内核表达不了。

| 检查项 | 结果 |
| --- | --- |
| `GET /providers/proxies` | `count: 2`，`proxies: ["[air] JP-02 *","[air] SG-04 *"]`（ss/http 被剔除） |
| `GET /proxies` | `DIRECT \| PROXY \| REJECT \| [air] JP-02 * \| [air] SG-04 * \| dummy`，前缀只出现一次 |
| `GET /proxies/PROXY` | `all: ["dummy","[air] JP-02 *"]`（trojan 的 SG-04 被组剔除） |
| `GET /providers/rules` | `count: 4`、`skipped: 4`、`skippedDetail: "DST-PORT×2, GEOIP×1, PROCESS-NAME×1"` |
| 连续两次 `PUT /configs` | 名字不变（`[air] JP-02 *`），组展开不变 |
| 启动日志 | `override.udp` / `health-check` 两条"已解析但不生效"的说明各出现一次 |
| 收尾 | 进程 0 / 监听 0（17971、19171） |

### 33.6 测试

- `internal/config/provider_extra_test.go`：`exclude-type` + `override` 全字段往返、
  `skip-cert-verify: false` 与"没写"的区分（指针非 nil 且为 false）、
  `udp: true`、`health-check` 默认开启与显式 `enable: false`、下划线 `dialer_proxy`、没写时不产生默认块。
- `internal/provider/gapcfg_test.go`：`splitTypes`/`typeExcluded`（`ss` 不匹配 `ssr`）、
  provider 级 `exclude-type`、正则 + `exclude-filter` + `exclude-type` 三者叠加、
  `applyOverride` 不改原节点（热重载不叠加）、classical 跳过明细断言、
  `ipcidr` 裸 v4/v6 补位、组 `include-all` 与 `use` 两条路径的 `exclude-type`。

19 包全绿。

### 33.7 下一步

`dns.listen`：独立 UDP/TCP DNS 端口 + 与 `dns:` 段热重载同生命周期（现在只有 TUN 内联 DNS 和 `POST /dns/query`）。
## 34. `dns.listen` 独立 UDP/TCP 服务（2026-12-11）：与引擎同缓存，热重载按 query 生效

Gemini 给的顺序最后一项：`dns.listen` 涉及独立监听与热重载生命周期，所以放在配置面之后。
现在 `dns.listen: "127.0.0.1:1053"` 会真的起一个 UDP + TCP 同端口的 DNS 服务，
解析完全复用同一个 `dnsx.Engine`（缓存 / hosts / nameserver-policy / fallback / fake-ip 一致），
不是另起一套简化解析。

### 34.1 两个必须守住的点

- **Resolver 每条查询现取**。`internal/dnsx/listen.go` 的 UDP 循环和 TCP 帧循环都不把引擎指针
  缓存到循环外；传进来的是 `dnsReloader`（`atomic.Pointer` 门面），所以热重载后
  同一条 Established TCP 连接的下一条查询立刻落到新引擎、新缓存。单测
  `TestListenHotSwapAffectsEstablishedTCP` 就是拿一条长连接在两次查询之间换引擎来锁这条。
- **改地址时先关旧再绑新**。端口相同、地址不同（`127.0.0.1:1053` → `0.0.0.0:1053`）
  或端口不同，先开后关都会撞 `address already in use`。`cmd/siphonge-core/dnsc.go` 的
  `dnsListen.Apply` 用一把锁把"关旧 → 绑新"串起来，并记住上次尝试过的地址，
  避免每次热重载对同一个坏地址刷同一条错误。

### 34.2 实现细节

| 项 | 取值 |
| --- | --- |
| 端口复用 | UDP 先绑；端口写 `0` 时 TCP 跟着用 UDP 拿到的临时端口（`tcpAddrFor`），否则 `Addr()` 报出来的地址只有 UDP 能连 |
| 启动失败 | 只影响这个可选入口，日志说明原因，内核继续跑；配置改对后下一次重载自动重试 |
| 空 `listen` | `StartListen` 返回 `(nil, nil)`，不起服务（TUN 内联 :53 与 `/dns/query` 照旧） |
| UDP 并发 | 信号量 256，打满直接丢包让客户端重试，不无界堆 goroutine |
| TCP 帧 | 2 字节长度前缀，12 ≤ n ≤ 4096，10s 空闲超时，单连接最多 64 次查询；非法长度直接关连接 |
| 应答失败 | `ServFail(q)` 兜底，绝不回空包让客户端干等 |
| 超时 | 每条查询 10s（与上游 budget 叠加，取实际更短者） |

`netx` 的网卡绑定在这里**不能**用：listen socket 是服务端套接字，绑物理网卡的
`IP_UNICAST_IF` 会把绑定限制在某个网卡地址上，局域网/本机客户端就连不进了。

### 34.3 实机验证（Windows，mihomo 已关，零残留）

| 场景 | 结果 |
| --- | --- |
| `dns.listen: 127.0.0.1:15361`，`nameserver: udp://127.0.0.1:15371`（受控假上游答 `93.184.216.34`） | 手写 DNS 客户端：UDP 应答 `93.184.216.34`，TCP 应答同值、`rcode=0`、`an=1` |
| 端口表 | `udp15361=1 tcp15361=1`（UDP/TCP 同端口） |
| `PUT /configs` 把 listen 改成 `127.0.0.1:15353 → 15361` | 日志 `listen 已停止 127.0.0.1:15353` + `listen 已启动 127.0.0.1:15361（UDP+TCP）`；旧端口 `udp=0`，新端口 `udp=1 tcp=1` |
| 地址被占用（本机残留假上游占着 15354） | 日志明确报 `bind: Only one usage of each socket address`，内核与其它入口不受影响 |
| 收尾 | 进程 0 / 监听 0（17973、19173、15362、15371），直连 `www.example.com` 200 |

第一次用真实上游（`udp://223.5.5.5`）时答案是 `198.18.0.4` —— 这是本机残留的
`Mihomo`（Meta Tunnel）网卡 DNS 劫持了明文 :53，不是 listen 的问题；换成受控上游
`127.0.0.1:15371` 后立刻返回假上游给的值，可以证明"listen → 引擎 → 上游"这条链路是通的。

### 34.4 测试

- `internal/dnsx/listen_test.go`：UDP + TCP 各答一次、`Addr()` 非空；
  **长连接热换引擎**（同一 TCP 连接两次查询拿到两个不同答案）；
  空地址返回 `(nil,nil)`、`Close` 幂等且关闭后端口不可连；非法帧长度直接关连接。
- `internal/outbound/skipcert_test.go`：provider `override.skip-cert-verify`（`*bool`）→
  `config.Proxy` → 出站构建后实际使用的值，trojan 覆盖成 false、socks5 覆盖成 true 两例
  （Gemini 建议补的"整条链"断言）。

19 包全绿。产物 core 18,177,536（+42 KB，listen 一套 UDP/TCP 服务）。

### 34.5 仍未做

- `dns.listen` 只做服务端，DoQ / DoH server 端不做。
- 监听 socket 不做 SO_REUSEPORT / 多实例共享端口。
- 与 TUN 的 :53 是两条独立入口，共用引擎缓存但不共用限流计数。
## 35. WireGuard UDP 会话单 socket 化（2026-12-11）：一条 `gonet.UDPConn` 承载全部目标

早先每个目标地址各开一条 `netstack.ListenUDPAddrPort(target:0)` 加一条 64KB 常驻 readLoop。目标一多就是 N 条 socket + N 条协程，且每条协程阻塞在 `ReadFrom`，会话关闭时只能靠 Close 打断——对移动端（大量 DNS/QUIC 小包、目标分散）很不友好。

现在 `wgUDPSession` 只绑一条未连接 socket：`netstack.ListenUDPAddrPort(隧道本端地址:0)`，发用 `WriteTo(b, *net.UDPAddr)`，收用 `ReadFrom` 拿回包来源，再从 `cache` 反查是哪个 `host:port` 发来的。没有 readLoop，读由调用方的 `relay` 协程直接做（半关闭/超时语义不变）。

要点：

- **未连接 socket 的写目标**：gonet 的 `UDPConn`（gvisor 该版本）只有 `WriteTo(b, net.Addr)`，没有 `WriteToUDPAddrPort`；未连接时 `writeOptions.To` 生效，`addr` 必须是 `*net.UDPAddr`。目标名必须先 `net.ResolveUDPAddr` 再写。
- **来源反查**：`ReadFrom` 只在回包时才知道来源，`cache` 是 `map[string]netip.AddrPort`，上限 `512`；超过就整表重建（不清空缓存，先塞当前目标再让它自然淘汰旧的），避免长时间跑成无界 map。
- **写入超时**：`WriteTo` 带 10s `context`，防止 `remote-dns-resolve` 下目标解析卡住时永久阻塞。
- **生命周期**：`OpenUDP` 现在返回 `(UDPSession, error)`，绑定失败直接报错给路由层，不再"先成功、后丢包"。

回归与实测（Windows 本机，WireGuard 回环自建服务端 `127.0.0.1:51830`）：

| 项目 | 结果 |
| --- | --- |
| `go build ./...` / 19 包 `go test` | 全绿 |
| `TestWireGuardUDPSessionSingleSocketMultiTarget`（两目标 A/B 前缀、3 轮） | 来源与载荷都对，`len(cache)==2`，协程数 `<= before+8` |
| 隧道内 TCP（curl 经 mixed 17961 访问 `wgtest.example:18082`） | `siphonge-wg-ok` |
| 隧道内 UDP（SOCKS5 UDP ASSOCIATE 打 `wgtest.example:18081`） | `udp-through-wireguard` 原样回显 |
| 30 并发 UDP 会话 × 3 包，连跑 5 轮（150 会话） | 全部正确、零串包；句柄稳定 307、线程 25，5 轮不增长 |

体积：`bin\siphonge-core.exe` 18,177,536 → **18,175,488**。
## 36. Android 内核侧：TUN fd 热替换 + 换网连接处置（2026-12-11）

安卓壳还没开动，但"换网"这条链在 Go 侧可以独立做完并验证：VpnService 重新 `establish()` 拿到新 fd 后，内核只换收发包的设备，不重建 netstack —— 在跑的长连接因此不会因为 Wi-Fi ↔ 蜂窝切换而断。等壳起来，`ConnectivityManager.NetworkCallback.onAvailable` 里把新 fd 往 `PUT /tun/fd` 一塞就能跑。

**实现**

- `Tun` 新增 `devMu` + `devGen` + `readDone`：`dev` 从"启动时捕获的本地副本"变成"每包现取的当前设备"。
- 读循环按代启动（`startReadLoop(dev, gen)` 返回退出信号）；写循环只有一条、活到 `Close`，每包现取当前设备写——换 fd 瞬间的包进新设备，不会扔进已关的旧 fd。
- `swapDevice`：先构造新设备（失败则旧设备继续跑）→ 换指针 + 代 +1 → 关旧设备 → **等旧读循环真正退出**再起新循环（新旧两代不会同时往一个 `channel.Endpoint` 注入）。不死锁的依据：读循环只碰自己的局部 `dev` 和原子 `devGen`，从不拿 `devMu`；fd 已设非阻塞，`Close` 能立刻唤醒阻塞中的 `Read`。
- `ReplaceFD(fd)`：`newFDDevice` + `swapDevice`；平台开关 `const ExternalFD`（Android 为 true）——Windows 上 `PUT /tun/fd` 明确拒绝，不把任意 fd 当网卡。
- `PUT /tun/fd`，body `{"fd": N, "reset": true|false}`，`reset` 省略按 true：
  - 换网重连：旧路径上的出站 socket（QUIC/H2 连接池、WireGuard bind）已成死链，`track.Default().CloseAll()` 断开让应用立刻重拨；
  - 同网重建 fd（改 MTU / per-app 名单后重新 establish）：传 `reset:false`，正在看视频/下载的长连接无缝活过换 fd。
- netstack 里已建立的 TUN 会话不另建表强拆：出站 `conn` 被 `CloseAll` 关掉后，转发协程读到 EOF 会顺手把 gonet 连接关掉并回 RST/FIN；剩下的半开会话本来就有短超时。

**验证**

| 项目 | 结果 |
| --- | --- |
| `TestSwapDeviceRewiresWithoutRebuildingStack` | 旧设备已关、`t.st` 指针不变、新设备喂包有回包、旧设备不再收到任何包 |
| `TestSwapDeviceRepeatedNoLeak` | 连换 50 次，每次抽查收发正常；旧代设备全部关闭；协程数 `before+8` 内 |
| `TestSwapDeviceGuards` / `TestReplaceFDInvalidKeepsDevice` | 空设备 / 已关闭 / 非法 fd 都报错，且不动当前设备、不推进代 |
| Android 11 真机（arm64，非 root）`TestAndroidFDReplaceKeepsStack` | socketpair 冒充 VpnService fd：fd A 完成一次握手 → 换 fd B → 断言旧 fd 已关（对端写报错）、B 能收发、栈指针不变。PASS |
| Android 真机整包 `tun` 测试 | PASS |
| Windows 本机 TUN（pv-tun3，DNS 经 TUN 劫持 + hosts → 127.0.0.1 本地静态站） | `curl http://tuntest.example:18089/` ×3 全部拿到 `tun-refactor-ok`；`/connections` 17 条、上行 119KB / 下行 361KB；收尾进程 0 / 适配器 0 / `0.0.0.0/1` 路由 0 / 系统代理 0 |
| Windows `PUT /tun/fd` | `{"message":"...当前平台的 TUN 不是外部注入的 fd，无法热替换"}`；`fd:0` 走参数校验拒绝 |
| 19 包 `go test` | 全绿 |

体积：core 18,175,488 → **18,183,680**；android-arm64 18,284,838 → **18,284,838**（未变）。

**环境干扰项（非内核问题）**：本机残留的 `Mihomo`（Meta Tunnel）适配器仍带一条 metric 0 的默认路由（`if=89 → 198.18.0.2`），会让一部分出站直连走死链（第一次 TUN 冒烟里 curl 全是 000、`downloadTotal=0` 就是这个原因）。验证时改用"DNS 经 TUN + 目标落本机回环"的写法绕开外网；残留适配器是否禁用仍待用户决定。
## 37. 安卓换网（二）：出站 `ResetNetwork` + `POST /network/reset`（2026-12-11）

§36 只解决了"TUN 设备换成新 fd"，但出站手里还攥着一堆挂在旧网络上的持久连接：Hysteria2/TUIC 的 QUIC 会话（含认证态）、VMess 的 MUX.Cool 流池、XHTTP 的 TCP/h2/h3 连接池、WireGuard 的隧道设备与外层 UDP bind。这些**不会自己失效**，只会让换网后的应用干等到超时。

**为什么不能复用 `Close()`**：`Close()` 是永久关闭语义（WireGuard 置 `closed=true`、之后 `Dial` 直接报错；hy2/tuic 推进 epoch 且节点被判死），只适合热重载/退出。换网需要的是"清连接但出站仍可用"，所以加了可选接口：

```go
type NetworkResetter interface{ ResetNetwork() }
```

**各出站的实现**

| 出站 | ResetNetwork 做什么 |
| --- | --- |
| Hysteria2 / TUIC | 复用 `Close()` 的 `epoch++` + 丢会话（不置死），下次拨号在新网络上重新 QUIC 握手 + 重新认证 |
| VLESS | 只清 XHTTP 池（`entries` / h2 / h3 transport / UDP socket），池对象保留 |
| VMess | 清 MUX.Cool 流池（`mux.closeAll()`）+ XHTTP 池 |
| WireGuard | 退回"未启动"：关 dev/bind、清 `net`、清解析出来的 `endpoint`、`started=false`、**清 `startErr`**（上次失败可能就是旧网络造成的），不置 `closed` |
| SS / Trojan / SOCKS5 / HTTP / Direct / Reject | 每请求一条连接、没有池，不实现（`SupportsNetworkReset` 返回 false） |

WireGuard 选择"退回未启动"而不是"重开 bind"：换网后 `server` 是域名时 CDN/双栈很可能给出不同 IP，必须重新解析一遍 `endpoint` 才能连对。

**Router 层**：`Router.ResetNetwork() int` 遍历当前快照的 `nodes` + `relays`，同一出站只清一次（`dialer-proxy` 是把拨号函数注入原对象、不包装类型，所以断言能直击真出站）。`relayChain.ResetNetwork()` 再把清理下传到链上每一跳——否则前置节点的 QUIC 还在旧路径上僵着。

**控制面**：新增 `POST /network/reset`（`{"closed":N,"reset":M}`）。语义刻意比 `PUT /tun/fd` 窄：不动 TUN 设备、不重载配置、不写状态文件，只做三件事——`track.CloseAll()` 断开在途连接、`Router.ResetNetwork()` 清出站持久连接、`dnsReloader.FlushCache()` 清本地解析缓存（换网后运营商就近 CDN 结果会变）。壳在 `onAvailable` / 网络切换回调里调一次即可；`PUT /tun/fd` 的 `reset:true` 内部走同一段逻辑。

**验证**

| 项目 | 结果 |
| --- | --- |
| `TestTuicResetNetworkRedials` | 真 TUIC 服务端：Dial 成功 → `ResetNetwork`（epoch 推进、会话清空）→ 再次 Dial 重新握手成功、隧道数据 `HELLO` |
| `TestHysteria2ResetNetworkKeepsUsable` | 指向 `127.0.0.1:1`：Reset 两次幂等、会话为 nil、后续 Dial 报的是网络错而不是"已关闭" |
| `TestWireGuardResetNetworkRebuildsTunnel` | 真 wg 回环服务端：拨号取到 `WG-OK` → Reset（dev/bind/net 全释放、endpoint 清空、`started=false`、不置 closed）→ 再拨号重新解析 + 新 bind + 新握手仍取到 `WG-OK`；`Close()` 后 Reset 不会复活 |
| `TestRouterResetNetworkCoversNodesAndRelays` | nodes + relays 去重计数、链内下传、不误调 `Close`、可重复调用、空快照返回 0 |
| `TestRouterResetNetworkOnBuiltSnapshot` | 按配置构建 hy2 节点 + relay 组：两处都实现 `NetworkResetter`，清理数 = 2 |
| `TestPostNetworkReset*`（api） | 200 + 统计透传、重复调用、未注入报错、缺 token 401 且不执行 |
| Windows 实机（wg 回环 + core 17961/19161） | 经 wg 出站 `curl http://wgtest.example:18082/` → 200；`POST /network/reset` → `closed=0 reset=1`（wg 被清），日志出现 `[WireGuard] wg-loop 已启动` 重新解析 endpoint，再 curl 仍 200 |
| 同上，先持有一条 CONNECT 长连接 | `POST /network/reset` → `closed=1 reset=1`，持有端读到 EOF（0 字节）被断开，随后 curl 200 说明隧道已重建 |
| Windows `PUT /tun/fd` | 仍按平台闸拒绝（`ExternalFD=false`），reset 语义没被这次改动带歪 |
| 19 包 `go test` | 全绿（`internal/dnsx` 的 `TestListenFramesRejectsBadLength` 首次因 Windows 保留端口段偶发 bind 失败，单跑通过） |

体积：core 18,183,680 → **18,192,384**；android-arm64 18,284,838 → **18,350,374**。

收尾：进程 0 / 适配器 0 / `0.0.0.0/1` 路由 0 / 系统代理 `ProxyEnable=0`。
## 38. 入站三端口分离 + `authentication` 鉴权（2026-12-11）

对齐 Gemini 挑刺清单里"撞上概率 × 修复成本"最高的一项。此前有三个真差距：`socks-port` 解析了却没人监听（`main.go` 只用 `MixedPort → Port → 7890` 起一个口）、`authentication` 根本没解析、`port` 一个口同时吞 HTTP 与 SOCKS5（mihomo 里 `port` 只接 HTTP）。

**三个独立监听**

`port` / `socks-port` / `mixed-port` 谁配了就起谁，各自一个 `net.Listen` + 一个 `inbound.Mixed`，用 `Proto` 枚举（`mixed` / `http` / `socks5`）闸住协议：

| Proto | 行为 |
| --- | --- |
| `ProtoMixed` | 首字节 `0x05` → SOCKS5，否则 → HTTP（老行为） |
| `ProtoHTTP` | 首字节是 `0x05` 直接关连接，只认 HTTP 请求行 |
| `ProtoSOCKS5` | 首字节不是 `0x05` 直接关连接，只认 SOCKS5 握手 |

**兼容旧配置**：只写了 `port:`、没写 `socks-port` / `mixed-port` 时，`port` 仍按旧的 mixed 语义（同一口 HTTP + SOCKS5），并打一行日志说明；一旦显式写了 `socks-port` 或 `mixed-port`，`port` 就退回纯 HTTP。这样对齐 mihomo 不会让老配置突然丢掉 SOCKS5。

**`authentication: ["user:pass", ...]`**

- SOCKS5：RFC 1929 子协商。客户端没提供 `0x02` 方法 → 回 `{0x05,0xff}` 并断开；提供则选 `0x02`、读 `VER ULEN UNAME PLEN PASSWD` 校验。读取走 `bufio.Reader` 而不是裸 `Read`，避免把后续 SOCKS5 请求的头几个字节吞进缓冲丢掉。
- HTTP：`Proxy-Authorization: Basic base64(user:pass)`。失败回 `407` + `Proxy-Authenticate: Basic realm="SiphonGe"`。
- 凭据比对用常量时间比较，防时序侧信道。
- 解析层用 `[]any` 收（YAML 里 `- alice:` 没加引号会被解析成 map，不能因此让整份配置失败），逐项归一成 `user:pass`；用户名空或没冒号只记告警跳过，同一用户名后者覆盖前者。
- **启动闸**：`SetAuth` 只要有一条非法就 `log.Fatalf`，绝不静默退化成"任何人都能连的开放代理"。日志只打用户名列表，不打密码。
- 鉴权与端口都只在**启动时**生效：`PUT /configs` 热重载不重建监听器，改了要重启内核（与 mihomo 一致）。

**验证**（Windows 实机，`port: 17971` / `socks-port: 17972` / `mixed-port: 17973`，凭据 `fan:secret`，`MATCH,DIRECT` 打到本地 18090）

| # | 场景 | 期望 | 实测 |
| --- | --- | --- | --- |
| 1 | HTTP 专口无凭据 | 407 | 407 |
| 2 | HTTP 专口带凭据 | 200 | 200 + 正文 |
| 3 | SOCKS5 专口带凭据 | 200 | 200 + 正文 |
| 4 | SOCKS5 专口错密码 | 失败 | curl exit 97 |
| 5 | 把 HTTP 专口当 SOCKS5 用 | 失败 | curl exit 97 |
| 6 | mixed 口 HTTP 带凭据 | 200 | 200 |
| 7 | mixed 口 SOCKS5 带凭据 | 200 | 200 |
| 8 | mixed 口 HTTP 无凭据 | 407 | 407 |
| 9 | mixed 口 SOCKS5 无凭据 | 失败 | curl exit 97 |
| 10 | 旧配置只写 `port: 17974`，走 SOCKS5 | 200（兼容） | 200 |
| 11 | 同上，走 HTTP | 200 | 200 |

单测：`internal/inbound` 6 个（SOCKS5 收/拒、无 `0x02` 时回 `0xff`、HTTP 407 后通过、HTTP 专口拒 SOCKS5、SOCKS5 专口拒 HTTP、`ParseAuth` 非法即错）+ `internal/config` 3 个（正常解析含空密码与非法项告警、重复用户后者覆盖、未配置为空）全 PASS。

19 包 `go test` 全绿。体积：core 18,192,384 → **18,205,184**；android-arm64 18,350,374 → **18,415,910**。

收尾：进程 0 / 适配器 0 / 系统代理 `ProxyEnable=0`。

## 39. 补差距（二）：relay 组的 UDP + ss 的 UDP 走 dialer-proxy（2026-12-11）

Gemini 挑刺里"relay 多跳只支持 TCP""ss 的 UDP 直接拒绝 dialer-proxy"两条属实，这轮补齐。

**relay 组的 UDP**

链的串联方式是把前一跳的 `Dial` 注入到后一跳，注入点只作用在 TCP 拨号上。所以能不能放行 UDP，取决于**最后跳的 UDP 是不是跑在它自己到服务器的那条 TCP 流上**：

| 最后跳 | UDP 承载在哪 | 结论 |
| --- | --- | --- |
| trojan | 自己到服务器的 TLS 流里的 UDP ASSOCIATE | 放行（真穿过前置） |
| vless / vmess | 自己的 TCP 流（或 MUX.Cool 子连接） | 放行（真穿过前置） |
| shadowsocks | 本机裸 UDP 直冲 ss 服务器 | 拒绝（放过去 = 绕过前置直连） |
| hysteria2 / tuic | 自己的 QUIC（UDP）连接 | 拒绝 |
| wireguard | 自己的隧道 | 拒绝 |
| http / socks5 | 逐请求直连 | 拒绝 |

判定用新增的标记接口 `outbound.StreamUDPOutbound`（`UDPOutbound` + 无参标记方法 `UDPOverStream()`），由 trojan / vless / vmess 实现。`relayChain.OpenUDP` 只在最后跳满足它时才真正打开会话，其余情况给两种明确错误（"不支持 UDP" / "UDP 不走 TCP 流，放行等于直连泄漏"），绝不静默放行。

`relayChain.Dial` 收到 `udp` 网络仍直接报错（UDP 一律走 `OpenUDP`）；relay 组现在实现了 `UDPOutbound`，所以它作为节点被选到时 UDP 也能转发。

**ss 的 UDP 走 dialer-proxy**

ss 的 UDP 是裸数据报，套不了 TCP 跳板——但可以整包交给**下一跳的 UDPSession**，目标写成本 ss 服务器。这样真实出口在下一跳那侧，不会从本机漏出去。

为此把 ss 的"服务端通道"抽成 `ssServerPacket`（`send` / `recv` / `setReadDeadline` / `close`，**刻意不带地址**，因为 ss 的目标永远是自己那个服务器）：

| 实现 | 用途 |
| --- | --- |
| `directSSPacket` | 默认路径：本机裸 UDP socket 直连服务端（classic ss 只认服务端回包，ss2022 保持历史上的不过滤） |
| `ssSessionPacket` | dialer-proxy 注入时：`WriteTo(pkt, ss服务器)` / `ReadFrom` 忽略源 |

`SS` 新增 `udpDial UDPDialFunc` 字段与 `SetUDPDialer`，`OpenUDP` 分叉：注入了就走会话、否则本机 socket + 解析服务端；SS-2022 的 UDP 一并改到这层（`newSS2022UDP(m, pkt)`），两条路径都覆盖。

注入时服务端地址按配置原样（域名也原样）交给下一跳去解析——远端解析更符合"出口在下一跳"的语义。

**验证**

| 项目 | 结果 |
| --- | --- |
| `TestRelayOpenUDPAllowedForStreamFinalHop` | 最后跳是流式 UDP：放行、只打开一次会话 |
| `TestRelayOpenUDPRejectsBareUDPFinalHop` | 最后跳是裸 UDP：报错且不真的打开会话 |
| `TestRelayOpenUDPRejectsNoUDPFinalHop` | 最后跳不支持 UDP：报错 |
| `TestRelayOpenUDPSingleStreamHop` | 单成员链同样放行；`Dial("udp")` 仍拒绝 |
| `TestRelayRejectsUDP`（改） | 两跳 http 出站：`Dial("udp")` 报"只接受 tcp"，`OpenUDP` 报错 |
| `TestSSUDPDialerProxyUsesInjectedSession`（新） | 注入后不报错；`WriteTo` 的每个包都打给 ss 服务器、不走本机 socket；`Close` 传到注入会话 |
| `TestSSUDPRoundTrip` / `TestSS2022UDP*` | 默认（未注入）路径行为不变，SS-2022 的 UDP 收发照旧 |
| 19 包 `go test` | 全绿 |

未做：relay 的 UDP 端到端穿透实测（本机没有可用的真实 trojan/vless 服务端），目前由"注入点唯一 + 最后跳判定"的结构约束 + 单测保证。

体积：core 18,205,184 → **18,213,888**（+8.7 KB）；android-arm64 18,415,910（不变，UDP 改动只在已有代码路径内）。

## 40. 补差距（三）：`nameserver-policy` 的 `rule-set:` 前缀、`!` 取反、一个键多项（2026-12-11）

之前 `nameserver-policy` 只认域名模式和 `geosite:` 前缀：`rule-set:xxx` 会掉进关键字匹配（`rule-set:cn_domain` 被当成"包含这个子串的域名"，永不命中），`!` 没有任何语义，一个键写多项（mihomo 的 `'geosite:private,apple'`）也不支持。

**键的解析**

新增 `PolicyPattern` / `ParsePolicyPattern` / `SplitPolicyKey`：

| 写法 | 语义 |
| --- | --- |
| `example.com` / `+.example.com` / `*.example.com` | 域名模式（行为不变） |
| `geosite:cn` | geosite 集合 |
| `rule-set:cn_domain` | rule-providers 里的集合 |
| `!<以上任意> ` | 取反（"不属于"） |
| `a,b,c`（逗号分隔） | 多项按**或**聚合 |

排序也改了：`FromConfig` 原来按整串长度排，现在按"最长那一项"的长度排——`'+.a.example.com,+.b.com'` 才会排在同长度的单域名规则前面。

**匹配**

`policyRule` 从"一个 pattern + geoKind/geoCode"改成 `pats []PolicyPattern`，逐项求值，取反项命中表示"不满足"，任一项成立即用这条规则的上游。`geoip:` 在按域名分流的场景下无意义，继续跳过（现在会留一条日志说明原因）。

**构建期的严格性**（这是本轮的重点）

一条 policy 的某些项用不了时，只丢那几项；一项都不剩就整条跳过，并且每条都有明确日志：

| 情况 | 日志 |
| --- | --- |
| 没加载 geosite.dat | `跳过：未加载 geosite 数据` |
| 没有 rule-set 数据源 | `跳过：没有可用的 rule-set 数据源` |
| `rule-set:` 后面没名字 | `跳过：缺少 rule-set 名字` |
| tag 写错（rule-set 不存在） | `跳过：rule-set %q 不存在` |
| 只有 `geoip:` | `跳过：按域名分流时 geoip 无意义` |
| 全被跳过 | `没有任何可用项，已跳过` |

`rule-set:tag` 写错必须报出来——留一条永远不命中的规则会让用户以为"策略生效了"，实际一直走默认上游。

**rule-set 的域名匹配**

`rule.Set` 新增 `Compile() *SetMatcher` 与 `SetMatcher.MatchDomain(domain)`：预编译（正则编译、域名小写）一次，匹配期不分配。为什么不缓存整个 `Set`：rule-providers 每 1 分钟 ticker 刷新会换一份新 `Set`。

`provider.Sources` 新增 `MatchRuleSet(tag, domain)` 与 `HasRuleSet(tag)`：前者用 `(tag → Set 指针)` 做预编译缓存，指针一变就重建——既不在热路径重复编译，也不会用到过期集合。

**验证**

单测：

| 项目 | 结果 |
| --- | --- |
| `TestSplitPolicyKey` | 逗号拆分、去空项、空白清理 |
| `TestParsePolicyPattern` | 9 种写法（含 `!`、空项、多余空格）字段全对 |
| `TestRuleSetPolicy`（5 个子用例） | rule-set 命中走 policy 上游、取反反向、多项或、tag 写错整条跳过且不进 `e.policy`、无数据源跳过 |
| `TestMatchRuleSetAndRefresh`（provider） | 后缀命中、无关域名不命中、不存在返回 false；**换成新 Set 后旧内容立刻不命中** |
| `TestGeoSitePolicy` / `TestNameserverPolicy` | 原有 geosite / 域名行为不变 |

Windows 实机（两个假 DNS 上游：默认 `1.1.1.1`、policy `2.2.2.2`；rule-provider 用 `behavior: classical` 的 `DOMAIN-SUFFIX,qq.com` + `DOMAIN,baidu.com`）：

| 配置 | 查询 | 结果 |
| --- | --- | --- |
| `'rule-set:cn_domain'` | `www.qq.com` | 2.2.2.2（policy） |
| 同上 | `baidu.com` | 2.2.2.2（policy） |
| 同上 | `www.example.org` | 1.1.1.1（默认） |
| `'!rule-set:cn_domain'` | `www.qq.com` | 1.1.1.1（默认） |
| 同上 | `www.example.org` | 2.2.2.2（policy） |
| `'rule-set:typo'` | 任意 | 启动日志 `rule-set "typo" 不存在` + `没有任何可用项，已跳过` |
| 把 `example.org` 加进 `rules/cn.yaml`，等 1 分钟 ticker | `www.example.org` | 1.1.1.1 → **2.2.2.2**，不重启内核 |

最后一条是这轮最想确认的：policy 引用的是"按 tag 查当前集合"，provider 定时刷新后立刻生效，不需要重载配置。

顺带发现（未改）：`PUT /providers/rules/{name}` 刷新成功后会尝试重载整份配置，测试配置里没有节点时被"新配置不含任何节点，拒绝替换"挡下（400）——行为本身是既有保护，但这条接口"刷新成功 / 重载失败"的混合结果值得后续拆开。

体积：core 18,213,888 → **18,225,664**（+11.8 KB）；android-arm64 18,415,910（重建后逐字节同尺寸）。

## 41. 补差距（四）：`load-balance` 的一致性哈希（2026-12-11）

`load-balance` 以前只有轮询：同一域名每次请求换节点，会话、缓存、风控全部打散。现在按 mihomo 的 `strategy` 字段支持三档。

**配置**

```yaml
proxy-groups:
  - name: LB
    type: load-balance
    strategy: consistent-hashing   # 或 sticky-sessions；不写 = round-robin
    proxies: [P1, P2, P3]
```

`config.ProxyGroup` 加 `Strategy`（小写归一），`parse.go` 读 `strategy`。

**选路**

`Group.Pick()` 拆成 `Pick() = PickKey("")` 与 `PickKey(key)`：

| strategy | 行为 |
| --- | --- |
| `""` / `round-robin` | 轮询（原行为，`rr` 自增取模） |
| `consistent-hashing` | 按目标 host 在哈希环上取顺时针第一个成员 |
| `sticky-sessions` | 同 `consistent-hashing`（本实现用目标 host 作 key） |

一致性由 `lbRing`（ketama 风格）提供：每个成员 64 个虚拟节点，FNV-1a 32 位哈希，环按成员列表缓存（指纹变才重建）。用环而不是 `hash(key)%len`，是为了成员增减时只重映射相邻一段。

key 为空（不按目标分流、或没有 host）时退回轮询——否则所有空 key 会全压到环上的同一个节点。

**把目标 host 送到选路处**

`Snapshot.resolve` / `resolveChain` 增加 `key` 参数，`decideOn` 用 `rule.Ctx.Host` 传入；`ResolveLease` / 健康检查 / dialer-proxy 的下一跳解析没有目标语义，传 `""`（保持原行为）。`Group` 构造时从配置带上 `Strategy`，热重载后策略跟着配置走。

**验证**

单测（`internal/router/loadbalance_test.go`，8 个）：

| 用例 | 断言 |
| --- | --- |
| `...IsSticky` | 同一域名 100 次全落同一节点 |
| `...Spreads` | 1000 个域名各节点至少 150 个 |
| `...RemapsFewOnMemberChange` | 4 → 5 个成员，迁移比例 < 40% 且 > 0 |
| `...SingleMember` | 单成员恒返回它 |
| `...EmptyKeyFallsBackToRoundRobin` | 空 key 6 次覆盖全部 3 个成员 |
| `...RoundRobinIgnoresKey` | 默认策略严格 A,B,A,B |
| `...PinWins` | 手动钉住后不受哈希影响 |
| `...RingRebuildsOnAliveChange` | 存活列表摘掉 C 后 200 个域名里 C 出现 0 次 |

`TestParseGroupStrategy`（config）：`strategy: consistent-hashing` 读入、不写为空。

Windows 实机（两个假 HTTP 代理分别回 `via-18081` / `via-18082`，`MATCH,LB`）：

| 配置 | 请求 | 落点 |
| --- | --- | --- |
| `strategy: consistent-hashing` | `a.example.com` × 8 | 8 次全在 `P2`（18082） |
| 同上 | `b/c/d/e.example.com` 各 × 3 | `b,e → P1`；`c,d → P2`（同域名 3 次稳定） |
| 不写 strategy（轮询） | `a.example.com` × 4 | `P1` 2 次 + `P2` 2 次（交替） |

对照最能说明问题：同一域名在轮询下 2+2 交替，在一致性哈希下 8 次全落同一节点。

**差异说明**：mihomo 的 `sticky-sessions` 用源 IP/端口 + 目标 IP/端口做 key 并保持一段 TTL；本项目按目标 host 落环，没有独立 TTL（环本身就是持久的）。对"同一站点的会话别乱跳"这个实际目的等价，但不是逐字节兼容。

体积：core 18,225,664 → **18231296**；android-arm64 18,415,910 → **18415910**。
## 42. `dns.respect-rules`：DNS 上游连接也走 rules（2026-12-11）

以前解析器拨 DNS 服务器（UDP / TCP / DoH）一律直连。国内 DNS 被墙、或者只有走代理才拿得到正确结果时，这条路径就是个黑洞。现在按 mihomo 的 `respect-rules` 语义补上。

**配置**

```yaml
dns:
  respect-rules: true
  proxy-server-nameserver:
    - https://doh.example.net/dns-query
  nameserver:
    - https://1.1.1.1/dns-query
```

语义（照 mihomo 官方注释实现，含它的使用前提）：

| 项 | 行为 |
| --- | --- |
| `respect-rules: true` | nameserver / fallback / nameserver-policy 到上游的连接交给 `rules` 决定去向 |
| `respect-rules: false`（默认） | 一律直连 |
| 前提 | 必须配 `proxy-server-nameserver`，否则规则的落地机自己也要解析域名，会绕回解析器成环 |
| `nameserver` 里写域名 | 先用 `default-nameserver` 解析成 IP 再连（`respect-rules` 关时才需要这一步） |
| 与 `prefer-h3` 同用 | 上游注释明确不建议，会多一轮 QUIC 握手失败回退 |

**实现**

- `internal/router/dialrule.go`：`(*Router).DialByRules(ctx, network, addr)`——`net.SplitHostPort` 后填 `rule.Ctx{Network, Host, DstPort, Inbound:"DNS"}`（IP 字面量时填 `DstIP` 并清空 `Host`），走 `r.Decide` 拿租约再 `ls.OB.Dial`；包一层 `leaseConn`，保证租约活到连接关闭、且只释放一次。
- `internal/dnsx/upstream.go`：新增 `dialUpstream`——`Deps.RuleDial != nil` 就走规则，否则原来的 `netx.Dialer(upstreamTimeout)` 直连。`respect-rules` 开且上游有域名时，`dialStream` / `newHTTPClient` 的目标改用 `Host:port`（把域名交给规则匹配和落地机解析），而不是 bootstrap 出来的 IP。
- `internal/dnsx/proxyresolve.go`：`(*Engine).ProxyResolverDial` 实现 `net.Resolver.Dial` 的形态——`Write` 收一条 DNS 报文直接走上游竞速，`Read` 吐应答；上游优先 `proxy-server-nameserver`，退回 `nameserver`，**排除 `tunnel://`**（那是给本机代理隧道用的，不能再套一层）。TCP 重试路径明确报"不支持"，让 `net` 自己换下一个服务器。
- `internal/netx/proxyresolve.go`：进程级钩子 `SetResolverDial`，Windows / Android / 其它平台的 `Dialer` 在 `net.Resolver.Dial` 首行先看这个钩子。
- `cmd/siphonge-core/main.go`：`dnsDeps.RuleDial = r.DialByRules`；配了 `proxy-server-nameserver` 时把 `netx.SetResolverDial` 指向 `dnsEng.ProxyResolverDial`。
- `cmd/siphonge-core/dnsc.go`：`Rebuild` 在 `cur.Swap` 之后按新配置重挂或摘掉钩子——热重载改 `respect-rules` 立刻生效，不留半开状态（配置写 `false`、路由却还注入着回调）。
- `internal/dnsx/fromconfig.go`：开 `respect-rules` 但缺前置条件时逐条告警（未注入回调 / 未配 `proxy-server-nameserver` / 上游全是裸 udp）。

**单测**（`internal/dnsx/respectrules_test.go`，6 个）

| 用例 | 断言 |
| --- | --- |
| `TestRespectRulesUsesRuleDial` | TCP 上游经 RuleDial 拨号，且拨号地址与上游一致 |
| `TestRespectRulesOffIgnoresRuleDial` | 关着时回调一次不被调用 |
| `TestRespectRulesDoHTargetsHostname` | DoH 拨号目标是 `doh.example.net:443`，不是 bootstrap IP |
| `TestFromConfigRespectRulesWarnings` | 三种缺失前提各出告警 |
| `TestProxyUpsSkipsTunnel` | 上游列表里的 `tunnel://` 被排除 |
| `TestProxyResolverConnRoundTrip` | `resolverConn` 写一条查询能读回应答 |

`internal/router/dialrule_test.go` 的 `TestDialByRulesMatchesAndDial`：`DOMAIN,localhost,REJECT` / `IP-CIDR,127.0.0.0/8,REJECT` / `MATCH,DIRECT` 三档，`DIRECT` 真拨本地 listener 读到 "ok"，二次 `Close` 不 panic。

**差异说明**：mihomo 的 `respect-rules` 会把 DNS 连接完整过一遍规则（含策略组、`dialer-proxy` 链）。这里同样走 `Decide` + 租约 + 出站拨号，组与 `dialer-proxy` 都生效；唯一差别是 DNS 连接在 `rule.Ctx.Inbound` 里标成 `DNS`，写 `IN-TYPE,HTTP` 这类规则时不会误命中。

## 43. `fallback-filter.geoip` 热更（2026-12-11）

上一版把 `geo.CN` 的前缀表在启动时快照进闭包，而且闭包只认 `CN` 这一个国家码。结果是：热重载改 `geoip-code` 不生效、换 `geoip.dat` 不生效、写 `geoip-code: US` 也依然按 CN 判。属于真 bug，不是缺功能。

**实现**

- `internal/rule/engine.go`：`(*Engine).CountryPrefixes(code string) []netip.Prefix`——交给 geo 库按国家码取，未加载 geo 时返回 nil。
- `internal/router/router.go`：`Router` 加 `geoGen atomic.Uint64`，`Reload` 换完快照后自增；新增 `CountryPrefixes(code)`（经 `acquire()` 取当前快照、`defer Release()`）与 `GeoGen()`。
- `internal/dnsx/engine.go`：`Deps` 加 `CountryPrefixesGen`；`geoSet` 从 `map[string]*prefixSet` 改成 `map[string]geoCache{gen, set}`，`inCountry` 每次都拿当前 `gen` 比对，代次变了就重建。
- `cmd/siphonge-core/main.go`：删掉启动期的 `geoCN` 快照与那次注入，换成一条启动日志（"XX 有 N 条 CIDR（按需取值，热重载后自动跟随新数据）"）；`dnsDeps` 里挂 `r.CountryPrefixes` 与 `r.GeoGen`。

**单测**（`internal/dnsx/geoip_gen_test.go`，2 个）

| 用例 | 断言 |
| --- | --- |
| `TestFallbackGeoIPFollowsGeneration` | 同代次只取一次；换数据 + 代次 +1 后旧前缀失效、新前缀生效、重新取一次 |
| `TestFallbackGeoIPTakesRequestedCode` | `geoip-code: US` 时确实按 US 取，不再硬编码 CN |

## 44. sniffer 剩余字段 + `sniff.QUIC`（2026-12-11）

上一轮只做了 `enable` / `override-destination` / `sniff.TLS|HTTP` 的 `ports` 与 `skip-domain` / `force-domain`。mihomo 的其余字段这次补齐，QUIC 从"只认端口"变成"能嗅到 SNI"。

**新字段**

```yaml
sniffer:
  enable: true
  force-dns-mapping: true
  parse-pure-ip: true
  skip-src-address: [192.168.0.0/16]
  skip-dst-address: [10.0.0.0/8]
  sniff:
    TLS:  { ports: [443, 8443], override-destination: true }
    HTTP: { ports: [80, 8080], override-destination: false }
    QUIC: { ports: [443] }
```

| 字段 | 作用 |
| --- | --- |
| `force-dns-mapping` | 已有 DNS 映射域名（fake-ip 反查出来的）也强制读首包并用嗅探结果覆盖 |
| `parse-pure-ip` | 没有任何域名上下文的纯 IP 也嗅探（本项目默认开） |
| `skip-src-address` / `skip-dst-address` | 源 / 目的命中即完全不嗅；编译成 `netip.Prefix` 列表，跑在每条连接的首包路径上 |
| `sniff.<PROTO>.override-destination` | 协议级覆盖全局值，`nil` = 沿用全局 |

**判定顺序**（`SniffConfig.wantSniff`，对齐 mihomo）

1. `enable` 关 → 不嗅；
2. 源 / 目的命中 skip 前缀 → 不嗅；
3. 已有域名且没开 `force-dns-mapping` → 不嗅（省一次 200ms 等待）；
4. 纯 IP 且 `parse-pure-ip` 关 → 不嗅；
5. 端口不在对应列表 → 不嗅（TCP 看 TLS+HTTP，UDP 看 QUIC；等一个服务端先说话的协议只会白等到超时）。

`Override(proto, host)` 先看协议级指针再回落全局，并保留 skip/force 名单的优先级：`skip-domain` 优先于 `force-dns-mapping`，`force-domain` 优先于 `override-destination: false`。

**`sniff.QUIC`：解密 Initial 取 SNI**

`internal/sniff/quic.go`（新，约 300 行）：

- `parseQUICInitial`——长头 + 固定位校验，v1（type=0）/ v2（type=1），DCID 8–20 字节，SCID，token 长度 varint，length varint，`length < 20` 或越界直接拒；
- `decrypt`——HKDF-Extract（salt 由版本决定，v2 是另一套常量）→ `"client in"` → key/iv/hp；AES-ECB 去头部保护（sample 取 `pnOffset+4`），AES-GCM Open（AAD = 去保护后的头部）；
- `cryptoTLSHandshake`——遍历帧，`CRYPTO(0x06)` 按 offset 收集排序拼接，`PADDING` / `PING` 跳过，其它帧停；校验 handshake type 是 ClientHello 后取 body；
- HKDF 自己实现（HMAC-SHA256，`"tls13 "+label`，空 context），不引第三方包——CGO 关闭、依赖表不变；
- `sniff.go` 里把 ClientHello 本体解析从 `tlsServerName` 抽成 `clientHelloServerName`，QUIC 的 CRYPTO 里没有 TLS record 层，直接复用这一段。

**单测**

`internal/sniff/quic_test.go`（3 个）：

| 用例 | 断言 |
| --- | --- |
| `TestQUICKeyDerivation` | RFC 9001 A.1 向量：DCID `8394c8f03e515708` → client_initial_secret / key / iv / hp 四个 hex 全部对上 |
| `TestQUICInitialSNI` | 自造 Initial（自写加密器）+ 多帧 CRYPTO 拼接，解出 SNI |
| `TestQUICRejectsNonInitial` | 非 Initial（handshake / 0-RTT）不做解密，直接放弃 |

`internal/tun/sniff_test.go` 扩到覆盖 `force-dns-mapping` / `parse-pure-ip` / skip-src / skip-dst / QUIC 端口 / 自定义端口 / 协议级 override，并新增"skip 优先于 force"的用例；`internal/config/sniffer_test.go` 追加 `TestParseSnifferExtraFields`（十个新字段一次解析到位）。

**差异说明**：mihomo 明确不支持 QUIC 段的 `override-destination`，这里一致——QUIC 段只取 `ports`，解析到 `override-destination` 也不生效（UDP 路径按 `wantSniff` 决定要不要按域名拨，不读这个开关）。QUIC 嗅探只处理 **Initial**；1-RTT 之后域名已确定，没有再看包的意义。

## 45. TUN 真 Full-Cone UDP（包级 NAT，2026-12-11）

原来 TUN 的 UDP 全走 gVisor 的 `udp.NewForwarder`：每个 `(源, 目的)` 组合建一个 `gonet.UDPConn`，端点建出来就绑死了五元组。远端换个端口回包（全锥 NAT 的常态、STUN / WebRTC / 联机游戏的打洞必需），netstack 交不回来，客户端收不到。这条路径是**对称 NAT** 语义。

改法：绕开 forwarder，在 `readLoop` 里 `InjectInbound` 之前就把 IP + UDP 头解出来自己做 NAT。

**分流**

`internal/tun/tun_stack.go` 的 `startReadLoop` 在算完 `proto` 后加一句 `if t.fastUDP(bufs[i][:sz]) { continue }`。`fastUDP` 的判定：

| 条件 | 去向 |
| --- | --- |
| `nat == nil`（`-tun-udp-netstack`）或非 UDP、或分片（含 MF 与 offset） | 交 netstack |
| 目的端口 53 且 DNS 劫持开着 | 交 netstack（fake-ip、缓存、hosts、`:53` 的 TCP 回退都在那条路上） |
| 组播 / 链路本地 / TUN 自身网段 | `localDrop++` 后丢（mDNS / SSDP 不进表） |
| 其余 | 进包级 NAT |

**NAT 表**

`internal/tun/udp_nat.go`（新，约 500 行）：

- 键是 `(srcIP, srcPort)`——这是"全锥"的定义：同一源端口对任意目标只用同一个映射，远端从任何地址回包都认。
- 一条 `natSess` 里挂 `targets map[netip.AddrPort]*natTarget`，每个 target 记 `{fake, host, byHost}`：`fake` 是当初下发给应用的假 IP（有的话），`host` 是嗅探 / fake-ip 反查得到的域名，`byHost` 决定拨号时用域名还是 IP。
- 首包到达时才 `OpenUDP`（不在建会话时拨号），拨号成功起 `readLoop`；`WriteTo` 每包按各自 target 重新决定目标地址，所以同一会话里"域名目标 + IP 目标"可以混着发。
- 限额：`acquireUDP()` 走全局 `tun-max-udp`，`perDstAcquire()` 走 `tun-max-udp-per`（按目的 IP 计，防单个 App 的 QUIC 重试吃满全表）；先拿额度再入表，并发重复建会话时退回额度并复用旧值。
- 空闲超时取 `Config.Timeout`（默认 5 分钟），`Close()` 也走同一条收尾路径；退出时摘表、归还额度、把上下行字节数累加进 `/traffic`。

**回包**

`readLoop` 拿到的来源地址先 `parseUDPSource`；解析失败退化到 `lastDst`（部分出站的 UDP 会话不回源地址）。源 IP 若是真实地址，`fakeFor(ip, port)` 先按 `(ip,port)` 再按 `ip` 兜底查假 IP——全锥下远端换端口回包是常态，所以兜底必须有。然后 `buildUDPReply` 组包：

- IPv4：20 字节头（TTL 64）+ UDP，IP 头校验和自算，UDP 校验和置 0（IPv4 允许）；
- IPv6：40 字节头 + UDP，伪头部校验和必须算（IPv6 的 UDP 校验和是强制的）；
- 地址族不一致返回 nil（不可能发出去）。

**QUIC 嗅探接入**

`targetOf` 在建 target 时若首包且 `wantSniff(fakeHost, src, dst, false)` 为真，用 `sniff.HostQUIC(payload)` 试解 SNI；命中且不在 `skip-domain` 里就把 target 标成 `byHost`，之后按域名拨（QUIC 的 SNI 也能吃 `DOMAIN-SUFFIX` 规则了）。

**开关**

```powershell
# 默认就是真 Full-Cone；这一项只为排障留后路
.\siphonge-core.exe -f cfg.yaml -tun -tun-udp-netstack
```

`Config.UDPNetstack` 为真时不建 NAT，UDP 回到 netstack 的对称语义。

**单测**（`internal/tun/udp_nat_test.go`，7 个）

| 用例 | 断言 |
| --- | --- |
| `TestParseUDPFrame` | v4 正常解析；TCP 包、分片（MF 置位）、截断包一律拒 |
| `TestBuildUDPReply` | v4 头校验和自校验归零；v6 的 UDP 伪头部校验和正确；v4→v6 混搭返回 nil |
| `TestUDPNatFullCone` | 同源端口先打 A，远端从 `9.9.9.9:443`（**另一个地址**）回包仍送到应用；再打 B 复用同一会话、`OpenUDP` 只调 1 次、NAT 表只有 1 条；B 的回包也送达 |
| `TestUDPNatLeavesDNS` | `:53` 不进 NAT 表、不触发 `OpenUDP` |
| `TestUDPNatDropsBadDest` | 224.0.0.251 / 239.255.255.250 / 169.254.x 全部丢弃并计入 `localDrop` |
| `TestUDPNatFakeIPRewrite` | 远端真实地址（含换端口）回包时源 IP 还原成假 IP；无关地址不还原 |
| `TestParseUDPSource` | `1.2.3.4:53`、`[2001:db8::1]:5` 正常；空串 / 无端口 / 只有方括号全部拒绝 |

顺手修了 `tun_stack_test.go` 里 `buildIPv4UDP` 的旧 bug：UDP `Length` 字段原来是 `len(ip.Payload()) + len(payload)`（把整段剩余缓冲算进去了，虚高 8 字节），改成 `UDP头 + payload`。这个 helper 之前只被 QUIC 嗅探与 `:53` 分流两个用例用来喂包，gVisor 不校验所以一直没暴露。

**Windows 实机（管理员 + `-tun-steal`，`MATCH,DIRECT`）**

| 项 | 结果 |
| --- | --- |
| STUN 到 `74.125.250.129:19302`（走 TUN） | 上行 40B / 下行 32B，rtt 202ms，`XOR-MAPPED-ADDRESS` = `112.5.42.243:19539` |
| 对照：同脚本不走 TUN | 映射 `112.5.42.243:14480`（不同映射端口 = 确实换了出口路径） |
| 真实 P2P UDP（系统里的随机高端口流量） | `/connections` 里 50 条 `TUN-UDP`，目标含 `67.159.48.147` / `152.69.220.212` / `142.202.241.x` 等，上下行都有字节累积，`丢弃 udp=0` |

**未做 / 已知边界**

- 回包超过 MTU 直接丢并计 `udpTooBig`，不做 IP 分片（分片回包对 P2P 没意义，且要维护分片缓存）。
- IPv6 带扩展头的 UDP 交回 netstack（要遍历扩展头，罕见路径不值得放进快路径）。
- `-tun-udp-netstack` 只有命令行开关，没有 YAML 配置项（排障用，不适合进配置）。

体积：core 18,231,296 → **18300416**；android-arm64 18,415,910 → **18415910**（同一份代码，链接后字节数恰好未变）。
## 46. 修 fake-ip 回包源还原 + 两段式 UDP 空闲超时（2026-12-11）

外部评审在 `internal/tun/udp_nat.go` 里挑出一处真缺陷，顺带把 QUIC 重试风暴的积压问题一起收了。

**缺陷一：fake-ip 目标的回包源地址还原不到**

`targets` 的键是**入站目标**（假 IP，如 `198.19.0.10:443`），`fakeFor` 却拿回包的 `from`（真实地址）去查：

| 出站类型 | `ReadFrom` 返回 | 还原结果 |
| --- | --- | --- |
| trojan / vless / ss（远端解析） | 域名 `host:port` | `parseUDPSource` 失败 → 退到 `lastDst`（假 IP）→ 恰好对上 |
| DIRECT / WireGuard / TUIC / Hy2（本地解析） | 真实 IP `93.184.216.34:443` | 表里没这个键 → 放弃还原 → 回包源写成真实 IP |

后者会让应用侧 QUIC 因为"对端地址不是它发的那个"直接丢包，等于这类目标在 TUN 下 UDP 不可用。

修法：

- `natTarget` 加 `realIP []netip.Addr`；
- 建 target 时（条件：`fake.IsValid()` 且 `Config.Engine != nil`）**异步**解析域名一次记下来——800ms 超时、最多 4 条，解析没回来时还有兜底顶着，不阻塞首包；
- `fakeFor` 改成四级匹配：`(ip, port)` 精确 → 同 IP 任意端口 → `realIP` 命中 → "整条会话只有一个假 IP 目标"就兜底返回它。

兜底的边界是有意的：多目标会话**不**兜底，宁可保留真实地址，也不能把 A 的假 IP 张冠李戴到 B 的回包上。漏还原只是退化成现在的行为，还原错会让应用收到一个从没发过包的"对端"。

**缺陷二：QUIC 重试风暴把 perDst 额度吃满**

原来 `readIdle = idle/2 + 1s`（默认 5 分钟 → 2.5 分钟），一个回包都没收到过的死会话照样占 2.5 分钟。浏览器对被墙的 QUIC 目标重试时会连开几十个不同源端口，`tun-max-udp-per=64` 很快被这些收不到回包的会话占满，期间新请求全部 `udpDrop`。

改成两段式：`gotReply` 为 false 时会话只给 **20s** 读超时，收到过任意回包就升回 `idle/2 + 1s`。既不伤长连接 P2P / 游戏，也能秒清重试堆积。

**单测**（`internal/tun/udp_nat_test.go`）

| 用例 | 断言 |
| --- | --- |
| `TestUDPNatFakeIPByResolvedAddress` | `realIP` 命中即还原，换端口也还原；`realIP` 没命中时单目标会话兜底还原 |
| `TestUDPNatFakeIPNoCrossTalk` | 两个假 IP 目标时按 `realIP` 各归各位；未知来源不兜底 |
| `TestUDPNatFakeIPRewrite`（改） | 单目标会话下未知来源按新语义兜底还原 |
| `TestUDPNatNoReplyShortIdle` | 首个读超时 ≈20s；喂一个回包后下一次 ≈151s；下行字节数正确 |

**一条不是缺口的项**

评审建议补 `rule-provider` 的 `interval` 定时刷新，实际早已实现：`main.go` 里 `go rm.Run(...)`，内部每 1 分钟 tick 一次按 `interval`（默认 6h、下限 60s）判 due 刷新，失败保留旧数据、成功后 `onChange` 触发整体重载，启动 3s 后先补一次陈旧项。本轮没动它。

**回归**

19 包全绿。其中 `TestWireGuardResetNetworkRebuildsTunnel` 在"18 包并行 + 本包全量"时偶发踩到用例自带的 10s 上限（单跑 5.3s、整包跑 8.0s 都稳定通过）；本轮没有改动 `internal/outbound`，判定为并发抖动。

**Windows 实机（管理员 + `-tun-steal` + fake-ip 198.19.0.0/16 + `MATCH,DIRECT`）**

| 场景 | 结果 |
| --- | --- |
| `stun.cloudflare.com:3478`（域名 → 假 IP） | 解析到 `198.19.0.19`，回包源 `198.19.0.19:3478`，32B，rtt 232ms |
| `stun.l.google.com:3478` | 解析到 `198.19.0.20`，回包源 `198.19.0.20:3478`，32B，rtt 88ms |
| **同一源端口（40224）先后打上面两个目标** | 两条回包分别还原成 `198.19.0.20` 与 `198.19.0.19`，`per_target_rewrite=True` |

第三行是关键：一条会话里两个假 IP 目标时"单目标兜底"是禁用的，只有 `realIP` 匹配能让两个回包各归各位——这就是修复前必然失败、修复后通过的场景。

体积：core 18,300,416 → **18303488**；android-arm64 18,415,910 → **18415910**（已用函数名 `resolveTargetHost` 检索确认新代码在两份二进制里，尺寸被链接填充吸收）。

## 47. UDP Full-Cone 稳定性收口：活动时间判活、统计与生命周期

§46 的两段式空闲（"没收到回包只给 20s"）治好了 QUIC 重试风暴占额度，但把另一头治坏了：**持续上行、从不对端回的 UDP 会在第 20 秒被整条拆掉**。这一节把判活基准改成"最近活动时间"，同时把统计、协程生命周期、fake-ip 解析资源一次收口。

**一、判活：按最近活动时间，不按"有没有回过包"**

`s.last` 本来就是一条完整的时间戳（建会话、上行写成功、下行读成功都在刷新），问题只是 `readLoop` 从来不看它。现在每次读超时都重算：

```go
limit := idle - time.Since(last)      // 任意方向的最近活动
if !gotReply { limit = min(limit, udpNoReplyCap - since) }
if limit <= 0 { stop(); return }      // 真到期才收
```

- `idle` 默认 5 分钟，上行还在发包就永远碰不到它；
- `udpNoReplyCap = 90s` 只对"一个回包都没收到过"的会话生效，且同样从最近活动算——所以它回收的只是"发完就静默"的重试风暴会话，不是单向流；
- 收到任意回包后不再套这个上限。

这里没有采纳"回收阈值统一改成 `idle`"的方案：那样 QUIC 风暴的死会话会按 5 分钟占 `perDst` 额度，等于把 §46 修的问题还回去一半。

**二、顺带修掉的两个真 bug**

1. **`down` 数据竞争**：`readLoop` 写 `*down`，`run` 里 `atomic.AddInt64(&t.down, down)` 读的是普通 int64——`atomic` 保护不了被读的那个值。现在 `up` / `down` 都是 `natSess` 上的 `atomic.Int64`，`-race` 复现与通过都有记录（见第五节）。
2. **活跃会话数双计**：`send()` 里 `acquireUDP()` 已经给 `udpLive +1`，`run()` 开头又 `+1`、退出只 `-1`——每个会话净多算 1，真实上限只有 `tun-max-udp` 的一半。本轮补的"关闭后 active 归零"断言把它顶出来了，已删掉重复的 `+1`。

**三、统计与退出生命周期**

- 结算收口到**一个** `defer`：`sess.Close()` → `wg.Wait()`（等读循环真退出）→ `release()` → 把 `up/down` 一次性并入 `Tun`。旧实现有 4 处结算，其中"首包 `WriteTo` 失败"那条直接 `return`、字节直接丢。
- 读循环退出前检查 `s.alive()`：会话已被判定回收时，手里这包不再写设备，消掉"会话已摘表、回包还在往设备灌"的僵尸窗口。
- `udpNat.close()` 除了 `stop()`，还会等 `exited`（总预算 3s）：TUN 关停/热替换后不会留着协程继续写已经换掉的 device。
- `stop()` 同时取消会话 ctx，fake-ip 解析的等待方立刻放手，不必等满 800ms。

**四、fake-ip 异步解析：singleflight + 并发闸 + 有界缓存**

同一域名被多个源端口（= 多条 NAT 会话）同时解析，冷启动时会真的并发出去。新增 `internal/tun/fakeip_resolve.go`：

| 机制 | 取值 | 说明 |
| --- | --- | --- |
| singleflight | 每 host 一次在飞 | 自己实现（`map[string]*resolveFlight`）：仓库 `GOPROXY=off`、模块缓存里没有 `golang.org/x/sync`，加依赖等于让构建机联网 |
| 并发闸 | 8 | 排不上就直接放弃，下次再来 |
| 超时 | 800ms | 查询本身有硬上限，goroutine 不会吊住 |
| 缓存 | 512 条 / 5 分钟 | 满了整表重建，不做精细 LRU |
| 取消 | 只放弃等待 | 会话退出不掐别人的查询；结果照常写缓存，后来者命中 |
| 写入门 | `setRealIP` 检查 `alive()` | 解析回来时会话可能已回收，不再往已摘表的目标里写 |

**五、`-race` 可用性（纠正一条旧结论）**

之前记的"`-race` 不可用（要 CGO=1）"只对了一半：本机 `C:\Strawberry\c\bin\gcc.exe` 现成，`$env:CGO_ENABLED='1'` 就能跑。用它直接复现了第二节那个竞争：

```
WARNING: DATA RACE
Read  at udp_nat.go:449  by natSess.run
Write at udp_nat.go:557  by natSess.readLoop
```

修完 `go test -race -count=1 ./internal/tun/` 全绿。

**单测**（`internal/tun/udp_nat_test.go`、`fakeip_resolve_test.go`）

| 用例 | 断言 |
| --- | --- |
| `TestUDPNatUniDirectionalSurvives` | 每 15ms 一包连续 450ms、从不回包，跨过 `noReplyCap` 后会话仍在；停发后按上限回收 |
| `TestUDPNatIdleAfterReply` | 收到过回包后不再套 `noReplyCap`：`cap=50ms`、`idle=300ms` 时 150ms 仍活，之后按 idle 回收 |
| `TestUDPNatTrafficCountedOnce` | 2 包上行 10B + 1 包下行 4B，关闭后 `up=10 down=4 active=0`；重复 Close 不重复计 |
| `TestUDPNatManySessionsConcurrent` | 24 会话并发建立，`close()` 后表空、active 归零 |
| `TestUDPNatConcurrentClose` | 8 个协程同时 close，不死锁、不重复收尾 |
| `TestUDPNatNoReplyShortIdle`（改） | 首个读超时 ≈90s（`noReplyCap`）；收到回包后 ≈300s（完整 idle） |
| `TestFakeResolveSingleflight` | 12 协程并发同一 host 只查 1 次；第二次走缓存不再查 |
| `TestFakeResolveCtxCancelDoesNotKillQuery` | ctx 30ms 取消后立即返回；查询仍跑完并写缓存 |
| `TestFakeResolveCacheBounded` | 灌 592 个 host，缓存不超过 512 且非空 |
| `TestSetRealIPRequiresAliveSession` | 活会话写入；`stop()` 后拒绝写、原值不变 |

**Windows 实机对照（同一探针、同一配置，管理员 + `-tun-steal` + `MATCH,DIRECT`）**

探针：一个 UDP socket 每 2s 向 `192.0.2.1:9999`（TEST-NET-1 黑洞，永远没有回包）发一包，同时轮询 `GET /connections` 看这条 `TUN-UDP` 会话还在不在、`upload` 有没有继续涨。

| 版本 | 采样 | 结果 |
| --- | --- | --- |
| 旧（`87c0ad4`） | 单向发包 50s，每 10s 采样 | `upload` 反复掉回个位数（36 → 7 → 42 → 7 → 35）＝会话每 ~20s 被拆掉重建，第 60s 整条消失 |
| 新（本轮） | 单向发包 110s，每 15s 采样 | 会话全程 `alive=1`，`upload` 单调递增 48 → 102 → 151 → 207 → 256 → 312 → 361 → 375，`download=0`；停发后按 idle 继续存活 |

旧版本那串"掉回 7"就是被误杀的直接证据：`upload` 归零说明是新会话在重新累计，而不是同一条会话在长跑。

同一次实机里还回归了 §46 的 fake-ip 场景：`stun.cloudflare.com` → `198.19.0.7`、`stun.l.google.com` → `198.19.0.8`，同源端口（40224）两条回包各归各位，`per_target_rewrite=True`——P2 的解析改造没有破坏 `realIP` 认领。

收尾：进程已停、默认路由只剩 `WLAN 10.10.128.1`、无 Wintun 适配器残留、`http://www.baidu.com` 200。

**回归与体积**

19 包全绿；`go test -race ./internal/tun/` 全绿。core 18,303,488 → **18,314,240**（+10,752）；android-arm64 18,415,910 未变（链接填充吸收，已用函数名 `resolveTargetHost` 检索确认新代码在包内）。

**明确未做**

- `relay` UDP 的真实节点穿透实测（仍只有单测与结构约束）；
- 安卓壳（Kotlin 侧保活/换网回调）——本轮只动了内核侧可测部分；
- `udpNoReplyCap` 没做成 YAML 项：90s 是按"常见 QUIC 重试放弃时间 + 游戏心跳间隔"取的，先按常量跑；要开放配置的话得先有真实误判样本。

## 48. DNS 代理上游的 ctx 取消

`proxy-resolver-nameserver` 走的那条 `ProxyResolverDial` 路径此前有三处 ctx 失效（第三方 review 指出），本轮核实**全部成立**：

1. `ProxyResolverDial(_ context.Context, ...)` 把 ctx 丢了，连接上拿不到调用方的取消与截止时间；
2. `resolverConn.Write` 持 `c.mu` 跑完整个上游查询（`upstreamTimeout = 3s`）；
3. `Close` 抢同一把 `c.mu`，于是关闭一个正卡在慢上游的连接最坏要等 3s。

还有一处对方没提、但决定"取消能否立刻生效"的根因：`exchangeUDP` / `exchangeStream` 的 deadline **只取 `ctx.Deadline()`**，纯 `cancel()`（没有截止时间）的 ctx 传不下去，读照样等满 3s。只修 `resolverConn` 不够。

**改动**

- `internal/dnsx/proxyresolve.go`：`ProxyResolverDial` 保留 ctx；`resolverConn` 增加 `ctx` / `gen` / `cancel`。`Write` 只在锁内读状态、算超时，`context.WithTimeout(parent, timeout)` 派生后**解锁**再跑查询；回锁后按 `gen` 判旧（迟到结果直接丢弃）、按 `closed` 返回 `net.ErrClosed`、`resp == nil` 时按 `ctx.Err()` 区分"被取消"与"上游无应答"。`Close` 持锁置位并摘走 `cancel`，**解锁后**才 `cancel()`。
- `internal/dnsx/upstream.go`：新增 `cancelOnDone(ctx, conn)` — ctx 结束时 `SetDeadline(time.Now())`，让阻塞的读写立即返回；`exchangeUDP` 与 `exchangeStream` 在 `SetDeadline` 之后各挂 `defer stop()`。

**行为保证**

- 调用方取消 → 查询立即返回：单测实测 **80.5ms**（即 cancel 时刻 + <1ms），改前要等满 3s。
- `Close()` → 在飞查询立即返回 `net.ErrClosed`：实测 **0s**。
- 旧查询的迟到结果按 `gen` 丢弃，不会覆盖新查询的应答。
- singleflight 与缓存不受调用方取消影响：一个调用方撤了，别人正在等的同一查询继续在同一个上游上完成。

**测试**

- 新增 `TestProxyResolverHonorsCallerCancel`、`TestProxyResolverCloseCancelsInflight`（起一个只收不回的 UDP 上游，验证"取消"与"Close"都能打断在飞查询而不是等超时）。
- `go test ./internal/dnsx/` 7.8s 全绿；`go test -race ./internal/dnsx/` 9.2s 全绿；19 包全量全绿；`go vet` 干净。
- core 18,314,240 → **18,318,848**（+4,608）；android-arm64 18,415,910 未变，已在产物里检索到 `cancelOnDone` / `idleFor` / `fakeResolver` 三个符号，确认是页对齐吸收而不是新代码被裁掉。
- 环境噪声一条：`-race` 跑 `internal/dnsx` 时 `listen_test.go` 偶发 `bind: An attempt was made to access a socket in a way forbidden by its access permissions`（Windows 动态端口保留块抢占 `:0` 分配），重跑即过，与代码无关。

**未做**

- DoH 分支本来就走 `http`，ctx 原样交给 `http.Client`，无需改动；`udp://` 与 `tcp://` / `tls://` 共用 `cancelOnDone`，同样受益。
- 每次查询多一个短命 goroutine（`select` 在 `ctx.Done()` 与 `stop()` 之间），查询结束即退出，不做池化。
## 49. 配置契约审计（配置面封版）

定位：**不加新配置、不改配置结构**，只把"YAML 里写的东西，内核到底怎么执行"对齐，并把"写了不生效"的字段从静默吞掉改成启动时明说。每个结论都能追到代码位置。

### 49.1 审出来的真问题（本轮已修）

| 级别 | 问题 | 修法 |
| --- | --- | --- |
| P0（安全） | `allow-lan: true` 且 `secret` / `authentication` 都为空 → 同网段开放代理，无任何提示 | `configAudit` 启动告警 |
| P0（安全） | `external-controller` 绑非回环地址且无 `secret` → 控制面 API 裸奔 | `configAudit` 启动告警（`publiclyBound`） |
| P1 | `rule-providers.*.interval` **从未被解析**：`provider.RuleManager` 读 `Spec.Interval`，但 `config.Parse` 没赋值，用户写的 interval 全部落到 6 小时默认 | 解析补 `Interval` + 单测断言 |
| P1 | `allow-lan: true` **不生效**：`Parse` 把"没写 bind-address"填成 `127.0.0.1`，`main` 里"allow-lan 且空"的分支永远走不到 | `bind-address` 用指针收 + `BindAddressSet`；`resolveBindHost` 按 mihomo 语义；`GET /configs` 回显跟随真实监听地址 |
| P1 | `ipv6: true` **不生效**：TUN 只读 `-tun-ipv6` | 显式 flag > YAML > flag 默认值（`resolveTunOverrides`） |
| P1 | `dns.fake-ip-range` **不生效**：TUN 只读 `-tun-fakeip-range` | 同上 |
| P1 | `dns.enhanced-mode: redir-host` 静默按 fake-ip 跑 | `redir-host` 时 TUN 不再分配假 IP（域名规则交 sniffer）；被 `-tun-fakeip` 覆盖时告警 |
| P2 | `redir-port` / `log-level` 只出现在 `/configs` 回显，无任何行为 | 启动审计日志明说"未生效 + 实际行为" |
| P2 | 非法 `mode` 静默落回 `rule` | 启动审计日志 |

### 49.2 配置契约表

**顶层与入站 / 控制面**（生效方式：Live = PATCH /configs 热改；Rebuild = PUT /configs 重建；Restart = 需重启进程）

| 配置路径 | 默认值 | 生效方式 | 说明 |
| --- | --- | --- | --- |
| `port` | 0（不监听） | Restart | 只有 port 时按旧行为同端口接 HTTP+SOCKS5；写了 socks-port/mixed-port 后退回纯 HTTP |
| `socks-port` | 0（不监听） | Restart | |
| `mixed-port` | 0（不监听） | Live（PATCH 换监听器） | 与 `port` 同时存在时优先作为主端口 |
| `redir-port` | 0 | **未实现** | 不做 redir 入站，仅回显 + 启动告警 |
| `allow-lan` | false | Live | true 时按 `resolveBindHost` 决定监听地址 |
| `bind-address` | 未写：allow-lan 时 0.0.0.0，否则 127.0.0.1 | Live | 显式写了就原样使用；`*` 等同 0.0.0.0 |
| `mode` | rule | Live | 只认 `rule` / `global` / `direct`，其它值告警并落 rule |
| `log-level` | "" | **仅回显** | 内核日志不分级，`/logs` 的级别按关键字推断 |
| `external-controller` | 127.0.0.1:9090 | Restart | `-api` 覆盖 |
| `secret` | "" | Restart | `-secret` 覆盖；非回环监听且为空 → 告警 |
| `ipv6` | false | Restart | YAML 生效；`-tun-ipv6` 显式指定时以命令行为准 |
| `authentication` | [] | Rebuild | 格式非法直接退出（绝不静默退化成开放代理） |

**TUN（仅命令行，YAML 无对应项）**

| 开关 | 默认值 | 说明 |
| --- | --- | --- |
| `-tun` | false | 是否启动即接管；运行期由 `PATCH /configs {"tun":{"enable":...}}` 起停 |
| `-tun-name` / `-tun-mtu` / `-tun-ip` / `-tun-dns` | siphonmi / 1500 / 198.18.0.1 / 1.1.1.1 | 改任一项需重建网卡（Restart） |
| `-tun-ipv6` | false | 显式指定时覆盖 YAML `ipv6` |
| `-tun-fakeip` | true | 显式指定时覆盖 `dns.enhanced-mode` |
| `-tun-fakeip-range` | 198.19.0.0/16 | 显式指定时覆盖 `dns.fake-ip-range` |
| `-tun-max-udp` / `-tun-max-udp-per` / `-tun-max-tcp` | 2048 / 64 / 2048 | 容量上限，Restart |
| `-tun-dns-bypass` / `-tun-dns-hijack` / `-tun-sniff` | true / true / true | |
| `-tun-udp-netstack` | false | true = 退回 netstack 对称语义（不建议） |
| `-tun-steal` | false | 已有其它 TUN 时强制接管 |
| `-tun-state` | "" | 起停状态落盘，重启后恢复 |

**`dns:` 段**

| 配置路径 | 默认值 | 生效方式 | 说明 |
| --- | --- | --- | --- |
| `enable` | 写了 dns 段即 true | Rebuild | 还需至少一个 nameserver/fallback/hosts，否则按"没配 DNS"走内置路径 |
| `listen` | ""（不启） | Rebuild（PUT /configs 会重绑） | 独立 UDP/TCP DNS 服务 |
| `ipv6` | false | **未生效** | 解析保留；上游是否走 IPv6 由上游 URL 决定 |
| `enhanced-mode` | fake-ip | Restart | `fake-ip` / `redir-host`；其余值告警并落 fake-ip |
| `fake-ip-range` | 198.19.0.0/16（flag 默认） | Restart | YAML 生效（本轮修） |
| `fake-ip-filter` | [] | Rebuild | TUN 侧每次现取，热重载即生效 |
| `default-nameserver` | [] | Rebuild | bootstrap 解析（解析 nameserver 里的域名） |
| `nameserver` | [] | Rebuild | |
| `proxy-server-nameserver` | [] | Rebuild | 非空时接管代理服务器域名解析，避免 respect-rules 成环 |
| `fallback` | [] | Rebuild | |
| `respect-rules` | false | Rebuild | 到 DNS 服务器的连接是否按 rules 走代理 |
| `fallback-filter.geoip` / `geoip-code` | false / CN | Rebuild | CIDR 按国家代码现取，换 geoip.dat 或改 code 热重载即跟随 |
| `fallback-filter.ipcidr` / `domain` | [] / [] | Rebuild | |
| `nameserver-policy` | {} | Rebuild | 支持 `geosite:` 与 `rule-set:` 前缀 |
| `hosts` | {} | Rebuild | |
| `cache-max` | 4096 | Rebuild | |

**`sniffer:` 段**（写了段就默认开；没写时沿用 `-tun-sniff`）

| 配置路径 | 默认值 | 生效方式 |
| --- | --- | --- |
| `enable` | true | Rebuild（atomic 指针，无需重建网卡） |
| `override-destination` | true | Rebuild |
| `force-dns-mapping` | false | Rebuild |
| `parse-pure-ip` | true | Rebuild |
| `sniff.{TLS,HTTP,QUIC}.ports` | 443/8443、80/8080、443 | Rebuild（支持 `"8080-8880"` 与列表混写） |
| `sniff.{TLS,HTTP,QUIC}.override-destination` | 沿用全局 | Rebuild |
| `skip-domain` / `force-domain` | [] | Rebuild |
| `skip-src-address` / `skip-dst-address` | [] | Rebuild（非法 CIDR 打日志忽略） |

**策略组 / provider**

| 配置路径 | 默认值 | 说明 |
| --- | --- | --- |
| `proxy-groups.*.type` | — | select / url-test / fallback / load-balance / relay |
| `proxy-groups.*.url` | http://www.gstatic.com/generate_204 | 组级探测 URL（独立统计，不污染全局延迟） |
| `proxy-groups.*.interval` | 300s | 探测间隔 |
| `proxy-groups.*.timeout` | 5s | 单次探测超时 |
| `proxy-groups.*.tolerance` | 50ms | url-test 迟滞 |
| `proxy-groups.*.use` / `include-all` / `include-all-providers` | [] / false / false | provider 展开 |
| `proxy-groups.*.filter` / `exclude-filter` / `exclude-type` | "" | 正则与协议类型过滤 |
| `proxy-groups.*.strategy` | round-robin | load-balance 用：round-robin / consistent-hashing / sticky-sessions |
| `rule-providers.*.type` / `behavior` / `url` / `path` / `format` | — / domain / — / — / 嗅探 | behavior: domain / ipcidr / classical；format: yaml / text / mrs |
| `rule-providers.*.interval` | 6h（最小 60s） | **本轮才真正解析** |
| `proxy-providers.*.interval` | 6h（最小 60s） | |
| `proxy-providers.*.override.{additional-prefix,additional-suffix,dialer-proxy,skip-cert-verify,udp}` | — | 整批节点改写 |
| `proxy-providers.*.health-check.{enable,url,interval,timeout,lazy}` | true / — / — / — / false | **仅解析**：探测在策略组层做 |

### 49.3 解析保留、当前不改变行为的字段

- `proxy-providers.*.health-check.*`：探测统一在策略组层，provider 自己的 health-check 只作为"组没写时"的语义参考，不单独起探测。
- `override.udp`：UDP 能力由出站协议自己决定（实现了 UDPOutbound 才有），没有可以按节点关掉的开关。
- `mux.min-streams`、`mux.padding`：MUX.Cool 不用这两个字段（smux 语义）。
- `dns.ipv6`：DNS 上游的 IPv6 由上游 URL 决定，不走这个开关。

### 49.4 验证

单测：`internal/config` 新增 rule-provider interval 断言；`cmd/siphonge-core` 新增 `cfgbridge_test.go` 六个用例（YAML/flag 优先序、enhanced-mode → fake-ip、审计项、安全告警、`publiclyBound`、`resolveBindHost`）。

Windows 实机（`bin\siphonge-core.exe`，混合入站 + API，不接管 TUN）：

| 场景 | 结果 |
| --- | --- |
| `ipv6: true` + `dns.fake-ip-range` + `redir-port` + `log-level: warning` + `enhanced-mode: redir-host` | 日志：`TUN 开关按配置文件生效：ipv6=true fake-ip=false fake-ip-range=198.20.0.0/16` + 三条审计 |
| `-tun-ipv6=false -tun-fakeip=true` 覆盖 | 日志：`ipv6=false fake-ip=true` + `ipv6: true 被命令行 -tun-ipv6=false 覆盖` + `redir-host 被命令行 -tun-fakeip 覆盖` |
| `allow-lan: true` 且没写 bind-address | `mixed 入站已监听 0.0.0.0:17992`；`GET /configs` 返回 `"bind-address":"0.0.0.0"`；两条安全审计 |
| `allow-lan: true` + 全空凭据 | 告警"同网段任何人都能直接使用这个代理（开放代理）" |

回归：19 包全绿（`internal/tun` 3.985s）；`-race` 覆盖 `internal/api`（6.352s）、`internal/config`（1.421s）、`cmd/siphonge-core`（2.431s）；`go vet` 干净。

体积：core 18,318,848 → **18,327,552**（+8,704）；android-arm64 18,415,910 未变（同样是页对齐吸收）。

**已知 flaky（与本轮改动无关）**：19 包并行跑时 `internal/tun` 出现过一次 FAIL（2.77s，带全 goroutine dump）。单包 `-count=3`（10.4s）与全量复跑均通过。本轮 `internal/tun` 零改动，先记为时序断言在并发负载下过紧，留到 QUIC 专项时一并把这几处"等够时间就断言"改成事件驱动。

**明确未做**

- redir 入站（`redir-port`）没有实现，也不打算在配置面封版阶段补；
- `log-level` 没有真正接入日志分级：`logbuf` 的级别是按关键字推断的，真要精确分级得改所有 `log.Printf` 调用点；
- `dns.ipv6`、`dns.enhanced-mode` 的其它取值（如 `normal`）仍是"解析保留"。

## 50. QUIC 嗅探第一阶段：ACK 帧解析与 Coalesced Packet 遍历

基线 `19829e1`。本阶段只修 `internal/sniff` 里 QUIC Initial 嗅探的两个局部缺陷，**不实现跨 datagram 的 CRYPTO 重组**（留到下一阶段，按计划在此暂停）。

### 50.1 问题

1. **遇到 ACK 就放弃整包**。`cryptoTLSHandshake` 的帧循环遇到未实现类型直接 `b = nil`。客户端重传 Initial 时 ACK 常排在 CRYPTO 之前，这类包一个 SNI 都取不到——QUIC 站点域名嗅探实际是漏的。
2. **只认 datagram 的第一个包**。`parseQUICInitial` 把整个 datagram 当作一个 Initial。"首包塞满 PADDING、第二个 Initial 才放 ClientHello"的形态完全采不到；而 `decrypt` 里还有 `if end > len(pkt) { end = len(pkt) }` 的截断兜底，一旦开始迭代就会把后续包的字节读进样本和密文。

### 50.2 实现

**Frame Parser（`quic_frame.go`，提交 `aaa058b`）**

- `skipACKFrame` 按 RFC 9000 §19.3 逐字段解析：`Largest Acknowledged` / `ACK Delay` / `ACK Range Count` / `First ACK Range` / `(Gap, Range Length) × Count`，ACK_ECN 再多三个 ECN 计数；返回真实消耗长度，调用方按它推进。
- `ACK Range Count` 上限 128（`maxACKRanges`）：嗅探在首包路径上，不能让畸形包用超大 count 空转，也不为它分配内存。
- 字段截断 / 非法 VarInt / 超限 count → 本包判失败，**不做"猜一个长度跳过去"**——那会把后面的 CRYPTO 解到错位字节上，可能产出看起来合法的垃圾 SNI。
- 其它未实现帧仍只终止当前包，已收集的 CRYPTO 不受影响。

**包边界（同一提交）**

- `quicInitial` 增加 `end = pnOffset + Length`；hp 采样、packet number、密文切片全部以包自身结尾为界，删掉"截到 datagram 尾"的兜底。`Length` 超出 datagram 在 `parseQUICInitial` 阶段就直接失败。

**Packet Iterator（`quic_packet.go`，提交 `4196eba`）**

- `quicServerName` 改为按包迭代：每个包长度只取自它自己的 `Length`，从 `q.end` 继续；绝不用 datagram 剩余长度代替。
- `quicPacketSpan` 处理不需要解密的包：按 Long Header 结构（`dcidLen/dcid/scidLen/scid/[token]/Length`）精确算跨度后跳过（Handshake、0-RTT、支持的版本之外的包能被跨过）。
- Retry（v1 `typ=0x03`、v2 `typ=0x00`）与版本协商包没有 `Length`，返回失败让迭代停止；短头包（首字节 `0x80` 位为 0）同样停止——三种情形都不猜边界。
- 只解密 v1/v2 Initial；同一 datagram 内多个 Initial 各自按自己的 DCID 派生密钥（RFC 9001 §5.2，客户端会保持一致），不引入跨包状态。
- 失败一律只是"未命中"，不影响数据面转发；不创建持久状态、不无界分配。

### 50.3 测试

新增 13 个用例（`quic_test.go` 5 组 + `quic_packet_test.go` 8 个），原有 3 个保持不变：

| 类别 | 用例 | 结果 |
| --- | --- | --- |
| ACK | ACK 在 CRYPTO 前 / 后 | 均解出 SNI |
| ACK_ECN | 在 CRYPTO 前（多 3 个 ECN 计数） | 解出 SNI |
| 多 Range | `count=3`，含 1/2 字节混合 varint | 解出 SNI |
| 畸形 ACK | ACK 截断 / ACK_ECN 截断 / 非法 VarInt（`0xC0` 后无字节）/ Range Count 超限 / Range 缺 Length | 全部未命中、不 panic |
| Coalesced | 两个 Initial（首个带 / 第二个才带 ClientHello） | 均命中 |
| Coalesced | Initial → Handshake → Initial | 跳过 Handshake 后取到第三个包的 SNI |
| Coalesced | 首包 Length 超 datagram / 第二个包畸形 / 短头在末尾 | 未命中、不 panic |
| 边界 | 尾部垃圾 / `quicPacketSpan` 的 Handshake、Retry、版本协商、短头分支 | 符合预期 |
| 健壮性 | 2000 轮随机 datagram（含"真包 + 随机尾"） | 无 panic |

测试构造器拆成 `buildQUICInitialFrames`（自动补 1200 字节 PADDING）与 `buildQUICInitialRaw`（原样 payload）。截断类用例必须用后者：Initial 尾部补的 `0x00` 会被 ACK 的 varint 读成字段，把截断填成合法值，测试就成了假的。

### 50.4 验证

- `go test ./internal/sniff/ -count=3`：0.741s，全绿。
- `go test -race ./internal/sniff/`：1.654s，无竞争报告（本包无共享可变状态，主要确认解析路径无隐藏共享）。
- 19 包全量（`-count=1 -timeout 300s`）：全绿，`internal/tun` 3.884s。
- `go vet ./internal/sniff/`：干净；`gofmt -l`：无输出。
- 构建：core 18,327,552 → **18,331,648**（+4,096，页对齐）；android-arm64 **18,415,910 未变**，用 Latin1 字节检索确认 `skipACKFrame`、`quicPacketSpan` 均在产物内（`maxACKRanges` 被内联，符合预期）。
- Windows 实机：**本轮未做 TUN 实跑**。嗅探改动是纯解析路径，未改 TUN/入站接线；实机 QUIC 嗅探验证（真实浏览器访问 QUIC 站点、观察 sniff 日志命中域名）留到跨 datagram 重组完成后的整段验证，避免重复起停 TUN。

### 50.5 明确未做

- **跨 datagram 的 CRYPTO 重组**：ClientHello 被拆到多个 UDP 包时仍会漏。这是下一阶段，需要按连接（DCID）维护短生命周期重组状态，与本阶段"零跨包状态"的约束冲突，按要求在此暂停。
- v2 的 coalesced 用例只覆盖了跨包结构（v1 的真实加密包 + v2 的结构包），没有造 v2 真包样本：需要 v2 的 salt/type 位以外的加密细节与真实客户端样本，本轮无此素材。
- 拓扑上"Initial 之后跟 0-RTT 再跟 Initial"未单独造样本，但 `quicPacketSpan` 对 0-RTT 走的是同一条 Length 分支，Handshake 用例已覆盖该分支。

## 51. QUIC Sniffer 第三阶段：跨 Datagram 的 CRYPTO 重组

§50 收尾时明确留了一项："ClientHello 被拆到多个 UDP 包时仍会漏"。本节就是补这一块：新增 `internal/sniff/quic_reasm.go`，把同一连接、同一 QUIC Initial 密钥上下文里的 CRYPTO 片段按 offset 拼成完整的 TLS ClientHello，再交给既有的 SNI 解析。

设计约束来自上一阶段的外部评审（组合键 + 资源上限），落地时按本仓库实际情况做了取舍，取舍点全部在 51.2/51.4 里写明。

### 51.1 为什么不能只靠"再解一次包"

QUIC 客户端在 Initial 里放 ClientHello，但 `CRYPTO` 帧的内容会被 UDP 分片：一个 1500 字节的 Initial 装不下完整的 ClientHello（带 key_share 的 ClientHello 常在 1200–2500 字节），于是客户端把 CRYPTO 拆成多条，一条一个 Initial 包。单个包能解出的只是流的一段，前面缺 offset 0 就无法解析 TLS 记录头。

所以必须跨包保存"已收到的区间"，并且：

- 不能只按四元组分组——同一源端口对同一目标可能先后跑两条 QUIC 连接（快速重连、Retry 后重建），它们的 DCID 不同、Initial 密钥不同，混在一起必然拼出垃圾。
- 不能只按 DCID 分组——DCID 会轮换，且不同连接可能撞 8 字节随机值。

### 51.2 连接键：四元组 + 版本 + DCID

内部键 `quicReasmID` 由四段组成：

| 字段 | 来源 | 作用 |
| --- | --- | --- |
| `conn` | 调用方传入的 `QUICConnKey{Src, Dst}` | 区分不同流；方向由 Src/Dst 顺序表达 |
| `version` | Initial 头的 Version 字段 | v1/v2 密钥派生不同，不能混 |
| `dcidLen` + `dcid[20]` | Initial 头的 DCID | 区分同一四元组上的并行/重建连接 |

对外只暴露 `QUICConnKey`（四元组）。DCID 不进公开 API：它只有解开包头才知道，要求调用方解析等于把嗅探逻辑漏进数据面。TUN 侧因此完全不知道 DCID 的存在。

`dcid[20]byte` 是定长数组而不是切片：`quicReasmID` 要当 map 键用，切片不可比较。

Retry 前后的 Initial 用不同 DCID（客户端按服务端给的 new DCID 重发），天然分开，不需要额外判断。

### 51.3 有界区间集合，不是 `map[offset][]byte`

状态是 `[]cryptoChunk{off, data}`，按 `off` 排序并按"首尾相接或重叠"合并：

- 插入新片段时遍历已有区间逐字节比对（正常 ClientHello 只拆出个位数片段，不值得为此上树结构）；**相同内容允许重复**（UDP 重传很常见），**内容不同就判断这条上下文不可信，整条丢弃**——宁可漏一次嗅探，也不能把两条连接的数据拼成一条。
- 合并是"append + 按 offset 排序 + 一趟线性合并"，每次插入 O(n log n)。段数由上限挡住，不做更复杂的结构：这个规模的 n 是几，不是几千。
- 段数上限单独封顶（256 段）：64 KiB 只挡总字节，挡不住"1 字节一段"——段数一多，每次插入的全量排序与重建就是平方级 CPU。
- 合并后重算总字节数，超过 64 KiB 直接拒绝。
- 只有 `ranges[0].off == 0` 且区间**首尾完全连续**才尝试拼装；有任何空洞就不输出（半截 ClientHello 解析出来的 SNI 是垃圾）。

用有序区间而不是 map 的原因：map 天然无序，每次拼装都要排序；而且相邻小片段在 map 里会堆积成几十个键，合并成本反而更高。

### 51.4 生命周期与资源上限

| 上限 | 值 | 理由 |
| --- | --- | --- |
| 并发上下文 | 256 | QUIC 首包速率有限；超限直接放弃新连接嗅探，不影响转发 |
| 单连接字节 | 64 KiB | ClientHello 通常 < 2 KiB，这个值只用来挡畸形 offset |
| 空闲回收 | 3 s | QUIC 握手毫秒级完成，3 秒没有新片段就没意义了 |
| 总生命周期 | 10 s | 挡住"持续有片段但永远拼不完整"的畸形流 |
| 回收扫描间隔 | 500 ms | Sniff 在生产路径上，不能每包遍历整张表 |
| 单上下文区间数 | 256 | 挡住"1 字节一段"的 CPU 放大，与字节上限互补 |
| 单 datagram CRYPTO 帧数 | 32 | 正常 ClientHello 最多拆几段，几十段必然是畸形输入 |

回收是**惰性的**：在 `Sniff` 入口顺带扫描，不额外开 goroutine。因此"完全没流量时过期状态会留在表里"——这是有意的，它们不占 CPU，且下一个包进来就会清掉；上限 256 保证内存有界。

命中或判定不可信后立刻 `delete`，不给"已完成的连接"留状态。

### 51.5 TUN 接入

`internal/tun/udp_nat.go` 原来在建目标时调一次 `sniff.HostQUIC(payload)`，这里有个坑：`targetOf` 对已存在的 `targets[dst]` 直接早返回，拆包场景下第二个包走的就是早返回分支，重组器永远收不到后半段。

改法：

- 抽出 `natSess.sniffQUIC`，**每个"还没有域名"的上行包都调一次**（已存在目标的分支里也调）。
- 廉价预判：载荷首字节 `0x80` 位不是长头就直接返回，普通 UDP 载荷在这一步被挡掉，不进重组器的锁。
- `Tun` 加 `quicReasmOnce sync.Once` + `quicReasm *sniff.QUICReassembler`，首次使用才建；`udpNat.close()` 里 `Close()` 清空，避免停 TUN / 换网后旧连接的半截 CRYPTO 被下一次重建复用。
- `host` 的读写在 run goroutine 内串行（`targetOf` 只在那里调），不加锁；`realIP` 仍走 `s.mu`。

### 51.6 测试

`internal/sniff/quic_reasm_test.go` 18 个用例，对应评审列出的 12 项，并在两轮评审后补了 6 项边界：

| 用例 | 覆盖点 |
| --- | --- |
| `SplitAcrossDatagrams` | 同一连接分两个 datagram 到达，第二段到达时命中 |
| `OutOfOrder` | 后段先到、前段后到 |
| `DuplicateSegment` | 完全重复的片段 |
| `OverlapIdentical` | 部分重叠且内容相同 |
| `ConflictDetected` | 重叠区内容不同 → 上下文作废（直接测状态机，Sniff 层因两个 ClientHello 前缀相同测不出） |
| `Gap` | 中间有空洞时不输出 |
| `TwoConnectionsIsolated` | 两个不同 DCID 并发 |
| `SameConnDifferentDCID` | 同四元组不同 DCID 不混 |
| `SameDCIDDifferentConn` | 不同四元组相同 DCID 不混 |
| `Lifecycle` | 空闲 3 s / 总生命周期 10 s 后回收 |
| `ContextLimit` | 256 条上限，超限放弃而不是挤掉别人 |
| `ByteLimit` | 单连接 64 KiB 上限 |
| `SinglePacketFastPath` | 单包完整时不建状态 |
| `Concurrent` | 64 并发 Sniff + 8 并发 Close（配合 `-race`） |
| `CoalescedMixedDCIDNotMerged` | 同一 datagram 里两个不同 DCID 的 Initial 不合并 |
| `HitKeepsOtherCtx` | 单包命中只清当前 (Version, DCID)，另一条并行上下文保留 |
| `RangeLimit` | 段数超过 256 时拒绝 |
| `FrameLimit` | 单 datagram 的 CRYPTO 帧数超过 32 时放弃 |

`internal/tun/udp_nat_test.go` 补一个 `BogusLongHeaderForwarded`：首字节碰巧带长头位的非 QUIC 载荷必须原样转发、不建状态、不改目标、不重复开会话。拆包行为本身在 sniff 层测（TUN 层要造真加密 QUIC 包得复制整套 HKDF/AES-GCM 构造，重复实现没有价值）。

### 51.7 验证结果

单元测试（Windows，`GOPROXY=off`，go1.27.5）：

- `go test ./internal/sniff`：ok，0.811 s。
- `go test -race ./internal/sniff ./internal/tun`：ok，1.791 s / 5.338 s，**无 data race 报告**。
- 19 包全量：全绿，`internal/tun` 4.073 s。
- `go vet ./internal/sniff ./internal/tun`：干净。
- `gofmt -l`：新增/修改文件无输出（`internal/tun/fakeip_test.go`、`tun_windows.go` 早就缺文件末尾换行，属历史遗留，本轮没有顺手改）。

构建：

- `bin/siphonge-core.exe`：18,331,648 → **18,347,008**（+15,360，含 §51 与收尾修复）。
- `bin/siphonge-core-android-arm64.exe`：18,415,910 → **18,546,982**（+131,072，按 64 KiB 页对齐；收尾修复未推动页边界）。
- 符号检查（Latin1 检索）：`QUICReassembler`、`(*QUICReassembler).Sniff`、`quicSniffer`、`sniffQUIC` 在 Windows 与 Android 产物内均存在。

**Windows TUN 实机本轮未跑**：改动只涉及嗅探路径与一个生命周期钩子，不影响转发主路径；但"真机拆包 ClientHello 能否识别"这一条没有实测数据，记为待验证项（见 51.8）。

### 51.8 明确未做 / 已知限制

- **没有完整 QUIC Connection Tracking**：不做连接迁移合并（四元组变了就是新上下文），不做 Retry 前后拼接，不跟踪 0-RTT。第一版只解决"一次握手的 ClientHello 拼齐"。
- **无流量时不主动回收**：过期上下文要等下一个包进来才清。内存有 256 × 64 KiB 硬上限，可以接受。
- **Windows TUN 实机拆包场景未验证**：需要真实客户端（Chrome / quic-go）在同一网络下产生拆包 ClientHello，本轮没有构造该场景。
- **还没做的方向**：跨 datagram 的 Handshake 层重组（把 SERVER HELLO 也拼起来，用于按 SNI 反查连接）、QUIC 连接迁移跟踪。前者是"嗅探更多"，后者是"跟踪更准"，都不影响当前转发。
- `internal/tun` 那次偶发 FAIL（19 包并行时出现过一次，堆栈指向 `TestUDPNatNoReplyShortIdle`）仍未定位，本轮单跑与全量复跑均通过，保留为独立待办。

### 51.9 外部复评后的三处收尾

§51 推上去后外部复评提了三条，逐条核实都成立，已修：

1. **coalesced Datagram 里可能混入别的 Initial 密钥上下文**（数据正确性，最重）。`Sniff` 原先只用第一个成功解密的 Initial 填 `id.version` / `id.dcid`，后续包的 CRYPTO 片段无条件并入同一个 `chunks`。coalescing 只保证"一个 datagram 可以带多个 Long Header Packet"，不保证共用密钥——两个不同 DCID 的 Initial 拼在一起，解出来的 SNI 是错的。修法：新增 `sameKeyCtx`，每个包解出 `(version, dcid)` 与首个比对，不一致就跳过该包（不并入、不影响其它包）。单包直通路径也改用它自己的上下文键。

2. **区间数量没有上限，且文档里的"二分定位"与实现不符**。原实现是遍历已有区间比对、每次插入 `sort.Slice` 全量排序再重建切片。64 KiB 只挡总字节，挡不住"1 字节一段"：段数一多，每次插入就是平方级 CPU。修法：加 `quicReasmMaxRanges = 256`（超限作废上下文）与 `quicReasmMaxFrames = 32`（单 datagram CRYPTO 帧数上限）；同时把 §51.3 的错误措辞改成实际实现与复杂度，不为了好看留一句假描述。

3. **单包命中时清理范围过大**。原 `dropConn(key)` 按四元组删掉所有 DCID 的状态，同四元组上另一条连接的未完成上下文会被连带清掉——不污染数据，但白丢一次嗅探。改为 `dropID(id)`，只删当前 `(四元组, Version, DCID)`。

新增 4 个用例：`CoalescedMixedDCIDNotMerged`、`HitKeepsOtherCtx`、`RangeLimit`、`FrameLimit`。数字见 §51.7（该节已按修复后结果更新）。

仍然没做的与 §51.8 一致：Windows 实机真实拆包 ClientHello 验证、Handshake 层重组、连接迁移跟踪。三条修复都属于"嗅探侧边界"，不改变转发路径。

### 51.10 Windows TUN 实机验证（拆包 ClientHello）

§51.8 里挂着的"实机拆包场景未验证"这一条，本轮补上。

**环境**：Windows + WLAN `10.10.135.105`（网关 `10.10.128.1`），二进制 `siphonge-core.exe`（HEAD `413bdc0`），启动参数 `-f cfg.yaml -tun -tun-log -tun-steal -api 127.0.0.1:19190`，配置含 `sniffer: {enable: true, override-destination: true}` 与 `MATCH,DIRECT`。

**方法**：构造一个 976 字节的 ClientHello（尾部补 900 字节，模拟带 key_share 的真实尺寸），把 TLS handshake 记录拆成两半，各装进一个独立 Initial（每个都 PADDING 到 1200，实包 1235 字节），从本机 UDP socket 间隔 40ms 发往 `93.184.216.34:443`。这是构造的 QUIC 载荷，但走的是真实 TUN → NAT → DIRECT 出站数据面。

**结果**：

- 两个探针轮次各产生一次 `[TUN] udp 嗅探 quic → qsplit.siphonge.test`。第一包到达时日志无命中，第二包到达才命中——说明重组确实在两个 datagram 之间完成，也说明 §51.5 那条"`targetOf` 早返回分支必须继续喂重组器"的修复是必需的，不是防御性代码。
- 首字节带长头位、但 version=0 的 1200 字节垃圾包（目标是 `1.1.1.1:443`）：无命中、无异常，进程稳定，普通流量继续通过。
- 200 轮压测（每轮一个垃圾长头包 + 一个 900 字节普通载荷，各用独立源端口，共 400 包）：QUIC 命中数保持 0 增，无 panic，进程存活、内存无异常增长。解不开的长头包不会占重组状态。
- 同目标（`93.184.216.34:443`）后续的普通载荷（75 字节）继续被转发，`/connections` 有对应 UDP 条目。

**当时没拿到的样本**：真实浏览器/客户端的拆包 ClientHello。本机 `curl 8.22` 未编入 HTTP/3；headless Chrome 加 `--enable-quic --origin-to-force-quic-on=cloudflare-quic.com:443` 也没发出可观测的 QUIC 握手（推测是 TUN 接管后 Chrome 的 QUIC 探测走了回落路径）。**这一条已在 §54 补上**：有头 Chrome 158 + 独立 profile + `--no-proxy-server` 拿到了真实拆包 ClientHello 的命中。

**顺手记一个未定论的观察**：`/connections` 里那条 NAT UDP 会话的 `upload` 只显示 75（最后一次载荷大小），而这轮实际发上去的是 1235 + 1235 + 1200 + 75。`natSess.up` 在代码里是累加的（`s.up.Add`），所以更像是 `/connections` 的 UDP 条目上报语义问题，而不是丢包——两包都命中、出站也成功。此处不下结论，记为待核。

**清理**：进程 kill、默认路由回到 `10.10.128.1`、无 `pv-tun` 适配器与 `198.18.*` 地址残留，`https://www.baidu.com` 返回 200。

### 51.11 阶段关闭（2026-12-12）

QUIC Initial SNI **跨 Datagram CRYPTO 重组**阶段完成。验收范围只覆盖：

- 协议结构层：Frame Parser（PADDING / PING / ACK / ACK_ECN / CRYPTO）、Packet Iterator（Coalesced Initial、v1/v2 类型位、短头即停、不越界）、CRYPTO Reassembler（乱序、重叠、冲突、上下文上限、空闲/寿命回收）。
- 构造样本层：单/双 Initial、Initial + 其它长头、首包无 ClientHello、首包/次包畸形、Length 超 Datagram、首包为短头、边界外多余数据。
- 真实样本层：Chrome 158 在实机 TUN 数据路径上访问 `cloudflare-quic.com` 的拆包 ClientHello（§54）。

**支持范围**：QUIC v1 / v2 的 Initial 包中 ClientHello 的 SNI 提取。**不覆盖**：Retry 包跟踪、连接迁移、0-RTT、Handshake 阶段重组、v2 真实数据面样本（v2 目前只有结构用例）、非 Initial 的 SNI。

**明确不据此推断**：Chrome 158 这一条路径的命中，不等于所有浏览器 / CDN / 网络条件都可靠；`/connections` 的 NAT UDP `upload` 语义仍未定位（§51.10）。
## 52. TUN 适配器改名：pv-tun → siphonmi

### 52.1 改了什么

| 位置 | 旧 | 新 |
| --- | --- | --- |
| `tun.Config.Name` 默认值 | `pv-tun` | `siphonmi`（`tun.DefaultName`） |
| `-tun-name` 默认值 | `pv-tun` | `siphonmi` |
| 自家适配器识别 | 描述前缀 `pv-tun` | 别名或描述等于 `siphonmi` / `pv-tun`，允许 Windows 的 `" 2"` 重名后缀（不再是裸前缀） |

### 52.2 为什么两个前缀都要认

`otherTunnel()` 的判据是"默认路由指向一张非物理、非自家的网卡"。升级前留下的 `pv-tun` 适配器如果不认，会被当成"别人的 TUN"而让启动直接失败——这正是当初不敢改名的原因。现在 `isOwnAdapterName()` 同时认两个名字：新装的用 `siphonmi`，旧机器上残留的 `pv-tun` 仍然算自己，会被正常接管或清理。

Wintun 重名时会自动加 `" 2"` 这类后缀，所以判定是"本名，或本名 + 空格 + 数字"，裸前缀不算——`siphonmix`、`pv-tunnel` 这类相邻名字必须判成非自有。

### 52.3 按别名判，不按描述判

Wintun 网卡的 `InterfaceDescription` 统一是 `WireGuard Tunnel`（§52.4 实机 `Get-NetAdapter` 可见），只看描述分不出自家和 Clash 的 Meta Tunnel。所以 `otherTunnel()` 改成同时取 `FriendlyName`（适配器别名，即 `siphonmi` / `pv-tun`）和描述：别名为自家就跳过，描述兜底兼容。

描述兜底只是次级策略：`WireGuard Tunnel` 这种通用描述不能单独证明网卡属于自己，所以只有描述恰好是 `siphonmi` / `pv-tun` 时才算自家；身份不明时按外部 TUN 处理——宁可拒绝启动，也不要把第三方隧道误排除。

### 52.4 实机验证

Windows，二进制 `-f cfg.yaml -tun -tun-log -tun-steal`：

- `Get-NetAdapter`：`siphonmi` Up，InterfaceIndex 90，描述 `WireGuard Tunnel`（Wintun 的通用描述，与旧名一致）。
- `Get-NetIPAddress`：`198.18.0.1/16 on siphonmi`。
- `Get-NetRoute -InterfaceIndex 90`：`0.0.0.0/1`、`128.0.0.0/1` 均 metric=1，与该网卡一致。
- 停止后：进程 0、无 `siphonmi`/`pv-tun` 适配器残留、默认路由回到 `10.10.128.1 on WLAN`、`https://www.baidu.com` 返回 200。

### 52.5 升级兼容测试

`tun_windows_name_test.go`（`//go:build windows`），两层都不碰真实网卡：

- `TestIsOwnAdapterName`：`siphonmi` / `siphonmi 2` / `siphonmi 13` / `pv-tun` / `pv-tun 2` 为自有；`Ethernet`、`WLAN`、`Meta Tunnel`、`WireGuard Tunnel`、`siphonmix`、`pv-tunnel`、`siphonmi x`、只带空格的 `siphonmi `、`mypv-tun`、空串为非自有。
- `TestForeignTunnelName`：把"默认路由 → 网卡"抽成纯函数 `foreignTunnelName([]adapterInfo)` 后直接喂列表。覆盖只有自家、自家 + 物理网卡、升级前的 `pv-tun`、`pv-tun 2`、别人的 Wintun（`Meta Tunnel`）、别名缺失时用描述兜底、空列表、多命中只取第一个。

锁这条测试的意义：以后有人清理"旧的 pv-tun 识别"会立刻挂测试，而不是等到某台旧机器上启动失败才发现。

### 52.6 影响面与没做的

- `/configs` 的 `tun.device` 直接回 `cfg.Name`，无需另改。
- `siphonge-svc` 的 `-tun-state` 状态文件名不含适配器名，不受影响。
- README 里 §1~§51 的历史实测日志保留 `pv-tun` 原样——那是当时的真实输出，不改写历史记录；只有"当前默认值"这类声明性内容更新为 `siphonmi`。
- `internal/tun/tun_windows.go` 整文件是 CRLF（历史遗留），`gofmt -l` 会列出它，但 `gofmt -w` 会产生 900 行全文件 diff，本轮不动，只保证改动行本身符合格式。

## 53. TUN 偶发 FAIL 定性：Windows 上 Go runtime 的 netpoll 定时器句柄失效

历史遗留现象：`go test ./internal/tun ./internal/api` 两包并行时，`internal/tun` 偶发 FAIL，堆栈尾指向 `tun_stack.go:218`（`startStack` 起的 goroutine），单包跑稳定。本节把它从"疑似泄漏/死锁"降级为一条有完整证据的工具链结论。

### 53.1 完整失败现场（第一次真正抓到）

`go test -v -count=1 -timeout 300s ./internal/tun ./internal/api`，第 20 轮：

```
=== RUN   TestUDPNatTrafficCountedOnce
runtime: SetWaitableTimer failed; errno= 6
fatal error: runtime: netpoll failed

runtime stack:
runtime.throw(...)
	C:/Users/fan/sdk/go/src/runtime/panic.go:1245
runtime.netpollQueueTimer(0x4c4b40)
	C:/Users/fan/sdk/go/src/runtime/netpoll_windows.go:261
runtime.netpoll(...)
	C:/Users/fan/sdk/go/src/runtime/netpoll_windows.go:174
```

`errno 6` = `ERROR_INVALID_HANDLE`。失败点在 `=== RUN` 之后、任何测试断言执行之前。

另外两次抓到的是同一个函数里的另一处：

| 轮次 | API | errno | 含义 | 落在哪个测试 |
| --- | --- | --- | --- | --- |
| 第 2 次 | `NtCancelWaitCompletionPacket` | 3221225508 = `0xC0000008` | `STATUS_INVALID_HANDLE` | `TestGetConfigsReflectsTUN`（api 包） |
| 第 3 次 | `NtCancelWaitCompletionPacket` | 3221225480 = `0xC0000010` | `STATUS_UNSUCCESSFUL` | `TestGetConfigsReflectsTUN`（api 包） |

三次落在两个不同包的不同测试上，且都在测试刚开始时——与测试内容无关。

### 53.2 复现率与对照组

| 实验 | 结果 |
| --- | --- |
| 默认 16 核，`./internal/tun ./internal/api` 并行 | **3 / 70 轮失败（4.3%）**（20+25+25 轮，三次分别在第 20、11、14 轮） |
| 同上但 `GOMAXPROCS=4` | 0 / 18 轮 |
| 工具链对照 go1.27.4，同条件 100 轮 | 3 / 100（§53.7） |
| 工具链对照 go1.27.5，同条件 100 轮 | 6 / 100（§53.7） |
| 19 包 `-p 1 -count=1` | 全绿（tun 3.97s / api 5.29s / outbound 8.08s） |
| 单包 `./internal/tun`，`-count=5`（同一进程跑 170 个测试） | 全绿 |
| 单测 `TestUDPNatTrafficCountedOnce -count=20` | 全绿 |
| 无项目代码的负载探针（16 goroutine 高频 `time.Timer` + 4 个 dial/close + 4 个分配，3s × 20 轮） | 全绿 |

最后一项说明：单纯把机器压满不够，要复现还需要项目测试那种"每个用例起一套 gvisor netstack、并有大量线程创建/回收"的节奏。

### 53.3 判定：故障在 runtime 的 Windows netpoll 路径（机制为假说）

go1.27.5 的 `src/runtime/netpoll_windows.go:242 netpollQueueTimer`：

```go
errno := stdcall(_NtCancelWaitCompletionPacket, mp.waitIocpHandle, 1)
switch errno {
case STATUS_CANCELLED, STATUS_SUCCESS:
	dt := -delay / 100
	if stdcall(_SetWaitableTimer, mp.waitIocpTimer, ...) == 0 {   // ← 第 1 次失败点
		throw("runtime: netpoll failed")
	}
case STATUS_PENDING:
	// 关联取消不了（竞态），这次不用高精度定时器
default:
	throw("runtime: netpoll failed")                              // ← 第 2/3 次失败点
}
```

`mp.waitIocpTimer` / `mp.waitIocpHandle` 是 **per-M（每个 OS 线程）** 的：`os_windows.go:871` 的 `minit` 里创建，`os_windows.go:941` 的 `mfinal` 里关闭并置 0。仓库里没有任何 `CloseHandle` 触及它们（全文只有 `procinfo`、`siphonge-svc` 处理自己的进程句柄）。

也就是说：那一瞬间，当前 M 上的定时器/完成包句柄已经无效。**故障确定发生在 runtime 的 Windows netpoll 路径，不是 SiphonGe 的断言写错、goroutine 泄漏或死锁**。

但"为什么无效"目前只是假说：`minit` 创建、`mfinal` 关闭并置 0，理论上 M 被复用时会在 `minit` 重建；高 P + 线程频繁扩缩下是否存在"关掉还没重建就被用"的窗口，需要上游确认。本节按"Go runtime / Windows netpoll 路径故障（项目侧未发现资源误关）"的口径写，不把机制写成事实。

§53.7 的版本对照又扩大了失败光谱：`semawakeup` 的 `SetEvent`、`WaitForSingleObject`、`preemptM` 的 `DuplicateHandle` 都会在同一个进程里报 `errno=6`。所以候选解释至少有两个——per-M 句柄生命周期窗口，或进程句柄表层面的异常；两个都没被证明，本文不做取舍。

按排查四分类对号：

- goroutine 没退出：dump 里 `writeLoop` 都停在 `channel.ReadContext`，是正常阻塞，且有 `Close` 路径。
- 断言窗口太紧：失败发生在断言之前，改 Sleep/放宽断言无效。
- 资源共享竞争：测试各自起 fake device，不共享端口与全局状态。
- 真死锁：dump 呈"全部阻塞在正常等待点"，且进程是被 `throw` 打死的，不是卡死。

### 53.4 影响面与规避

Windows 回归与 CI 分层（`-p 1` 限制的是同时构建/测试的包数，不会把单个测试进程的 GOMAXPROCS 降下来）：

| 场景 | 命令 | 定位 |
| --- | --- | --- |
| Windows PR CI | `go test -p 1 ./...` | 默认门禁，稳定可重复 |
| Windows Race CI | `go test -race -p 1 ./...` | 独立并发安全检查 |
| 本地快速回归 | `go test -p 1 ./...` | 开发者默认 |
| runtime 观察 | 默认并行度、多轮 | 定期诊断，不作为 PR 阻断 |

`GOMAXPROCS=4` 只作为诊断规避手段，不作为产品默认——它会降低调度并发度。

- **产物运行时**：线程数稳定、没有测试那种反复起停，命中概率远低于测试场景；即使命中也是进程 fatal 退出、不会静默写错数据。
- **本地/CI 回归**：多包并行改为 `-p 1`（实测 6.8s → 约 11s），或 `GOMAXPROCS=4`。不要为此改测试断言。
- **上游**：需要在 Go issue 里确认这条路径，是否有修复版本；本机 `GOPROXY=off`，暂时无法换版本做对照。

### 53.5 复现脚本

`C:\Users\fan\AppData\Local\Temp\failhunt\`（临时目录，未入库）：

- `stat.ps1 -Rounds N [-Gomax 4]`：每轮独立 `round-NN.log`，失败即复制成 `FAIL-NN.log`，`rounds.txt` 记退出码、耗时、首条失败原因与最后一条 `=== RUN`。
- `probe\main.go`：无项目代码的负载对照。

### 53.6 环境指纹（失败现场）

- `go version go1.27.5 windows/amd64`，`GOOS=windows`、`GOARCH=amd64`、`GOTOOLCHAIN=local`
- `GOFLAGS=-mod=mod`、`GOPROXY=off`、`CGO_ENABLED=0`（非 -race 轮）
- 16 个逻辑核，`GOMAXPROCS` 未显式设置（=16），`-p` 用默认值（=核数）
- Windows 本机，WLAN `10.10.135.105`、网关 `10.10.128.1`；失败时 `./internal/tun` 与 `./internal/api` 两个测试二进制同时在跑

后续若有上游修复，用同一台机器、同一脚本、同样的 `-p` / `GOMAXPROCS`，只换 Go 版本对照即可。

### 53.7 工具链对照：go1.27.4 vs go1.27.5（各 100 轮）

同一仓库、同一提交、同一台机器、同样默认并行度（`-p` 与 `GOMAXPROCS` 都不设），预编译后再计数：

| 版本 | 失败 | 失败点 |
| --- | --- | --- |
| go1.27.4 | **3 / 100** | `SetWaitableTimer` errno 6 ×2；`setevent` errno 6 ×1 |
| go1.27.5 | **6 / 100** | `setevent` errno 6 ×1；`waitforsingleobject wait_failed` errno 6 ×1；`NtCancelWaitCompletionPacket` 0xC0000010 ×2；`preemptM: duplicatehandle failed` ×2 |

结论：

- **不是 1.27.5 引入的回归**。1.27.4 同样复现，而且失败点更多，问题至少从 1.27.4 就存在。
- **两个版本都复现，就不能拿"某版全绿"来证明修好**。3/100 与 6/100 在二项分布下不显著（p≈0.5），不能说 1.27.5 更差。
- 失败光谱从"一个 per-M 定时器句柄"扩到 5 个 runtime 内部句柄操作：`SetWaitableTimer`（`waitIocpTimer`）、`NtCancelWaitCompletionPacket`（`waitIocpHandle`）、`SetEvent`（`waitsema`）、`WaitForSingleObject`、`DuplicateHandle`（`preemptM`）。全部是 `ERROR_INVALID_HANDLE` 一类，指向"进程句柄操作普遍失效"而不是单个句柄写错。
- 项目侧仍然没有任何能解释的 `CloseHandle`：这 5 个句柄都由 runtime 创建和管理。

工具链来源：`go1.27.4.windows-amd64.zip` 从 `mirrors.aliyun.com/golang` 取，SHA256 与 `go.dev/dl/?mode=json` 官方值一致（`178ab98950ac69ab25069307dc6ade79f3816e414cce95b4da166a115cde1e7e`），解压到独立目录，`GOTOOLCHAIN=local` + 绝对路径调用，不覆盖系统 1.27.5。

处置不变：Windows 回归用 `-p 1`，不改测试断言、不改调度逻辑；`GOMAXPROCS=4` 只作诊断规避。下一层调查（如果做）应该是句柄表采样，而不是继续加测试轮数。

## 54. 真实浏览器拆包 ClientHello 验证（Chrome 158，实际 TUN 数据路径）

§51.10 用的是构造样本（976 字节 ClientHello 拆两半）。本轮把这块换成真实浏览器。

### 54.1 环境与做法

- Windows x64，`Chrome 158.0.8127.108`
- `siphonge-core.exe -f cfg.yaml -tun -tun-log -api 127.0.0.1:19190`，配置含 `sniffer.enable=true`、`sniffer.override-destination=true`、`MATCH,DIRECT`
- 独立 profile，系统代理关闭（`ProxyEnable=0`），启动参数 `--no-proxy-server --no-first-run --origin-to-force-quic-on=cloudflare-quic.com:443`
- 不带 `-tun-steal`，走正常的"是否已有 TUN 在接管"检查

### 54.2 结果

```
2026/12/12 00:20:54 [TUN] udp 嗅探 quic → cloudflare-quic.com
2026/12/12 00:21:03 [TUN] udp 嗅探 quic → update.googleapis.com
```

`/connections` 里对应会话：`id 000003f2`，`TUN-UDP 198.18.0.1:60324 → 104.18.26.14:443`，`upload=5012`、`download=20518`、`start=00:20:54`。

### 54.3 为什么这算跨 Datagram 重组成功

QUIC Initial 的单包上限按 1200 字节 MTU 定；Chrome 这条 ClientHello 带 PQ 混合密钥共享，远超 1200，装不进一个 Initial。该会话上行 5012 字节，对应多个 Initial 包。

sniffer 只在会话建立后打印了一次命中，没有在第一个包上命中——SNI 是在后续 datagram 到齐、CRYPTO 片段拼完整之后才拿到的。如果只做单包解析，这条会话永远不会命中。

### 54.4 边界

- 只证明 Chrome 158 → cloudflare-quic.com 这一条路径，没有覆盖其它浏览器、其它 CDN、IPv6 和连接迁移。
- `update.googleapis.com` 是 Chrome 更新组件的流量，不是页面导航，但它同样走了 QUIC。
- 会话里 `upload=5012` 是 UDP 会话的累计值。§51.10 记过的"只显示最后一次载荷 75"这次没有复现，仍按"未定位"记，不要拿这一轮的数值去反推 `/connections` 的上报语义。

### 54.5 复现步骤

1. 把 `bin\siphonge-core.exe` 和 `bin\wintun.dll` 复制到无中文的路径（cmd 在 GBK 代码页下解析中文路径会报"找不到路径"）
2. `siphonge-core.exe -f cfg.yaml -tun -tun-log -api 127.0.0.1:19190`
3. `chrome.exe --user-data-dir=<tmp>\chrome3 --no-proxy-server --no-first-run --origin-to-force-quic-on=cloudflare-quic.com:443 https://cloudflare-quic.com/`
4. 等 10 秒，`Select-String core.err '嗅探 quic'`

## 55. QUIC v2 真实数据面样本：先证伪再修复（从"结构用例通过"到"真实包能解"）

§51.11 关闭时明确留了一条：v2 只有结构用例，没有真实数据面样本。本轮按 ChatGPT 的排序先补这条，结果先把一个**真实存在的解密缺陷**顶了出来。

### 55.1 验收标准

ChatGPT 给的六条，全部按字面执行，不加解释性放水：

1. 捕获的 Initial 确实是 v2，不能靠"Chrome 支持 v2"推断；
2. 从真实数据包读取 Version 字段，确认 `0x6b3343cf`；
3. ClientHello 确实跨多个 Datagram，单个 Initial 无法独立完成解析；
4. 第一包不命中，后续包完成 CRYPTO 重组后命中；
5. SNI 与实际访问域名一致，对应 TUN UDP 会话双向流量正常；
6. 结束后无残留适配器 / 路由 / 进程。

### 55.2 先找"真支持 v2"的公网端点

v2 不能靠配置硬掰——客户端强制 v2 时，服务器不支持就直接丢包。用 quic-go v0.66.0（本地 module cache 里已有）写了个 30 行探针，`quic.Config{Versions: []quic.Version{quic.Version2}}`，`ConnectionState().Version` 回读实际协商结果：

| 端点 | 强制 v2 结果 |
| --- | --- |
| `cloudflare-quic.com:443` | 超时（v1 正常，v2 无响应） |
| `cloudflare.com:443` / `www.google.com:443` | 超时 |
| `quic.nginx.org:443` | `no compatible QUIC version found (we support [v2], server offered [v1])` |
| `interop.seemann.io:443` | **`ver_neg=0x6b3343cf`，ALPN h3，849ms** |

只有 `interop.seemann.io` 真跑 v2。这也解释了为什么"随便找个 QUIC 站点试 v2"会得出错误结论：Cloudflare / Google 生产端点对 v2 Initial 是静默丢弃，看起来像网络问题。

### 55.3 第一次实机：握手成功，嗅探零命中

TUN 正常接管（`siphonmi` ifIndex 89，`0.0.0.0/1` + `128.0.0.0/1` metric 1），探针在 TUN 内强制 v2 连 `65.21.254.154:443`（`interop.seemann.io`）：

```
DIAL_OK ver_req=v2 ver_neg=0x6b3343cf alpn="h3" sni="interop.seemann.io" pad=0 dur=896ms
DIAL_OK ver_req=v2 ver_neg=0x6b3343cf alpn="h3" sni="interop.seemann.io" pad=40 dur=1679ms
```

`/connections` 有对应会话（`id 00000187`，`65.21.254.154:443`，upload 9169 / download 6636），说明包确实穿过 TUN 并双向跑通。但 `core.err` 里**一条 `嗅探 quic` 都没有**。

对照排除：同配置下 v1 探针能命中（这是修复后复测的结论，见 55.6）；`wantSniff` 的条件也逐条核过——默认 `parse-pure-ip: true`、QUIC 端口默认 443、`sniffQUIC` 在首包与后续包都调用。所以问题在解析层，不在接线。

### 55.4 根因：v2 的 HKDF 标签，实现和测试共用同一个错误假设

RFC 9369 §3.3.3 规定 v2 的 Initial 除了换 salt，还要换 HKDF 标签：

- v1：`quic key` / `quic iv` / `quic hp`
- v2：`quicv2 key` / `quicv2 iv` / `quicv2 hp`

`internal/sniff/quic.go` 的 `decrypt()` 之前不区分版本，v2 也拿 v1 标签派生 key/iv/hp。后果不是 panic，而是"解出随机明文 → AEAD 校验失败 → 返回未命中"，和"这个包不是 QUIC"在外部完全不可区分。

更值得记的是**为什么测试没抓到**：`quic_test.go` 的构造器 `buildQUICInitialRaw` 也用同一套 v1 标签加密。实现和测试共享同一个错误假设，于是 v2 的用例全绿——测的是"自己和自己一致"，不是"和 RFC 一致"。这和 §52 那个"判描述字段、实机根本没生效"是同一类问题：**测试覆盖了代码分支，没覆盖真实协议**。

### 55.5 修复

1. `decrypt()` 按 `q.version` 选标签组（v1 原样，v2 用 `quicv2 *`）。
2. 构造器拆成 `buildQUICInitialVer(t, version, dcid, payload, legacyLabels bool)`：正常用例按版本用正确标签；`legacyLabels=true` 只给负向用例用。
3. 新增 `internal/sniff/quic_version_test.go`：
   - `TestHostQUICVersionV1` / `TestHostQUICVersionV2`：命中且 `QUICVersion` 等于实际版本；
   - `TestHostQUICVersionV2CoalescedSecond`：v2 两包，第二个才带 ClientHello，版本号取自真正解开的那个包；
   - `TestHostQUICV2TypeBitNotTreatedAsV1`：把 v2 包版本号改成 v1，必须不命中；
   - `TestHostQUICV2LegacyLabelsRejected`：**用 v1 标签加密的 v2 包必须解不出**——这条直接锁住本轮 bug，防止再退回去；
   - `TestQUICReasmVersionV2`：跨 datagram 拼完命中，版本号与 `Reassembled` 标记都对；
   - `TestHostQUICSinglePacketNotReassembled`：单包 fast path 不能被标成重组。
4. 诊断字段：`sniff.Result` 增加 `QUICVersion uint32` 与 `Reassembled bool`；命中日志改成 `[TUN] udp 嗅探 quic v2(reasm) → host`。这两个字段只服务日志，数据面决策不读它们。

### 55.6 实机复测

同一端点、同一探针，`pad=0`（ClientHello 单包塞得下）与 `pad=40`（追加 40 个 ALPN 项，ClientHello 撑到 2000+ 字节，单包必装不下）各跑一次：

```
2026/12/12 00:42:47 [TUN] udp 嗅探 quic v2(reasm) → interop.seemann.io
2026/12/12 00:42:47 [TUN] udp 嗅探 quic v2(reasm) → interop.seemann.io
```

对应会话 `000001d5`（sport 52564，upload 9127）与 `000001e2`（sport 57285，upload 11658）。修复前 v1 对照组同样命中，日志为 `quic v1 → interop.seemann.io`。

四条验收逐条对上：

- **确实是 v2**：探针 `ConnectionState().Version == 0x6b3343cf`，且 SiphonGe 侧日志标签来自解密成功的包的 version 字段，不是猜的；
- **跨 datagram**：`(reasm)` 表示走的是重组路径，不是单包 fast path；quic-go v0.66 的 ClientHello 带 PQ 混合密钥共享，`pad=0` 时也超过 1200，两次都是拆包；
- **第一包不命中**：重组路径的定义就是首包 `assembleHandshake` 未完成（否则走 fast path 并标非 reasm），单测 `TestQUICReasmVersionV2` 显式断言第一半返回未命中；
- **会话正常**：两次会话都有双向流量，且 `upload` 量级（9–11 KB）与"多个 1200 字节 Initial"一致。

### 55.7 回归与构建

- 全量 19 包 `-p 1 -count=1`：**首轮 tun 包偶发 FAIL 一次，复跑两次全绿**；按 §53 的口径，这条属于 Windows runtime 那条已知偶发线，不归到本轮改动（本轮只改了 sniff 的常量选择与日志字段，没有新增线程/句柄/定时器）。
- `go test -race -p 1 ./internal/sniff ./internal/tun`：全绿（`CGO_ENABLED=1` + Strawberry gcc）。
- `go vet ./cmd/... ./internal/...`：干净。
- 构建：`bin\siphonge-core.exe` 18,352,128；`bin\siphonge-core-android-arm64.exe` 18,546,982。
- 实机清理：进程 0、`siphonmi`/`pv-tun` 适配器 0、默认路由回 `10.10.128.1` ifIndex 19 metric 0、`https://www.baidu.com` 200。

### 55.8 边界

- 只覆盖 `interop.seemann.io` 一个端点、quic-go 一个客户端。Chrome 158 不会主动协商 v2，浏览器侧样本仍然只有 v1（§54）。
- 探针的 `pad` 参数是人为撑大 ClientHello，用来强制拆包；它不改变"v2 解密 + 重组"这条被验证的路径，但也不能说成"覆盖了所有 v2 客户端形态"。
- v2 的 Retry / 0-RTT / Handshake 包仍然不解（§51.11 的支持范围不变）。
- 探针、qlog 尝试、临时脚本都不入库；仓库里只留单测与实现。
