# SiphonGe Windows 测试计划

规则：每条用例必须给出**命令**、**预期**、**实测结果**三列；未实测的写"未执行"，不许写"通过"。

## 1. 分层

| 层 | 覆盖 | 工具 |
| --- | --- | --- |
| 单元 | 路径校验、订阅拆块/合并、sysproxy 状态机、token 比较 | `unittest`（新增 `tests/`） |
| 集成 | 宿主 ↔ 内核（`/api` 反代）、宿主 ↔ Service（IPC） | Python 脚本 + 真内核 |
| IPC | 权限、断连、超时、超大消息、非法命令 | `siphonge-svc.exe -ctl` + 自写客户端 |
| 网络 | TUN 创建/清理、系统代理设置/恢复、DNS | 真机 + `ipconfig`/`netsh`/注册表 |
| 故障注入 | kill 内核、kill 宿主、断网、休眠、双开、断电模拟 | PowerShell |
| UI | 首屏、六页切换、图表重绘、断连提示 | headless Edge + CDP |
| 安装 | 全新安装、升级、降级、卸载残留 | MSI（阶段 5） |
| 安全 | 路径穿越、未授权 `/host/*`、恶意配置 | `curl --path-as-is`、脚本 |

## 2. 命令基线

```powershell
# 启动宿主（源码）
python SiphonGe-Windows\app\webui_host.py --port 17999 --no-open

# 健康
curl.exe -s -H "X-Siphon-UI: 1" http://127.0.0.1:17999/host/ping
curl.exe -s -H "X-Siphon-UI: 1" http://127.0.0.1:17999/api/version

# 测速（单节点，6s）
$n=[uri]::EscapeDataString('节点名')
curl.exe -s -H "X-Siphon-UI: 1" "http://127.0.0.1:17999/api/proxies/$n/delay?timeout=6000&url=https%3A%2F%2Fwww.gstatic.com%2Fgenerate_204"
```

注意：`curl.exe` 必须带 `--ssl-no-revoke`，否则 SChannel 吊销检查失败会误判 000。

## 3. 安全用例（本轮必须全绿）

| 用例 | 命令 | 预期 |
| --- | --- | --- |
| 路径穿越（源码） | `curl.exe -s --path-as-is -o NUL -w "%{http_code}" http://127.0.0.1:17999/../webui_host.py` | 403 |
| 路径穿越（编码） | `... /%2e%2e/webui_host.py` | 403（先 unquote 再校验） |
| 正常静态 | `... /app.js`（实际文件名） | 200 |
| 未授权启停内核 | `curl.exe -s -X POST http://127.0.0.1:17999/host/kernel/start` | 403 |
| 错误 token | 带 `X-Siphon-Token: bad` | 403 |
| 正确 token | 从 `index.html` 的 meta 读取 | 200 |
| 跨站预检 | `curl.exe -X OPTIONS -H "Origin: https://evil" ...` | 405/403 |
| 恶意订阅 | 8MB 以上 / 无 `proxies` 段 | 500 + 明确文案，配置不变 |

## 4. 14 条 Alpha 1 验收清单

| # | 场景 | 判定 |
| --- | --- | --- |
| 1 | 全新 Windows 环境安装成功 | 安装器退出码 0，开始菜单可见 |
| 2 | 普通用户可打开桌面程序 | 无双击无响应、无 UAC |
| 3 | Service 能独立启动/停止 | `sc start/stop SiphonGe`，`-ctl status` 一致 |
| 4 | 桌面程序关闭后代理仍运行 | 关窗后 `curl -x 127.0.0.1:17890 https://www.gstatic.com/generate_204` = 204 |
| 5 | 内核崩溃后能识别并恢复 | `taskkill /PID <core>` 后 ≤15s 自动拉起 |
| 6 | Service 重启后恢复代理状态 | `sc stop/start` 后代理与系统代理都恢复 |
| 7 | 系统代理正确设置和恢复 | 开→注册表为 `127.0.0.1:<port>`；关→回到备份值 |
| 8 | WinTun 正确创建和清理 | `ipconfig` 出现/消失 `siphonmi` |
| 9 | DNS 正确设置和恢复 | 断网场景 `nslookup` 正常；卸载后恢复原 DNS |
| 10 | 错误配置不破坏有效配置 | 导入坏配置后 `/version` 仍 200，节点数不变 |
| 11 | 升级失败可回滚 | 安装器回滚后版本号与功能不降级 |
| 12 | 卸载无残留 | 无服务、无虚拟网卡、注册表代理项复原 |
| 13 | 普通用户不能经 IPC 执行任意命令 | 非法命令返回 `unsupported`，无进程创建 |
| 14 | 多开不产生重复内核 | 第二个实例退出码 0，`siphonge-core.exe` 只有一个 |

## 5. 故障注入脚本口径

- kill 内核：`taskkill /PID <pid> /F` → 看 Service 是否 15s 内重启，宿主徽标是否从"内核在线"转"恢复中"再转回。
- kill 宿主：`taskkill /IM`（**仅测试用**）→ 代理不断，重开 UI 后状态与内核一致。
- 断网：禁用物理网卡 → 内核 `degraded`，恢复网卡后自动恢复，不重复创建 TUN。
- 休眠：`powercfg /hibernate on` + 休眠唤醒 → 检查 TUN 句柄与系统代理仍在。
- 双开：连续启动 5 次 → 进程数 1，端口 1 个监听。

## 6. 长跑

- 24h：每 60s 采 `/host/metrics`，输出 `docs/monitor/stability-*.csv`。
- 判定：宿主 WS 增长 < 20MB/24h；内核 WS 波动 < 30MB；无 4xx/5xx 突增；无进程重启。

---

## 8. 轮次 2 新增用例（已执行）

```powershell
# 单元测试（不需要服务在跑）
cd core
go test ./cmd/siphonge-svc -run "TestSysproxy|TestSnapshot|TestLegacy|TestMigration" -v
go test ./cmd/siphonge-svc -run "TestRecoverTun|TestAdapter" -v
go test ./cmd/siphonge-svc -run "TestValidate|TestRecoverConfig|TestConfigReport" -v

# TUN 事务（会真实改路由，需可回滚窗口）
& .\core\bin\siphonge-svc.exe -ctl tun-smoke-dry     # 只做前置与基线
& .\core\bin\siphonge-svc.exe -ctl tun-smoke         # 开 TUN→取证→提交或回滚

# 配置事务
& .\core\bin\siphonge-svc.exe -apply-config .\new.yaml
& .\core\bin\siphonge-svc.exe -ctl config-last
& .\core\bin\siphonge-svc.exe -ctl config-backups
& .\core\bin\siphonge-svc.exe -ctl config-rollback
```

判定标准（全部满足才算通过）：

- TUN：`-ctl tun-smoke` 返回 `phase=COMMITTED`，且 TUN 开启期间 `curl --noproxy '*'` 能拿到 204。
- TUN 回滚：返回 `phase=ROLLED_BACK`，`netsh interface show interface` 里 `siphonmi` 消失，
  系统代理探测恢复 204。
- 配置：返回 `phase=COMMITTED` 且 `%ProgramData%\SiphonGe\config\last-good.yaml` 与活动配置同 sha256。
- 配置回滚：返回 `phase=ROLLED_BACK`，活动配置 sha256 与事务前一致，且 `curl -x 127.0.0.1:17890` 为 204。

---

## 9. 轮次 3 用例（已执行）

### 9.1 单元测试（不需要服务在跑）

```powershell
cd core
go test ./cmd/siphonge-svc -count=1 -v
```

必须全绿。本轮新增：TUN 写失败保留日志 / 回读校验矩阵 / 删日志失败降级；
配置无回退受阻 / 坏回退受阻 / 已提交只清理 / 提交关键失败 / 提交成功 / 选择恢复结构；
DNS 自噬 ERROR、现网配置无 ERROR、TUN 关闭仅 INFO、域名引导 WARNING、自指 ERROR。

### 9.2 真实故障注入（管理员，会短暂断网代理）

```powershell
# 结果写到 docs\windows\crash-recovery-<ts>.json
pwsh -File SiphonGe-Windows\build\test-crash-recovery.ps1
```

| 用例 | 判定 |
| --- | --- |
| kill-core | 内核新 pid、服务仍 RUNNING、`curl -x 127.0.0.1:17890` = 204 |
| kill-service | SCM 自动拉起、代理重新接管、204 |
| kill-config-applying | 活动配置 sha256 == `config\last-good.yaml`、`state\config.transaction` 不存在、204 |
| kill-tun-applying | `state\tun.state` 的 enable=false、`siphonmi` 不存在、204 |
| restart-loop-x3 | 三轮均 204，无残留代理指向死端口 |
| respect-user-proxy-change | 运行期 17890；停服后回到用户设置的 127.0.0.1:9999 |

2026-12-12 14:44 实跑：6/6 PASS，证据 `docs\windows\crash-recovery-20261212.json`。

### 9.3 DNS 诊断

```powershell
& .\core\bin\siphonge-svc.exe -ctl config-diagnostics
```

判定：现网配置 `level=ok`；把 `default-nameserver` 改成内网地址且 `tun.enable=true` 时
必须返回 `code=dns_bootstrap_hijack_loop`（ERROR），且 `-apply-config` 在 APPLYING 之前拒绝。

### 9.4 本轮未覆盖

- 真实断电/蓝屏、在途大流量下强杀（只做进程级强杀）；
- 磁盘满/句柄占用导致的持续写失败（单测覆盖路径，未在实机复现）；
- `recovery_blocked` 的真实坏配置启动（避免污染现网配置，仅有单测）；
- IPv6 TUN / DNS 接管后的崩溃恢复。

## 10. 轮次 4 用例（已执行）

### 10.1 单测（41 PASS）

新增 8 条，覆盖本轮三个审核问题：

- `TestPersistCommitJournalIsCommitted`：提交成功但清日志失败 → journal 必须是 COMMITTED，重启只清理不回退；
- `TestRecoverCrashBeforeCommittedJournal`：COMMITTED 落盘前崩溃 → 重放 last-good，配置不丢；
- `TestDiagnoseSelfReferenceDifferentPort` / `...WildcardLoopback`：同主机不同端口不误报、通配+回环+同端口算自指；
- `TestDiagnoseBootstrapFieldAttribution`：proxy-server 的问题不能标成 default；
- `TestDiagnosePrivateBootstrapTunWithoutHijackIsWarning`：企业内网 + 只劫持内网网段 → WARNING；
- `TestDiagnoseDirectNameserverRisk` / `TestDiagnoseDirectHostnameWithoutBootstrap`：direct 字段真正参与诊断。

### 10.2 ACL 实机用例

```powershell
icacls C:\ProgramData\SiphonGe\config
icacls C:\ProgramData\SiphonGe\config\backups
# 普通用户（非管理员）逐个文件：可读、不可写
```

判定：13/13 文件 `read_ok` 且 `write_denied`。
**反例已复现过**：`icacls /T /grant:r (OI)(CI)F` 会把文件写成空 DACL，普通用户连读都失败，
所以这条用例必须保留，不能只检查目录。

### 10.3 生命周期用例（`build\test-lifecycle.ps1`，3/3 PASS）

证据 `docs\windows\lifecycle-20261212.json`，每个用例记录 before/after 的
服务状态、core pid/端口、readiness、系统代理、tun.state、事务日志、204。

| 用例 | 判定 |
| --- | --- |
| T1 GUI 不在时服务独立工作 | status ready + 204，且无宿主进程 |
| T3 recovery_blocked 启动 | `blocked=true`、`level=blocked`、代理未被接管；恢复现场后回到 ready |
| T4 卸载 → 重装 | 服务删除、代理还原、状态目录保留；重装后 ready + 204 |

### 10.4 本轮未覆盖

- 真实重启（正常/异常）与开机自恢复：需要在可重启机器上执行；
- 跨版本升级/升级中断：无旧版本安装包可对照；
- MSI 安装器与卸载失败的实机注入（TUN 关闭失败、代理还原失败）；
- 旧 `state_schema_version` 样本兼容。

### 10.5 真实重启与残留代理（已执行）

| 用例 | 命令 | 判定 |
| --- | --- | --- |
| 开机自恢复 | `build\verify-after-reboot.ps1` | delayed-auto 下服务自启、core_ready、proxy_ours、204，配置与 last-good 哈希不变 |
| 残留代理识别 | `build\test-residual-proxy.ps1` | 人为注入 17890 残留 → 启动日志"已还原"、快照 enable=0、停服后 enable=0 |

证据：`docs\windows\reboot-verify-20261212.json`、`docs\windows\residual-proxy-20261212.json`。

仍未覆盖：睡眠/唤醒、断网开机、多用户快速切换、连续多次重启。

### 10.6 启动策略与残留代理补强（待填实测）

| 用例 | 命令 | 判定 |
| --- | --- | --- |
| 全新安装策略 | `build\test-service-policy.ps1` T1 | `sc qc` 为 `AUTO_START (DELAYED)`，`sc qfailure` 含 RESTART |
| 重装幂等 | 同上 T2 | 卸载重装后仍 delayed-auto |
| 默认不改 / 显式迁移 | 同上 T3 | 不带 `-start-type` 的 repair 保持 `DEMAND_START`；带 `-start-type delayed-auto` 才迁移并记账 |
| 修复副作用 | 同上 T4 | BinaryPathName、last-good、active.json、config.yaml 哈希不变 |
| 修复后可用 | 同上 T5 | readiness=ready、egress=204、代理指向 17890 |
| 防回退闸门 | `go test -run TestInstallServiceDelayedAutoStartGuard` | 改回 StartManual 必须 FAIL |
| 残留 + 无会话 | `build\test-residual-proxy.ps1 -ExpectBuild <sha>` | 场景 A/B 均 PASS，`build_version` 等于待验收版本 |

**实测结果（2026-12-12，运行版本 e2e9248）**

| 用例 | 结果 | 证据 |
| --- | --- | --- |
| 安装/重装/默认不改/显式迁移/副作用/出网 | 5/5 PASS | `docs\windows\service-policy-20261212-153302.json` |
| 残留代理 + 用户会话不可读 | 2/2 PASS | `docs\windows\residual-proxy-20261212-153316.json` |
| 生命周期（T1 进程数=0 / T3 blocked / T4 重装即 delayed） | 3/3 PASS | `docs\windows\lifecycle-20261212-153348.json` |
| Go 单测（含防回退闸门） | 47 PASS / 0 FAIL | `go test ./cmd/siphonge-svc/ -count=1 -v` |

判定口径修正：Windows 关闭代理只改 `ProxyEnable`、保留 `ProxyServer` 字符串，因此三个脚本统一改为
"按是否生效判定"，禁用态下的残留字符串只记录；服务侧 `sanitizeDisabledProxy` 保证这种残留在快照里
按"未设置"保存（仅当地址恰为本服务端口）。




### 10.7 审核修正后的验收口径（2026-12-12，运行版本 p11fix）

| 项 | 结果 | 证据 |
| --- | --- | --- |
| Go 单测（含安装恢复动作三态、历史损坏拒写） | 57 PASS / 0 FAIL | `go test ./cmd/siphonge-svc/ -count=1 -v` |
| 服务策略 T1/T2/T3/T3d/T4/T5 | 6/6 PASS | `service-policy-20261212-154315.json` |
| 残留代理 A/B | 2/2 PASS | `residual-proxy-20261212-154419.json` |
| 生命周期 T1/T3/T4 | 3/3 PASS | `lifecycle-20261212-1550.json` |

判定强化：

- T1 不再"看到 RESTART 就算过"：逐项断言 3000/5000/10000ms 与 RESET_PERIOD=60，并记录安装退出码；
- T4 用完整 `BINARY_PATH_NAME` 严格 `-ceq` 比较，不再以"参数里有 -ipc"代替；
- 新增 T3d：历史 JSON 损坏时 repair 必须失败、SCM 保持原样、历史文件不被覆盖；
- T1 生命周期证据独立记录 GUI 进程数、`sc qc`、`build_version`、`readiness`、`egress_http`；
- 场景 A 增加"快照 `proxy_server` 为空"断言（运行态生效与否仍看 `ProxyEnable`）。

仍未验证：p11fix 的真实重启回归、睡眠/唤醒、断网开机、多用户切换、跨版本升级中断、MSI、卸载失败注入。
---

### 10.8 出口验证（egress）实机用例

脚本 `build\test-egress.ps1`（需管理员，默认 `-ExpectBuild egress1`、`-TickerWaitSeconds 70`），开头会先清理
`state\fault.point` 以免上一轮注入残留把 E2/E3 误判成失败。

| 用例 | 断言 | 结果 |
| --- | --- | --- |
| E1 | GET `/status` 两次后 `egress.checks` 不变（只读缓存，不触发探测） | PASS |
| E2 | `-ctl egress-check` 返回 `result=ok / http_status=204`，`readiness.state=egress_verified` | PASS |
| E3 | 等待 70s 后 `egress.checks` 自增（60s ticker 生效），`age_seconds` 回落到 < 60 | PASS |
| E4 | 注入 `fault.point=egress-fail` 后检测 → `failed`，且系统代理 `ProxyEnable=1/127.0.0.1:17890`、TUN 仍关闭（无副作用） | PASS |
| E5 | 清除故障后再次检测恢复 `ok`，`state` 回 `egress_verified` | PASS |

证据：`egress-20261212-160031.json`（首轮 3/5，因上一轮手工注入的 `fault.point` 残留导致 E2/E3 误判，保留）、
`egress-20261212-160932.json`（5/5 PASS）。

同批次回归（包装器修复后）：`service-policy-20261212-160816.json` 6/6、`residual-proxy-20261212-160857.json` 2/2（build egress1）、
`lifecycle-20261212-160722.json` 3/3；Go 单测 65 PASS（`egress` 新增 8 条：204-only、超时、不伪造成功、
`/status` 不探测、失败如实记录、端口未知记 failed、防重入、八态映射）。

### 10.9 跑测工具的三个坑（已在脚本里修掉，勿回退）

1. 提权包装器不能写 `$Extra = if (...) {...} else { @() }`：空数组被赋成 `$null`，`@null` splat 会变成
   "一个 `$null` 参数"绑到首个位置参数（`-OutFile`），脚本以空路径运行 → 全用例 PASS 但 `Set-Content ''` 抛错、exit=1、无证据。
   正确写法：`$Extra = @(); if ($ExtraArgs.Trim()) { $Extra = @($ExtraArgs.Trim() -split '\s+') }`。
2. 提权包装器不要接 `Out-Host`；`Out-String` 必须带 `-Width 8192`，否则长中文 reason 折行会把 JSON 折断。
3. 带空格的参数（如 `-ExpectBuild egress1`）不要经 `Start-Process -ArgumentList` 透传，写成硬编码包装脚本。

现在每个用例结束都会落一次"部分证据"，`finally` 再保底写一次，异常时也不会只剩退出码。

### 10.10 配置事务（提交 2）用例

脚本 `build/test-config-ui.ps1`（无需管理员；自带 Host `--no-open --no-tray --port 17998`，从 `meta[name=siphon-token]` 取实例令牌，`finally` 停 Host 并落 JSON）。

| 用例 | 断言 | 实测（20261212-163115） |
|---|---|---|
| CFG1 状态快照 | `service_up`、`paths.candidates` 命中、`recovery.blocked=false`、`backups` 可读 | PASS |
| CFG0 事务前基线 | 活动配置 / last-good / 备份数落盘 | PASS `active_sha=814f13338ca5` |
| CFG2 合法候选暂存 | 200、路径在候选目录、sha256、诊断可用 | PASS `dead-node.yaml 322 B diag=ok` |
| CFG3 非法 YAML | **422 rejected** + 活动配置 sha 不变 + last-good sha 不变 | PASS `sha_equal=True lg_equal=True` |
| CFG4 坏节点 | 事务失败并自动回滚（`rolled_back*`）、活动配置复原 | PASS `rolled_back steps=11` |
| CFG5 合法提交 | `committed`、sha 命中、备份 +2、last-good 更新 | PASS 20→22 |
| CFG6 并发提交 | 一成一 409 busy | PASS `200/409` |
| CFG7 备份一致性 | Service 列表 = 磁盘文件 | PASS 20=20 |
| CFG8 路径边界 | 绝对路径 / 穿越 / 兄弟前缀均 400 | PASS `400/400` |
| CFG9 last-good 回退 | `rolled_back_to_last_good`，活动 sha = last-good sha | PASS |
| CFG10 事后健康 | 事务后服务在线、`/status` 可读 | PASS `len=1928` |

人工界面验证（17998 + 内置浏览器）：候选成功卡（`cfg-candidate-ok.png`）、ERROR 拦截卡（`cfg-candidate-error.png`、按钮 disabled）、Settings 事务面板（`cfg-transaction-panel.png`，含 11 步、last-good、20 条备份）。

未覆盖：打包后 WebView2 原生窗口内的点击、`recovery_blocked` 真机复现、候选目录来源可信性（继承 `Users:M` 的残留风险）。

### 10.11 提交 2 安全回归（candfix1，2026-12-12 16:44）

`test-config-ui.ps1` 扩到 12 项，证据 `config-tx-20261212-164341.json`，**12/12 PASS**：

| 新增/变更 | 断言 | 实测 |
|---|---|---|
| CFG11 候选被替换（sha 不符） | 200 + `result=failed` + error 含"发生变化" + 活动配置 sha 不变 | PASS `err=候选内容在诊断后发生变化（诊断 sha=0000000000000000，当前 sha=2cee4aa809d84462），拒绝执行` |
| CFG10 版本断言 | 匹配任意 build 号（不再写死 cfgui1） | PASS `status_len=1869` |
| 其余 10 项 | 同 10.10，改跑 candfix1 | 全 PASS（CFG4 rolled_back 11 steps、CFG5 备份 23→25、CFG6 200/409、CFG8 400/400、CFG9 rolled_back_to_last_good） |

Go 单测：72 项全 PASS，新增 `TestSnapshotCandidateRejectsChangedContent`（sha 不符拒绝）、`TestSnapshotCandidateWritesFrozenCopy`（快照内容一致且位于 tx-snapshots）。

实机补充：直接调用 `siphonge-svc.exe -apply-config <候选> -apply-config-sha <旧 sha>`，事务 `FAILED`，`detail=候选内容在诊断后发生变化…`。

未覆盖：多用户 IPC 授权撤销（未实现）、恶意诊断文本的 DOM 级 XSS 样本、打包后原生窗口点击。

### 10.12 A 方案授权用例（ipcacl1，2026-12-12 16:54）

| 用例 | 手段 | 期望 | 实测 |
| --- | --- | --- | --- |
| IPC-ACL-1 | `icacls control.sock` | 无 `BUILTIN\Users`；含 SYSTEM/Administrators/当前用户 SID | PASS（`fan:(M)` + Admins F + SYSTEM F） |
| IPC-ACL-2 | 普通用户 Host `service_client.status()` | 能连、能读状态 | PASS（up=True，12 项用例全过） |
| IPC-ACL-3 | 快照目录 `icacls state\tx-snapshots`（非管理员读） | 拒绝 | PASS（`Access is denied`） |
| HOST-SID-1 | 正常浏览器请求 stage | 200 | PASS（返回候选 path/sha） |
| HOST-SID-2 | `SIPHONGE_HOST_ALLOW_SID=<不存在的 SID>` 后请求 stage | 403 + detail 带真实 pid/sid | PASS |
| HOST-SHA-1 | 所有正常 apply 带 stage 返回的 sha256 | 200 committed / rolled_back | PASS |
| HOST-SHA-2 | 暂存 A → 磁盘改 B → 用 shaA 提交（CFG11） | result=failed，活动配置 sha 不变 | PASS |
| XSS-DOM-1 | 诊断回显 `<img src=x onerror=alert(1)>`，真实 UI 渲染 | 0 个 img 元素、文本可见、无弹窗 | PASS（截图 cfg-diag-xss-as-text.png） |

回归口径：`test-config-ui.ps1` 12/12（`config-tx-20261212-164825/165040/165506.json`），Go 单测 72 项 ok。

**未覆盖**：第二低权账户真实连接被拒、注销/切换会话后的重授权、管理员 `-ctl` 全量用例集。

### 10.13 五个真 bug 的回归锚点（ipcacl5）

| 缺陷 | 触发条件 | 断言 |
| --- | --- | --- |
| SYSTEM 被判为非提权 | 服务以 LocalSystem 启动 | 启动日志无"非提权，跳过 ACL 收紧"；`tx-snapshots` 非管理员读被拒 |
| state\* reset 打回继承 | 每次配置事务前 store.ensure() | 事务后 `icacls tx-snapshots` 仍无 `(I)`、无 Users |
| Service 允许空 sha | 直连 IPC POST /config/transaction 传空/坏 sha | 400；`TestNormalizeTxSHA` 7 组 |
| Host 允许空 sha | /host/config/apply 不带 sha256 | 400 |
| 真实竞态 | 暂存 A→磁盘改 B→用 shaA 提交 | result=failed、活动配置 sha 不变（CFG11） |

跑法：`pwsh -NoProfile -ExecutionPolicy Bypass -File .\test-config-ui.ps1`；
`C:\go\bin\go.exe test ./cmd/siphonge-svc/ -count=1`。


### 10.14 IPC 授权与调用者身份用例（aclx2）

| 编号 | 场景 | 断言 | 结果 |
| --- | --- | --- | --- |
| ACL-1 | 精确 DACL 白名单：只有 SYSTEM/Administrators | `verifyExactDACL` 通过 | PASS（提权单测） |
| ACL-2 | 多出 Users 主体（模拟旧补丁遗留） | 拒绝；重建后回读 ACE 数=2 | PASS |
| ACL-3 | 主体正确但权限超出预期 | 拒绝 | PASS |
| ACL-4 | 缺主体 | 拒绝 | PASS |
| ACL-5 | `hardenSnapshot` 后的快照文件 | 只有 SYSTEM/Admins，回读一致 | PASS |
| X1 | 临时账户是标准用户 | 不在 Administrators | PASS |
| X2 | 临时用户 `-ctl status` 连 IPC | 退出码 ≠ 0，报 access denied | PASS |
| X3 | 临时用户打开 Host 首页 | 200，能取到实例令牌 | PASS |
| X4 | 临时用户带真实令牌 POST /host/config/stage | 403，detail 带 pid/sid/session | PASS |
| X5 | 临时用户伪造令牌 | 403 | PASS |
| X6 | 临时用户经 127.0.0.1:17890 转发 | 403（peer 变成 session 0 的 Core） | PASS |
| X7 | 原用户在测试同刻读状态 | `"running": true` | PASS |
| X8 | 删除临时账户 | 账户不存在 | PASS |
| X9 | profile / ProfileList 残留 | 均无 | PASS |
| X10 | 套接字 DACL 残留临时 SID | 无 | PASS |
| S1–S10 | 会话 ACL 基线（`test-session-acl.ps1`） | 继承已关闭、主体只有 SYSTEM/Admins/控制台用户、目录只遍历读属性、套接字可读写无删除、无 Deny | PASS（10/10） |

跑法：
```
pwsh -NoProfile -ExecutionPolicy Bypass -File .\test-crossaccount.ps1 -Port 17988   # 需管理员，Host 需先运行
pwsh -NoProfile -ExecutionPolicy Bypass -File .\test-session-acl.ps1                # 需管理员，可在注销/切换后运行
C:\go\bin\go.exe test ./cmd/siphonge-svc/ -count=1 -run 'TestExactDACLWhitelist|TestNormalizeTxSHA' -v   # 需提权
```

**用例设计上的坑（写下来避免下次重犯）**

- 用沙箱运行时里的 `pwsh`（在 `C:\Users\<当前用户>\...`）以临时账户身份启动会直接"拒绝访问"；
  跨账户测试必须用 `C:\Program Files\PowerShell\7\pwsh.exe`。
- 临时账户的 profile 目录残留（属主是已删除的 SID）会让同名新账户登录失败，pwsh 起来即退；
  脚本在建账户前必须先清 profile（`Win32_UserProfile` + 目录），否则会得到"探针无输出"的假故障。

**未覆盖**：真实注销/快速切换的会话事件（需人工中断当前会话）、IPv6 `::1` 调用者路径、同一用户下被入侵进程（权限模型固有边界）。



### 10.15 失败关闭用例（aclx3）

| 编号 | 场景 | 断言 | 结果 |
| --- | --- | --- | --- |
| H1 | 合法 SID + 相同会话 | 允许 | PASS（单测） |
| H2 | Administrators + 相同会话 | 允许 | PASS |
| H3 | 合法 SID + 不同会话 | 403 | PASS |
| H4 | 合法 SID + 调用者会话未知(-1) | 403 | PASS |
| H5 | 合法 SID + Host 会话未知(-1) | 403 | PASS |
| H6 | PID 取不到 | 403 | PASS |
| H7 | SID 取不到 | 403 | PASS |
| H8 | 陌生 SID | 403 | PASS |
| N0 | 关闭故障注入，原用户暂存 | 200（对照） | PASS |
| F1 | SIPHONGE_HOST_FAULT=own-session | 403 "无法确定 Host 会话" | PASS |
| F2 | peer-session | 403 "无法确定调用者会话" | PASS |
| F3 | peer-sid | 403 "无法确定调用者 SID" | PASS |
| F4 | peer-pid | 403 "无法确定调用者 SID" | PASS |
| G1 | stableSID：A,A | 授权 A | PASS |
| G2 | A,B,B | 授权 B | PASS |
| G3 | A,B,C,D,E,F,G,H,I,J | 不稳定 → 只用 SYSTEM/Admins | PASS |
| G4 | A,空,空 | 稳定为空 → 只用 SYSTEM/Admins | PASS |
| G5 | 空 SID 稳定后的真实目录 ACL | 恰好 SYSTEM+Admins 两条 ACE | PASS（提权） |
| T1 | TCP 表匹配 | 四元组 + ESTABLISHED + 唯一 PID，否则返回 0 | 代码路径 + 真实请求验证 |

跑法：
```
python -m unittest discover -s SiphonGe-Windows\build -p "test_host_peer.py" -t SiphonGe-Windows\build -v
C:\go\bin\go.exe test ./cmd/siphonge-svc/ -count=1 -run 'TestExactDACLWhitelist|TestStableSID|TestNormalizeTxSHA' -v
pwsh -NoProfile -ExecutionPolicy Bypass -File .\test-config-ui.ps1
pwsh -NoProfile -ExecutionPolicy Bypass -File .\test-crossaccount.ps1 -Port 17988   # 需管理员 + Host 已运行
pwsh -NoProfile -ExecutionPolicy Bypass -File .\test-session-acl.ps1                # 需管理员
```

**未覆盖**：真实注销/快速切换的 SCM 事件序列、IPv6 `::1` 真实连接、开机未登录场景。


### 10.16 aclx4：会话 ACL 失败关闭与代次竞态

| 用例 | 做法 | 通过判据 |
| --- | --- | --- |
| ACL-A1 正常授权 | `commitSessionACL(gen,"A")` | 最后写入 A，无错误 |
| ACL-A2 旧任务覆盖 | A→B 后 `commitSessionACL(genA,"A")` | 返回 `errStaleSessionGen`，最后仍是 B |
| ACL-A3 A→B→C | A 最后返回 | 最终只授权 C |
| ACL-A4 注销撤销 | `commitSessionACL(gen,"")` | 最后写入空 SID（SYSTEM/Admins） |
| ACL-A5 写失败 | 桩对 A 返回错误 | 返回错误、不产生成功写入、保持收紧态 |
| ACL-A6 关闭 IPC | `closeIPCForUsers()` | 套接字文件被删除、`ipcListenerAlive()==false` |
| 注入 1 | `fault.point=ipc-acl-dir-fail` | 服务 IPC 启动失败、`-ctl status` 连接被拒 |
| 注入 2–4 | `ipc-acl-sock-fail` / `ipc-acl-dir-read` / `ipc-acl-sock-read` | 同上路径，`session_acl_update_failed` → 收紧/关闭 |

跑法新增：
```
C:\go\bin\go.exe test ./cmd/siphonge-svc/ -count=1 -run 'TestCommitSessionACLGeneration|TestACLGenerationMonotonic|TestCloseIPCForUsersState' -v
```
（Go 单测需管理员身份，`TestExactDACLWhitelist` 会 skip 否则。）

### 10.17 aclx5：IPC 恢复路径（先授权后开放 / 重试不丢）

| 用例 | 做法 | 通过判据 |
| --- | --- | --- |
| ACL-B1 真实监听关闭/重开 | `TestIPCCloseAndReopenRealListener`（提权） | 关闭后文件删除且不可连接；重开后立即可连接 |
| ACL-B2 会话切换注入 | `TestSessionSwitchFaultRealIPC`（`setFaultOverride("ipc-acl-sock-read")`） | 授权失败 → 收紧也失败 → 监听关闭、文件删除、目录只剩 SYSTEM/Admins |
| ACL-B3 恢复只授确认 SID | 同上，解除注入后 `reopenIPCIfClosedLocked(me)` | 套接字 ACL 只含 SYSTEM/Admins/当前 SID，无其它残留 |
| ACL-B4 旧代次不写 | `TestRecheckOnceRespectsGeneration` | A/B 过期后不尝试写入，只有 C 落盘 |
| ACL-B5 新代次不丢 | `TestRecheckSchedulerKeepsNewestRequest` | A 在跑时 B 的请求最终被执行；失败时不落盘 |

跑法：
```
C:\go\bin\go.exe test ./cmd/siphonge-svc/ -count=1 -run 'TestCommitSessionACLGeneration|TestRecheckOnceRespectsGeneration|TestRecheckSchedulerKeepsNewestRequest|TestIPCCloseAndReopenRealListener|TestSessionSwitchFaultRealIPC' -v
```
（ACL-B1/B2 需管理员，普通权限会 skip。）

### 10.18 aclx6：撤权关连接 / 实例同步 / 单一恢复事务

| 用例 | 做法 | 通过判据 |
| --- | --- | --- |
| ACL-C1 已建立连接被终止 | `TestIPCCloseAndReopenRealListener`（提权） | 关闭后 `Read` 立即报错且不是超时（`srv.Close` 生效） |
| ACL-C2 `h.ipc` 同步 | 同上 | 启动/重建后 `h.ipc == ipcSrvRef`；关闭后 `h.ipc == nil` |
| ACL-C3 运行中 ACL 失败即关监听 | `TestCommitAuthorizationClosesListenerOnACLFault` | 返回错误 + 监听关闭 + 套接字删除 + 不可连接 |
| ACL-C4 新代次不丢（严格时序） | `TestRecheckSchedulerKeepsNewestRequest`（同步屏障） | A 阻塞期间 B 到达，放行后 B 的 probe 被执行 |
| ACL-C5 旧代次不写 | `TestRecheckOnceRespectsGeneration` | A/B 过期不写，C 落盘 |

跑法：
```
C:\go\bin\go.exe test ./cmd/siphonge-svc/ -count=1 -run 'TestIPCCloseAndReopenRealListener|TestCommitAuthorizationClosesListenerOnACLFault|TestRecheckSchedulerKeepsNewestRequest|TestRecheckOnceRespectsGeneration' -v
```

### 10.19 aclx7：会话切换轮换实例 / 停止态不可恢复

| 用例 | 做法 | 通过判据 |
| --- | --- | --- |
| ACL-D1 旧连接被终止 | `TestSessionSwitchRotatesConnections`（提权，真实 AF_UNIX） | A→B 后 A 的 `Read` 立刻报错且非超时 |
| ACL-D2 新实例按新 SID 授权 | 同上 | `ipcSrvRef` 被替换；新连接可连；套接字 DACL 只含 SYSTEM/Admins/B |
| ACL-D3 连续切换只留最后一个 | 同上（B→C） | B 连接被终止；最终 DACL 只含 SYSTEM/Admins/C |
| ACL-D4 同 SID 不轮换 | 同上 | `commitSessionAuthorization(gen, me)` 前后 `ipcSrvRef` 指针不变 |
| ACL-D5 恢复途中停止不留孤儿（屏障 A） | `TestShutdownBlocksBackgroundRecovery` | 后台 probe 阻塞中 shutdown → 放行后 `ipcSrvRef==nil`、`h.ipc==nil`、套接字不存在、不可连接、3s 内返回 |
| ACL-D6 重建途中停止不留孤儿（屏障 B） | `TestShutdownDuringReopenNoOrphan` | 后台已持锁进入授权阶段时 shutdown → 无孤儿 Listener、不可连接、不死锁 |
| ACL-D7 并发零竞争 | `go test -race`（本机 cgo + gcc 13.2.0） | IPC 子集 `DATA RACE=0`；全包 `-gcflags=all=-d=checkptr=0` 亦 `DATA RACE=0` |

跑法：
```
C:\go\bin\go.exe test ./cmd/siphonge-svc/ -count=1 -run 'TestSessionSwitchRotatesConnections|TestShutdownBlocksBackgroundRecovery|TestShutdownDuringReopenNoOrphan' -v
$env:CGO_ENABLED='1'; C:\go\bin\go.exe test ./cmd/siphonge-svc/ -count=1 -race -run 'TestSessionSwitchRotatesConnections|TestShutdownBlocksBackgroundRecovery' -v
```

已知限制：`-race` 默认开启 `checkptr`，全包会在既有 `tun_safe.go:129` 的 unsafe 转换上 `fatal error: checkptr`（非本阶段引入）；全包 race 证据使用 `-d=checkptr=0`，checkptr 合规修复另立任务。

### 10.20 aclx8：会话状态读取并发安全

| 用例 | 做法 | 通过判据 |
| --- | --- | --- |
| ACL-E1 主路径与后台并发 | `TestSessionStateConcurrentAccess`（提权，-race） | 4 组 refreshIPCAcl + recheckOnce 并发，`DATA RACE=0`；结束后实例在跑则套接字存在、授权为本轮 SID、可连接 |
| ACL-E2 锁外读已删除 | 代码审查 `refreshIPCAcl()` | 不再出现 `sid == lastIPCSID` 的锁外判断 |
| ACL-E3 状态字段无裸读写 | `grep lastIPCSID` | 生产代码只经 `getLastIPCSID/setLastIPCSID`（atomic.Value） |
| ACL-E4 失败不落值 | `TestSessionSwitchFaultRealIPC` | ACL 写/回读失败时不更新授权值、不报 recovered |
| ACL-E5 同 SID 不轮换 | `TestSessionSwitchRotatesConnections` | 实例指针不变，且不依赖锁外快速判断 |

跑法：
```
$env:CGO_ENABLED='1'; C:\go\bin\go.exe test ./cmd/siphonge-svc/ -count=1 -race -run 'TestSessionStateConcurrentAccess' -v
```

环境前置：必须提权（`C:\Windows\Temp\pvipc` 的精确 DACL 会拒绝非提权 bind）；`-race` 需 cgo。

### 10.21 提交3：index.html 死代码清理

| 项 | 做法 | 判据 |
| --- | --- | --- |
| DC-1 引用面 | `grep -rn renderProfilesBody` | index.html 仅 1 定义 + 1 调用；无字符串/动态/事件/模板引用；bridge.js 未改 |
| DC-2 语法 | 抽取内联 `<script>` → `node --check` | rc=0 |
| DC-3 Diff 纯净 | `git diff --stat` | 只有 index.html 255 deletions，无其它文件改动 |
| DC-4 真实实现生效 | 17988 打开「订阅与配置」 | 出现「导入并热重载 / 重新拉取 / 上次导入 … 64 个节点」，无「解析并导入」 |
| DC-5 系统代理开关 | 点击两次 + 注册表核对 | `ProxyEnable` 1→0→1，`ProxyServer` 保持 `127.0.0.1:17890` |
| DC-6 配置事务 UI | 粘贴非法 YAML → 暂存候选 | 候选卡 ERROR、应用按钮禁用、提示「ERROR 禁止提交」；移除后恢复 |
| DC-7 其它页面 | 概览 / Activity / Settings | 内容与数据正常，本次会话无新增 console error |

现象记录：内置浏览器标签在后台时 `main.view-enter` 的 `viewFadeIn` 动画被节流，截图会呈现空白；激活标签或移除动画类后渲染完整，与本轮删除无关。

### 10.22 WebView2 最小原生桌面壳（W1–W12）

前置：WebView2 Runtime 158.0.4370.61；Rust `stable-x86_64-pc-windows-gnu` + MinGW-w64；`--target-dir` 指向 ASCII 目录；`WebView2Loader.dll` 与 exe 同目录。运行参数：`--config SiphonGe-Windows\bin\config.yaml --webui SiphonGe-Windows\app\webui --log <log> --port 5309`。

| 项 | 做法 | 判据 | 结果 |
| --- | --- | --- | --- |
| W1-1 窗口创建 | 脚本拉起后 `EnumWindows` 列顶层窗口 | 出现 `Window Class` + 标题「SiphonGe · WebView2 验证壳」，尺寸 ≈1294x858 | 通过（修复前为 159x27 iconic） |
| W1-2 最小化/最大化/还原/改尺寸/关闭 | `ShowWindow(SW_MINIMIZE/SW_MAXIMIZE/SW_RESTORE)` + `SetWindowPos` + `WM_CLOSE` | 每步 `IsIconic/IsZoomed/GetWindowRect` 符合预期，关闭后进程退出 | 通过（6 步全绿） |
| W1-3 启动前台 | 页面加载完成后进程内 `FindWindowW` + `ShowWindow` + `SetForegroundWindow`，2s 后再补一次 | `rect=1294x858, iconic=False`；日志 `force_foreground … fg=1` + `retry …` | 通过 |
| W2/W3 WebUI 完整性 | `--view dashboard` 截图 | 版本、内核在线、系统代理、出口验证、节点、策略组、流量图全部渲染 | 通过 |
| W4 Bridge 双向 | `--selftest`：页面 `window.ipc.postMessage` → 宿主 → `evaluate_script` 回写 | 日志 `ipc IN {...}` + `SELFTEST bridge pong={"pong":true,...,"shell":true}` | 通过 |
| W5 读 API | 逐个 `curl /api/configs|proxies|connections|memory|rules|providers/proxies` | 全 200 | 通过 |
| W6 受控写 API | `PUT /api/proxies/🚀节点选择` 两次（切走再切回） | 204 + `/api/proxies` 的 `now` 实际变化并恢复 | 通过 |
| W7 订阅页 | `--view proxies` 截图 + `/host/subscription` | 策略组 chips、节点卡片真实延迟；返回 `configured:true, nodes:64` | 通过 |
| W8 配置事务面板 | `--view settings` + 滚轮滚到「配置事务」 | 显示 Service 托管、最近事务、last-good 510 KB、20 条备份；`/host/config/state` 200 | 通过 |
| W9 reload 后桥接 | 自检链：导航拦截 → reload → 二次 PageLoaded → 再探针 | `SELFTEST reload page loaded → bridge re-probe ok`，`/api/*` 继续 200 | 通过 |
| W10 关闭壳不影响服务 | 关闭壳后 `siphonge-svc.exe -ctl status` | `service.running=True`、`core.running=True`、`proxy_ours=True`、`shell_procs=0` | 通过 |
| W11 服务不可用失败关闭 | 伪造 config（19999）+ `--svc C:\nonexistent\siphonge-svc.exe` | `/host/status` `running:false` + 具体错误；`/api/configs` 502；界面「内核离线」 | 通过 |
| W12 外部导航拦截 + 令牌 | 自检 `location.href='https://example.com/'`；无令牌 `POST /host/egress` | `nav DENY …` + `stayedLocal:true`；403 `缺少实例令牌` | 通过 |

未验证：双击 exe 启动、高 DPI、移除 WebView2 Runtime 后的 fatal 分支。