# 服务启动策略（delayed-auto）实机验收（需管理员）
#
# 覆盖 GPT 补充指令的验收项：
#   T1 全新安装后 sc qc 显示 AUTO_START (DELAYED)，失败恢复动作 3s/5s/10s 在位
#   T2 卸载重装后仍为 delayed-auto
#   T3 已有 demand 服务经明确的修复流程（-service-repair）变为 delayed-auto，
#      且原 StartType 被记账到 state\service-history.json
#   T4 修复不碰 BinaryPathName、last-good、活动配置、状态目录
#   T5 修复后服务可启动、readiness=ready、真实出网 204
param(
    [string]$OutFile = (Join-Path $PSScriptRoot ("..\docs\windows\service-policy-{0}.json" -f (Get-Date -Format 'yyyyMMdd-HHmmss')))
)
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.Encoding]::UTF8

$svcName = 'SiphonGe'
$svcExe = 'D:\desktop\代理组件\SiphonGe\SiphonGe-Windows\dist\SiphonGe\bin\siphonge-svc.exe'
$cfgPath = 'D:\desktop\代理组件\SiphonGe\SiphonGe-Windows\dist\SiphonGe\bin\config.yaml'
$stateDir = 'C:\ProgramData\SiphonGe\state'
$cfgDir = 'C:\ProgramData\SiphonGe\config'
$lastGood = Join-Path $cfgDir 'last-good.yaml'
$activeJson = Join-Path $cfgDir 'active.json'
$history = Join-Path $stateDir 'service-history.json'

function Wait-Svc([string]$want, [int]$t = 45) {
    $d = (Get-Date).AddSeconds($t)
    while ((Get-Date) -lt $d) {
        if (((sc.exe query $svcName | Out-String)) -match $want) { return $true }
        Start-Sleep -Milliseconds 400
    }
    return $false
}
function Get-ScText([string[]]$scArgs) {
    # sc.exe 按 OEM 代码页（936）输出，用 UTF-8 读会把中文路径变成乱码；
    # 只在这条调用期间切换编码，避免影响 svc -ctl 的 UTF-8 输出。
    $old = [Console]::OutputEncoding
    try {
        [Console]::OutputEncoding = [Text.Encoding]::GetEncoding(936)
        return (& sc.exe @scArgs | Out-String)
    }
    finally { [Console]::OutputEncoding = $old }
}
function Get-Qc { try { return (Get-ScText @('qc', $svcName)) } catch { return '' } }
function Test-Delayed { return (Get-Qc) -match 'AUTO_START\s*\(DELAYED\)' }
function Test-Demand { return (Get-Qc) -match 'DEMAND_START' }
function Get-BinPath { $m = [regex]::Match((Get-Qc), 'BINARY_PATH_NAME\s*:\s*(.+)'); if ($m.Success) { return $m.Groups[1].Value.Trim() } return '' }
# 严格解析失败恢复动作：不是"能看到 RESTART 就算过"，而是逐项比对三个延迟值和重置窗口。
function Get-Recovery {
    $txt = (Get-ScText @('qfailure', $svcName))
    # sc.exe 的文案随系统语言变化（本机为中文：重启动 / 延迟 = 3000 微秒），
    # 只认数字与动作数量，不依赖英文措辞。
    $delays = @([regex]::Matches($txt, '(?:Delay|延迟)\s*=\s*(\d+)') | ForEach-Object { [int]$_.Groups[1].Value })
    $rm = [regex]::Match($txt, 'RESET_PERIOD[^:\r\n]*:\s*(\d+)')
    $reset = if ($rm.Success) { [int]$rm.Groups[1].Value } else { -1 }
    [pscustomobject]@{
        delays     = $delays
        reset      = $reset
        restart    = ([regex]::Matches($txt, 'RESTART|重启动')).Count
        strict_ok  = (($delays.Count -eq 3) -and ($delays[0] -eq 3000) -and ($delays[1] -eq 5000) -and ($delays[2] -eq 10000) -and ($reset -eq 60))
        raw        = $txt
    }
}
function Get-Status { try { return ((& $svcExe -ctl status 2>$null | Out-String -Width 8192) | ConvertFrom-Json) } catch { return $null } }
function Egress {
    $c = 0
    for ($i = 0; $i -lt 4; $i++) {
        $c = [int](curl.exe -s -o NUL -w "%{http_code}" --max-time 10 -x http://127.0.0.1:17890 https://www.gstatic.com/generate_204)
        if ($c -eq 204) { return 204 }
        Start-Sleep -Seconds 3
    }
    return $c
}
function Proxy { $p = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'; [pscustomobject]@{ enable = [int]$p.ProxyEnable; server = "$($p.ProxyServer)" } }
function Hash([string]$p) { if (Test-Path $p) { return (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash } else { return 'absent' } }
function Uninstall { & $svcExe -uninstall 2>&1 | Out-String | Write-Host; Start-Sleep -Seconds 1; if (Get-Service -Name $svcName -ErrorAction SilentlyContinue) { throw '服务仍存在，卸载未完成' } }
function Install {
    & $svcExe -install -f $cfgPath -mixed 17890 -api 127.0.0.1:19190 -secret siphon `
        -tun-state (Join-Path $stateDir 'tun.state') -state-dir $stateDir -ipc 'C:\ProgramData\SiphonGe\control.sock' 2>&1 | Out-String | Write-Host
}

$result = [ordered]@{ generated_at = (Get-Date).ToString('o'); host = $env:COMPUTERNAME; cases = @(); pass = $false }
function Add-Case($name, $ok, $detail, $steps) {
    $script:result.cases += [pscustomobject]@{ case = $name; pass = $ok; detail = $detail; steps = $steps }
    Write-Host ("[{0}] {1}" -f $(if ($ok) { 'PASS' } else { 'FAIL' }), $name)
}

try {
    $hashBefore = [ordered]@{ last_good = (Hash $lastGood); active_json = (Hash $activeJson); config = (Hash $cfgPath) }
    $result.baseline = [ordered]@{ sc_qc = (Get-Qc); proxy = (Proxy); hashes = $hashBefore }

    # ---------- T1 全新安装 = delayed-auto + 恢复动作严格校验 ----------
    Uninstall
    Install
    $installCode = $LASTEXITCODE
    $rec1 = Get-Recovery
    $binAtT1 = (Get-BinPath)
    $t1 = ($installCode -eq 0) -and (Test-Delayed) -and $rec1.strict_ok -and ($binAtT1 -match '-ipc')
    Add-Case 'T1 全新安装即为 AUTO_START (DELAYED) 且恢复动作 3s/5s/10s 严格在位' $t1 ([ordered]@{
            install_exit = $installCode; sc_qc = (Get-Qc); qfailure = $rec1.raw
            recovery_delays = $rec1.delays; recovery_reset = $rec1.reset; recovery_restart_count = $rec1.restart
            recovery_strict_ok = $rec1.strict_ok; binary_path = (Get-BinPath)
        }) @('svc -uninstall（安全卸载）', 'svc -install 同部署参数', 'sc qc / sc qfailure 逐项核对延迟与重置窗口')

    # ---------- T2 重装仍为 delayed-auto ----------
    Uninstall
    Install
    $t2 = Test-Delayed
    Add-Case 'T2 卸载重装后仍为 delayed-auto' $t2 ([ordered]@{ sc_qc = (Get-Qc) }) @('svc -uninstall', 'svc -install', 'sc qc 核对')

    # ---------- T3 demand → 默认 repair 不改 → 显式 -start-type 才迁移 ----------
    sc.exe config $svcName start= demand | Out-Null
    $wasDemand = Test-Demand
    $repairKeep = (& $svcExe -service-repair 2>&1 | Out-String)
    $stillDemand = Test-Demand
    $keepHist = if (Test-Path $history) { @(Get-Content $history -Raw | ConvertFrom-Json) } else { @() }
    $keepRec = $keepHist | Select-Object -Last 1

    $repairOut = (& $svcExe -service-repair -start-type delayed-auto 2>&1 | Out-String)
    $migrated = Test-Delayed
    $hist = if (Test-Path $history) { @(Get-Content $history -Raw | ConvertFrom-Json) } else { @() }
    $last = $hist | Select-Object -Last 1
    $t3b = ($last.old_start_type -eq 'DEMAND_START') -and ($last.new_start_type -eq 'AUTO_START (DELAYED)') -and ($last.result -eq 'ok')
    $rec3 = Get-Recovery
    $t3c = $rec3.strict_ok
    $t3d = ($keepRec.target_policy -eq '') -and ($keepRec.result -eq 'ok') -and ($keepRec.old_start_type -eq 'DEMAND_START')
    Add-Case 'T3 demand 服务默认 repair 不改策略、显式 -start-type 才迁移并记账' ($wasDemand -and $stillDemand -and $t3d -and $migrated -and $t3b -and $t3c) ([ordered]@{
            was_demand = $wasDemand; after_default_repair_is_demand = $stillDemand
            default_repair_output = $repairKeep; default_repair_history = $keepRec
            sc_qc_after = (Get-Qc); repair_output = $repairOut
            history_last = $last; qfailure = $rec3.raw
            recovery_delays = $rec3.delays; recovery_reset = $rec3.reset
        }) @('sc config SiphonGe start= demand',
        'svc -service-repair（不带 -start-type）→ 断言仍为 DEMAND_START，历史记录 target_policy 为空',
        'svc -service-repair -start-type delayed-auto → 迁移并记账',
        'sc qc / service-history.json / sc qfailure 核对')

    # ---------- T3d 历史损坏时必须拒绝迁移且不动 SCM ----------
    sc.exe config $svcName start= demand | Out-Null
    $histBak = if (Test-Path $history) { Get-Content $history -Raw } else { '' }
    $corrupt = '[{"at":"2026-01-01T00:00:00Z","old_start_type":"DEMAND_START"'
    Set-Content -LiteralPath $history -Value $corrupt -NoNewline -Encoding utf8
    $corruptOut = (& $svcExe -service-repair -start-type delayed-auto 2>&1 | Out-String)
    $corruptCode = $LASTEXITCODE
    $stillDemand2 = Test-Demand
    $afterCorrupt = Get-Content $history -Raw
    $t3e = ($corruptCode -ne 0) -and $stillDemand2 -and ($afterCorrupt -eq $corrupt)
    if ($histBak) { Set-Content -LiteralPath $history -Value $histBak -NoNewline -Encoding utf8 } else { Remove-Item -LiteralPath $history -Force -ErrorAction SilentlyContinue }
    Add-Case 'T3d 历史 JSON 损坏时拒绝迁移、SCM 保持原样、旧历史不被覆盖' $t3e ([ordered]@{
            exit_code = $corruptCode; output = $corruptOut
            sc_qc_after = (Get-Qc); still_demand = $stillDemand2
            history_unchanged = ($afterCorrupt -eq $corrupt)
        }) @('sc config start= demand', '写入损坏的 service-history.json', 'svc -service-repair -start-type delayed-auto 断言 exit≠0 且仍 DEMAND_START，历史原文未变', '恢复备份历史')

    # 损坏历史试验后把服务恢复到 delayed-auto（用合法历史继续）
    $restoreOut = (& $svcExe -service-repair -start-type delayed-auto 2>&1 | Out-String)
    $restored = Test-Delayed

    # ---------- T4 修复不动其它东西 ----------
    $hashAfter = [ordered]@{ last_good = (Hash $lastGood); active_json = (Hash $activeJson); config = (Hash $cfgPath) }
    $binBefore = $binAtT1
    $binAfter = (Get-BinPath)
    $binSame = ($binBefore -ceq $binAfter) -and ($binBefore -ne '')
    $t4 = ($hashBefore.last_good -eq $hashAfter.last_good) -and ($hashBefore.active_json -eq $hashAfter.active_json) -and ($hashBefore.config -eq $hashAfter.config) -and $binSame -and (Test-Path $stateDir) -and $restored
    Add-Case 'T4 策略修复不改动启动参数/配置/状态目录' $t4 ([ordered]@{
            hashes_before = $hashBefore; hashes_after = $hashAfter
            binary_path_before = $binBefore; binary_path_after = $binAfter
            binary_path_equal = ($binBefore -ceq $binAfter)
            restore_repair_output = $restoreOut; restored_delayed = $restored
            state_dir_exists = (Test-Path $stateDir)
        }) @('对比 last-good / active.json / config.yaml 的 SHA256', 'repair 前后完整 BINARY_PATH_NAME 严格 -ceq 比较')

    # ---------- T5 启动 + 真实出网 ----------
    sc.exe start $svcName | Out-Null
    $null = Wait-Svc 'RUNNING'
    Start-Sleep -Seconds 4
    $st = Get-Status
    $eg = Egress
    $px = Proxy
    $t5 = ($st -ne $null) -and ($st.readiness.level -eq 'ready') -and ($eg -eq 204) -and ($px.enable -eq 1) -and ($px.server -eq '127.0.0.1:17890')
    Add-Case 'T5 策略修复后服务可启动并真实出网' $t5 ([ordered]@{
            readiness = if ($st) { $st.readiness.level } else { 'unknown' }
            build_version = if ($st) { $st.versions.build_version } else { '' }
            core_reachable = if ($st) { $st.core.reachable } else { $false }
            egress = $eg; proxy = $px
        }) @('sc start SiphonGe', 'svc -ctl status 读 readiness', 'curl -x 127.0.0.1:17890 generate_204')

    $result.final = [ordered]@{
        sc_qc = (Get-Qc); svc_running = ((sc.exe query $svcName | Out-String) -match 'RUNNING')
        readiness = if ($st) { $st.readiness.level } else { 'unknown' }
        build_version = if ($st) { $st.versions.build_version } else { '' }
        egress = $eg; proxy = $px
    }
    $result.pass = @($result.cases | Where-Object pass).Count -eq $result.cases.Count
}
finally {
    $result | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $OutFile -Encoding utf8
    Write-Host ("服务启动策略验收: {0}；证据 {1}" -f $(if ($result.pass) { 'PASS' } else { 'FAIL' }), $OutFile)
}
if (-not $result.pass) { exit 1 }

