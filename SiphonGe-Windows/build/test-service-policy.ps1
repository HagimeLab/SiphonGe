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
function Get-Qc { try { return (sc.exe qc $svcName | Out-String) } catch { return '' } }
function Test-Delayed { return (Get-Qc) -match 'AUTO_START\s*\(DELAYED\)' }
function Test-Demand { return (Get-Qc) -match 'DEMAND_START' }
function Get-BinPath { $m = [regex]::Match((Get-Qc), 'BINARY_PATH_NAME\s*:\s*(.+)'); if ($m.Success) { return $m.Groups[1].Value.Trim() } return '' }
function Get-Status { try { return ((& $svcExe -ctl status 2>$null | Out-String) | ConvertFrom-Json) } catch { return $null } }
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

    # ---------- T1 全新安装 = delayed-auto ----------
    Uninstall
    Install
    $failures = (sc.exe qfailure $svcName | Out-String)
    $t1 = (Test-Delayed) -and ($failures -match 'RESTART') -and ((Get-BinPath) -match '-ipc')
    Add-Case 'T1 全新安装即为 AUTO_START (DELAYED)' $t1 ([ordered]@{
            sc_qc = (Get-Qc); qfailure = $failures; binary_path = (Get-BinPath)
        }) @('svc -uninstall（安全卸载）', 'svc -install 同部署参数', 'sc qc / sc qfailure 核对')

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
    $failures3 = (sc.exe qfailure $svcName | Out-String)
    $t3c = ($failures3 -match 'Delay = 3000') -and ($failures3 -match 'Delay = 5000') -and ($failures3 -match 'Delay = 10000')
    $t3d = ($keepRec.target_policy -eq '') -and ($keepRec.result -eq 'ok') -and ($keepRec.old_start_type -eq 'DEMAND_START')
    Add-Case 'T3 demand 服务默认 repair 不改策略、显式 -start-type 才迁移并记账' ($wasDemand -and $stillDemand -and $t3d -and $migrated -and $t3b -and $t3c) ([ordered]@{
            was_demand = $wasDemand; after_default_repair_is_demand = $stillDemand
            default_repair_output = $repairKeep; default_repair_history = $keepRec
            sc_qc_after = (Get-Qc); repair_output = $repairOut
            history_last = $last; qfailure = $failures3
        }) @('sc config SiphonGe start= demand',
        'svc -service-repair（不带 -start-type）→ 断言仍为 DEMAND_START，历史记录 target_policy 为空',
        'svc -service-repair -start-type delayed-auto → 迁移并记账',
        'sc qc / service-history.json / sc qfailure 核对')

    # ---------- T4 修复不动其它东西 ----------
    $hashAfter = [ordered]@{ last_good = (Hash $lastGood); active_json = (Hash $activeJson); config = (Hash $cfgPath) }
    $binSame = (Get-BinPath) -match '-ipc'
    $t4 = ($hashBefore.last_good -eq $hashAfter.last_good) -and ($hashBefore.active_json -eq $hashAfter.active_json) -and ($hashBefore.config -eq $hashAfter.config) -and $binSame -and (Test-Path $stateDir)
    Add-Case 'T4 策略修复不改动启动参数/配置/状态目录' $t4 ([ordered]@{
            hashes_before = $hashBefore; hashes_after = $hashAfter; binary_path = (Get-BinPath); state_dir_exists = (Test-Path $stateDir)
        }) @('对比 last-good / active.json / config.yaml 的 SHA256', '对比 BINARY_PATH_NAME')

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
