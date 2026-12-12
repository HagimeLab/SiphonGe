# SiphonGe Windows 崩溃恢复故障注入测试
#
# 目的：验证"进程被强杀/服务被强杀"之后，网络能回到可用状态，且不覆盖用户自己改过的代理设置。
# 必须用管理员运行（要写 ProgramData\SiphonGe\state 下的故障注入文件、要停/起服务）。
#
# 用法（管理员 PowerShell）：
#   pwsh -File test-crash-recovery.ps1                 # 全部用例
#   pwsh -File test-crash-recovery.ps1 -SkipTun        # 跳过 TUN 事务用例
#
# 安全前提：本机有本地控制台、能手动恢复网络；不要在"唯一远程连接"的设备上跑。

param(
    [switch]$SkipTun,
    [string]$OutFile = ""
)

$ErrorActionPreference = 'Stop'
# svc -ctl 输出是 UTF-8 中文；不设这两行，Windows PowerShell 会按 ANSI 解码成乱码，
# 写进证据 JSON 的 last_report 就没法读了。
$OutputEncoding = [Text.Encoding]::UTF8
try { [Console]::OutputEncoding = [Text.Encoding]::UTF8 } catch {}
$svcName = 'SiphonGe'
$sock    = 'C:\ProgramData\SiphonGe\control.sock'
$stateDir = 'C:\ProgramData\SiphonGe\state'
$faultFile = Join-Path $stateDir 'fault.point'
$svcExe  = 'D:\desktop\代理组件\SiphonGe\SiphonGe-Windows\dist\SiphonGe\bin\siphonge-svc.exe'
$activeCfg = 'D:\desktop\代理组件\SiphonGe\SiphonGe-Windows\dist\SiphonGe\bin\config.yaml'
$lastGood = 'C:\ProgramData\SiphonGe\config\last-good.yaml'
$results = New-Object System.Collections.Generic.List[object]

if (-not $OutFile) {
    $OutFile = Join-Path $PSScriptRoot ("crash-recovery-" + (Get-Date -Format 'yyyyMMdd-HHmmss') + ".json")
}

# ---------- 基础工具 ----------

function Get-SvcPid {
    $line = (sc.exe queryex $svcName | Select-String 'PID').Line
    if ($line -match ':\s*(\d+)') { return [int]$Matches[1] }
    return 0
}

function Get-CorePid {
    $procs = Get-Process siphonge-core -ErrorAction SilentlyContinue
    if ($procs) { return ($procs | Select-Object -First 1).Id }
    return 0
}

function Wait-SvcState([string]$want, [int]$seconds = 30) {
    $deadline = (Get-Date).AddSeconds($seconds)
    while ((Get-Date) -lt $deadline) {
        $q = sc.exe query $svcName
        if ($q -match $want) { return $true }
        Start-Sleep -Milliseconds 400
    }
    return $false
}

function Get-ProxyState {
    $k = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
    $p = Get-ItemProperty $k
    [pscustomobject]@{
        Enable   = [int]$p.ProxyEnable
        Server   = [string]$p.ProxyServer
        Override = [string]$p.ProxyOverride
    }
}

function Set-ProxyState($st) {
    $k = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
    Set-ItemProperty $k -Name ProxyEnable -Value ([int]$st.Enable) -Type DWord
    if ($st.Server) { Set-ItemProperty $k -Name ProxyServer -Value $st.Server -Type String }
    else { Remove-ItemProperty $k -Name ProxyServer -ErrorAction SilentlyContinue }
    if ($st.Override) { Set-ItemProperty $k -Name ProxyOverride -Value $st.Override -Type String }
    Write-Output 'proxy-set'
}

function Test-Egress([int]$port = 17890) {
    $code = & curl.exe -s -o NUL -w '%{http_code}' --max-time 10 -x "http://127.0.0.1:$port" https://www.gstatic.com/generate_204 2>$null
    return [string]$code
}

function Test-Adapter {
    $a = Get-NetAdapter -Name 'siphonmi' -ErrorAction SilentlyContinue
    return [bool]$a
}

function Get-TunState {
    $p = Join-Path $stateDir 'tun.state'
    if (-not (Test-Path $p)) { return 'missing' }
    try { return (Get-Content $p -Raw | ConvertFrom-Json).enable } catch { return 'unparsable' }
}

function Get-FileSha([string]$path) {
    if (-not (Test-Path $path)) { return '' }
    return (Get-FileHash -Algorithm SHA256 -Path $path).Hash.ToLower()
}

function Invoke-Svc([string[]]$args2, [int]$timeoutSec = 60) {
    $p = Start-Process -FilePath $svcExe -ArgumentList $args2 -PassThru -WindowStyle Hidden
    if (-not $p.WaitForExit($timeoutSec * 1000)) {
        try { $p.Kill() } catch {}
        return "timeout"
    }
    return "exit=$($p.ExitCode)"
}

function Record([string]$case, $pre, $action, $behavior, $final, $ok, $note) {
    $row = [pscustomobject]@{
        case            = $case
        pre_state       = $pre
        action          = $action
        service_behavior= $behavior
        final_state     = $final
        pass            = $ok
        manual_action   = $note
        ts              = (Get-Date -Format 'o')
    }
    $results.Add($row) | Out-Null
    $flag = if ($ok) { 'PASS' } else { 'FAIL' }
    Write-Host ("[{0}] {1} :: {2}" -f $flag, $case, ($final | ConvertTo-Json -Compress))
}

function Wait-Healthy([int]$seconds = 30) {
    $deadline = (Get-Date).AddSeconds($seconds)
    while ((Get-Date) -lt $deadline) {
        if ((Get-CorePid) -ne 0 -and (Test-Egress) -eq '204') { return $true }
        Start-Sleep -Milliseconds 700
    }
    return $false
}

# ---------- 前置检查 ----------

$baseline = Get-ProxyState
Write-Host "基线系统代理: enable=$($baseline.Enable) server=$($baseline.Server)"
if (-not (Wait-SvcState 'RUNNING' 5)) { throw "服务 $svcName 未运行，先 sc start $svcName" }
if (-not (Wait-Healthy 15)) { throw "基线不健康：内核或代理出网不可用，先修好再注入故障" }

# ---------- 用例 1：强杀内核 ----------

try {
    $coreBefore = Get-CorePid
    $pre = [pscustomobject]@{ core_pid = $coreBefore; svc_pid = (Get-SvcPid); proxy = Get-ProxyState }
    Stop-Process -Id $coreBefore -Force
    $ok = Wait-Healthy 25
    $coreAfter = Get-CorePid
    $final = [pscustomobject]@{
        core_pid = $coreAfter; core_restarted = ($coreAfter -ne 0 -and $coreAfter -ne $coreBefore)
        proxy = Get-ProxyState; egress = (Test-Egress); svc_state = ((sc.exe query $svcName) -match 'RUNNING')
    }
    Record 'kill-core' $pre "Stop-Process -Id $coreBefore -Force" 'watch 协程 2s 后重启内核' $final ($ok -and $final.core_restarted) ''
} catch {
    Record 'kill-core' $null 'Stop-Process' 'exception' @{ error = "$_" } $false '人工检查'
}

# ---------- 用例 2：强杀服务（SCM 恢复 + 系统代理恢复） ----------

try {
    $svcBefore = Get-SvcPid
    $pre = [pscustomobject]@{ svc_pid = $svcBefore; core_pid = (Get-CorePid); proxy = Get-ProxyState }
    Stop-Process -Id $svcBefore -Force
    $restarted = Wait-SvcState 'RUNNING' 40
    $ok = $restarted -and (Wait-Healthy 40)
    $final = [pscustomobject]@{
        svc_pid = (Get-SvcPid); svc_restarted = ((Get-SvcPid) -ne $svcBefore -and (Get-SvcPid) -ne 0)
        core_pid = (Get-CorePid); proxy = Get-ProxyState; egress = (Test-Egress)
    }
    Record 'kill-service' $pre "Stop-Process -Id $svcBefore -Force" 'SCM RESTART(3s) 拉起，start() 先还原残留代理再重新接管' $final $ok ''
} catch {
    Record 'kill-service' $null 'Stop-Process' 'exception' @{ error = "$_" } $false '人工: sc start SiphonGe'
}

# ---------- 用例 3：配置事务 APPLYING 阶段强杀 ----------

try {
    $candidate = Join-Path $env:TEMP ("sg-cfg-" + (Get-Date -Format 'HHmmss') + ".yaml")
    Copy-Item $activeCfg $candidate -Force
    Add-Content $candidate "`n# crash-injection candidate $(Get-Date -Format o)" -Encoding utf8
    $lgShaBefore = Get-FileSha $lastGood
    $pre = [pscustomobject]@{ last_good_sha = $lgShaBefore; active_sha = (Get-FileSha $activeCfg); proxy = Get-ProxyState }

    'config-apply-hold 8' | Out-File -FilePath $faultFile -Encoding ascii
    $job = Start-Job -ScriptBlock {
        param($exe, $cfg)
        & $exe -apply-config $cfg 2>&1 | Out-String
    } -ArgumentList $svcExe, $candidate
    Start-Sleep -Seconds 3   # 此时事务应该已经写 journal 并挂在 APPLYING
    $svcPid = Get-SvcPid
    Stop-Process -Id $svcPid -Force
    Remove-Item $faultFile -Force -ErrorAction SilentlyContinue
    $restarted = Wait-SvcState 'RUNNING' 40
    Start-Sleep -Seconds 6   # 等内核起来 + 恢复流程跑完
    $ok = $restarted -and (Wait-Healthy 40)
    $journalExists = Test-Path (Join-Path $stateDir 'config.transaction')
    $final = [pscustomobject]@{
        svc_pid = (Get-SvcPid); active_sha = (Get-FileSha $activeCfg); last_good_sha = (Get-FileSha $lastGood)
        journal_exists = $journalExists; proxy = Get-ProxyState; egress = (Test-Egress)
        last_report = (& $svcExe -ctl config-last | Out-String)
    }
    # 期望：活动配置回到 last-good 并验证可出网
    $rolledBack = $final.active_sha -eq $final.last_good_sha
    Record 'kill-config-applying' $pre 'fault.point=config-apply-hold 8；3s 后强杀 service' 'SCM 重启 → recoverConfigTransaction 在内核启动前回退 last-good' $final ($ok -and $rolledBack) $(if ($journalExists) { 'journal 仍存在，需人工确认' } else { '' })
    Remove-Job $job -Force -ErrorAction SilentlyContinue
} catch {
    Remove-Item $faultFile -Force -ErrorAction SilentlyContinue
    Record 'kill-config-applying' $null 'fault injection' 'exception' @{ error = "$_" } $false '人工检查 C:\ProgramData\SiphonGe\state'
}

# ---------- 用例 4：TUN 事务 APPLYING 阶段强杀 ----------

if (-not $SkipTun) {
    try {
        $pre = [pscustomobject]@{ tun_state = (Get-TunState); adapter = (Test-Adapter); proxy = Get-ProxyState }
        'tun-apply-hold 8' | Out-File -FilePath $faultFile -Encoding ascii
        $job = Start-Job -ScriptBlock { param($exe) & $exe -ctl tun-smoke 2>&1 | Out-String } -ArgumentList $svcExe
        Start-Sleep -Seconds 4   # 基线探测约 2-3s，随后进入 APPLYING 挂起
        $svcPid = Get-SvcPid
        Stop-Process -Id $svcPid -Force
        Remove-Item $faultFile -Force -ErrorAction SilentlyContinue
        $restarted = Wait-SvcState 'RUNNING' 40
        $ok = $restarted -and (Wait-Healthy 45)
        $final = [pscustomobject]@{
            tun_state = (Get-TunState); adapter = (Test-Adapter); proxy = Get-ProxyState; egress = (Test-Egress)
            last_report = (& $svcExe -ctl tun-report | Out-String)
        }
        Record 'kill-tun-applying' $pre 'fault.point=tun-apply-hold 8；4s 后强杀 service' '重启时 recoverTunTransaction 在内核启动前把 tun.state 重置为 false' $final ($ok -and (-not $final.adapter) -and ($final.tun_state -eq $false)) ''
        Remove-Job $job -Force -ErrorAction SilentlyContinue
    } catch {
        Remove-Item $faultFile -Force -ErrorAction SilentlyContinue
        Record 'kill-tun-applying' $null 'fault injection' 'exception' @{ error = "$_" } $false '人工检查'
    }
}

# ---------- 用例 5：连续重启 ----------

try {
    $rows = @()
    for ($i = 1; $i -le 3; $i++) {
        sc.exe stop $svcName | Out-Null
        [void](Wait-SvcState 'STOPPED' 30)
        sc.exe start $svcName | Out-Null
        [void](Wait-SvcState 'RUNNING' 30)
        $healthy = Wait-Healthy 30
        $rows += [pscustomobject]@{ round = $i; healthy = $healthy; proxy = (Get-ProxyState); egress = (Test-Egress) }
    }
    $ok = ($rows | Where-Object { -not $_.healthy }).Count -eq 0
    Record 'restart-loop-x3' @{ rounds = 3 } 'sc stop/start ×3' '每次启动都重建内核并重新接管系统代理' $rows $ok ''
} catch {
    Record 'restart-loop-x3' $null 'sc stop/start' 'exception' @{ error = "$_" } $false '人工: sc start SiphonGe'
}

# ---------- 用例 6：不覆盖用户在故障期间修改的代理 ----------

try {
    # 先停服，把系统代理改成"用户自己的值"
    sc.exe stop $svcName | Out-Null
    [void](Wait-SvcState 'STOPPED' 30)
    $userProxy = [pscustomobject]@{ Enable = 1; Server = '127.0.0.1:9999'; Override = '<local>' }
    Set-ProxyState $userProxy | Out-Null
    $pre = [pscustomobject]@{ user_proxy = (Get-ProxyState) }

    sc.exe start $svcName | Out-Null
    [void](Wait-SvcState 'RUNNING' 30)
    $during = Get-ProxyState
    sc.exe stop $svcName | Out-Null
    [void](Wait-SvcState 'STOPPED' 30)
    Start-Sleep -Seconds 2
    $afterStop = Get-ProxyState

    # 期望：运行期接管到 17890；退出后还原成"用户在故障期间设置的值"，而不是很久以前的旧快照
    $ok = ($during.Server -eq '127.0.0.1:17890') -and ($afterStop.Server -eq '127.0.0.1:9999') -and ($afterStop.Enable -eq 1)
    $final = [pscustomobject]@{ during_run = $during; after_stop = $afterStop }
    Record 'respect-user-proxy-change' $pre '停服→用户改代理为 127.0.0.1:9999→起服→停服' '启动快照=用户值；运行期接管 17890；退出还原为用户值' $final $ok $(if (-not $ok) { '人工恢复系统代理' } else { '' })
} catch {
    Record 'respect-user-proxy-change' $null 'proxy override' 'exception' @{ error = "$_" } $false '人工恢复系统代理'
}

# ---------- 收尾：恢复基线代理 + 起服 ----------

Set-ProxyState $baseline | Out-Null
sc.exe start $svcName | Out-Null
[void](Wait-SvcState 'RUNNING' 30)
$finalHealthy = Wait-Healthy 40
Write-Host "收尾：服务 RUNNING=$((sc.exe query $svcName) -match 'RUNNING')，代理出网=$(Test-Egress)，基线代理已恢复"

$payload = [pscustomobject]@{
    generated_at = (Get-Date -Format o)
    host         = $env:COMPUTERNAME
    baseline     = $baseline
    final_healthy= $finalHealthy
    cases        = $results
}
$payload | ConvertTo-Json -Depth 8 | Out-File -FilePath $OutFile -Encoding utf8
Write-Host "结果已写入: $OutFile"
($results | Measure-Object -Property pass -Sum).Sum
