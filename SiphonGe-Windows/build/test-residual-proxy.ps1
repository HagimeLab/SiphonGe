# 残留代理 / 用户会话不可读 用例（需管理员）
#
# 场景 A：关机阶段还原失败，HKCU 仍指向 17890；下次启动必须识别为残留并还原，
#         且快照里不能把"指向我们的代理"记成用户原始设置。
# 场景 B：开机早期读不到登录用户的 Internet Settings（服务以 SYSTEM 启动、还没有
#         活动控制台会话）。此时**必须保留旧快照不覆盖**，等会话可用后再纠正。
#
# 判定口径（比上一版更严）：
#   1. 运行中的服务 build_version 必须等于待验收版本；
#   2. 快照 payload.proxy_enable 必须为 0；禁用态下的 proxy_server 只是历史字段，
#      不能当作"有效代理"，停服后系统代理必须真的不指向它；
#   3. 只用本次测试产生的日志行（按字节偏移截取），并记录日志时间窗口；
#   4. 场景 B 断言快照文件 SHA256 不被改写；
#   5. 测试结束前服务必须回到 RUNNING + readiness=ready。
param(
    [string]$OutFile = (Join-Path $PSScriptRoot ("..\docs\windows\residual-proxy-{0}.json" -f (Get-Date -Format 'yyyyMMdd-HHmmss'))),
    [string]$ExpectBuild = ''
)
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.Encoding]::UTF8

$svcName = 'SiphonGe'
$svcExe = 'D:\desktop\代理组件\SiphonGe\SiphonGe-Windows\dist\SiphonGe\bin\siphonge-svc.exe'
$regPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
$log = 'C:\ProgramData\SiphonGe\siphonge-svc.log'
$snapPath = 'C:\ProgramData\SiphonGe\state\sysproxy.snapshot'
$faultPath = 'C:\ProgramData\SiphonGe\state\fault.point'

if (-not $ExpectBuild) {
    $ExpectBuild = (& git -C 'D:\desktop\代理组件\SiphonGe' rev-parse --short HEAD).Trim()
}

function Wait-Svc([string]$want, [int]$t = 45) {
    $d = (Get-Date).AddSeconds($t)
    while ((Get-Date) -lt $d) {
        if (((sc.exe query $svcName | Out-String)) -match $want) { return $true }
        Start-Sleep -Milliseconds 400
    }
    return $false
}
function Wait-Ready([int]$t = 45) {
    $d = (Get-Date).AddSeconds($t)
    while ((Get-Date) -lt $d) {
        $st = Get-Status
        if ($st -and $st.readiness.level -eq 'ready') { return $st }
        Start-Sleep -Seconds 1
    }
    return (Get-Status)
}
function Get-Status {
    try { return ((& $svcExe -ctl status 2>$null | Out-String -Width 8192) | ConvertFrom-Json) } catch { return $null }
}
function Proxy { $p = Get-ItemProperty $regPath; [pscustomobject]@{ enable = [int]$p.ProxyEnable; server = "$($p.ProxyServer)" } }
function Egress {
    $c = 0
    for ($i = 0; $i -lt 4; $i++) {
        $c = [int](curl.exe -s -o NUL -w "%{http_code}" --max-time 10 -x http://127.0.0.1:17890 https://www.gstatic.com/generate_204)
        if ($c -eq 204) { return 204 }
        Start-Sleep -Seconds 3
    }
    return $c
}
function Log-Offset { if (Test-Path $log) { return (Get-Item $log).Length } else { return 0 } }
function Read-NewLog([long]$offset) {
    if (-not (Test-Path $log)) { return '' }
    $fs = [IO.File]::Open($log, 'Open', 'Read', 'ReadWrite')
    try {
        $null = $fs.Seek($offset, 'Begin')
        $sr = New-Object IO.StreamReader($fs, [Text.Encoding]::UTF8)
        return $sr.ReadToEnd()
    } finally { $fs.Dispose() }
}
function Stop-Svc { sc.exe stop $svcName | Out-Null; if (-not (Wait-Svc 'STOPPED')) { throw '停服超时' } }
function Start-Svc { sc.exe start $svcName | Out-Null; if (-not (Wait-Svc 'RUNNING')) { throw '启动超时' } }
function Snapshot-Sha { if (Test-Path $snapPath) { return (Get-FileHash -LiteralPath $snapPath -Algorithm SHA256).Hash } else { return 'absent' } }

$result = [ordered]@{
    generated_at = (Get-Date).ToString('o')
    host         = $env:COMPUTERNAME
    expect_build = $ExpectBuild
    scenarios    = @()
    pass         = $false
}

function Add-Scenario($name, $ok, $detail, $steps) {
    $script:result.scenarios += [pscustomobject]@{ scenario = $name; pass = $ok; detail = $detail; steps = $steps }
    Write-Host ("[{0}] {1}" -f $(if ($ok) { 'PASS' } else { 'FAIL' }), $name)
}

try {
    Remove-Item -LiteralPath $faultPath -Force -ErrorAction SilentlyContinue

    # ---------------- 场景 A：残留代理必须被识别并还原 ----------------
    Stop-Svc
    Set-ItemProperty $regPath -Name ProxyEnable -Value 1 -Type DWord
    Set-ItemProperty $regPath -Name ProxyServer -Value '127.0.0.1:17890' -Type String
    $stepsA = @("停服后注入残留: $((Proxy | ConvertTo-Json -Compress))")

    $off = Log-Offset
    $t0 = Get-Date
    Start-Svc
    $stA = Wait-Ready
    Start-Sleep -Seconds 3
    $newLog = Read-NewLog $off
    $restored = [bool]($newLog -match '检测到上次残留的系统代理，已还原')
    $keptOld = [bool]($newLog -match '保留既有快照不覆盖')
    $snapA = if (Test-Path $snapPath) { Get-Content $snapPath -Raw | ConvertFrom-Json } else { $null }
    $proxyRunA = Proxy
    $egressA = Egress
    $buildA = if ($stA) { $stA.versions.build_version } else { '' }
    $stepsA += "启动日志(本次 $($t0.ToString('HH:mm:ss')) 之后): 残留已还原=$restored / 保留旧快照=$keptOld"
    $stepsA += "运行态: readiness=$($stA.readiness.level) build=$buildA proxy=$($proxyRunA.server) egress=$egressA"
    $stepsA += "快照: enable=$($snapA.payload.proxy_enable) server=$($snapA.payload.proxy_server)"

    Stop-Svc
    Start-Sleep -Seconds 1
    $afterStopA = Proxy
    $stepsA += "停服后代理: enable=$($afterStopA.enable) server=$($afterStopA.server)"

    $okA = $restored -and ([int]$snapA.payload.proxy_enable -eq 0) -and ($afterStopA.enable -eq 0) `
        -and ([string]::IsNullOrEmpty([string]$snapA.payload.proxy_server)) `
        -and ($stA.readiness.level -eq 'ready') -and ($egressA -eq 204) `
        -and ($buildA -eq $ExpectBuild) -and (-not $keptOld)
    Add-Scenario 'A 残留代理识别与还原' $okA ([ordered]@{
            residual_restored_log = $restored
            snapshot_kept_old     = $keptOld
            snapshot_orig         = $snapA
            snapshot_server_empty = ([string]::IsNullOrEmpty([string]$snapA.payload.proxy_server))
            proxy_while_running   = $proxyRunA
            egress_while_running  = $egressA
            proxy_after_stop      = $afterStopA
            running_build_version = $buildA
            log_window            = "$($t0.ToString('o')) → $((Get-Date).ToString('o'))"
        }) $stepsA

    # ---------------- 场景 B：读不到用户会话时不得覆盖旧快照 ----------------
    Stop-Svc
    Set-ItemProperty $regPath -Name ProxyEnable -Value 1 -Type DWord
    Set-ItemProperty $regPath -Name ProxyServer -Value '127.0.0.1:17890' -Type String
    $shaBefore = Snapshot-Sha
    'snapshot-unavailable' | Set-Content -LiteralPath $faultPath -Encoding ascii
    $stepsB = @('停服 → 注入残留 → fault.point=snapshot-unavailable（模拟无活动会话）', "注入前快照 sha=$shaBefore")

    $off = Log-Offset
    $t0 = Get-Date
    Start-Svc
    $stB = Wait-Ready
    Start-Sleep -Seconds 3
    $newLog = Read-NewLog $off
    $warnNoSession = [bool]($newLog -match '读不到登录用户的系统代理')
    $skipSave = [bool]($newLog -match '本次不保存新快照')
    $shaAfter = Snapshot-Sha
    $stepsB += "启动日志: 读不到会话=$warnNoSession / 本次不保存新快照=$skipSave"
    $stepsB += "快照 sha: before=$shaBefore after=$shaAfter"

    # 解除注入并重启，验证之后能正常纠正
    Remove-Item -LiteralPath $faultPath -Force -ErrorAction SilentlyContinue
    Stop-Svc
    $off2 = Log-Offset
    Start-Svc
    $stB2 = Wait-Ready
    Start-Sleep -Seconds 3
    $newLog2 = Read-NewLog $off2
    $restoredB = [bool]($newLog2 -match '检测到上次残留的系统代理，已还原')
    $snapB = Get-Content $snapPath -Raw | ConvertFrom-Json
    $proxyRunB = Proxy
    $egressB = Egress
    $buildB = if ($stB2) { $stB2.versions.build_version } else { '' }
    $stepsB += "解除注入并重启: 残留已还原=$restoredB readiness=$($stB2.readiness.level) egress=$egressB"
    $stepsB += "快照: enable=$($snapB.payload.proxy_enable)"

    $okB = $warnNoSession -and $skipSave -and ($shaAfter -eq $shaBefore) -and $restoredB `
        -and ([int]$snapB.payload.proxy_enable -eq 0) -and ($stB2.readiness.level -eq 'ready') `
        -and ($egressB -eq 204) -and ($buildB -eq $ExpectBuild)
    Add-Scenario 'B 用户会话不可读时不覆盖快照' $okB ([ordered]@{
            warn_no_session       = $warnNoSession
            skip_save_log         = $skipSave
            snapshot_sha_before   = $shaBefore
            snapshot_sha_after    = $shaAfter
            snapshot_after_repair = $snapB
            proxy_while_running   = $proxyRunB
            egress_while_running  = $egressB
            running_build_version = $buildB
            log_window            = "$($t0.ToString('o')) → $((Get-Date).ToString('o'))"
        }) $stepsB

    # ---------------- 收尾：服务必须回到 ready ----------------
    if ((sc.exe query $svcName | Out-String) -notmatch 'RUNNING') { Start-Svc }
    $final = Wait-Ready
    $result.final = [ordered]@{
        svc_running  = ((sc.exe query $svcName | Out-String) -match 'RUNNING')
        readiness    = if ($final) { $final.readiness.level } else { 'unknown' }
        build_version = if ($final) { $final.versions.build_version } else { '' }
        egress       = Egress
        proxy        = Proxy
    }
    $result.pass = (@($result.scenarios | Where-Object pass).Count -eq 2) -and `
        $result.final.svc_running -and ($result.final.readiness -eq 'ready') -and ($result.final.egress -eq 204) -and `
        ($result.final.build_version -eq $ExpectBuild)
}
finally {
    Remove-Item -LiteralPath $faultPath -Force -ErrorAction SilentlyContinue
    $result | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $OutFile -Encoding utf8
    Write-Host ("残留代理用例: {0}；证据 {1}" -f $(if ($result.pass) { 'PASS' } else { 'FAIL' }), $OutFile)
}
if (-not $result.pass) { exit 1 }

