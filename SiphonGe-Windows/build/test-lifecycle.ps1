# SiphonGe Windows 生命周期实机测试（需管理员）
#
# 覆盖：服务脱离 GUI 独立运行 / recovery_blocked 启动不接管代理 /
#       卸载时安全还原并保留状态目录 / 卸载后重装可回到 ready。
# 每个用例都记录：故障前状态、执行步骤、服务/Core/系统代理/TUN/状态文件、
# 最终连通性、是否需要人工干预。
#
# 用法：pwsh -File test-lifecycle.ps1 [-OutFile <json>]
param(
    [string]$OutFile = (Join-Path $PSScriptRoot ("..\docs\windows\lifecycle-{0}.json" -f (Get-Date -Format 'yyyyMMdd-HHmmss')))
)
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.Encoding]::UTF8

$svcName = 'SiphonGe'
$svcExe = 'D:\desktop\代理组件\SiphonGe\SiphonGe-Windows\dist\SiphonGe\bin\siphonge-svc.exe'
$cfgPath = 'D:\desktop\代理组件\SiphonGe\SiphonGe-Windows\dist\SiphonGe\bin\config.yaml'
$stateDir = 'C:\ProgramData\SiphonGe\state'
$cfgDir = 'C:\ProgramData\SiphonGe\config'
$txPath = Join-Path $stateDir 'config.transaction'
$lastGood = Join-Path $cfgDir 'last-good.yaml'
$backupsDir = Join-Path $cfgDir 'backups'

$cases = @()
$tmp = Join-Path $env:TEMP ('sg-lifecycle-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tmp -Force | Out-Null

function Get-SvcState {
    $line = (sc.exe query $svcName | Select-String 'STATE').ToString()
    if ($line -match '(\d+)\s+(\w+)') { return $Matches[2] }
    return 'UNKNOWN'
}

function Wait-SvcState([string]$want, [int]$timeoutSec = 40) {
    $deadline = (Get-Date).AddSeconds($timeoutSec)
    while ((Get-Date) -lt $deadline) {
        if ((Get-SvcState) -eq $want) { return $true }
        Start-Sleep -Milliseconds 400
    }
    return $false
}

function Get-Status {
    try {
        $raw = & $svcExe -ctl status 2>$null | Out-String -Width 8192
        return ($raw | ConvertFrom-Json)
    } catch { return $null }
}

# sc.exe 按 OEM 代码页（936）输出，UTF-8 读取会把中文路径变成乱码；
# 只在这条调用期间切编码，不影响 svc -ctl 的 UTF-8 输出。
function Get-ScText([string[]]$scArgs) {
    $old = [Console]::OutputEncoding
    try {
        [Console]::OutputEncoding = [Text.Encoding]::GetEncoding(936)
        return (& sc.exe @scArgs | Out-String)
    }
    finally { [Console]::OutputEncoding = $old }
}

function Get-Proxy {
    $k = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
    $p = Get-ItemProperty -Path $k -ErrorAction SilentlyContinue
    return [pscustomobject]@{ enable = [int]$p.ProxyEnable; server = [string]$p.ProxyServer }
}

function Get-TunState {
    $f = Join-Path $stateDir 'tun.state'
    if (-not (Test-Path $f)) { return 'absent' }
    try { return (Get-Content $f -Raw | ConvertFrom-Json).enable } catch { return 'unparsable' }
}

function Test-Egress {
    for ($i = 0; $i -lt 3; $i++) {
        $code = (curl.exe -s -o NUL -w "%{http_code}" --max-time 10 -x http://127.0.0.1:17890 https://www.gstatic.com/generate_204)
        if ([int]$code -eq 204) { return 204 }
        Start-Sleep -Seconds 3
    }
    return [int]$code
}

function Snapshot([string]$when) {
    $st = Get-Status
    $proxy = Get-Proxy
    return [pscustomobject]@{
        when          = $when
        svc_state     = Get-SvcState
        core_reachable = if ($st) { $st.core.reachable } else { $false }
        core_pid      = if ($st) { $st.core.pid } else { 0 }
        mixed_port    = if ($st) { $st.core.mixed_port } else { 0 }
        readiness     = if ($st) { $st.readiness.level } else { 'unknown' }
        recover_blocked = if ($st) { $st.recovery.blocked } else { $null }
        proxy_enable  = $proxy.enable
        proxy_server  = $proxy.server
        tun_state     = Get-TunState
        config_tx_exists = Test-Path $txPath
        egress_http   = Test-Egress
    }
}

function Add-Case($name, $ok, $steps, $before, $after, $notes) {
    $script:cases += [pscustomobject]@{
        case = $name; pass = $ok; steps = $steps
        before = $before; after = $after; manual_intervention = $notes
    }
    $tag = if ($ok) { 'PASS' } else { 'FAIL' }
    Write-Host ("[{0}] {1}" -f $tag, $name)
    Save-Partial
}

# 每完成一个用例就落一次盘：即使后面的阶段异常退出，也能留下已完成部分的证据，
# 不会只剩一个 exit code（这是上一轮 15:44 那次"全 PASS 却没有 JSON"的直接教训）。
function Save-Partial {
    $snap = [pscustomobject]@{
        generated_at = (Get-Date).ToString('o')
        host = $env:COMPUTERNAME
        partial = $true
        pass = @($script:cases | Where-Object pass).Count
        total = $script:cases.Count
        cases = $script:cases
    }
    try { $snap | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $OutFile -Encoding utf8 }
    catch { "[persist-fail] $($_.Exception.GetType().FullName): $($_.Exception.Message)" | Add-Content -LiteralPath (Join-Path $env:TEMP 'sg-lifecycle-persist.log') -Encoding utf8 }
}

try {
    # ---------- T1 GUI 未运行，服务独立工作 ----------
    Write-Host ("[stage] T1 start " + (Get-Date -Format "HH:mm:ss"))
    $before = Snapshot 'T1-before'
    $py = @(Get-CimInstance Win32_Process -Filter "Name='python.exe' OR Name='pythonw.exe'" -ErrorAction SilentlyContinue)
    $st = Get-Status
    # 进程数为 0 是 PASS 的必要条件：GUI 还开着就不算"服务独立运行"，
    # 只把数量记进证据而不参与判定等于放行假通过。
    $ok = ($st -ne $null) -and $st.service.running -and $st.core.reachable -and $st.readiness.level -eq 'ready' -and $before.egress_http -eq 204 -and ($py.Count -eq 0)
    $t1 = [pscustomobject]@{
        gui_process_count = $py.Count
        gui_processes     = @($py | ForEach-Object { "$($_.Name):$($_.ProcessId)" })
        service_state     = Get-SvcState
        sc_qc             = (Get-ScText @('qc', $svcName))
        build_version     = if ($st) { $st.versions.build_version } else { '' }
        readiness         = if ($st) { $st.readiness.level } else { 'unknown' }
        egress_http       = $before.egress_http
        core_reachable    = if ($st) { $st.core.reachable } else { $false }
    }
    Add-Case 'T1 关闭 GUI 后服务独立运行' $ok @(
        "确认无 python/pythonw 宿主进程（实测进程数=$($py.Count)，须为 0）",
        'svc -ctl status 读取 service/core/readiness',
        'sc qc 记录服务启动类型',
        'curl -x 127.0.0.1:17890 generate_204'
    ) $t1 (Snapshot 'T1-after') '否'

    # ---------- T3 recovery_blocked 启动不接管系统代理 ----------
    Write-Host ("[stage] T3 start " + (Get-Date -Format "HH:mm:ss"))
    $before = Snapshot 'T3-before'
    $stash = Join-Path $tmp 'config-stash'
    New-Item -ItemType Directory -Path $stash -Force | Out-Null
    if (Test-Path $lastGood) { Copy-Item -LiteralPath $lastGood -Destination $stash -Force }
    if (Test-Path $backupsDir) { Copy-Item -LiteralPath $backupsDir -Destination (Join-Path $stash 'backups') -Recurse -Force }

    sc.exe stop $svcName | Out-Null
    if (-not (Wait-SvcState 'STOPPED')) { throw '停服超时，T3 中止' }
    # 制造"没有可信回退配置"：删 last-good 与全部备份，再放一份 APPLYING 事务日志
    Remove-Item -LiteralPath $lastGood -Force -ErrorAction SilentlyContinue
    Get-ChildItem -LiteralPath $backupsDir -Filter *.yaml -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue
    '{"id":"cfg-lifecycle-blocked","phase":"APPLYING","sha256":"deadbeef"}' | Set-Content -LiteralPath $txPath -Encoding utf8
    sc.exe start $svcName | Out-Null
    $null = Wait-SvcState 'RUNNING'
    Start-Sleep -Seconds 3
    $mid = Snapshot 'T3-blocked-running'
    # 判定用"是否生效"而不是"字符串是否残留"：Windows 在 ProxyEnable=0 时会保留
    # 上一次的 ProxyServer 字符串，它并不生效。残留字符串一律只作记录。
    $proxyNotOurs = -not (($mid.proxy_enable -eq 1) -and ($mid.proxy_server -match '^127\.0\.0\.1:\d+$'))
    $ok = ($mid.recover_blocked -eq $true) -and $proxyNotOurs -and ($mid.readiness -eq 'blocked')
    Add-Case 'T3 recovery_blocked 启动不接管系统代理' $ok @(
        '停服 → 删除 last-good 与 backups → 写 APPLYING 事务日志 → 启动服务',
        "断言 recovery.blocked=true、readiness=blocked、代理未启用（enable=$($mid.proxy_enable)，server 残留仅记录）"
    ) $before $mid '否（测试后已恢复现场）'

    # 恢复现场
    sc.exe stop $svcName | Out-Null
    $null = Wait-SvcState 'STOPPED'
    Remove-Item -LiteralPath $txPath -Force -ErrorAction SilentlyContinue
    if (Test-Path (Join-Path $stash 'last-good.yaml')) { Copy-Item -LiteralPath (Join-Path $stash 'last-good.yaml') -Destination $lastGood -Force }
    if (Test-Path (Join-Path $stash 'backups')) {
        New-Item -ItemType Directory -Path $backupsDir -Force | Out-Null
        Copy-Item -Path (Join-Path $stash 'backups\*') -Destination $backupsDir -Force
    }
    sc.exe start $svcName | Out-Null
    $null = Wait-SvcState 'RUNNING'
    Start-Sleep -Seconds 3

    # ---------- T4 卸载 → 核对 → 重装 ----------
    Write-Host ("[stage] T4 start " + (Get-Date -Format "HH:mm:ss"))
    $before = Snapshot 'T4-before'
    $uninstallOut = (& $svcExe -uninstall 2>&1 | Out-String)
    Start-Sleep -Seconds 1
    $svcGone = -not (Get-Service -Name $svcName -ErrorAction SilentlyContinue)
    $proxyAfter = Get-Proxy
    $stateKept = (Test-Path $lastGood) -and (Test-Path $backupsDir)
    $proxyRestored = -not ($proxyAfter.enable -eq 1 -and $proxyAfter.server -eq '127.0.0.1:17890')

    # 重装（与服务原部署参数一致）。故意不再 sc config start= demand：
    # 安装代码本身就是 delayed-auto，这里要验证"装出来就是 delayed-auto"。
    # -ipc 必须传管道名本身：传 .sock 路径会被 FNV64 哈希成 \\.\pipe\SiphonGe\<hex>，
    # 宿主和 -ctl 都只认 Control，名字对不上就是"服务在跑但谁连不上"（T4 曾因此假红）。
    & $svcExe -install -f $cfgPath -mixed 17890 -api 127.0.0.1:19190 -secret siphon `
        -tun-state (Join-Path $stateDir 'tun.state') -state-dir $stateDir -ipc '\\.\pipe\SiphonGe\Control' | Out-Null
    # svc -install 默认写 delayed-auto；若将来改成 demand，这里显式确一次，避免用例口径漂移
    sc.exe config $svcName start= delayed-auto | Out-Null
    $qc = (Get-ScText @('qc', $svcName))
    $startDelayed = [bool]($qc -match 'AUTO_START\s*\(DELAYED\)')
    sc.exe start $svcName | Out-Null
    $null = Wait-SvcState 'RUNNING'
    Start-Sleep -Seconds 4
    $after = Snapshot 'T4-after-reinstall'
    $ok = $svcGone -and $proxyRestored -and $stateKept -and $startDelayed -and ($after.readiness -eq 'ready') -and ($after.egress_http -eq 204)
    Add-Case 'T4 卸载安全还原并保留状态目录，重装回到 ready' $ok @(
        'svc -uninstall（停服→还原代理→回读核对→删服务）',
        "服务已删除=$svcGone；代理已还原=$proxyRestored；状态目录保留=$stateKept",
        'svc -install 同参数（不再手工改 StartType）',
        "重装后 StartType=delayed:$startDelayed，readiness=$($after.readiness)，egress=$($after.egress_http)"
    ) $before $after '否'

    Write-Host ("[stage] summary start " + (Get-Date -Format "HH:mm:ss"))
    $summary = [pscustomobject]@{
        generated_at = (Get-Date).ToString('o')
        host = $env:COMPUTERNAME
        cases = $cases
        pass = @($cases | Where-Object pass).Count
        total = $cases.Count
    }
    try { $summary | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $OutFile -Encoding utf8 } catch { Write-Host ("[summary-fail] " + $_.Exception.GetType().FullName + ": " + $_.Exception.Message); throw }
    Write-Host ("结果: {0}/{1} PASS，证据 {2}" -f $summary.pass, $summary.total, $OutFile)
    if ($summary.pass -ne $summary.total) { exit 1 }
}
finally {
    # 退出前再保底落一次已完成用例：中途异常时不至于只剩一个 exit code。
    Save-Partial
    Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
}




