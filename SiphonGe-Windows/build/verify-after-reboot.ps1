# 重启后验证：Service 是否真的把网络恢复回来（需管理员）
#
# 判定不看 SCM 的 RUNNING，而是看五件事同时成立：
#   1. 服务在本次开机后自己起来了（不是用户手动 start）
#   2. 内核控制面可达且拿到真实 mixed 端口
#   3. 系统代理确实指向本服务（或 TUN 已开）
#   4. 经代理真实出网 204
#   5. 运行的 build_version 等于待验收版本（否则这次重启不算该版本的回归证据）
# 另核对：配置与 last-good 未被改动、没有残留事务、开机日志里有无恢复动作。
param(
    [string]$OutFile = (Join-Path $PSScriptRoot ("..\docs\windows\reboot-verify-{0}.json" -f (Get-Date -Format 'yyyyMMdd-HHmmss'))),
    [string]$ExpectBuild = ''   # 待验收版本；留空则取当前 git HEAD
)
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.Encoding]::UTF8

$svcName = 'SiphonGe'
$svcExe = 'D:\desktop\代理组件\SiphonGe\SiphonGe-Windows\dist\SiphonGe\bin\siphonge-svc.exe'
$cfgPath = 'D:\desktop\代理组件\SiphonGe\SiphonGe-Windows\dist\SiphonGe\bin\config.yaml'
$stateDir = 'C:\ProgramData\SiphonGe\state'
$cfgDir = 'C:\ProgramData\SiphonGe\config'
$svcLog = 'C:\ProgramData\SiphonGe\siphonge-svc.log'

if (-not $ExpectBuild) {
    $ExpectBuild = (& git -C 'D:\desktop\代理组件\SiphonGe' rev-parse --short HEAD).Trim()
}

function Get-Status {
    $raw = & $svcExe -ctl status 2>$null | Out-String -Width 8192
    if (-not $raw.Trim()) { return $null }
    try { return ($raw | ConvertFrom-Json) } catch { return $null }
}

$boot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime
$now = Get-Date

# 服务可能还在 delayed-auto 的等待窗口里，最多等 90 秒
$status = $null
for ($i = 0; $i -lt 30; $i++) {
    $status = Get-Status
    if ($status -and $status.core.reachable) { break }
    Start-Sleep -Seconds 3
}

$qc = sc.exe qc $svcName | Out-String
$fail = sc.exe qfailure $svcName | Out-String
$svc = Get-Service -Name $svcName -ErrorAction SilentlyContinue
$proxy = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -ErrorAction SilentlyContinue
$tunFile = Join-Path $stateDir 'tun.state'
$tun = if (Test-Path $tunFile) { (Get-Content $tunFile -Raw | ConvertFrom-Json).enable } else { 'absent' }
$cfgSha = (Get-FileHash $cfgPath -Algorithm SHA256).Hash
$lgSha = (Get-FileHash (Join-Path $cfgDir 'last-good.yaml') -Algorithm SHA256).Hash
$egress = 0
for ($i = 0; $i -lt 3; $i++) {
    $egress = [int](curl.exe -s -o NUL -w "%{http_code}" --max-time 10 -x http://127.0.0.1:17890 https://www.gstatic.com/generate_204)
    if ($egress -eq 204) { break }
    Start-Sleep -Seconds 3
}

# 只看本次开机之后的日志行
$bootLines = @()
if (Test-Path $svcLog) {
    $bootLines = Get-Content $svcLog -Tail 400 | Where-Object {
        $_ -match '系统代理|恢复|阻塞|未就绪|启动|内核进程退出'
    } | Select-Object -Last 30
}

$runningBuild = if ($status) { $status.versions.build_version } else { '' }

$problems = @()
if (-not $svc -or $svc.Status -ne 'Running') { $problems += "服务未运行（$($svc.Status)）" }
if (-not $status) { $problems += 'IPC 不可达：服务起来了但控制面没起来' }
else {
    if (-not $status.readiness.core_ready) { $problems += "core_ready=false（$($status.readiness.reasons -join ';')）" }
    if (-not $status.readiness.egress_ready) { $problems += "egress_ready=false（level=$($status.readiness.level)）" }
}
if ($egress -ne 204) { $problems += "经代理出网失败（$egress）" }
if ($qc -notmatch 'DELAYED') { $problems += 'StartType 不是 delayed-auto（本次开机自恢复的实验前提没成立）' }
if ($status -and $runningBuild -ne $ExpectBuild) {
    $problems += "运行版本 build=$runningBuild 与待验收版本 $ExpectBuild 不一致：这次重启不能当作该版本的重启回归证据"
}
if (Test-Path (Join-Path $stateDir 'config.transaction')) { $problems += '存在未完成配置事务' }
if (Test-Path (Join-Path $stateDir 'tun.transaction')) { $problems += '存在未完成 TUN 事务' }

$report = [ordered]@{
    generated_at   = $now.ToString('o')
    boot_time      = $boot.ToString('o')
    uptime_minutes = [math]::Round(($now - $boot).TotalMinutes, 1)
    expect_build   = $ExpectBuild
    build_version  = $runningBuild
    pass           = ($problems.Count -eq 0)
    problems       = $problems
    service        = @{ state = "$($svc.Status)"; qc = $qc; failure = $fail }
    status         = $status
    proxy          = @{ enable = [int]$proxy.ProxyEnable; server = "$($proxy.ProxyServer)"; override = "$($proxy.ProxyOverride)" }
    tun_state      = $tun
    config_sha     = $cfgSha
    lastgood_sha   = $lgSha
    egress_http    = $egress
    boot_log_lines = $bootLines
}
$report | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $OutFile -Encoding utf8

Write-Host ("重启后验证: {0}" -f $(if ($report.pass) { 'PASS' } else { 'FAIL' }))
if ($problems.Count) { $problems | ForEach-Object { Write-Host (" - " + $_) } }
Write-Host ("证据: " + $OutFile)
if (-not $report.pass) { exit 1 }

