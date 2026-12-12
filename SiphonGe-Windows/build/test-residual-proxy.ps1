# 残留代理识别用例（需管理员）
#
# 复现 2026-12-12 真机重启暴露的问题：关机阶段还原失败，HKCU 仍指向 17890；
# 若下次开机把它当成"用户原始设置"存进快照，退出时就会还原到一个死端口。
#
# 判定：服务启动后必须（a）日志出现"检测到上次残留的系统代理，已还原"，
#       （b）快照里的 orig 不是 17890，（c）停止服务后代理回到直连。
param(
    [string]$OutFile = (Join-Path $PSScriptRoot ("..\docs\windows\residual-proxy-{0}.json" -f (Get-Date -Format 'yyyyMMdd-HHmmss')))
)
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.Encoding]::UTF8

$svcName = 'SiphonGe'
$svcExe = 'D:\desktop\代理组件\SiphonGe\SiphonGe-Windows\dist\SiphonGe\bin\siphonge-svc.exe'
$regPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
$log = 'C:\ProgramData\SiphonGe\siphonge-svc.log'

function Wait-State([string]$want, [int]$t = 30) {
    $d = (Get-Date).AddSeconds($t)
    while ((Get-Date) -lt $d) {
        if ((sc.exe query $svcName | Out-String) -match $want) { return $true }
        Start-Sleep -Milliseconds 400
    }
    return $false
}
function Proxy { $p = Get-ItemProperty $regPath; [pscustomobject]@{ enable = [int]$p.ProxyEnable; server = "$($p.ProxyServer)" } }
function Egress { for ($i=0; $i -lt 4; $i++) { $c = [int](curl.exe -s -o NUL -w "%{http_code}" --max-time 10 -x http://127.0.0.1:17890 https://www.gstatic.com/generate_204); if ($c -eq 204) { return 204 }; Start-Sleep -Seconds 3 }; return $c }

$result = [ordered]@{ generated_at = (Get-Date).ToString('o'); steps = @(); pass = $false }

# 0. 停服（会还原到快照）
sc.exe stop $svcName | Out-Null
$null = Wait-State 'STOPPED'
$result.steps += "停服后代理: $(Proxy | ConvertTo-Json -Compress)"

# 1. 人为制造残留：代理指向 17890
Set-ItemProperty $regPath -Name ProxyEnable -Value 1 -Type DWord
Set-ItemProperty $regPath -Name ProxyServer -Value '127.0.0.1:17890' -Type String
$result.steps += "注入残留后代理: $(Proxy | ConvertTo-Json -Compress)"

# 2. 启动服务
$beforeLines = (Get-Content $log -ErrorAction SilentlyContinue | Measure-Object).Count
sc.exe start $svcName | Out-Null
$null = Wait-State 'RUNNING'
Start-Sleep -Seconds 5
$newLines = Get-Content $log -ErrorAction SilentlyContinue | Select-Object -Skip $beforeLines
$restored = [bool]($newLines | Select-String '检测到上次残留的系统代理，已还原')
$keptOld  = [bool]($newLines | Select-String '保留既有快照不覆盖')

$status = (& $svcExe -ctl status 2>$null | Out-String | ConvertFrom-Json)
$snap = Get-Content C:\ProgramData\SiphonGe\state\sysproxy.snapshot -Raw | ConvertFrom-Json
$runningProxy = Proxy
$egressRunning = Egress

# 3. 再停一次，看它还原到哪
sc.exe stop $svcName | Out-Null
$null = Wait-State 'STOPPED'
Start-Sleep -Seconds 1
$afterStop = Proxy

# 4. 恢复到正常服务态
sc.exe start $svcName | Out-Null
$null = Wait-State 'RUNNING'
Start-Sleep -Seconds 4

$result.steps += "启动日志: 残留已还原=$restored / 保留旧快照=$keptOld"
$result.steps += "运行态: readiness=$($status.readiness.level) proxy=$($runningProxy.server) egress=$egressRunning"
$result.steps += "快照 orig: enable=$($snap.payload.proxy_enable) server=$($snap.payload.proxy_server)"
$result.steps += "停服后代理: enable=$($afterStop.enable) server=$($afterStop.server)"

$result.pass = $restored -and ([int]$snap.payload.proxy_enable -eq 0) -and ($afterStop.enable -eq 0) -and ($status.readiness.level -eq 'ready') -and ($egressRunning -eq 204)
$result.detail = [ordered]@{
    residual_restored_log = $restored
    snapshot_kept_old     = $keptOld
    snapshot_orig         = $snap
    proxy_while_running   = $runningProxy
    egress_while_running  = $egressRunning
    proxy_after_stop      = $afterStop
}
$result | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $OutFile -Encoding utf8
Write-Host ("残留代理用例: {0}" -f $(if ($result.pass) { 'PASS' } else { 'FAIL' }))
$result.steps | ForEach-Object { Write-Host (" - " + $_) }
Write-Host ("证据: " + $OutFile)
if (-not $result.pass) { exit 1 }



