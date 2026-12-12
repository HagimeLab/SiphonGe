<#
.SYNOPSIS
  宿主 + WebUI 的非侵入式验收（不需要管理员、不改系统代理、不装服务）

.DESCRIPTION
  覆盖 M4 里能"任何账户都能跑"的那部分：
    1. 发布目录完整性（build-all.ps1 的产物）
    2. 宿主独立启动、index.html 注入实例令牌、静态资源可取
    3. /host 写接口无令牌必须 403（M3 的令牌门禁没被改坏）
    4. /host/info 报出 shell.version / 管道名 / 配置路径
    5. 页面里确实挂载了 host-panel.js（就绪横幅 + 宿主面板）

  需要管理员的部分（重装 svc、TUN 事务、系统代理开关、安装包装卸）不在这里，
  见 build\install-service.ps1 与 build\test-*.ps1，跑之前会明确提示。

.EXAMPLE
  .\build\test-host-ui.ps1
  .\build\test-host-ui.ps1 -Port 38990 -KeepRunning
#>
[CmdletBinding()]
param(
    [int]$Port = 38991,
    [string]$StageDir = '',
    [switch]$KeepRunning
)

$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
if (-not $StageDir) { $StageDir = Join-Path $root 'dist\release\SiphonGe' }

$pass = 0; $fail = 0
function Check([string]$name, [bool]$ok, [string]$detail = '') {
    if ($ok) { $script:pass++; Write-Host ("PASS  {0}{1}" -f $name, $(if ($detail) { "  ($detail)" } else { '' })) -ForegroundColor Green }
    else { $script:fail++; Write-Host ("FAIL  {0}{1}" -f $name, $(if ($detail) { "  ($detail)" } else { '' })) -ForegroundColor Red }
}

Write-Host "`n=== 1. 发布目录 ===" -ForegroundColor Cyan
foreach ($f in @(
        'bin\siphonge-shell.exe', 'bin\WebView2Loader.dll', 'bin\siphonge-svc.exe',
        'bin\siphonge-core.exe', 'bin\wintun.dll', 'bin\config.yaml',
        'webui\index.html', 'webui\bridge.js', 'webui\host-panel.js', 'webui\vendor')) {
    Check "存在 $f" (Test-Path (Join-Path $StageDir $f))
}
$idx = Get-Content (Join-Path $StageDir 'webui\index.html') -Raw
Check 'index.html 引用 host-panel.js' ($idx -match 'host-panel\.js')
Check 'index.html 保留令牌占位符' ($idx -match '__SG_HOST_TOKEN__')

Write-Host "`n=== 2. 宿主启动 ===" -ForegroundColor Cyan
$exe = Join-Path $StageDir 'bin\siphonge-shell.exe'
$proc = Start-Process $exe -ArgumentList @('--minimized', '--port', "$Port") -PassThru
try {
    $base = "http://127.0.0.1:$Port"
    $ok = $false
    for ($i = 0; $i -lt 20; $i++) {
        Start-Sleep -Milliseconds 400
        try { $r = Invoke-WebRequest "$base/" -UseBasicParsing -TimeoutSec 2; $ok = $true; break } catch { }
    }
    Check '宿主在 8s 内提供 HTTP' $ok
    if (-not $ok) { throw '宿主未起来' }

    Check 'index.html 200' ($r.StatusCode -eq 200) "len=$($r.RawContentLength)"
    $tok = ''
    if ($r.Content -match 'name="siphon-token" content="([^"]+)"') { $tok = $Matches[1] }
    Check '实例令牌已注入' ([bool]$tok -and $tok -ne '__SG_HOST_TOKEN__') "len=$($tok.Length)"

    $hdr = @{ 'X-Siphon-UI' = '1'; 'X-Siphon-Token' = $tok }
    foreach ($a in @('bridge.js', 'host-panel.js', 'vendor/lucide.min.js')) {
        $s = Invoke-WebRequest "$base/$a" -UseBasicParsing -TimeoutSec 5
        Check "静态资源 $a" ($s.StatusCode -eq 200) "len=$($s.RawContentLength)"
    }

    Write-Host "`n=== 3. 令牌门禁 ===" -ForegroundColor Cyan
    try {
        Invoke-WebRequest "$base/host/kernel/start" -Method POST -Headers @{ 'X-Siphon-UI' = '1' } -Body '{}' -UseBasicParsing -TimeoutSec 5 | Out-Null
        Check '无令牌写接口被拒' $false '竟然成功'
    } catch {
        $code = 0; try { $code = [int]$_.Exception.Response.StatusCode } catch { }
        Check '无令牌写接口被拒' ($code -eq 403) "status=$code"
    }

    Write-Host "`n=== 4. /host/info ===" -ForegroundColor Cyan
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $info = Invoke-WebRequest "$base/host/info" -UseBasicParsing -Headers $hdr -TimeoutSec 20
    $j = $info.Content | ConvertFrom-Json
    Check 'info.shell.version 非空' ([bool]$j.shell.version) "v=$($j.shell.version)"
    Check 'info.service.socket 指向命名管道' ("$($j.service.socket)" -like '\\.\pipe\*') "$($j.service.socket)"
    Check 'info.configPath 落在发布目录' ("$($j.configPath)" -like "$StageDir*") "ms=$($sw.ElapsedMilliseconds)"
    Write-Host ("      服务可达={0}（老版 svc 用 control.sock 时为 False，重装新版后应为 True）" -f $j.service.reachable)
}
finally {
    if (-not $KeepRunning) {
        Stop-Process -Id $proc.Id -ErrorAction SilentlyContinue
        Start-Sleep -Milliseconds 500
    } else {
        Write-Host "宿主仍在运行：pid=$($proc.Id) http://127.0.0.1:$Port/" -ForegroundColor Yellow
    }
}

Write-Host "`n结果：PASS=$pass FAIL=$fail" -ForegroundColor $(if ($fail -eq 0) { 'Green' } else { 'Red' })
if ($fail -gt 0) { exit 1 }
Write-Host '管理员级验收（重装 svc / TUN 事务 / 安装包装卸）需另行执行，见任务书第 ③ 块。' -ForegroundColor Yellow
