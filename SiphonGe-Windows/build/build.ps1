# SiphonGe Windows 桌面端构建
#
#   .\build.ps1                    打包 + 复制内核 + 复制模板配置（可分发）
#   .\build.ps1 -SkipDeps          只打包（依赖已在 .pylibs）
#   .\build.ps1 -WithLocalConfig   连本机 bin\config.yaml 一起复制（仅自用，产物含订阅凭证）
#   .\build.ps1 -Run               打包后直接运行
#
# 产物：dist\SiphonGe\SiphonGe.exe（宿主=唯一桌面入口）
#        dist\SiphonGe\bin\{siphonge-core.exe, wintun.dll, config.yaml}
#        dist\SiphonGe\_internal\webui\*（离线 WebUI）
#
# 入口是 app\webui_host.py（WebUI 宿主），不是 app\main.py（旧 PyQt6 壳）。
# 内核与 UI 分开打包：内核可以单独替换/升级，不需要重打 UI。

[CmdletBinding()]
param(
    [switch]$SkipDeps,
    [switch]$WithLocalConfig,
    [switch]$Run,
    [string]$Proxy = ''
)

$ErrorActionPreference = 'Stop'
$root    = Split-Path $PSScriptRoot -Parent
$libs    = Join-Path $root '.pylibs'
$dist    = Join-Path $root 'dist\SiphonGe'
$coreExe = Join-Path $root 'bin\siphonge-core.exe'
$tpl     = Join-Path $root 'bin\config.template.yaml'
$local   = Join-Path $root 'bin\config.yaml'
$py      = 'python'   # 走 PATH；Get-Command 在 AppExecutionAlias 上取不到 .Source

if (-not (Test-Path $coreExe)) { throw "缺少 bin\siphonge-core.exe，先跑 build\build-core.ps1（从 Windows-core 编译）" }
if (-not (Test-Path $tpl) -and -not $WithLocalConfig) {
    throw "缺少 bin\config.template.yaml；禁止把含订阅凭证的 bin\config.yaml 打进分发产物"
}

if (-not $SkipDeps) {
    Write-Host '[1/3] 安装依赖到 .pylibs'
    $pipArgs = @('-m','pip','install','--upgrade','--target',$libs,
                 '--no-cache-dir','--no-warn-script-location','PyQt6','pyinstaller')
    if ($Proxy) { $pipArgs += @('--proxy', $Proxy) }
    & $py @pipArgs
    if ($LASTEXITCODE -ne 0) { throw 'pip 失败' }
}

Write-Host '[2/3] PyInstaller 打包（入口 app\webui_host.py）'
$env:PYTHONPATH = $libs
& $py -m PyInstaller --noconfirm --clean --windowed --name SiphonGe `
    --paths $libs `
    --add-data "$root\app\webui;webui" `
    --distpath (Join-Path $root 'dist') `
    --workpath (Join-Path $root 'build\work') `
    --specpath (Join-Path $root 'build') `
    (Join-Path $root 'app\webui_host.py')
if ($LASTEXITCODE -ne 0) { throw 'PyInstaller 失败' }

Write-Host '[3/3] 复制内核与配置到 dist'
New-Item -ItemType Directory -Force -Path (Join-Path $dist 'bin') | Out-Null
Copy-Item $coreExe                                (Join-Path $dist 'bin') -Force
Copy-Item (Join-Path $root 'bin\wintun.dll')      (Join-Path $dist 'bin') -Force
# 服务二进制（Go，预编译）：与内核同目录，install-service.ps1 直接调用
$svcExe = Join-Path $root 'Windows-core\bin\siphonge-svc.exe'
if (Test-Path $svcExe) { Copy-Item $svcExe (Join-Path $dist 'bin') -Force }
else { Write-Host '  !! 未找到 Windows-core\bin\siphonge-svc.exe，产物不含服务能力（先跑 build\build-core.ps1）' -ForegroundColor Yellow }
if ($WithLocalConfig) {
    Copy-Item $local (Join-Path $dist 'bin\config.yaml') -Force
    Write-Host '  !! 已复制本机 config.yaml：产物含订阅凭证，禁止分发' -ForegroundColor Yellow
} else {
    Copy-Item $tpl (Join-Path $dist 'bin\config.yaml') -Force
}
# 构建产物里不留运行时状态，避免把上一台机器的代理快照带出去
foreach ($f in 'sysproxy-state.json','tun.state','subscription.json') {
    $p = Join-Path $dist "bin\$f"
    if (Test-Path $p) { Remove-Item $p -Force }
}

$exe = Join-Path $dist 'SiphonGe.exe'
$size = [math]::Round((Get-Item $exe).Length / 1MB, 1)
$leak = (Select-String -Path (Join-Path $dist 'bin\config.yaml') -Pattern 'password:|uuid:' -Quiet)
Write-Host "OK  $exe  ($size MB)  凭证泄漏检查: $(if ($leak) {'FAIL'} else {'PASS'})"

if ($Run) { Start-Process $exe }
