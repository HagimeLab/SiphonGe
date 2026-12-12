# 构建 Go 侧产物（siphonge-svc / siphonge-core）
#
# 为什么单独一个脚本：Windows 桌面端的打包（build.ps1）只负责 Python 产物，
# 而 svc/core 是 Go 编译出来的二进制。把两者分开，改 UI 的人不必装 Go，
# 改内核/服务的人也不必碰 PyInstaller。
#
# 用法：
#   .\build\build-core.ps1                 # 只编 svc
#   .\build\build-core.ps1 -Core           # 连内核一起编
#   .\build\build-core.ps1 -GoRoot C:\go   # 指定 Go 安装目录
param(
    [switch]$Core,
    [string]$GoRoot = '',
    [switch]$SkipSyncDist
)

$ErrorActionPreference = 'Stop'
$repo = Split-Path $PSScriptRoot -Parent          # SiphonGe-Windows
$root = Split-Path $repo -Parent                  # monorepo 根
$goDir = Join-Path $root 'core'

if (-not $GoRoot) {
    $cmd = Get-Command go -ErrorAction SilentlyContinue
    if ($cmd) { $GoRoot = Split-Path $cmd.Source -Parent }
}
if (-not $GoRoot -or -not (Test-Path (Join-Path $GoRoot 'bin\go.exe'))) {
    foreach ($p in @('C:\go', (Join-Path $env:LOCALAPPDATA 'Programs\Go'), 'C:\Program Files\Go')) {
        if (Test-Path (Join-Path $p 'bin\go.exe')) { $GoRoot = $p; break }
    }
}
if (-not $GoRoot) {
    throw '找不到 Go 工具链。装好 Go 1.27+ 后用 -GoRoot 指定，或把 go.exe 放进 PATH。'
}
$go = Join-Path $GoRoot 'bin\go.exe'
& $go version

$ldflags = '-s -w'
Push-Location $goDir
try {
    Write-Host '[1/2] 编译 siphonge-svc.exe'
    & $go build -trimpath -ldflags $ldflags -o 'bin\siphonge-svc.exe' '.\cmd\siphonge-svc'
    if ($LASTEXITCODE -ne 0) { throw 'svc 编译失败' }

    if ($Core) {
        Write-Host '[2/2] 编译 siphonge-core.exe'
        & $go build -trimpath -ldflags $ldflags -o 'bin\siphonge-core.exe' '.\cmd\siphonge-core'
        if ($LASTEXITCODE -ne 0) { throw 'core 编译失败' }
    } else {
        Write-Host '[2/2] 跳过 core（加 -Core 一起编）'
    }
}
finally {
    Pop-Location
}

if (-not $SkipSyncDist) {
    $distBin = Join-Path $repo 'dist\SiphonGe\bin'
    if (Test-Path $distBin) {
        Copy-Item (Join-Path $goDir 'bin\siphonge-svc.exe') $distBin -Force
        if ($Core) { Copy-Item (Join-Path $goDir 'bin\siphonge-core.exe') $distBin -Force }
        Write-Host "已同步到 $distBin"
    }
}
Get-ChildItem (Join-Path $goDir 'bin\*.exe') |
    Select-Object Name, @{n = 'MB'; e = { [math]::Round($_.Length / 1MB, 2) } }, LastWriteTime |
    Format-Table -AutoSize
