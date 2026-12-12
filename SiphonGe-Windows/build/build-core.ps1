# 构建 Go 侧产物（siphonge-core.exe）
#
# 为什么单独一个脚本：Windows 桌面端的打包（build.ps1）只负责 Python 产物，
# 而 siphonge-core 是 Go 编译出来的二进制。把两者分开，改 UI 的人不必装 Go，
# 改内核的人也不必碰 PyInstaller。
#
# 内核来源：SiphonGe-Windows\Windows-core\（SiphonGe-core 的平台副本）。
# 这里已经不再有 siphonge-svc：服务守护、系统代理、建网卡全归平台层，
# 内核只提供数据面，TUN 通过外部 fd 接入。
#
# 用法：
#   .\build\build-core.ps1                 # 编 siphonge-core.exe 并同步进 dist
#   .\build\build-core.ps1 -GoRoot C:\go   # 指定 Go 安装目录
#   .\build\build-core.ps1 -SkipSyncDist   # 只编，不动 dist
param(
    [string]$GoRoot = '',
    [switch]$Core,        # 兼容旧调用（现在总是编内核）
    [switch]$SkipSyncDist
)

$ErrorActionPreference = 'Stop'
$repo = Split-Path $PSScriptRoot -Parent          # SiphonGe-Windows
$goDir = Join-Path $repo 'Windows-core'

if (-not (Test-Path $goDir)) { throw "内核副本不存在: $goDir" }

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
    Write-Host '[1/1] 编译 siphonge-core.exe'
    New-Item -ItemType Directory -Force -Path 'bin' | Out-Null
    & $go build -trimpath -ldflags $ldflags -o 'bin\siphonge-core.exe' '.\cmd\siphonge-core'
    if ($LASTEXITCODE -ne 0) { throw 'core 编译失败' }
}
finally {
    Pop-Location
}

if (-not $SkipSyncDist) {
    $distBin = Join-Path $repo 'dist\SiphonGe\bin'
    if (Test-Path $distBin) {
        Copy-Item (Join-Path $goDir 'bin\siphonge-core.exe') $distBin -Force
        Write-Host "已同步到 $distBin"
    }
}
Get-ChildItem (Join-Path $goDir 'bin\*.exe') |
    Select-Object Name, @{n = 'MB'; e = { [math]::Round($_.Length / 1MB, 2) } }, LastWriteTime |
    Format-Table -AutoSize
