# 构建 Go 侧产物（siphonge-core.exe + siphonge-svc.exe）
#
# 为什么单独一个脚本：Windows 桌面端的打包（build.ps1）只负责 Python 产物，
# 而这两个 exe 是 Go 编译出来的二进制。把两者分开，改 UI 的人不必装 Go，
# 改内核的人也不必碰 PyInstaller。
#
# 内核来源：SiphonGe-Windows\Windows-core\（Windows 端自有内核，直接改这里）。
# 两个产物的分工：
#   siphonge-core.exe  —— 数据面（mihomo 内核 + WinTun 建网卡/路由/DNS 旁路）
#   siphonge-svc.exe   —— 平台层（服务守护、系统代理、会话授权、命名管道 IPC）
# 二者必须成对出现：svc 负责拉起/守护 core，core 通过外部 fd 接管 TUN。
#
# 用法：
#   .\build\build-core.ps1                 # 编两个 exe 并同步进 bin\ 与 dist
#   .\build\build-core.ps1 -GoRoot C:\go   # 指定 Go 安装目录
#   .\build\build-core.ps1 -SkipSyncDist   # 只编，不动 dist
param(
    [string]$GoRoot = '',
    [switch]$Core,        # 兼容旧调用（现在总是编两个产物）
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
$targets = @(
    @{ Exe = 'siphonge-core.exe'; Cmd = '.\cmd\siphonge-core'; Label = '数据面内核' },
    @{ Exe = 'siphonge-svc.exe';  Cmd = '.\cmd\siphonge-svc';  Label = '平台层服务' }
)

Push-Location $goDir
try {
    New-Item -ItemType Directory -Force -Path 'bin' | Out-Null
    $i = 0
    foreach ($t in $targets) {
        $i++
        Write-Host ("[{0}/{1}] 编译 {2}（{3}）" -f $i, $targets.Count, $t.Exe, $t.Label)
        & $go build -trimpath -ldflags $ldflags -o (Join-Path 'bin' $t.Exe) $t.Cmd
        if ($LASTEXITCODE -ne 0) { throw "$($t.Exe) 编译失败" }
    }
}
finally {
    Pop-Location
}

if (-not $SkipSyncDist) {
    $distBin = Join-Path $repo 'dist\SiphonGe\bin'
    if (Test-Path $distBin) {
        foreach ($t in $targets) {
            Copy-Item (Join-Path $goDir (Join-Path 'bin' $t.Exe)) $distBin -Force
        }
        Write-Host "已同步两个产物到 $distBin"
    }
}
Get-ChildItem (Join-Path $goDir 'bin\*.exe') |
    Select-Object Name, @{n = 'MB'; e = { [math]::Round($_.Length / 1MB, 2) } }, LastWriteTime |
    Format-Table -AutoSize
