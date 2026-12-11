# SiphonGe Windows 桌面端构建
#
#   .\build.ps1            安装依赖 + 打包 + 复制内核
#   .\build.ps1 -SkipDeps  只打包（依赖已在 .pylibs）
#   .\build.ps1 -Run       打包后直接运行
#
# 产物：dist\SiphonGe\SiphonGe.exe + bin\{siphonge-core.exe, wintun.dll, config.yaml}
# 内核与 UI 分开打包：内核可以单独替换/升级，不需要重打 UI。

[CmdletBinding()]
param(
    [switch]$SkipDeps,
    [switch]$Run
)

$ErrorActionPreference = 'Stop'
$root  = Split-Path $PSScriptRoot -Parent
$libs  = Join-Path $root '.pylibs'
$dist  = Join-Path $root 'dist\SiphonGe'
$proxy = 'http://127.0.0.1:7899'
$py    = (Get-Command python).Source

if (-not (Test-Path (Join-Path $root 'bin\siphonge-core.exe'))) {
    throw "缺少 bin\siphonge-core.exe，先从 kernel 构建"
}

if (-not $SkipDeps) {
    Write-Host '[1/3] 安装依赖到 .pylibs'
    & $py -m pip install --upgrade --target $libs --proxy $proxy -i https://pypi.org/simple `
        --no-cache-dir --no-warn-script-location PyQt6 pyinstaller
    if ($LASTEXITCODE -ne 0) { throw 'pip 失败' }
}

Write-Host '[2/3] PyInstaller 打包'
# .pylibs 是 --target 安装目录，不在解释器 site-packages，必须塞进 PYTHONPATH 才能 -m PyInstaller
$env:PYTHONPATH = $libs
& $py -m PyInstaller --noconfirm --clean --windowed --name SiphonGe `
    --paths $libs `
    --distpath (Join-Path $root 'dist') `
    --workpath (Join-Path $root 'build\work') `
    --specpath (Join-Path $root 'build') `
    (Join-Path $root 'app\main.py')
if ($LASTEXITCODE -ne 0) { throw 'PyInstaller 失败' }

Write-Host '[3/3] 复制内核到 dist'
New-Item -ItemType Directory -Force -Path (Join-Path $dist 'bin') | Out-Null
Copy-Item (Join-Path $root 'bin\siphonge-core.exe') (Join-Path $dist 'bin') -Force
Copy-Item (Join-Path $root 'bin\wintun.dll')        (Join-Path $dist 'bin') -Force
Copy-Item (Join-Path $root 'bin\config.yaml')       (Join-Path $dist 'bin') -Force

$exe = Join-Path $dist 'SiphonGe.exe'
$size = [math]::Round((Get-Item $exe).Length / 1MB, 1)
Write-Host "OK  $exe  ($size MB)"

if ($Run) { Start-Process $exe }
