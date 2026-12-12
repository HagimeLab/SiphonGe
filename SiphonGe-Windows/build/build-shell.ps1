# SiphonGe 原生宿主（WebView2）构建
#
#   .\build-shell.ps1              编译 release 并把 exe + WebView2Loader.dll 放进 dist\SiphonGe\bin
#   .\build-shell.ps1 -Run         构建后直接启动（用 dist 里的 config.yaml / webui）
#   .\build-shell.ps1 -Check       只做 cargo check（快，改代码时用）
#
# 为什么必须用 GNU 工具链：本机没装 MSVC 的 link.exe，默认 toolchain 会直接失败。
# 为什么必须 crt-static：GNU 默认依赖 libgcc/libwinpthread 三个 DLL，分发出去就是 0xC0000135。
# 这两条都写在 native\webview2-host\.cargo\config.toml 里，脚本只负责选对 toolchain。
#
# 产物：dist\SiphonGe\bin\siphonge-shell.exe（唯一原生入口，M4 后取代 PyQt6 宿主）
#       dist\SiphonGe\bin\WebView2Loader.dll（WebView2 加载器，必须与 exe 同目录）

[CmdletBinding()]
param(
    [switch]$Run,
    [switch]$Check,
    [string]$TargetDir = (Join-Path $env:TEMP 'sg-shell-target')
)

$ErrorActionPreference = 'Stop'
$root  = Split-Path $PSScriptRoot -Parent
$crate = Join-Path $root 'native\webview2-host'
$dist  = Join-Path $root 'dist\SiphonGe'
$bin   = Join-Path $dist 'bin'
$toolchain = 'stable-x86_64-pc-windows-gnu'

if (-not (Test-Path (Join-Path $crate 'Cargo.toml'))) { throw "缺少 crate 目录：$crate" }
if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) { throw '找不到 cargo（需要 rustup）' }

$env:CARGO_TARGET_DIR = $TargetDir
Push-Location $crate
try {
    if ($Check) {
        Write-Host "[check] cargo check ($toolchain)"
        & cargo "+$toolchain" check
        if ($LASTEXITCODE -ne 0) { throw 'cargo check 失败' }
        return
    }

    Write-Host "[1/2] cargo build --release ($toolchain)"
    & cargo "+$toolchain" build --release
    if ($LASTEXITCODE -ne 0) { throw 'cargo build 失败' }
} finally {
    Pop-Location
}

$exe = Join-Path $TargetDir 'release\siphonge-shell.exe'
if (-not (Test-Path $exe)) { throw "构建产物缺失：$exe" }

# WebView2Loader.dll 由 webview2-com-sys 的 build.rs 拷进 OUT_DIR，位置带哈希，按目录搜
$loader = Get-ChildItem (Join-Path $TargetDir 'release\build\webview2-com-sys') -Recurse -Filter 'WebView2Loader.dll' -ErrorAction SilentlyContinue |
          Where-Object { $_.FullName -match '\\x64\\' } |
          Select-Object -First 1
if (-not $loader) {
    $loader = Get-ChildItem "$env:USERPROFILE\.cargo\registry\src" -Recurse -Filter 'WebView2Loader.dll' -ErrorAction SilentlyContinue |
              Where-Object { $_.FullName -match '\\x64\\' } |
              Select-Object -First 1
}
if (-not $loader) { throw '找不到 WebView2Loader.dll（x64），宿主会以 0xC0000135 直接退出' }

Write-Host '[2/2] 复制到 dist'
New-Item -ItemType Directory -Force -Path $bin | Out-Null
Copy-Item $exe (Join-Path $bin 'siphonge-shell.exe') -Force
Copy-Item $loader.FullName (Join-Path $bin 'WebView2Loader.dll') -Force

$size = [math]::Round((Get-Item (Join-Path $bin 'siphonge-shell.exe')).Length / 1MB, 1)
Write-Host "OK  $bin\siphonge-shell.exe  ($size MB) + WebView2Loader.dll"

if ($Run) {
    $cfg = Join-Path $bin 'config.yaml'
    $webui = Join-Path $root 'app\webui'
    Start-Process (Join-Path $bin 'siphonge-shell.exe') -ArgumentList @('--config', $cfg, '--webui', $webui)
}
