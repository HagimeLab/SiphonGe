<#
.SYNOPSIS
  一站式发布目录构建：Go 双产物 + Rust 宿主 + 前端 + wintun + 配置模板 → dist\release\SiphonGe

.DESCRIPTION
  这条脚本只做"把散落在三个工具链里的产物装进同一个目录"，不重复实现构建细节：
    - Go   : build\build-core.ps1   （siphonge-core.exe / siphonge-svc.exe）
    - Rust : build\build-shell.ps1  （siphonge-shell.exe + WebView2Loader.dll）
    - 前端 : app\webui              （index.html / bridge.js / host-panel.js / vendor）

  装出来的目录结构就是安装器（build\SiphonGe.iss）的 Source：
      SiphonGe\
        bin\   siphonge-shell.exe  WebView2Loader.dll
               siphonge-svc.exe    siphonge-core.exe
               wintun.dll          config.yaml
        webui\ index.html bridge.js host-panel.js vendor\

  为什么要落一份 config.yaml：svc 的 -f 参数需要一个能读的路径，而仓库里的
  bin\config.yaml 是本机私有配置（在 .gitignore 里）。发布目录一律用模板。

.PARAMETER OutDir
  发布根目录，默认 dist\release。每次都清空重建，避免旧产物混进去。

.PARAMETER SkipCore / SkipShell
  跳过对应工具链（只想重打包、或本机没装 Go/Rust 时）。

.PARAMETER Inno
  检测到 ISCC.exe 时自动编译安装包；-Inno 强制要求编译，找不到就报错。

.EXAMPLE
  .\build\build-all.ps1
  .\build\build-all.ps1 -SkipShell -Inno
#>
[CmdletBinding()]
param(
    [string]$OutDir = '',
    [switch]$SkipCore,
    [switch]$SkipShell,
    [switch]$Inno
)

$ErrorActionPreference = 'Stop'
$build = $PSScriptRoot
$root = Split-Path $build -Parent
if (-not $OutDir) { $OutDir = Join-Path $root 'dist\release' }
$stage = Join-Path $OutDir 'SiphonGe'
$stageBin = Join-Path $stage 'bin'
$stageUi = Join-Path $stage 'webui'

function Step([string]$msg) { Write-Host "`n=== $msg ===" -ForegroundColor Cyan }
function Fail([string]$msg) { Write-Host "FAIL  $msg" -ForegroundColor Red; throw $msg }

# ---------- 1. 工具链 ----------

if (-not $SkipCore) {
    Step 'Go 内核（core + svc）'
    # -SkipSyncDist：服务可能正从 dist\SiphonGe\bin 跑（服务进程锁着 svc/core.exe），
    # 我们只需要 Windows-core\bin 里的新产物，最后再统一组装，不去踩运行中的文件。
    & (Join-Path $build 'build-core.ps1') -SkipSyncDist
    if ($LASTEXITCODE -ne 0 -and $null -ne $LASTEXITCODE) { Fail 'build-core.ps1 失败' }
} else {
    Write-Host '跳过 Go 构建（-SkipCore）'
}

if (-not $SkipShell) {
    Step 'Rust 宿主（WebView2 shell）'
    & (Join-Path $build 'build-shell.ps1')
    if ($LASTEXITCODE -ne 0 -and $null -ne $LASTEXITCODE) { Fail 'build-shell.ps1 失败' }
} else {
    Write-Host '跳过 Rust 构建（-SkipShell）'
}

# ---------- 2. 组装发布目录 ----------

Step "组装 $stage"
if (Test-Path $stage) { Remove-Item $stage -Recurse -Force }
New-Item -ItemType Directory -Force -Path $stageBin, $stageUi | Out-Null

$copyMap = @(
    @{ Src = "$root\Windows-core\bin\siphonge-core.exe"; Dst = $stageBin; Name = 'siphonge-core.exe' },
    @{ Src = "$root\Windows-core\bin\siphonge-svc.exe"; Dst = $stageBin; Name = 'siphonge-svc.exe' },
    @{ Src = "$root\dist\SiphonGe\bin\siphonge-shell.exe"; Dst = $stageBin; Name = 'siphonge-shell.exe' },
    @{ Src = "$root\dist\SiphonGe\bin\WebView2Loader.dll"; Dst = $stageBin; Name = 'WebView2Loader.dll' },
    @{ Src = "$root\bin\wintun.dll"; Dst = $stageBin; Name = 'wintun.dll' },
    # 发布包只用模板；用户的真实配置在 %ProgramData%\SiphonGe 或安装目录 bin\config.yaml
    @{ Src = "$root\bin\config.template.yaml"; Dst = $stageBin; Name = 'config.yaml' }
)

foreach ($m in $copyMap) {
    if (-not (Test-Path $m.Src)) { Fail "缺少 $($m.Src)（先跑对应 build 脚本）" }
    Copy-Item $m.Src (Join-Path $m.Dst $m.Name) -Force
}

# 前端：只带运行时需要的文件，README 是开发文档不必进安装包
$uiSrc = Join-Path $root 'app\webui'
foreach ($f in @('index.html', 'bridge.js', 'host-panel.js')) {
    $p = Join-Path $uiSrc $f
    if (-not (Test-Path $p)) { Fail "缺少前端 $p" }
    Copy-Item $p $stageUi -Force
}
if (-not (Test-Path (Join-Path $uiSrc 'vendor'))) { Fail '缺少 app\webui\vendor' }
Copy-Item (Join-Path $uiSrc 'vendor') $stageUi -Recurse -Force

# ---------- 3. 校验（装机前就能发现漏文件，而不是双击报 0xC0000135） ----------

Step '校验发布目录'
$required = @(
    'bin\siphonge-shell.exe', 'bin\WebView2Loader.dll',
    'bin\siphonge-svc.exe', 'bin\siphonge-core.exe',
    'bin\wintun.dll', 'bin\config.yaml',
    'webui\index.html', 'webui\bridge.js', 'webui\host-panel.js'
)
$missing = @()
foreach ($r in $required) {
    if (-not (Test-Path (Join-Path $stage $r))) { $missing += $r }
}
if ($missing.Count -gt 0) { Fail ("发布目录缺文件：" + ($missing -join ', ')) }

# index.html 必须引用 host-panel.js，否则宿主面板整块不出现
$idx = Get-Content (Join-Path $stageUi 'index.html') -Raw
if ($idx -notmatch 'host-panel\.js') { Fail 'index.html 未引用 host-panel.js' }
if ($idx -notmatch '__SG_HOST_TOKEN__') { Write-Warning 'index.html 里没有 __SG_HOST_TOKEN__ 占位符，令牌可能注不进去' }

$manifest = Join-Path $OutDir 'manifest.txt'
$lines = @("SiphonGe Windows 发布清单  生成于 $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')", '')
Get-ChildItem $stage -Recurse -File | Sort-Object FullName | ForEach-Object {
    $rel = $_.FullName.Substring($stage.Length + 1)
    $h = (Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLower()
    $lines += ('{0,-46} {1,9}  {2}' -f $rel, $_.Length, $h)
}
$lines += ''
$lines += '装机后自检：siphonge-shell.exe --selftest-token；诊断包导出在「设置 → 运维」。'
Set-Content -Path $manifest -Value $lines -Encoding UTF8

Get-ChildItem $stage -Recurse -File | Sort-Object FullName | ForEach-Object {
    '{0,-46} {1,8:N2} MB' -f $_.FullName.Substring($stage.Length + 1), ($_.Length / 1MB)
}
Write-Host "`n清单：$manifest" -ForegroundColor Green

# ---------- 4. 可选：Inno Setup ----------

if (-not $Inno) {
    $iscc = @(
        "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
        "$env:ProgramFiles\Inno Setup 6\ISCC.exe",
        "${env:ProgramFiles(x86)}\Inno Setup 5\ISCC.exe",
        # winget --scope user 装的位置（本机就是这么装的）
        (Join-Path $env:LOCALAPPDATA 'Programs\Inno Setup 6\ISCC.exe')
    ) | Where-Object { Test-Path $_ } | Select-Object -First 1
    if ($iscc) { $Inno = $true; Write-Host "检测到 ISCC：$iscc" }
} else {
    $iscc = @(
        "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
        "$env:ProgramFiles\Inno Setup 6\ISCC.exe",
        (Join-Path $env:LOCALAPPDATA 'Programs\Inno Setup 6\ISCC.exe')
    ) | Where-Object { Test-Path $_ } | Select-Object -First 1
    if (-not $iscc) { Fail '-Inno 指定了编译安装包，但本机没有 Inno Setup 6（winget install JRSoftware.InnoSetup）' }
}

if ($Inno) {
    Step '编译安装包（Inno Setup）'
    $iss = Join-Path $build 'SiphonGe.iss'
    if (-not (Test-Path $iss)) { Fail '缺少 build\SiphonGe.iss' }
    & $iscc "/DStageDir=$stage" "/DOutDir=$(Join-Path $OutDir 'installer')" $iss
    if ($LASTEXITCODE -ne 0) { Fail 'ISCC 编译失败' }
    Get-ChildItem (Join-Path $OutDir 'installer') -Filter '*.exe' | ForEach-Object {
        Write-Host ("安装包：{0}  {1:N2} MB" -f $_.FullName, ($_.Length / 1MB)) -ForegroundColor Green
    }
} else {
    Write-Host '未安装 Inno Setup，跳过安装包编译（发布目录已可直接运行 bin\siphonge-shell.exe）' -ForegroundColor Yellow
}
