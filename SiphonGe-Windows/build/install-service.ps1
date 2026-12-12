# SiphonGe Windows 服务安装 / 卸载（需管理员）
#
#   .\install-service.ps1                 安装为"手动启动"（推荐：只有用户点开启才跑）
#   .\install-service.ps1 -Auto           安装为开机自启
#   .\install-service.ps1 -StartNow       安装后立刻启动（会接管系统代理）
#   .\install-service.ps1 -Uninstall      停服、还原代理、卸载服务
#
# 参数来源：AppDir 下的 bin\siphonge-core.exe + bin\config.yaml
# 数据落点：%ProgramData%\SiphonGe\{config,state,logs}

[CmdletBinding()]
param(
    [string]$AppDir = '',
    [switch]$Auto,
    [switch]$StartNow,
    [switch]$Uninstall,
    [switch]$IsolateConfig,
    [switch]$ForceConfig
)

$ErrorActionPreference = 'Stop'
$svcName = 'SiphonGe'
$dataDir = Join-Path $env:ProgramData 'SiphonGe'

function Assert-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p = New-Object Security.Principal.WindowsPrincipal($id)
    if (-not $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw '需要管理员权限：右键 PowerShell「以管理员身份运行」，或用 -Verb RunAs 拉起'
    }
}

Assert-Admin

if (-not $AppDir) { $AppDir = Split-Path $PSScriptRoot -Parent }
$svcExe  = Join-Path $AppDir 'bin\siphonge-svc.exe'
$coreExe = Join-Path $AppDir 'bin\siphonge-core.exe'
$srcCfg  = Join-Path $AppDir 'bin\config.yaml'
# IPC 用命名管道：这里的取值必须是管道名本身。
# 传文件路径虽然仍能启动（服务会把路径哈希成 \\.\pipe\SiphonGe\<hex>），
# 但宿主、脚本、Clash 类客户端都只认 \\.\pipe\SiphonGe\Control —— 名字对不上就是"服务在跑但谁连不上"。
$sock    = '\\.\pipe\SiphonGe\Control'
$stateDir = Join-Path $dataDir 'state'
$tunSt   = Join-Path $stateDir 'tun.state'

function Get-CfgValue([string]$path, [string]$key, [string]$default) {
    $line = Select-String -Path $path -Pattern "^$key\s*:" | Select-Object -First 1
    if (-not $line) { return $default }
    return ($line.Line -replace "^$key\s*:\s*", '').Trim().Trim('"').Trim("'")
}

if ($Uninstall) {
    if (Get-Service -Name $svcName -ErrorAction SilentlyContinue) {
        & $svcExe -cleanup 2>$null | Out-Null
        & $svcExe -uninstall
    } else {
        Write-Host '服务未安装'
    }
    exit 0
}

if (-not (Test-Path $svcExe))  { throw "缺少 $svcExe（先跑 build\build.ps1）" }
if (-not (Test-Path $coreExe)) { throw "缺少 $coreExe" }

New-Item -ItemType Directory -Force -Path $stateDir, (Join-Path $dataDir 'logs'), (Join-Path $dataDir 'ipc') | Out-Null
# 默认让服务和宿主共用同一份 config.yaml（宿主导入订阅后服务立刻生效）。
# -IsolateConfig 时才复制到 ProgramData，适合多用户/只读安装目录的场景。
$dstCfg = $srcCfg
if ($IsolateConfig) {
    New-Item -ItemType Directory -Force -Path (Join-Path $dataDir 'config') | Out-Null
    $dstCfg = Join-Path $dataDir 'config\config.yaml'
    if (-not (Test-Path $dstCfg) -or $ForceConfig) {
        Copy-Item $srcCfg $dstCfg -Force
        Write-Host "配置已复制到 $dstCfg"
    }
}

$mixed  = Get-CfgValue $dstCfg 'mixed-port' '17890'
$secret = Get-CfgValue $dstCfg 'secret' ''

# 已存在就先卸，避免 -install 直接报"已存在"
if (Get-Service -Name $svcName -ErrorAction SilentlyContinue) {
    Write-Host '检测到已有服务，先卸载'
    & $svcExe -cleanup 2>$null | Out-Null
    & $svcExe -uninstall
    # 卸载失败必须中止：继续往下走只会得到"服务已存在，先 -uninstall"，
    # 但脚本后面照样会打印"服务已安装"，把失败伪装成成功（E2E 实测踩到过）。
    if ($LASTEXITCODE -ne 0) {
        throw "卸载旧服务失败（exit=$LASTEXITCODE）。若提示存在未完成的配置事务，先运行 $svcExe -cleanup 或清理 $stateDir\config.transaction 后重试"
    }
    if (Get-Service -Name $svcName -ErrorAction SilentlyContinue) {
        throw '卸载后服务仍存在，请检查 sc query 与残留句柄后重试'
    }
}

$svcArgs = @('-install', '-f', $dstCfg, '-mixed', $mixed,
          '-api', '127.0.0.1:19190', '-exe', $coreExe,
          '-state-dir', $stateDir, '-tun-state', $tunSt, '-ipc', $sock)
if ($secret) { $svcArgs += @('-secret', $secret) }
& $svcExe @svcArgs
if ($LASTEXITCODE -ne 0) { throw "注册服务失败（exit=$LASTEXITCODE），见上面的 svc 输出" }

# 默认手动启动：开机就接管系统代理对普通用户太激进
if (-not $Auto) { & sc.exe config $svcName start= demand | Out-Null }
$startMode = if ($Auto) { 'auto' } else { 'demand' }
Write-Host "服务已安装（start=$startMode），IPC=$sock"

if ($StartNow) {
    & sc.exe start $svcName | Out-Null
    Start-Sleep -Seconds 4
    & $svcExe -ctl status
}

