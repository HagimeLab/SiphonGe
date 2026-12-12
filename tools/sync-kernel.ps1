# 把上游内核 SiphonGe-core/ 分发到各平台的 core 副本
#
# 目录约定（2026-12-12 起）：
#   上游（唯一真源）  SiphonGe-core/
#   Windows 副本      SiphonGe-Windows/Windows-core/
#   Android 副本      SiphonGe-Android/Android-core/
#   Linux 副本        SiphonGe-Linux/Linux-core/
#
# 平台侧要改内核，先回 SiphonGe-core/ 改、再同步，避免四份各自漂移。
# 每份同步后写 KERNEL-COMMIT，记录来源提交，便于追溯与回滚。
#
# 只覆盖内核本体（internal/、cmd/、go.mod、go.sum、LICENSE、NOTICE.md）；
# 副本里的 bin/、docs/、old.out 属于平台侧产物，脚本不碰、也不删。
#
# 用法：
#   .\tools\sync-kernel.ps1              # 同步全部平台
#   .\tools\sync-kernel.ps1 -Only Windows
#   .\tools\sync-kernel.ps1 -Root D:\desktop\代理组件\SiphonGe

param(
    [ValidateSet('all', 'Windows', 'Android', 'Linux')]
    [string]$Only = 'all',
    [string]$Root = (Split-Path $PSScriptRoot -Parent)
)

$ErrorActionPreference = 'Stop'

$src = Join-Path $Root 'SiphonGe-core'
if (-not (Test-Path $src)) { throw "上游内核不存在: $src" }

$include = @('internal', 'cmd', 'go.mod', 'go.sum', 'LICENSE', 'NOTICE.md')

$commit = (@(& git -C $src rev-parse --short HEAD) -join '').Trim()
# 只统计上游子树：平台副本里的改动不算上游脏
$dirty = (@(& git -C $src status --porcelain -- .) -join '').Trim()
$stamp = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'

$targets = @{
    Windows = 'SiphonGe-Windows\Windows-core'
    Android = 'SiphonGe-Android\Android-core'
    Linux   = 'SiphonGe-Linux\Linux-core'
}

$list = if ($Only -eq 'all') { $targets.Keys } else { @($Only) }

foreach ($k in $list) {
    $dst = Join-Path $Root $targets[$k]
    New-Item -ItemType Directory -Force -Path $dst | Out-Null

    foreach ($item in $include) {
        $from = Join-Path $src $item
        if (-not (Test-Path $from)) { continue }
        $to = Join-Path $dst $item
        if (Test-Path $to) {
            if ((Get-Item $to).PSIsContainer) { Remove-Item $to -Recurse -Force }
            else { Remove-Item $to -Force }
        }
        Copy-Item $from $to -Recurse -Force
    }

    $meta = @(
        "source=$src"
        "commit=$commit"
        "dirty=$([bool]$dirty)"
        "synced_at=$stamp"
    ) -join "`n"
    [IO.File]::WriteAllText((Join-Path $dst 'KERNEL-COMMIT'), $meta + "`n", (New-Object Text.UTF8Encoding($false)))

    Write-Host ("[ok] {0} <- {1} ({2}{3})" -f $targets[$k], $commit, $stamp, $(if ($dirty) { ', 上游有未提交改动' } else { '' }))
}
