# 把 core/ 的内核同步到各平台「完全体」的 kernel/ 目录
#
# 设计前提：内核只有一个上游（本仓库的 core/）。平台侧要改内核，
# 先回 core/ 改、再同步，避免四份各自漂移。
# 每份同步后写 KERNEL-COMMIT，记录来源提交，便于追溯与回滚。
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

$src = Join-Path $Root 'core'
if (-not (Test-Path $src)) { throw "上游内核不存在: $src" }

# 只同步「内核本体」：internal/ cmd/ 与 go.mod/go.sum/许可证。
# docs/ 是上游的 README 附录（体量大、与平台无关），不复制。
$include = @('internal', 'cmd', 'go.mod', 'go.sum', 'LICENSE', 'NOTICE.md')
$excludeDirs = @('.git', 'bin', 'docs', 'old.out')

$commit = (@(& git -C $src rev-parse --short HEAD) -join '').Trim()
# 只统计 core/ 子树：平台目录里的 kernel 副本不算上游脏
$dirty = (@(& git -C $src status --porcelain -- .) -join '').Trim()
$stamp = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'

$targets = @{
    Windows = 'SiphonGe-Windows'
    Android = 'SiphonGe-Android'
    Linux   = 'SiphonGe-Linux'
}

$list = if ($Only -eq 'all') { $targets.Keys } else { @($Only) }

foreach ($k in $list) {
    $dst = Join-Path (Join-Path $Root $targets[$k]) 'kernel'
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

    # 清掉复制过来的构建产物与文档，保持副本干净
    foreach ($e in $excludeDirs) {
        $p = Join-Path $dst $e
        if (Test-Path $p) { Remove-Item $p -Recurse -Force -ErrorAction SilentlyContinue }
    }
    Get-ChildItem $dst -Recurse -Filter '*.exe' -ErrorAction SilentlyContinue |
        Where-Object { $_.DirectoryName -like '*\bin' } |
        Remove-Item -Force -ErrorAction SilentlyContinue

    $meta = @(
        "source=$src"
        "commit=$commit"
        "dirty=$([bool]$dirty)"
        "synced_at=$stamp"
    ) -join "`n"
    [IO.File]::WriteAllText((Join-Path $dst 'KERNEL-COMMIT'), $meta + "`n", (New-Object Text.UTF8Encoding($false)))

    Write-Host ("[ok] {0} <- {1} ({2}{3})" -f $targets[$k], $commit, $stamp, $(if ($dirty) { ', 上游有未提交改动' } else { '' }))
}
