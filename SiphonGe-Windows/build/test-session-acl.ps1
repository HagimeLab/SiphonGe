# 会话切换后的 IPC 授权核对（人工会话边界测试用）
#
# 场景：服务以 LocalSystem 运行，IPC 套接字只授权给「当前控制台用户 + Administrators + SYSTEM」，
# 并订阅 SERVICE_CONTROL_SESSIONCHANGE，在登录/注销后重新收紧 ACL。这个脚本用来核对
# 「注销 A → 登录 B」「快速切换 A↔B」「重启服务」之后的实际 DACL 是否只包含当前控制台用户。
#
# 必须在会话切换完成后、以管理员身份运行（读目录 DACL 需要权限）：
#   pwsh -NoProfile -ExecutionPolicy Bypass -File .\test-session-acl.ps1
#   pwsh ... -File .\test-session-acl.ps1 -Wait 5   # 切换后等 5 秒再读，验证有界重试已收敛

[CmdletBinding()]
param(
    [int]$Wait = 0,
    [string]$OutFile = ''
)

$ErrorActionPreference = 'Stop'
$cases = @()
function Add-Case([string]$id, [bool]$ok, [string]$detail) {
    $script:cases += [pscustomobject]@{ id = $id; ok = $ok; detail = $detail }
    $tag = if ($ok) { 'PASS' } else { 'FAIL' }
    Write-Host "[$tag] $id - $detail"
}

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { throw '需要管理员权限（读取 IPC 目录 DACL）' }
if ($Wait -gt 0) { Start-Sleep -Seconds $Wait }

$dataDir = Join-Path $env:ProgramData 'SiphonGe'
$ipcDir = Join-Path $dataDir 'ipc'
$sock = Join-Path $ipcDir 'control.sock'
$svcLog = Join-Path $dataDir 'siphonge-svc.log'

if (-not (Test-Path $sock)) { throw "找不到套接字 $sock（服务未运行？）" }

# 当前控制台用户（quser 的 console 会话）
$consoleUser = ''
$q = (& quser 2>&1 | Out-String)
foreach ($line in ($q -split "`r?`n")) {
    if ($line -match '^\s*>\s*(\S+)\s+\S+\s+\S+') { $consoleUser = $Matches[1]; break }
    if ($line -match '^\s*(\S+)\s+\d+\s+(Active|运行中)') { $consoleUser = $Matches[1]; break }
}
if (-not $consoleUser) { throw "取不到当前控制台用户（quser 输出：$($q.Trim())）" }
$consoleSid = ''
try { $consoleSid = (New-Object System.Security.Principal.NTAccount($consoleUser)).Translate([System.Security.Principal.SecurityIdentifier]).Value } catch { }

Add-Case 'S1 识别当前控制台用户' ([bool]$consoleSid) "user=$consoleUser sid=$consoleSid"

function Get-AllowEntries($path) {
    $acl = Get-Acl -LiteralPath $path
    return [pscustomobject]@{
        protected = $acl.AreAccessRulesProtected
        entries   = @($acl.Access | Where-Object { $_.AccessControlType -eq 'Allow' } | ForEach-Object {
                [pscustomobject]@{ sid = $_.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value; name = $_.IdentityReference.Value; rights = "$($_.FileSystemRights)" }
            })
        denied    = @($acl.Access | Where-Object { $_.AccessControlType -eq 'Deny' })
    }
}

$sockAcl = Get-AllowEntries $sock
$dirAcl = Get-AllowEntries $ipcDir

$allowSids = @('S-1-5-18', 'S-1-5-32-544', $consoleSid) | Where-Object { $_ }
$sockSids = @($sockAcl.entries | ForEach-Object { $_.sid })
$dirSids = @($dirAcl.entries | ForEach-Object { $_.sid })

Add-Case 'S2 套接字 ACL 已关闭继承' ($sockAcl.protected -eq $true) "protected=$($sockAcl.protected)"
Add-Case 'S3 目录 ACL 已关闭继承' ($dirAcl.protected -eq $true) "protected=$($dirAcl.protected)"
Add-Case 'S4 套接字只有 SYSTEM/Administrators/控制台用户' (-not ($sockSids | Where-Object { $allowSids -notcontains $_ })) "sids=[$($sockSids -join ',')]"
Add-Case 'S5 目录只有 SYSTEM/Administrators/控制台用户' (-not ($dirSids | Where-Object { $allowSids -notcontains $_ })) "sids=[$($dirSids -join ',')]"
Add-Case 'S6 套接字没有 Everyone/Users/Interactive' (-not ($sockSids | Where-Object { $_ -in @('S-1-1-0', 'S-1-5-32-545', 'S-1-5-4', 'S-1-5-11') })) "sids=[$($sockSids -join ',')]"
Add-Case 'S7 没有 Deny 条目' (($sockAcl.denied.Count + $dirAcl.denied.Count) -eq 0) "deny=$($sockAcl.denied.Count + $dirAcl.denied.Count)"

# 目录里给控制台用户的权限只应是「遍历/读属性/同步」，不能有写/删
$dirUser = $dirAcl.entries | Where-Object { $_.sid -eq $consoleSid }
$dirUserRights = if ($dirUser) { ($dirUser.rights -join ';') } else { '(缺失)' }
$badDir = $dirUserRights -match 'Write|Modify|FullControl|Delete|CreateFiles|AppendData'
Add-Case 'S8 目录对控制台用户只读属性/遍历' ((-not $badDir) -and $dirUser) "rights=$dirUserRights"

# 套接字里给控制台用户的应是读写（连上 AF_UNIX 需要），不能有删除
$sockUser = $sockAcl.entries | Where-Object { $_.sid -eq $consoleSid }
$sockUserRights = if ($sockUser) { ($sockUser.rights -join ';') } else { '(缺失)' }
Add-Case 'S9 套接字对控制台用户可读写、无删除' (($sockUser) -and ($sockUserRights -notmatch 'Delete')) "rights=$sockUserRights"

# 服务日志里最近一次 IPC 授权记录
$logTail = ''
if (Test-Path $svcLog) {
    $hits = Select-String -LiteralPath $svcLog -Pattern 'IPC 就绪' -Encoding utf8 -ErrorAction SilentlyContinue
    if ($hits) { $logTail = $hits[-1].Line.Trim() }
}
Add-Case 'S10 服务日志 IPC 就绪记录存在' ([bool]$logTail) "line=$logTail"

$pass = ($cases | Where-Object { $_.ok }).Count
$total = $cases.Count
$result = [pscustomobject]@{
    at          = (Get-Date -Format o)
    consoleUser = $consoleUser
    consoleSid  = $consoleSid
    sock        = $sock
    sockAcl     = $sockAcl.entries
    dirAcl      = $dirAcl.entries
    svcLogLine  = $logTail
    pass        = $pass
    total       = $total
    cases       = $cases
}
if (-not $OutFile) {
    $dir = Join-Path (Split-Path $PSScriptRoot -Parent) 'docs\windows'
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    $OutFile = Join-Path $dir ("session-acl-{0}.json" -f (Get-Date -Format 'yyyyMMdd-HHmmss'))
}
$result | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $OutFile -Encoding utf8
Write-Host "结果: $pass/$total PASS，证据 $OutFile"
if ($pass -ne $total) { exit 1 }
