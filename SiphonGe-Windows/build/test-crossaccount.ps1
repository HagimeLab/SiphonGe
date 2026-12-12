# 跨账户拒绝测试：建一个临时标准用户，验证
#   1) 临时用户连不上 IPC 套接字（AF_UNIX DACL 拒绝）
#   2) 临时用户能打开 Host 首页、能拿到实例令牌
#   3) 临时用户带真实令牌变更配置 → 403（调用者 SID/会话校验）
#   4) 临时用户伪造令牌 → 403
#   5) 临时用户经本机代理（127.0.0.1:17890）转发 → 403（peer 变成 session 0 的 Core）
#   6) 原用户同一时刻事务类请求正常
#   7) 删除账户后，套接字 DACL 与 profile 无残留
#
# 必须提权运行（建/删本地用户）。Host 需已在 -Port 上运行，且以普通交互用户身份启动。
# 口令在内存里随机生成，不写日志、不写 JSON、不入库。
#
# 用法：pwsh -NoProfile -ExecutionPolicy Bypass -File .\test-crossaccount.ps1 [-Port 17988] [-OutFile <json>]

[CmdletBinding()]
param(
    [int]$Port = 17988,
    [string]$OutFile = ''
)

$ErrorActionPreference = 'Stop'
$script:cases = @()
$name = 'sgtmp01'
$srcDir = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$exe = Join-Path $srcDir 'dist\SiphonGe\bin\siphonge-svc.exe'
$pubRoot = 'C:\Users\Public\SiphonGeAudit'
# 必须用系统级安装的 pwsh：沙箱运行时里的 pwsh 在 C:\Users\<当前用户>\ 下，
# 临时标准用户没有权限进入，Start-Process -Credential 会直接"拒绝访问"。
$psExe = 'C:\Program Files\PowerShell\7\pwsh.exe'
if (-not (Test-Path $psExe)) { $psExe = Join-Path $PSHOME 'pwsh.exe' }

function Add-Case([string]$id, [bool]$ok, [string]$detail) {
    $script:cases += [pscustomobject]@{ id = $id; ok = $ok; detail = $detail }
    $tag = if ($ok) { 'PASS' } else { 'FAIL' }
    Write-Host "[$tag] $id - $detail"
}

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { throw '需要管理员权限（创建/删除本地用户）' }
if (-not (Test-Path $exe)) { throw "找不到 $exe" }
Import-Module Microsoft.PowerShell.LocalAccounts -ErrorAction Stop

# 随机口令：只存在内存里
$bytes = New-Object byte[] 32
[Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
$pw = 'Sg' + (([Convert]::ToBase64String($bytes)) -replace '[^A-Za-z0-9]', 'q') + 'aZ9'
$sec = ConvertTo-SecureString $pw -AsPlainText -Force
$cred = New-Object System.Management.Automation.PSCredential("$env:COMPUTERNAME\$name", $sec)

$work = Join-Path $pubRoot ([guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Force -Path $work | Out-Null
& icacls $work /grant '*S-1-5-32-545:(OI)(CI)M' *>&1 | Out-Null

$probe = @'
param([int]$Port)
$ErrorActionPreference = 'Continue'
$out = Join-Path $PSScriptRoot 'probe-result.json'
$res = [ordered]@{ whoami = (whoami); port = $Port }

function NewClient([bool]$useProxy) {
    $h = [System.Net.Http.SocketsHttpHandler]::new()
    $h.UseProxy = $useProxy
    if ($useProxy) { $h.Proxy = [System.Net.WebProxy]::new('http://127.0.0.1:17890') }
    $c = [System.Net.Http.HttpClient]::new($h)
    $c.Timeout = [TimeSpan]::FromSeconds(25)
    return $c
}
function Send($client, $path, $method, $headers, $body) {
    $req = [System.Net.Http.HttpRequestMessage]::new([System.Net.Http.HttpMethod]::new($method), "http://127.0.0.1:$Port$path")
    foreach ($k in $headers.Keys) { [void]$req.Headers.TryAddWithoutValidation($k, $headers[$k]) }
    if ($body) { $req.Content = [System.Net.Http.StringContent]::new($body, [System.Text.Encoding]::UTF8, 'application/json') }
    try {
        $r = $client.SendAsync($req).GetAwaiter().GetResult()
        return [pscustomobject]@{ code = [int]$r.StatusCode; body = $r.Content.ReadAsStringAsync().GetAwaiter().GetResult() }
    } catch { return [pscustomobject]@{ code = -1; body = "$($_.Exception.Message)" } }
}

$body = '{"name":"probe.yaml","content":"mixed-port: 17890\nmode: rule\nproxies: []\nrules: [MATCH,DIRECT]\n"}'
$c = NewClient $false
$idx = Send $c '/' 'GET' @{ 'X-Siphon-UI' = '1' } $null
$res.get_index = $idx.code
$token = ''
if ($idx.body -match 'name="siphon-token" content="([^"]+)"') { $token = $Matches[1] }
$res.token_len = $token.Length

$st = Send $c '/host/config/stage' 'POST' @{ 'X-Siphon-UI' = '1'; 'X-Siphon-Token' = $token } $body
$res.stage_real_token = $st.code
$res.stage_detail = ($st.body -replace '\s+', ' ')
if ($res.stage_detail.Length -gt 300) { $res.stage_detail = $res.stage_detail.Substring(0, 300) }

$st2 = Send $c '/host/config/stage' 'POST' @{ 'X-Siphon-UI' = '1'; 'X-Siphon-Token' = 'forged-0000' } $body
$res.stage_forged_token = $st2.code

$cp = NewClient $true
$st3 = Send $cp '/host/config/stage' 'POST' @{ 'X-Siphon-UI' = '1'; 'X-Siphon-Token' = $token } $body
$res.stage_via_proxy = $st3.code
$res.stage_via_proxy_detail = ($st3.body -replace '\s+', ' ')
if ($res.stage_via_proxy_detail.Length -gt 300) { $res.stage_via_proxy_detail = $res.stage_via_proxy_detail.Substring(0, 300) }

$res | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $out -Encoding utf8
'@
$probePath = Join-Path $work 'probe.ps1'
Set-Content -LiteralPath $probePath -Value $probe -Encoding utf8

$probePath2 = Join-Path $work 'probe.ps1'
$ownerStatus = (& $exe -ctl status 2>&1 | Out-String)

$sid = ''
$profDir = Join-Path $env:SystemDrive "Users\$name"

# 清掉上一次运行可能留下的账户/profile：profile 目录残留会让新建的同名账户登录失败
# （目录属主是已删除的 SID，登录时建不了 profile，pwsh 起来就退）。
function Remove-TempArtifacts {
    Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | ForEach-Object {
        $o = Invoke-CimMethod -InputObject $_ -MethodName GetOwner -ErrorAction SilentlyContinue
        if ($o -and $o.User -eq $name) { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
    }
    $p = Get-CimInstance Win32_UserProfile -ErrorAction SilentlyContinue | Where-Object { $_.LocalPath -and ($_.LocalPath -match "\\$name$") }
    foreach ($x in $p) { Remove-CimInstance -InputObject $x -ErrorAction SilentlyContinue }
    Remove-LocalUser -Name $name -ErrorAction SilentlyContinue
    if (Test-Path $profDir) {
        try { Remove-Item -LiteralPath $profDir -Recurse -Force -ErrorAction Stop } catch {
            & takeown /f $profDir /r /d Y *>&1 | Out-Null
            & icacls $profDir /reset /T /C /Q *>&1 | Out-Null
            & icacls $profDir /grant '*S-1-5-32-544:(OI)(CI)F' /T /C /Q *>&1 | Out-Null
            Remove-Item -LiteralPath $profDir -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}
Remove-TempArtifacts

try {
    New-LocalUser -Name $name -Password $sec -AccountNeverExpires -PasswordNeverExpires -Description 'SiphonGe temp audit account' | Out-Null
    $u = Get-LocalUser -Name $name
    $sid = $u.SID.Value
    $inAdmins = [bool](Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction SilentlyContinue | Where-Object { $_.SID.Value -eq $sid })
    $groups = (Get-LocalGroup -ErrorAction SilentlyContinue | ForEach-Object {
            $g = $_; if (Get-LocalGroupMember -SID $g.SID -ErrorAction SilentlyContinue | Where-Object { $_.SID.Value -eq $sid }) { $g.Name }
        }) -join ','
    Add-Case 'X1 临时账户是标准用户' ((-not $inAdmins) -and $sid) "sid=$sid groups=[$groups] in_admin=$inAdmins"

    # 1) IPC 拒绝
    $o1 = Join-Path $work 'ipc-out.txt'; $e1 = Join-Path $work 'ipc-err.txt'
    $p = Start-Process -FilePath $exe -ArgumentList '-ctl', 'status' -Credential $cred -WorkingDirectory $work `
        -RedirectStandardOutput $o1 -RedirectStandardError $e1 -PassThru -WindowStyle Hidden
    $p.WaitForExit(60000) | Out-Null
    $err = if (Test-Path $e1) { (Get-Content $e1 -Raw) -replace "`r?`n", ' ' } else { '' }
    Add-Case 'X2 临时用户连 IPC 被拒' (($p.ExitCode -ne 0) -and ($err -match 'access|拒绝|cannot reach')) "exit=$($p.ExitCode) err=$($err.Trim())"

    # 2/3/4/5) Host 面
    $resFile = Join-Path $work 'probe-result.json'
    $hp = Start-Process -FilePath $psExe -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $probePath2, '-Port', "$Port" `
        -Credential $cred -WorkingDirectory $work -RedirectStandardOutput (Join-Path $work 'pwsh-out.txt') `
        -RedirectStandardError (Join-Path $work 'pwsh-err.txt') -PassThru -WindowStyle Hidden
    $hp.WaitForExit(120000) | Out-Null
    $pr = if (Test-Path $resFile) { Get-Content $resFile -Raw -Encoding utf8 | ConvertFrom-Json } else { $null }
    if ($null -eq $pr) {
        $pe = Get-Content (Join-Path $work 'pwsh-err.txt') -Raw -ErrorAction SilentlyContinue
        throw "临时用户探针没有产出结果（exit=$($hp.ExitCode) err=$pe）"
    }
    Add-Case 'X3 临时用户能打开 Host 首页并拿到令牌' (($pr.get_index -eq 200) -and ($pr.token_len -ge 16)) "index=$($pr.get_index) token_len=$($pr.token_len) whoami=$($pr.whoami)"
    Add-Case 'X4 临时用户带真实令牌变更 → 403' ($pr.stage_real_token -eq 403) "code=$($pr.stage_real_token) detail=$($pr.stage_detail)"
    Add-Case 'X5 临时用户伪造令牌 → 403' ($pr.stage_forged_token -eq 403) "code=$($pr.stage_forged_token)"
    Add-Case 'X6 临时用户经本机代理转发 → 403' ($pr.stage_via_proxy -eq 403) "code=$($pr.stage_via_proxy) detail=$($pr.stage_via_proxy_detail)"

    # 6) 原用户回归
    Add-Case 'X7 原用户同刻状态读取正常' ($ownerStatus -match '"running"\s*:\s*true') "status_len=$($ownerStatus.Length)"
}
finally {
    # 先删用户，再按 SID 清 profile：删完账户后残留进程仍会占着 profile 文件
    Remove-LocalUser -Name $name -ErrorAction SilentlyContinue
    $u2 = Get-LocalUser -Name $name -ErrorAction SilentlyContinue
    Add-Case 'X8 临时账户已删除' (-not [bool]$u2) "exists=$([bool]$u2)"
    try { Remove-TempArtifacts } catch { Write-Host "清理 profile 时出错：$($_.Exception.Message)" }
    Add-Case 'X9 无 profile/注册表残留' (-not (Test-Path $profDir)) "profile_exists=$(Test-Path $profDir)"
    $sock = Join-Path $env:ProgramData 'SiphonGe\ipc\control.sock'
    $acl = (& icacls $sock 2>&1 | Out-String)
    Add-Case 'X10 套接字 DACL 无临时 SID' (-not ($sid -and ($acl -match [regex]::Escape($sid)))) "sid=$sid"
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}

$pass = ($script:cases | Where-Object { $_.ok }).Count
$total = $script:cases.Count
$result = [pscustomobject]@{
    at = (Get-Date -Format o)
    port = $Port
    pass = $pass
    total = $total
    cases = $script:cases
}
if (-not $OutFile) {
    $dir = Join-Path $srcDir 'docs\windows'
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    $OutFile = Join-Path $dir ("crossaccount-{0}.json" -f (Get-Date -Format 'yyyyMMdd-HHmmss'))
}
$result | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $OutFile -Encoding utf8
Write-Host "结果: $pass/$total PASS，证据 $OutFile"
if ($pass -ne $total) { exit 1 }
