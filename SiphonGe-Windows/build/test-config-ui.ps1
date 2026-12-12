# SiphonGe 配置事务桌面接入 — 实机验收（需 Service 已安装运行；不需要管理员）
#
# 打的是 Host 的 HTTP 面（Host 以普通用户运行，Service 以 SYSTEM 运行），
# 覆盖：状态快照 / 候选暂存 / 非法 YAML 拒绝 / 失败自动回滚 / 成功提交 /
#       并发重复提交 / 备份一致性 / 非候选路径拒绝 / last-good 回退。
#
# 用法：pwsh -File test-config-ui.ps1 [-Port 17998] [-OutFile <json>]
param(
    [int]$Port = 17998,
    [string]$OutFile = (Join-Path $PSScriptRoot ("..\docs\windows\config-tx-{0}.json" -f (Get-Date -Format 'yyyyMMdd-HHmmss')))
)
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.Encoding]::UTF8

$svcExe = 'D:\desktop\代理组件\SiphonGe\SiphonGe-Windows\dist\SiphonGe\bin\siphonge-svc.exe'
$appDir = 'D:\desktop\代理组件\SiphonGe\SiphonGe-Windows\app'
$cfgPath = 'D:\desktop\代理组件\SiphonGe\SiphonGe-Windows\dist\SiphonGe\bin\config.yaml'
$stateDir = 'C:\ProgramData\SiphonGe\state'
$cfgDir = 'C:\ProgramData\SiphonGe\config'
$backupDir = Join-Path $cfgDir 'backups'
$lastGood = Join-Path $cfgDir 'last-good.yaml'
$candDir = 'C:\ProgramData\SiphonGe\candidates'

$cases = @()
$hostProc = $null
$base = "http://127.0.0.1:$Port"

function Add-Case($name, $ok, $detail, $data) {
    $script:cases += [pscustomobject]@{ case = $name; pass = [bool]$ok; detail = $detail; data = $data }
    $tag = if ($ok) { 'PASS' } else { 'FAIL' }
    Write-Host ("[{0}] {1} - {2}" -f $tag, $name, $detail)
}

function Save-Partial {
    $snap = [pscustomobject]@{
        generated_at = (Get-Date).ToString('o'); host = $env:COMPUTERNAME; partial = $true
        pass = @($script:cases | Where-Object pass).Count; total = $script:cases.Count; cases = $script:cases
    }
    try { $snap | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $OutFile -Encoding utf8 } catch { }
}

function HashOf($p) { if (Test-Path -LiteralPath $p) { (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLower() } else { '' } }

function Headers { @{ 'X-Siphon-UI' = '1'; 'X-Siphon-Token' = $script:token; 'Content-Type' = 'application/json' } }

function Call($method, $path, $body) {
    $args = @{ Uri = $base + $path; Method = $method; Headers = (Headers); TimeoutSec = 240; UseBasicParsing = $true }
    if ($null -ne $body) { $args.Body = ($body | ConvertTo-Json -Depth 6 -Compress) }
    try {
        $r = Invoke-WebRequest @args
        return [pscustomobject]@{ code = [int]$r.StatusCode; body = ($r.Content | ConvertFrom-Json) }
    } catch {
        # 关键：先取状态码再读正文。之前的写法在 ErrorDetails 有内容时跳过了状态码提取，
        # 把 400/409 一律记成 0，看起来像"请求失败"而不是"被正确拒绝"。
        $code = 0; $txt = $_.Exception.Message
        try { if ($_.Exception.Response) { $code = [int]$_.Exception.Response.StatusCode } } catch { }
        if ($_.ErrorDetails -and $_.ErrorDetails.Message) { $txt = $_.ErrorDetails.Message }
        $obj = $null; try { $obj = $txt | ConvertFrom-Json } catch { }
        return [pscustomobject]@{ code = $code; body = $obj; raw = $txt }
    }
}

function CtlStatus { (& $svcExe -ctl status 2>&1 | Out-String -Width 8192) -join '' }

function StageText($name, $text) {
    $b64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($text))
    return (Call 'POST' '/host/config/stage' @{ name = $name; content_b64 = $b64 })
}

$deadCfg = @'
mixed-port: 17890
socks-port: 17891
allow-lan: false
mode: rule
log-level: info
external-controller: 127.0.0.1:19190
secret: siphon
proxies:
  - name: DEAD-SOCKS
    type: socks5
    server: 127.0.0.1
    port: 9
proxy-groups:
  - name: 节点选择
    type: select
    proxies: [DEAD-SOCKS]
rules:
  - MATCH,节点选择
'@

try {
    # ---------- 启动 Host（无窗口） ----------
    Write-Host ("[stage] start host " + (Get-Date -Format 'HH:mm:ss'))
    $hostProc = Start-Process python -ArgumentList 'webui_host.py', '--no-open', '--no-tray', '--port', "$Port" -WorkingDirectory $appDir -PassThru -WindowStyle Hidden
    $ready = $false
    for ($i = 0; $i -lt 40; $i++) {
        Start-Sleep -Milliseconds 500
        try { $null = Invoke-WebRequest "$base/host/ping" -Headers @{ 'X-Siphon-UI' = '1' } -UseBasicParsing -TimeoutSec 2; $ready = $true; break } catch { }
    }
    if (-not $ready) { throw "Host 未在 20s 内就绪（port=$Port）" }
    $idx = (Invoke-WebRequest "$base/" -Headers @{ 'X-Siphon-UI' = '1' } -UseBasicParsing).Content
    if ($idx -notmatch 'name="siphon-token" content="([^"]+)"') { throw "取不到实例令牌" }
    $script:token = $Matches[1]
    Write-Host "[stage] host ready, token len=$($script:token.Length)"

    # ---------- CFG1 状态快照 ----------
    $beforeCfgSha = HashOf $cfgPath
    $beforeLgSha = HashOf $lastGood
    $beforeBackups = @(Get-ChildItem -LiteralPath $backupDir -Filter '*.yaml' -ErrorAction SilentlyContinue | ForEach-Object Name)
    $st = Call 'GET' '/host/config/state' $null
    $d1 = $st.body
    $ok1 = ($st.code -eq 200) -and $d1.service_up -and ($d1.paths.candidates -eq $candDir) -and (-not $d1.recovery.blocked) -and ($null -ne $d1.backups)
    Add-Case 'CFG1 Service 状态快照' $ok1 ("up={0} candidates={1} blocked={2} backups={3}" -f $d1.service_up, $d1.paths.candidates, $d1.recovery.blocked, @($d1.backups).Count) ([pscustomobject]@{ paths = $d1.paths; recovery = $d1.recovery })

    # ---------- CFG2 暂存合法候选 ----------
    Add-Case 'CFG0 事务前基线' $true ("active_sha={0} last_good_exists={1} backups={2}" -f $beforeCfgSha.Substring(0, 12), (Test-Path $lastGood), $beforeBackups.Count) ([pscustomobject]@{ active_sha = $beforeCfgSha; last_good_sha = $beforeLgSha })

    $stage = StageText 'dead-node.yaml' $deadCfg
    $cand = $stage.body
    $ok2 = ($stage.code -eq 200) -and $cand.path -and ($cand.path -like "$candDir*") -and $cand.sha256 -and ($cand.bytes -gt 0)
    Add-Case 'CFG2 合法候选暂存并诊断' $ok2 ("code={0} name={1} bytes={2} diag={3}" -f $stage.code, $cand.name, $cand.bytes, ($cand.diagnostics.level)) ([pscustomobject]@{ candidate = $cand })

    # ---------- CFG3 非法 YAML 被拒绝，活动配置不变 ----------
    $bad = StageText 'bad.yaml' "proxies: [oops`n  - {"
    $badCand = $bad.body
    $lgBefore = HashOf $lastGood
    $badApply = Call 'POST' '/host/config/apply' @{ path = $badCand.path; verify_seconds = 10 }
    $afterBadSha = HashOf $cfgPath
    $badRes = [string]$badApply.body.result
    # 提交 2 起：非法 YAML 在 Host 诊断门槛就被 422 拒绝（不进入事务），活动配置与 last-good 必须原样
    $lgAfter = HashOf $lastGood
    $ok3 = ($badApply.code -eq 422) -and ($badRes -match 'rejected') -and ($afterBadSha -eq $beforeCfgSha) -and ($lgBefore -eq $lgAfter)
    Add-Case 'CFG3 非法 YAML 被拒绝且活动配置不变' $ok3 ("stage={0} apply_code={1} result={2} sha_equal={3} lg_equal={4}" -f $bad.code, $badApply.code, $badRes, ($afterBadSha -eq $beforeCfgSha), ($lgBefore -eq $lgAfter)) ([pscustomobject]@{ apply = $badApply.body; active_sha = $afterBadSha; last_good_sha = $lgAfter })

    # ---------- CFG4 坏节点配置：失败并自动回滚 ----------
    $deadApply = Call 'POST' '/host/config/apply' @{ path = $cand.path; sha256 = $cand.sha256; verify_seconds = 10 }
    $afterDeadSha = HashOf $cfgPath
    $deadRes = [string]$deadApply.body.result
    $steps = @($deadApply.body.steps)
    $rolled = ($deadRes -match 'rolled_back') -or (($deadRes -match 'failed') -and ($afterDeadSha -eq $beforeCfgSha))
    $ok4 = ($deadApply.code -eq 200) -and $rolled -and ($afterDeadSha -eq $beforeCfgSha)
    Add-Case 'CFG4 出口不可用 → 失败并回滚，活动配置复原' $ok4 ("result={0} steps={1} sha_equal={2}" -f $deadRes, $steps.Count, ($afterDeadSha -eq $beforeCfgSha)) ([pscustomobject]@{ apply = $deadApply.body; active_sha = $afterDeadSha })

    # ---------- CFG5 合法候选（当前配置副本）提交成功 ----------
    $realCfg = Get-Content -LiteralPath $cfgPath -Raw
    $stageReal = StageText 'current-copy.yaml' $realCfg
    $realCand = $stageReal.body
    $realApply = Call 'POST' '/host/config/apply' @{ path = $realCand.path; sha256 = $realCand.sha256; verify_seconds = 15 }
    $afterRealSha = HashOf $cfgPath
    $realRes = [string]$realApply.body.result
    $afterBackups = @(Get-ChildItem -LiteralPath $backupDir -Filter '*.yaml' -ErrorAction SilentlyContinue | ForEach-Object Name)
    $ok5 = ($realApply.code -eq 200) -and ($realRes -eq 'committed') -and ($afterRealSha -eq $realCand.sha256) -and (Test-Path $lastGood) -and ($afterBackups.Count -ge $beforeBackups.Count)
    Add-Case 'CFG5 合法配置提交成功（committed + 备份 + last-good）' $ok5 ("result={0} sha_match={1} backups {2}→{3} last_good={4}" -f $realRes, ($afterRealSha -eq $realCand.sha256), $beforeBackups.Count, $afterBackups.Count, (Test-Path $lastGood)) ([pscustomobject]@{ apply = $realApply.body; active_sha = $afterRealSha; candidate_sha = $realCand.sha256; backups = $afterBackups })

    # ---------- CFG6 并发重复提交被阻止 ----------
    $stageDup = StageText 'dup.yaml' $realCfg
    $dupPath = $stageDup.body.path
    $hdr = Headers
    $dupSha = [string]$stageDup.body.sha256
    $bodyJson = @{ path = $dupPath; sha256 = $dupSha; verify_seconds = 10 } | ConvertTo-Json -Compress
    $job1 = Start-Job -ScriptBlock { param($u, $h, $b) try { $r = Invoke-WebRequest -Uri $u -Method POST -Headers $h -Body $b -TimeoutSec 240 -UseBasicParsing; [pscustomobject]@{ code = [int]$r.StatusCode; body = ($r.Content | ConvertFrom-Json) } } catch { $c = 0; try { $c = [int]$_.Exception.Response.StatusCode } catch { }; [pscustomobject]@{ code = $c; body = ($_.ErrorDetails.Message | ConvertFrom-Json -ErrorAction SilentlyContinue) } } } -ArgumentList ($base + '/host/config/apply'), $hdr, $bodyJson
    Start-Sleep -Milliseconds 900
    $r2 = Call 'POST' '/host/config/apply' @{ path = $dupPath; sha256 = $dupSha; verify_seconds = 10 }
    $r1 = Receive-Job -Job $job1 -Wait -AutoRemoveJob
    $codes = @($r1.code, $r2.code)
    $ok6 = ($codes -contains 409) -and ($codes -contains 200)
    Add-Case 'CFG6 并发重复提交被阻止（409 busy）' $ok6 ("codes={0}" -f ($codes -join '/')) ([pscustomobject]@{ first = $r1; second = $r2 })

    # ---------- CFG7 备份列表与服务端目录一致 ----------
    $st2 = Call 'GET' '/host/config/state' $null
    $svcNames = @($st2.body.backups | ForEach-Object name | Sort-Object)
    $diskNames = @(Get-ChildItem -LiteralPath $backupDir -Filter '*.yaml' | ForEach-Object Name | Sort-Object)
    $ok7 = (($svcNames -join '|') -eq (($diskNames | Select-Object -Last $svcNames.Count) -join '|')) -and ($svcNames.Count -gt 0)
    Add-Case 'CFG7 备份列表与磁盘一致' $ok7 ("svc={0} disk={1}" -f $svcNames.Count, $diskNames.Count) ([pscustomobject]@{ service = $svcNames; disk = $diskNames })

    # ---------- CFG8 非候选路径被拒绝 ----------
    $evil = Call 'POST' '/host/config/apply' @{ path = 'C:\Windows\win.ini'; verify_seconds = 5 }
    $evil2 = Call 'POST' '/host/config/apply' @{ path = 'C:\ProgramData\SiphonGe\candidates\..\..\Windows\win.ini'; verify_seconds = 5 }
    $ok8 = ($evil.code -eq 400) -and ($evil2.code -eq 400)
    Add-Case 'CFG8 非候选/穿越路径被拒绝' $ok8 ("codes={0}/{1}" -f $evil.code, $evil2.code) ([pscustomobject]@{ absolute = $evil; traversal = $evil2 })

    # ---------- CFG9 last-good 回退 ----------
    $lgSha = HashOf $lastGood
    $rb = Call 'POST' '/host/config/rollback' @{}
    $rbRes = [string]$rb.body.result
    $afterRbSha = HashOf $cfgPath
    # 服务端对"回退到 last-good"的语义是 committed + rolled_back_to_last_good，不是普通 committed；
    # 断言要跟着真实语义走，同时校验活动配置确实变成了 last-good 的内容。
    $ok9 = ($rb.code -eq 200) -and ($rbRes -eq 'rolled_back_to_last_good') -and (Test-Path $lastGood) -and ($afterRbSha -eq $lgSha)
    Add-Case 'CFG9 last-good 回退走完整事务' $ok9 ("code={0} result={1} sha_match_lg={2}" -f $rb.code, $rbRes, ($afterRbSha -eq $lgSha)) ([pscustomobject]@{ rollback = $rb.body; active_sha = $afterRbSha; last_good_sha = $lgSha })

    $uniHan = [regex]::Unescape('\u53d1\u751f\u53d8\u5316')
    # ---------- CFG11 真实竞态：暂存 A → 磁盘替换成 B → 用 A 的 sha 提交 ----------
    $race = StageText 'race.yaml' $deadCfg
    $racePath = [string]$race.body.path
    $raceShaA = [string]$race.body.sha256
    Set-Content -LiteralPath $racePath -Value "mixed-port: 17890`nmode: rule`nproxies: []`nrules: [MATCH,DIRECT]`n" -Encoding utf8
    $raceShaB = (Get-FileHash $racePath -Algorithm SHA256).Hash.ToLower()
    $raceApply = Call 'POST' '/host/config/apply' @{ path = $racePath; sha256 = $raceShaA; verify_seconds = 10 }
    $afterRaceSha = HashOf $cfgPath
    $raceRes = [string]$raceApply.body.result
    $raceErr = [string]$raceApply.body.error
    if (-not $raceErr) { $raceErr = [string](($raceApply.body.steps | Where-Object { -not $_.ok } | Select-Object -First 1).detail) }
    $ok11 = ($raceShaA -ne $raceShaB) -and ($raceApply.code -eq 200) -and ($raceRes -eq 'failed') -and ($raceErr -match $uniHan) -and ($afterRaceSha -eq $beforeCfgSha)
    Add-Case 'CFG11 暂存后替换候选（真实竞态）被拒绝且活动配置不变' $ok11 ("shaA={0} shaB={1} code={2} result={3} sha_equal={4} err={5}" -f $raceShaA.Substring(0,12), $raceShaB.Substring(0,12), $raceApply.code, $raceRes, ($afterRaceSha -eq $beforeCfgSha), $raceErr) ([pscustomobject]@{ apply = $raceApply.body; active_sha = $afterRaceSha; sha_a = $raceShaA; sha_b = $raceShaB })

    # ---------- CFG10 服务状态未被打坏 ----------
    $after = CtlStatus
    $ok10 = ($after -match '"build_version": "([a-z0-9]+)"') -and $after -match '"recovery"' -and $after -match '"candidates"'
    Add-Case 'CFG10 事务后服务仍在线且状态可读' $ok10 ("status_len={0}" -f $after.Length) ([pscustomobject]@{ status_tail = $after.Substring([Math]::Max(0, $after.Length - 400)) })
}
catch {
    Add-Case 'EXCEPTION' $false ($_.Exception.Message + ' @ ' + $_.ScriptStackTrace) $null
}
finally {
    if ($hostProc -and -not $hostProc.HasExited) { try { Stop-Process -Id $hostProc.Id -Force } catch { } }
    $summary = [pscustomobject]@{
        generated_at = (Get-Date).ToString('o'); host = $env:COMPUTERNAME
        port = $Port; cases = $cases
        pass = @($cases | Where-Object pass).Count; total = $cases.Count
    }
    $summary | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $OutFile -Encoding utf8
    Write-Host ("结果: {0}/{1} PASS，证据 {2}" -f $summary.pass, $summary.total, $OutFile)
    if ($summary.pass -ne $summary.total) { exit 1 }
}
