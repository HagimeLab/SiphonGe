# 出口（egress）语义实机验收（需管理员：要写 fault.point 注入故障）
#
# 验证 GPT 轮次 5 提交 1 的验收点：
#   E1 /status 不探测：连续两次读 status，checks 不增长
#   E2 主动检测：POST /health/egress 真实出网 204，state 变 egress_verified
#   E3 后台 60s：等 70s 后 checks 自增，无需界面参与
#   E4 故障：注入 egress-fail 后 state=egress_failed，且系统代理/TUN 完全不变
#   E5 恢复：清除故障后再检测回到 egress_verified
param(
    [string]$OutFile = (Join-Path $PSScriptRoot ("..\docs\windows\egress-{0}.json" -f (Get-Date -Format 'yyyyMMdd-HHmmss'))),
    [string]$ExpectBuild = 'egress1',
    [int]$TickerWaitSeconds = 70
)
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.Encoding]::UTF8

$svcExe = 'D:\desktop\代理组件\SiphonGe\SiphonGe-Windows\dist\SiphonGe\bin\siphonge-svc.exe'
$faultPath = 'C:\ProgramData\SiphonGe\state\fault.point'

function St {
    $raw = & $svcExe -ctl status 2>$null | Out-String -Width 8192
    try { return ($raw | ConvertFrom-Json) } catch { return $null }
}
function Check {
    $raw = & $svcExe -ctl egress-check 2>$null | Out-String -Width 8192
    try { return ($raw | ConvertFrom-Json) } catch { return $null }
}

$result = [ordered]@{ generated_at = (Get-Date).ToString('o'); host = $env:COMPUTERNAME; expect_build = $ExpectBuild; cases = @(); pass = $false }
function Add-Case($name, $ok, $detail) {
    $script:result.cases += [pscustomobject]@{ case = $name; pass = $ok; detail = $detail }
    Write-Host ("[{0}] {1}" -f $(if ($ok) { 'PASS' } else { 'FAIL' }), $name)
}

try {
    # 预清理：上一轮（人工或失败测试）留下的注入点必须清掉，否则"出口失败"会被误当成产品缺陷
    Remove-Item -LiteralPath $faultPath -Force -ErrorAction SilentlyContinue
    Start-Sleep -Milliseconds 300
    $t0 = St
    if (-not $t0) { throw '服务不可达，先启动 SiphonGe' }
    $result.build_version = $t0.versions.build_version

    # E1 /status 不探测
    $s1 = St; Start-Sleep -Milliseconds 400; $s2 = St
    $okNoProbe = ($s1.egress.checks -eq $s2.egress.checks) -and ($s2.versions.build_version -eq $ExpectBuild)
    Add-Case 'E1 GET /status 只读缓存，不触发探测' $okNoProbe ([ordered]@{
            checks_before = $s1.egress.checks; checks_after = $s2.egress.checks
            state = $s2.readiness.state; egress = $s2.egress.result
        })

    $proxyBefore = [ordered]@{ enable = $s2.sysproxy.enable; server = $s2.sysproxy.server; tun = $s2.core.tun }

    # E2 主动检测
    $r1 = Check
    Start-Sleep -Milliseconds 600
    $s3 = St
    $okActive = ($r1.result -eq 'ok') -and ($r1.http_status -eq 204) -and ($s3.readiness.state -eq 'egress_verified') -and $s3.readiness.egress_verified
    Add-Case 'E2 主动检测返回真实 204 并进入 egress_verified' $okActive ([ordered]@{
            result = $r1.result; http = $r1.http_status; latency_ms = $r1.latency_ms
            state = $s3.readiness.state; verified = $s3.readiness.egress_verified; age = $s3.egress.age_seconds
        })

    # E3 后台 60s 探测
    $before = $s3.egress.checks
    Start-Sleep -Seconds $TickerWaitSeconds
    $s4 = St
    $okTicker = ($s4.egress.checks -gt $before) -and ($s4.readiness.state -eq 'egress_verified')
    Add-Case ("E3 后台 {0}s 内自动探测（checks 自增）" -f $TickerWaitSeconds) $okTicker ([ordered]@{
            checks_before = $before; checks_after = $s4.egress.checks
            age_seconds = $s4.egress.age_seconds; state = $s4.readiness.state
        })

    # E4 故障注入：失败不得改代理/TUN
    Set-Content -LiteralPath $faultPath -Value 'egress-fail' -Encoding ascii
    try {
        $r2 = Check
        Start-Sleep -Milliseconds 600
        $s5 = St
        $okFail = ($r2.result -eq 'failed') -and ($s5.readiness.state -eq 'egress_failed') -and (-not $s5.readiness.egress_verified) `
            -and ($s5.sysproxy.enable -eq $proxyBefore.enable) -and ($s5.sysproxy.server -eq $proxyBefore.server) -and ($s5.core.tun -eq $proxyBefore.tun)
        Add-Case 'E4 出口失败被如实记录，且不关闭代理/TUN' $okFail ([ordered]@{
                result = $r2.result; error = $r2.error; state = $s5.readiness.state
                proxy_before = $proxyBefore
                proxy_after = [ordered]@{ enable = $s5.sysproxy.enable; server = $s5.sysproxy.server; tun = $s5.core.tun }
            })
    }
    finally {
        Remove-Item -LiteralPath $faultPath -Force -ErrorAction SilentlyContinue
    }

    # E5 清除故障后恢复
    $r3 = Check
    Start-Sleep -Milliseconds 600
    $s6 = St
    $okRecover = ($r3.result -eq 'ok') -and ($s6.readiness.state -eq 'egress_verified')
    Add-Case 'E5 清除故障后重新验证成功' $okRecover ([ordered]@{
            result = $r3.result; http = $r3.http_status; state = $s6.readiness.state
        })

    $result.final = [ordered]@{
        build_version = $s6.versions.build_version; state = $s6.readiness.state
        egress = $s6.egress; proxy = [ordered]@{ enable = $s6.sysproxy.enable; server = $s6.sysproxy.server }
    }
    $result.pass = @($result.cases | Where-Object pass).Count -eq $result.cases.Count
}
finally {
    $result | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $OutFile -Encoding utf8
    Write-Host ("出口语义验收: {0}；证据 {1}" -f $(if ($result.pass) { 'PASS' } else { 'FAIL' }), $OutFile)
}
if (-not $result.pass) { exit 1 }
