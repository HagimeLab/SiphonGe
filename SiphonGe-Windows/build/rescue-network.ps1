# 网络自救（需管理员）：重启后如果上不了网，用这个把系统恢复到直连。
#
# 适用场景：开机自恢复实验失败、TUN 残留、代理指向一个没人监听的端口。
# 做的事：停服 → 按快照还原系统代理 → 把 tun.state 写成 false → 逐项回读确认。
# 不删除任何配置、备份或状态文件。
$ErrorActionPreference = 'Continue'
[Console]::OutputEncoding = [Text.Encoding]::UTF8

$svcName = 'SiphonGe'
$svcExe = 'D:\desktop\代理组件\SiphonGe\SiphonGe-Windows\dist\SiphonGe\bin\siphonge-svc.exe'
$tunFile = 'C:\ProgramData\SiphonGe\state\tun.state'

Write-Host '1) 停止服务（失败也继续，先保网络）'
sc.exe stop $svcName | Out-Null
for ($i = 0; $i -lt 40; $i++) {
    if ((sc.exe query $svcName | Out-String) -match 'STOPPED') { break }
    Start-Sleep -Milliseconds 500
}

Write-Host '2) 按快照还原系统代理'
& $svcExe -cleanup

Write-Host '3) 把 TUN 开关写成 false'
'{"enable":false}' | Set-Content -LiteralPath $tunFile -Encoding utf8

Write-Host '4) 回读确认'
$proxy = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
"proxy: enable=$($proxy.ProxyEnable) server=$($proxy.ProxyServer)"
"tun.state: $(Get-Content $tunFile -Raw)"
$direct = [int](curl.exe -s -o NUL -w "%{http_code}" --max-time 10 https://www.gstatic.com/generate_204)
"直连 generate_204: $direct"
if ($direct -eq 204) { Write-Host '网络已恢复直连。' } else { Write-Host '直连仍不通：检查网卡/DNS/是否有遗留 siphonmi 适配器（Get-NetAdapter）。' }
