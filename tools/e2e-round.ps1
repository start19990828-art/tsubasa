param(
    [Parameter(Mandatory=$true)][string]$Arm,   # stacked | packet
    [Parameter(Mandatory=$true)][string]$Tag    # e.g. fec-r1
)
$ErrorActionPreference = 'Continue'
$T = $env:TEMP
Get-Process ts-tsubasa-tun,ts-tsubasa-orig,ts-tsubasa-up,ts-lossbench,ts-tcpbench -ErrorAction SilentlyContinue | Stop-Process -Force
Start-Sleep -Milliseconds 500
Remove-Item "$T\ts-server.err.log","$T\ts-client.err.log","$T\ts-wire.err.log","$T\ts-serve.err.log" -ErrorAction SilentlyContinue
$env:TSUBASA_STREAM_TRACE = '1s'
$env:TSUBASA_FEC_TRACE = '1'
$env:TSUBASA_STREAM_DEBUG = '1'

$streamArgs = @()
if ($Arm -eq 'stacked') { $streamArgs = @('-streams') }

# wire
Start-Process -FilePath "$T\ts-lossbench.exe" -ArgumentList @('-wire','-wlisten','127.0.0.1:15301','-wtarget','127.0.0.1:15300','-loss','21','-run','8') -RedirectStandardError "$T\ts-wire.err.log" -WindowStyle Hidden
Start-Sleep -Milliseconds 800
# server
Start-Process -FilePath "$T\ts-tsubasa-tun.exe" -ArgumentList (@('-mode','server','-listen','127.0.0.1:15300','-tun','srv0','-tun-addr','10.9.0.1/24','-multi','-password','testtesttesttest') + $streamArgs + @('-fec','-v')) -RedirectStandardError "$T\ts-server.err.log" -WindowStyle Hidden
Start-Sleep -Milliseconds 1500
# client
Start-Process -FilePath "$T\ts-tsubasa-tun.exe" -ArgumentList (@('-mode','client','-server','127.0.0.1:15301','-tun','cli0','-tun-addr','10.9.0.2/24','-password','testtesttesttest') + $streamArgs + @('-fec','-v')) -RedirectStandardError "$T\ts-client.err.log" -WindowStyle Hidden
Start-Sleep -Milliseconds 1500
# serve
Start-Process -FilePath "$T\ts-tcpbench.exe" -ArgumentList @('-mode','serve','-addr','0.0.0.0:8080') -RedirectStandardError "$T\ts-serve.err.log" -WindowStyle Hidden

# wait for tunnel up
$up = $false
for ($i = 0; $i -lt 90; $i++) {
    Start-Sleep -Milliseconds 500
    if (Test-Path "$T\ts-client.err.log") {
        $c = Get-Content "$T\ts-client.err.log" -Raw -ErrorAction SilentlyContinue
        if ($c -match 'tunnel up') { $up = $true; break }
    }
}
if (-not $up) { "ROUND $Tag : TUNNEL NOT UP in 45s"; exit 1 }
"ROUND $Tag : tunnel up after $(($i+1)*0.5)s"

# route. Adapter indexes change every restart, so look them up by name.
#   10.9.0.1/32 via cli0 : the client kernel's packets to the server's tunnel IP leave by cli0.
#   10.9.0.2/32 via srv0 : the server kernel's replies to the client tunnel IP must leave by srv0.
#     Without it, on this same-machine dual-adapter rig the reply to 10.9.0.2 (a local address on
#     cli0) is delivered to cli0, where the client's tsubasa reads it off the adapter and tunnels it
#     back to the server; the server kernel drops the duplicate and the client kernel never sees the
#     SYN-ACK, so the first bench after tunnel-up fails with "dial failed". The /32 by srv0 (lowest
#     metric) wins over cli0's auto local route and forces the reply into the server's tsubasa.
$cli0 = (Get-NetAdapter | Where-Object Name -eq 'cli0').InterfaceIndex
$srv0 = (Get-NetAdapter | Where-Object Name -eq 'srv0').InterfaceIndex
route delete 10.9.0.1 2>$null | Out-Null
route add 10.9.0.1 mask 255.255.255.255 0.0.0.0 IF $cli0 metric 1 | Out-Null
route delete 10.9.0.2 2>$null | Out-Null
route add 10.9.0.2 mask 255.255.255.255 0.0.0.0 IF $srv0 metric 1 | Out-Null

# warm up the return path. On this same-machine rig the server kernel's first replies to
# 10.9.0.2 need their neighbor (ARP) entry resolved; until then the SYN-ACK / echo-reply is
# lost and the client's connect() times out ("dial failed"). Ping until answered (<=60s) so
# the neighbor is resolved and the bench's return path is home before it starts.
$warm = $false
for ($i = 0; $i -lt 60; $i++) {
    $p = ping 10.9.0.1 -n 1 -w 1000 2>&1 | Out-String
    if ($p -match 'TTL=\d+') { $warm = $true; break }
    Start-Sleep -Milliseconds 500
}
if (-not $warm) { "ROUND $Tag : warmup ping never answered in 60s (return path cold)" }
else { "ROUND $Tag : return path warm after $(($i+1)*0.5)s" }

# bench
$out = & "$T\ts-tcpbench.exe" -mode bench -server 10.9.0.1:8080 -bytes 16777216 -pp 50 -probe 64 -conns 1 -timeout 90s 2>&1
$out | Out-File "$T\ts-bench-$Tag.txt" -Encoding utf8
$out | Select-Object -Last 3