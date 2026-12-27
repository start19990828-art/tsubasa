# A/B cold-start rounds: ours (ts-tsubasa-tun) vs upstream (ts-tsubasa-up), packet+FEC on arm.
# Each round: kill all, fresh wire/server/client/serve, /32 routes by name, ping warm, bench 16MiB.
param(
    [Parameter(Mandatory=$true)][int]$Pairs = 4   # alternating pairs; output ts-ab-<arm>-<n>.txt
)
$ErrorActionPreference = 'Continue'
$T = $env:TEMP

function Start-Rig([string]$Exe) {
    Get-Process ts-tsubasa-tun,ts-tsubasa-orig,ts-tsubasa-up,ts-lossbench,ts-tcpbench -ErrorAction SilentlyContinue | Stop-Process -Force
    Start-Sleep -Milliseconds 500
    Remove-Item "$T\ts-server.err.log","$T\ts-client.err.log","$T\ts-wire.err.log","$T\ts-serve.err.log" -ErrorAction SilentlyContinue
    $env:TSUBASA_FEC_TRACE = '1'
    Start-Process -FilePath "$T\ts-lossbench.exe" -ArgumentList @('-wire','-wlisten','127.0.0.1:15301','-wtarget','127.0.0.1:15300','-loss','21','-run','8') -RedirectStandardError "$T\ts-wire.err.log" -WindowStyle Hidden
    Start-Sleep -Milliseconds 800
    Start-Process -FilePath $Exe -ArgumentList @('-mode','server','-listen','127.0.0.1:15300','-tun','srv0','-tun-addr','10.9.0.1/24','-multi','-password','testtesttesttest','-fec','-v') -RedirectStandardError "$T\ts-server.err.log" -WindowStyle Hidden
    Start-Sleep -Milliseconds 1500
    Start-Process -FilePath $Exe -ArgumentList @('-mode','client','-server','127.0.0.1:15301','-tun','cli0','-tun-addr','10.9.0.2/24','-password','testtesttesttest','-fec','-v') -RedirectStandardError "$T\ts-client.err.log" -WindowStyle Hidden
    Start-Sleep -Milliseconds 1500
    Start-Process -FilePath "$T\ts-tcpbench.exe" -ArgumentList @('-mode','serve','-addr','0.0.0.0:8080') -RedirectStandardError "$T\ts-serve.err.log" -WindowStyle Hidden
    $up = $false
    for ($i = 0; $i -lt 90; $i++) {
        Start-Sleep -Milliseconds 500
        if (Test-Path "$T\ts-client.err.log") {
            $c = Get-Content "$T\ts-client.err.log" -Raw -ErrorAction SilentlyContinue
            if ($c -match 'tunnel up') { $up = $true; break }
        }
    }
    if (-not $up) { return $false }
    $cli0 = (Get-NetAdapter | Where-Object Name -eq 'cli0').InterfaceIndex
    $srv0 = (Get-NetAdapter | Where-Object Name -eq 'srv0').InterfaceIndex
    route delete 10.9.0.1 2>$null | Out-Null
    route add 10.9.0.1 mask 255.255.255.255 0.0.0.0 IF $cli0 metric 1 | Out-Null
    route delete 10.9.0.2 2>$null | Out-Null
    route add 10.9.0.2 mask 255.255.255.255 0.0.0.0 IF $srv0 metric 1 | Out-Null
    for ($i = 0; $i -lt 60; $i++) {
        $p = ping 10.9.0.1 -n 1 -w 1000 2>&1 | Out-String
        if ($p -match 'TTL=\d+') { break }
        Start-Sleep -Milliseconds 500
    }
    return $true
}

for ($n = 1; $n -le $Pairs; $n++) {
    foreach ($arm in @('ours','up')) {
        $exe = if ($arm -eq 'ours') { "$T\ts-tsubasa-tun.exe" } else { "$T\ts-tsubasa-up.exe" }
        if (-not (Start-Rig $exe)) { "AB pair ${n} ${arm}: TUNNEL NOT UP"; continue }
        $out = & "$T\ts-tcpbench.exe" -mode bench -server 10.9.0.1:8080 -bytes 16777216 -pp 50 -probe 64 -conns 1 -timeout 90s 2>&1
        $line = ($out | Select-String 'total:').Line
        $line | Out-File "$T\ts-ab-$arm-$n.txt" -Encoding utf8
        "AB pair ${n} ${arm}: $line"
        # let the 30s FEC reporter cover the bulk, then stash the server/client fec lines
        Start-Sleep -Seconds 31
        $fec = (Get-Content "$T\ts-server.err.log" | Select-String 'fec:' | Select-Object -Last 1) -join ' '
        $fec | Out-File "$T\ts-ab-$arm-$n-fec.txt" -Encoding utf8
        "   server fec: $fec"
    }
}
"AB done."
