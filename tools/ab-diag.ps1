# A/B cold-start rounds with per-round residual-loss diagnostics.
# ours (ts-tsubasa-tun) vs upstream (ts-tsubasa-up), packet+FEC on arm.
# Each round: kill all, fresh wire/server/client/serve, /32 routes by name, ping warm,
# snapshot adapter+TCP stats, bench 16MiB, snapshot again, diff, wait 31s for FEC report.
# Outputs: ts-abdiag-<arm>-<n>.txt (totals+diffs), ts-abdiag-<arm>-<n>-bench.txt (full bench),
#          ts-abdiag-<arm>-<n>-fec.txt (server fec line + wire log tail)
param(
    [Parameter(Mandatory=$true)][int]$Pairs = 6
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

function Get-AdaptSnap {
    $h = @{}
    foreach ($name in @('cli0','srv0')) {
        $s = Get-NetAdapterStatistics -Name $name -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($s) {
            $h[$name] = [pscustomobject]@{
                RecvPkts   = [long]$s.ReceivedPackets
                RecvDrop   = [long]$s.ReceivedDiscardedPackets
                RecvErr    = [long]$s.ReceivedErrors
                SendPkts   = [long]$s.OutboundPackets
                SendDrop   = [long]$s.OutboundDiscardedPackets
            }
        }
    }
    return $h
}

function Get-TcpSnap {
    # netstat -s can hang for minutes on a table full of TIME_WAITs; give it 25s.
    $j = Start-Job { netstat -s -p TCP 2>&1 | Out-String }
    if (-not (Wait-Job $j -Timeout 25)) { Stop-Job $j; Remove-Job $j -Force; return [pscustomobject]@{Recv=-1;Sent=-1;Retx=-1;FailConn=-1} }
    $txt = Receive-Job $j; Remove-Job $j -Force
    $g = {
        param($pat)
        $m = [regex]::Match($txt, $pat)
        if ($m.Success) { [long]$m.Groups[1].Value } else { -1 }
    }
    return [pscustomobject]@{
        Recv   = & $g 'Segments Received\s*=\s*(\d+)'
        Sent   = & $g 'Segments Sent\s*=\s*(\d+)'
        Retx   = & $g 'Segments Retransmitted\s*=\s*(\d+)'
        FailConn = & $g 'Failed Connection Attempts\s*=\s*(\d+)'
    }
}

for ($n = 1; $n -le $Pairs; $n++) {
    foreach ($arm in @('ours','up')) {
        $exe = if ($arm -eq 'ours') { "$T\ts-tsubasa-tun.exe" } else { "$T\ts-tsubasa-up.exe" }
        if (-not (Start-Rig $exe)) { "ABDIAG pair ${n} ${arm}: TUNNEL NOT UP"; continue }
        $preA = Get-AdaptSnap
        $preT = Get-TcpSnap
        $out = & "$T\ts-tcpbench.exe" -mode bench -server 10.9.0.1:8080 -bytes 16777216 -pp 50 -probe 64 -conns 1 -timeout 90s 2>&1
        $out | Out-File "$T\ts-abdiag-$arm-$n-bench.txt" -Encoding utf8
        $line = ($out | Select-String 'total:').Line
        $postA = Get-AdaptSnap
        $postT = Get-TcpSnap
        $sb = New-Object System.Text.StringBuilder
        [void]$sb.AppendLine("pair=$n arm=$arm")
        [void]$sb.AppendLine("bench: $line")
        foreach ($name in @('cli0','srv0')) {
            if ($preA[$name] -and $postA[$name]) {
                $a = $preA[$name]; $b = $postA[$name]
                [void]$sb.AppendLine(("{0}: recv dPackets={1} dDrop={2} dErr={3} | send dPackets={4} dDrop={5}" -f $name, ($b.RecvPkts-$a.RecvPkts), ($b.RecvDrop-$a.RecvDrop), ($b.RecvErr-$a.RecvErr), ($b.SendPkts-$a.SendPkts), ($b.SendDrop-$a.SendDrop)))
            }
        }
        [void]$sb.AppendLine(("tcp: dRecv={0} dSent={1} dRetx={2} dFailConn={3}" -f ($postT.Recv-$preT.Recv), ($postT.Sent-$preT.Sent), ($postT.Retx-$preT.Retx), ($postT.FailConn-$preT.FailConn)))
        $sb.ToString() | Out-File "$T\ts-abdiag-$arm-$n.txt" -Encoding utf8
        "ABDIAG pair ${n} ${arm}: $line"
        # let the 30s FEC reporter cover the bulk, then stash fec + wire tail
        Start-Sleep -Seconds 31
        $fec = (Get-Content "$T\ts-server.err.log" | Select-String 'fec:' | Select-Object -Last 1) -join ' '
        $wire = (Get-Content "$T\ts-wire.err.log" -Tail 6 -ErrorAction SilentlyContinue) -join "`n"
        $cliFec = (Get-Content "$T\ts-client.err.log" | Select-String 'fec:' | Select-Object -Last 1) -join ' '
        ("server fec: $fec`nclient fec: $cliFec`nwire tail:`n$wire") | Out-File "$T\ts-abdiag-$arm-$n-fec.txt" -Encoding utf8
        "   server fec: $fec"
    }
}
"ABDIAG done."