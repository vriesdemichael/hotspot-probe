# Records how Windows handles hotspot traffic for a short time, using the built-in pktmon.
# Run as administrator while the hotspot is on. Writes to ..\diag. Changes no settings.
param([int]$Seconds = 45, [string]$TestAddress = '1.1.1.1')

$out = Join-Path (Split-Path $PSScriptRoot) 'diag'
New-Item -ItemType Directory -Force $out | Out-Null
$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$hotspot = Get-NetIPAddress -IPAddress 192.168.137.1 -ErrorAction SilentlyContinue

if (-not $admin) { Write-Host 'This needs to run as administrator.' -ForegroundColor Red }
elseif (-not $hotspot) { Write-Host 'The hotspot is not on. Start hotspot-probe first.' -ForegroundColor Red }
else {
    # Only the first 128 bytes of each packet, and only hotspot traffic plus one test address.
    $etl = Join-Path $out 'hotspot.etl'
    try {
        pktmon stop | Out-Null
        pktmon filter remove | Out-Null
        pktmon filter add Hotspot -i 192.168.137.0/24 | Out-Null
        pktmon filter add TestAddress -i $TestAddress | Out-Null
        netstat -s -p ip | Out-File "$out\ip-before.txt" -Encoding utf8
        pktmon start --capture --comp all --pkt-size 128 --file-name $etl --file-size 64 | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'pktmon could not start.' }

        Write-Host "`nRecording for $Seconds seconds. On the phone, with mobile data off, open:" -ForegroundColor Cyan
        Write-Host "`n    http://$TestAddress`n    http://example.com`n"
        Write-Host 'They will probably fail to load. That is what this records.'
        for ($i = $Seconds; $i -gt 0; $i--) { Write-Host -NoNewline "`r  $i seconds left   "; Start-Sleep 1 }
        Write-Host "`r  Done recording.      "
    }
    catch { Write-Host "Failed: $_" -ForegroundColor Red }
    finally {
        pktmon list --all --include-hidden 2>&1 | Out-File "$out\components.txt" -Encoding utf8
        pktmon counters --type all --include-hidden --drop-reason 2>&1 | Out-File "$out\counters.txt" -Encoding utf8
        pktmon stop | Out-Null
        pktmon filter remove | Out-Null
        netstat -s -p ip | Out-File "$out\ip-after.txt" -Encoding utf8
    }
    if (Test-Path $etl) {
        pktmon etl2txt $etl --out "$out\packets.txt" --timestamp --metadata | Out-Null
        pktmon etl2pcap $etl --out "$out\packets.pcapng" | Out-Null
    }
    pktmon unload | Out-Null

    # Which connection does Windows think it is sharing, and with which?
    & {
        try {
            $share = New-Object -ComObject HNetCfg.HNetShare
            foreach ($c in $share.EnumEveryConnection) {
                $p = $share.NetConnectionProps.Invoke($c)
                $cfg = $share.INetSharingConfigurationForINetConnection.Invoke($c)
                '{0} | {1} | sharing={2} role={3}' -f $p.Name, $p.DeviceName, $cfg.SharingEnabled, @('public', 'private')[$cfg.SharingConnectionType]
            }
        } catch { "sharing roles unavailable: $_" }
        Get-NetIPInterface -AddressFamily IPv4 -IncludeAllCompartments | Format-Table InterfaceAlias, ifIndex, CompartmentId, Forwarding, WeakHostSend, WeakHostReceive, InterfaceMetric, ConnectionState -AutoSize | Out-String -Width 200
        Get-NetRoute -AddressFamily IPv4 -IncludeAllCompartments | Format-Table DestinationPrefix, NextHop, InterfaceAlias, CompartmentId, RouteMetric -AutoSize | Out-String -Width 200
    } | Out-File "$out\sharing.txt" -Encoding utf8
    Write-Host "`nSaved. Go back to the chat and say it's done." -ForegroundColor Green
}
Read-Host "`nPress Enter to close this window"
