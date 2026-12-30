# Checks whether Windows accepts the WinDivert driver, then removes it again.
# The filter matches nothing, so no network traffic is touched. Run as administrator.
param([switch]$DryRun)

$root = Split-Path $PSScriptRoot
$dir = Join-Path $root 'vendor\windivert'
$out = Join-Path $root 'diag'
New-Item -ItemType Directory -Force $out | Out-Null
$log = Join-Path $out 'windivert-load.txt'
function Say($text, $colour = 'Gray') { Write-Host $text -ForegroundColor $colour; Add-Content $log $text -Encoding utf8 }
Set-Content $log "WinDivert load test, $(Get-Date -Format s)" -Encoding utf8

function Get-NetworkState {
    Get-NetAdapter -IncludeHidden | Sort-Object Name | ForEach-Object { "adapter $($_.Name) | $($_.InterfaceDescription)" }
    Get-NetAdapterBinding -AllBindings -IncludeHidden -ErrorAction SilentlyContinue | Sort-Object Name, ComponentID | ForEach-Object { "binding $($_.Name) | $($_.ComponentID) | $($_.Enabled)" }
    Get-NetIPAddress | Sort-Object InterfaceIndex, IPAddress | ForEach-Object { "address $($_.InterfaceAlias) | $($_.IPAddress)" }
    Get-NetRoute -AddressFamily IPv4 | Sort-Object InterfaceIndex, DestinationPrefix | ForEach-Object { "route $($_.InterfaceAlias) | $($_.DestinationPrefix) | $($_.NextHop)" }
}
function Get-Driver { Get-CimInstance Win32_SystemDriver -Filter "Name='WinDivert'" }

$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$expected = @{
    'WinDivert.dll'   = 'C1E060EE19444A259B2162F8AF0F3FE8C4428A1C6F694DCE20DE194AC8D7D9A2'
    'WinDivert64.sys' = '8DA085332782708D8767BCACE5327A6EC7283C17CFB85E40B03CD2323A90DDC2'
}
$wrong = $expected.Keys | Where-Object { (Get-FileHash (Join-Path $dir $_) -ErrorAction SilentlyContinue).Hash -ne $expected[$_] }

if (-not $admin -and -not $DryRun) { Say 'This needs to run as administrator.' Red }
elseif ($wrong) { Say "These files are missing or not the ones we checked: $($wrong -join ', ')" Red }
elseif (Get-Driver) { Say 'Another program already uses WinDivert. Stopping here so nothing breaks.' Yellow }
else {
    $before = Get-NetworkState
    Add-Type -Namespace Probe -Name Native -MemberDefinition @'
[DllImport("kernel32", SetLastError = true, CharSet = CharSet.Unicode)] public static extern IntPtr LoadLibraryW(string path);
[DllImport("WinDivert.dll", SetLastError = true, CharSet = CharSet.Ansi, CallingConvention = CallingConvention.Cdecl)] public static extern IntPtr WinDivertOpen(string filter, int layer, short priority, ulong flags);
[DllImport("WinDivert.dll", SetLastError = true, CallingConvention = CallingConvention.Cdecl)] public static extern bool WinDivertClose(IntPtr handle);
'@
    $started = Get-Date
    try {
        if ([Probe.Native]::LoadLibraryW((Join-Path $dir 'WinDivert.dll')) -eq [IntPtr]::Zero) { throw "WinDivert.dll did not load: error $([Runtime.InteropServices.Marshal]::GetLastWin32Error())" }
        foreach ($layer in @(@{ Id = 0; Name = 'normal traffic' }, @{ Id = 1; Name = 'forwarded traffic' })) {
            $handle = [Probe.Native]::WinDivertOpen('false', $layer.Id, 0, 1)
            $code = [Runtime.InteropServices.Marshal]::GetLastWin32Error()
            if ($handle -eq [IntPtr]-1) {
                Say "Layer for $($layer.Name): REFUSED, error $code, $(([ComponentModel.Win32Exception]$code).Message)" Red
                break
            }
            Say "Layer for $($layer.Name): OK" Green
            [void][Probe.Native]::WinDivertClose($handle)
        }
    }
    catch { Say "Failed: $_" Red }
    finally {
        # Only our own: we stopped earlier if the driver was already there.
        if (Get-Driver) {
            sc.exe stop WinDivert | Out-Null
            Start-Sleep 2
            if (Get-Driver) { sc.exe delete WinDivert | Out-Null; Start-Sleep 1 }
        }
    }
    Say "Driver still present afterwards: $([bool](Get-Driver))"
    $changes = Compare-Object @($before) @(Get-NetworkState)
    if ($changes) { Say 'Network settings that differ (some change by themselves):' Yellow; $changes | ForEach-Object { Say "  $($_.SideIndicator) $($_.InputObject)" } }
    else { Say 'Network settings before and after: identical' Green }
    Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-CodeIntegrity/Operational'; StartTime = $started } -ErrorAction SilentlyContinue |
        Where-Object Message -match 'WinDivert' | ForEach-Object { Say "Windows log $($_.Id): $($_.Message)" }
    Write-Host "`nSaved. Go back to the chat and say it's done." -ForegroundColor Cyan
}
if (-not $DryRun) { Read-Host "`nPress Enter to close this window" }
