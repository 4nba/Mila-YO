<#
.SYNOPSIS
    Elevated live smoke test for Windows L3 Wintun mode (run as Administrator).

.DESCRIPTION
    Starts milayo-cli.exe in TUN DPI mode, inspects adapter/IPs/DNS/routes/NRPT/traffic,
    then kills the process with -Force to verify the guard watchdog removes NRPT + routes
    and restores connectivity. Writes a transcript to dist\tun-admin-smoke.log.
#>
[CmdletBinding()]
param(
    [string]$CliExe = (Join-Path (Split-Path -Parent $PSScriptRoot) "target\release\milayo-cli.exe"),
    [string]$LogPath = (Join-Path (Split-Path -Parent $PSScriptRoot) "dist\tun-admin-smoke.log"),
    [int]$ApiPort = 17891,
    [int]$SocksPort = 11808,
    [int]$DnsPort = 11053
)

$ErrorActionPreference = 'Continue'
$work = Join-Path $env:TEMP 'milayo-tun-smoke'
New-Item -ItemType Directory -Force -Path $work | Out-Null
New-Item -ItemType Directory -Force -Path (Split-Path -Parent $LogPath) | Out-Null
$store = Join-Path $work 'autopilot.tsv'
$guardFile = Join-Path $work 'guard-state.json'
$api = "http://127.0.0.1:$ApiPort"

$elevated = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
"=== Mila YO TUN admin smoke $(Get-Date -Format o) elevated=$elevated ===" | Out-File -FilePath $LogPath -Encoding utf8
function Log([string]$m) { "$(Get-Date -Format 'HH:mm:ss.fff') $m" | Out-File -FilePath $LogPath -Append -Encoding utf8 }
function Cleanup-Global {
    try { Get-DnsClientNrptRule -ErrorAction SilentlyContinue | Where-Object { $_.Comment -eq 'MilaYO' } | Remove-DnsClientNrptRule -Force -ErrorAction SilentlyContinue } catch {}
    foreach ($prefix in '0.0.0.0/1', '128.0.0.0/1', '192.0.2.3/32') {
        & netsh interface ipv4 delete route "prefix=$prefix" "interface=MilaYO" store=active 2>$null | Out-Null
    }
    foreach ($prefix in '::/1', '8000::/1', '2001:db8:1111::3/128') {
        & netsh interface ipv6 delete route "prefix=$prefix" "interface=MilaYO" store=active 2>$null | Out-Null
    }
}

if (-not $elevated) { Log "NOT ELEVATED - run this script as Administrator"; exit 1 }
if (-not (Test-Path $CliExe)) { Log "CLI not found: $CliExe"; exit 1 }

Cleanup-Global
Remove-Item $guardFile -ErrorAction SilentlyContinue

$argList = @(
    'run', '--tun', '--tun-mode', 'dpi',
    '--tg', 'off', '--no-autopilot',
    '--api', "127.0.0.1:$ApiPort",
    '--socks-port', "$SocksPort",
    '--dns', "127.0.0.1:$DnsPort",
    '--store', $store
)
Log "starting: $CliExe $($argList -join ' ')"
$p = Start-Process -FilePath $CliExe -ArgumentList $argList -PassThru -WindowStyle Hidden `
    -RedirectStandardOutput (Join-Path $work 'out.txt') -RedirectStandardError (Join-Path $work 'err.txt')
Start-Sleep -Seconds 6
Log "cli pid=$($p.Id) exited=$($p.HasExited)"

try {
    $st = Invoke-RestMethod "$api/status" -TimeoutSec 5
    Log ("status: version=$($st.version) tun.running=$($st.tun.running) adapter=$($st.tun.adapter) adapterIndex=$($st.tun.adapterIndex) physicalIfIndex=$($st.tun.physicalIfIndex) mode=$($st.tun.mode)")
} catch { Log "status ERROR: $($_.Exception.Message)" }

try {
    $ad = Get-NetAdapter -Name 'MilaYO' -ErrorAction Stop
    Log "adapter: name=$($ad.Name) ifIndex=$($ad.ifIndex) status=$($ad.Status) desc=$($ad.InterfaceDescription)"
} catch { Log "adapter NOT FOUND: $($_.Exception.Message)" }
try {
    Get-NetIPAddress -InterfaceAlias 'MilaYO' -ErrorAction Stop | ForEach-Object {
        Log "ip: $($_.IPAddress)/$($_.PrefixLength) family=$($_.AddressFamily)"
    }
} catch { Log "ip addresses ERROR: $($_.Exception.Message)" }
try {
    Get-DnsClientServerAddress -InterfaceAlias 'MilaYO' -ErrorAction Stop | ForEach-Object {
        Log "dns[$($_.AddressFamily)]: $($_.ServerAddresses -join ', ')"
    }
} catch { Log "dns servers ERROR: $($_.Exception.Message)" }
try {
    Get-NetRoute -InterfaceAlias 'MilaYO' -ErrorAction Stop | Sort-Object DestinationPrefix | ForEach-Object {
        Log "route: $($_.DestinationPrefix) -> $($_.NextHop) metric=$($_.RouteMetric) store=$($_.Store)"
    }
} catch { Log "routes ERROR: $($_.Exception.Message)" }
try {
    $rules = @(Get-DnsClientNrptRule -ErrorAction SilentlyContinue | Where-Object { $_.Comment -eq 'MilaYO' })
    Log "nrpt rules (Comment=MilaYO): $($rules.Count)"
    foreach ($r in $rules) { Log "nrpt: name=$($r.Name) namespaces=$($r.Namespace -join ',') servers=$($r.NameServers -join ',')" }
} catch { Log "nrpt query ERROR: $($_.Exception.Message)" }

foreach ($dom in 'ya.ru', 'www.youtube.com', 'chatgpt.com') {
    try {
        $r = Resolve-DnsName $dom -Type A -DnsOnly -ErrorAction Stop
        $ips = ($r | Where-Object { $_.IPAddress } | Select-Object -ExpandProperty IPAddress) -join ', '
        Log "resolve $dom -> $ips"
    } catch { Log "resolve $dom ERROR: $($_.Exception.Message)" }
}
try {
    $r = Invoke-WebRequest -Uri 'https://example.com' -UseBasicParsing -TimeoutSec 12
    Log "https example.com -> status=$($r.StatusCode) bytes=$($r.Content.Length)"
} catch { Log "https example.com ERROR: $($_.Exception.Message)" }
try {
    $r = Invoke-WebRequest -Uri 'https://www.youtube.com' -UseBasicParsing -TimeoutSec 15
    Log "https www.youtube.com -> status=$($r.StatusCode) bytes=$($r.Content.Length)"
} catch { Log "https www.youtube.com ERROR: $($_.Exception.Message)" }

try {
    $st = Invoke-RestMethod "$api/status" -TimeoutSec 5
    $rt = $st.tun.router
    Log ("router telemetry: dnsQueries=$($rt.dnsQueries) dnsCacheHits=$($rt.dnsCacheHits) activeTcpFlows=$($rt.activeTcpFlows) tunRxPkts=$($rt.tunRxPkts) tunTxPkts=$($rt.tunTxPkts) warpMode=$($rt.warpMode)")
} catch { Log "status#2 ERROR: $($_.Exception.Message)" }

Log "--- simulating abnormal termination (Stop-Process -Force on CLI; watchdog stays) ---"
if (-not $p.HasExited) { Stop-Process -Id $p.Id -Force }
Start-Sleep -Seconds 4

$nr = @(Get-DnsClientNrptRule -ErrorAction SilentlyContinue | Where-Object { $_.Comment -eq 'MilaYO' })
Log "after kill: nrpt remaining=$($nr.Count)"
$rt2 = @(Get-NetRoute -InterfaceAlias 'MilaYO' -ErrorAction SilentlyContinue | Where-Object { $_.DestinationPrefix -in @('0.0.0.0/1', '128.0.0.0/1', '::/1', '8000::/1', '192.0.2.3/32', '2001:db8:1111::3/128') })
Log "after kill: split/dns routes remaining=$($rt2.Count)"
Log "after kill: guard-state exists=$(Test-Path $guardFile)"
Get-Process -Name 'milayo-cli', 'MilaYO' -ErrorAction SilentlyContinue | ForEach-Object { Log "process: pid=$($_.Id) name=$($_.Name) path=$($_.Path)" }

try {
    $r = Invoke-WebRequest -Uri 'https://example.com' -UseBasicParsing -TimeoutSec 12
    Log "after cleanup https example.com -> status=$($r.StatusCode)"
} catch { Log "after cleanup https example.com ERROR: $($_.Exception.Message)" }

Log "--- stderr tail ---"
Get-Content (Join-Path $work 'err.txt') -Tail 25 -ErrorAction SilentlyContinue | ForEach-Object { Log "stderr: $_" }

Cleanup-Global
$left = @(Get-NetRoute -InterfaceAlias 'MilaYO' -ErrorAction SilentlyContinue | Where-Object { $_.DestinationPrefix -in @('0.0.0.0/1', '128.0.0.0/1', '::/1', '8000::/1') })
Log "fallback cleanup done; leftover routes=$($left.Count)"
"=== DONE ===" | Out-File -FilePath $LogPath -Append -Encoding utf8
