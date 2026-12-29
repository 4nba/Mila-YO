<#
.SYNOPSIS
    Elevated live smoke test for Windows L3 WARP MASQUE TUN mode (run as Administrator).

.DESCRIPTION
    Starts milayo-cli.exe with --tun --tun-mode masque (auto-registers a WARP MASQUE identity if
    missing), inspects the MilaYO-Masque adapter, addresses, on-link split routes, DNS/NRPT,
    resolves names and fetches HTTPS through the MASQUE tunnel, then kills the CLI process with
    -Force and verifies the guard watchdog removed NRPT/routes. Transcript: dist\masque-tun-admin-smoke.log
#>
[CmdletBinding()]
param(
    [string]$CliExe = (Join-Path (Split-Path -Parent $PSScriptRoot) "target\release\milayo-cli.exe"),
    [string]$LogPath = (Join-Path (Split-Path -Parent $PSScriptRoot) "dist\masque-tun-admin-smoke.log"),
    [int]$ApiPort = 17891,
    [int]$SocksPort = 11808,
    [int]$DnsPort = 11053,
    # SNI blocked by some ISPs (consumer-masque.cloudflareclient.com); www.cloudflare.com works
    # with the same MASQUE endpoint and pinned WARP key.
    [string]$MasqueSni = "www.cloudflare.com",
    [switch]$Http2
)

$ErrorActionPreference = 'Continue'
$work = Join-Path $env:TEMP 'milayo-masque-tun-smoke'
New-Item -ItemType Directory -Force -Path $work | Out-Null
New-Item -ItemType Directory -Force -Path (Split-Path -Parent $LogPath) | Out-Null
$store = Join-Path $work 'autopilot.tsv'
$masqueConfig = Join-Path $work 'masque-config.json'
$guardFile = Join-Path $work 'guard-state.json'
$adapterName = 'MilaYO-Masque'
$api = "http://127.0.0.1:$ApiPort"

$elevated = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
"=== Mila YO MASQUE TUN admin smoke $(Get-Date -Format o) elevated=$elevated ===" | Out-File -FilePath $LogPath -Encoding utf8
function Log([string]$m) { "$(Get-Date -Format 'HH:mm:ss.fff') $m" | Out-File -FilePath $LogPath -Append -Encoding utf8 }
function Cleanup-Global {
    try { Get-DnsClientNrptRule -ErrorAction SilentlyContinue | Where-Object { $_.Comment -eq 'MilaYO' } | Remove-DnsClientNrptRule -Force -ErrorAction SilentlyContinue } catch {}
    foreach ($prefix in '0.0.0.0/1', '128.0.0.0/1') {
        & netsh interface ipv4 delete route "prefix=$prefix" "interface=$adapterName" store=active 2>$null | Out-Null
    }
    foreach ($prefix in '::/1', '8000::/1') {
        & netsh interface ipv6 delete route "prefix=$prefix" "interface=$adapterName" store=active 2>$null | Out-Null
    }
}

if (-not $elevated) { Log "NOT ELEVATED - run this script as Administrator"; exit 1 }
if (-not (Test-Path $CliExe)) { Log "CLI not found: $CliExe"; exit 1 }

Cleanup-Global
Remove-Item $guardFile -ErrorAction SilentlyContinue

$argList = @(
    'run', '--tun', '--tun-mode', 'masque',
    '--masque-sni', $MasqueSni,
    '--tg', 'off', '--no-autopilot',
    '--api', "127.0.0.1:$ApiPort",
    '--socks-port', "$SocksPort",
    '--dns', "127.0.0.1:$DnsPort",
    '--masque-config', $masqueConfig,
    '--store', $store
)
if ($Http2) { $argList += '--masque-http2' }
Log "starting: $CliExe $($argList -join ' ')"
$p = Start-Process -FilePath $CliExe -ArgumentList $argList -PassThru -WindowStyle Hidden `
    -RedirectStandardOutput (Join-Path $work 'out.txt') -RedirectStandardError (Join-Path $work 'err.txt')

$ready = $false
$deadline = (Get-Date).AddSeconds(30)
while ((Get-Date) -lt $deadline) {
    Start-Sleep -Seconds 2
    if ($p.HasExited) { break }
    try {
        $st = Invoke-RestMethod "$api/status" -TimeoutSec 3
        if ($st.tun.running -eq $true) { $ready = $true; break }
    } catch {}
}
Log "cli pid=$($p.Id) exited=$($p.HasExited) tun_ready=$ready"

try {
    $st = Invoke-RestMethod "$api/status" -TimeoutSec 5
    Log ("status: version=$($st.version) tun.running=$($st.tun.running) mode=$($st.tun.mode) transport=$($st.tun.transport) endpoint=$($st.tun.endpoint) adapter=$($st.tun.adapter) adapterIndex=$($st.tun.adapterIndex) physicalIfIndex=$($st.tun.physicalIfIndex) masque.running=$($st.masque.running)")
    Log ("config: ipv4=$($st.tun.ipv4) ipv6=$($st.tun.ipv6) sni=$($st.tun.sni)")
} catch { Log "status ERROR: $($_.Exception.Message)" }

try {
    $ad = Get-NetAdapter -Name $adapterName -ErrorAction Stop
    Log "adapter: name=$($ad.Name) ifIndex=$($ad.ifIndex) status=$($ad.Status) desc=$($ad.InterfaceDescription)"
} catch { Log "adapter NOT FOUND: $($_.Exception.Message)" }
try {
    Get-NetIPAddress -InterfaceAlias $adapterName -ErrorAction Stop | ForEach-Object {
        Log "ip: $($_.IPAddress)/$($_.PrefixLength) family=$($_.AddressFamily) state=$($_.AddressState)"
    }
} catch { Log "ip addresses ERROR: $($_.Exception.Message)" }
try {
    Get-DnsClientServerAddress -InterfaceAlias $adapterName -ErrorAction Stop | ForEach-Object {
        Log "dns[$($_.AddressFamily)]: $($_.ServerAddresses -join ', ')"
    }
} catch { Log "dns servers ERROR: $($_.Exception.Message)" }
try {
    Get-NetRoute -InterfaceAlias $adapterName -ErrorAction Stop | Sort-Object DestinationPrefix | ForEach-Object {
        Log "route: $($_.DestinationPrefix) -> $($_.NextHop) metric=$($_.RouteMetric) store=$($_.Store)"
    }
} catch { Log "routes ERROR: $($_.Exception.Message)" }
try {
    $rules = @(Get-DnsClientNrptRule -ErrorAction SilentlyContinue | Where-Object { $_.Comment -eq 'MilaYO' })
    Log "nrpt rules (Comment=MilaYO): $($rules.Count)"
    foreach ($r in $rules) { Log "nrpt: name=$($r.Name) namespaces=$($r.Namespace -join ',') servers=$($r.NameServers -join ',')" }
} catch { Log "nrpt query ERROR: $($_.Exception.Message)" }

# Wait for the MASQUE session to connect and pass some traffic.
Start-Sleep -Seconds 6
foreach ($dom in 'ya.ru', 'www.youtube.com') {
    try {
        $r = Resolve-DnsName $dom -Type A -DnsOnly -ErrorAction Stop
        $ips = ($r | Where-Object { $_.IPAddress } | Select-Object -ExpandProperty IPAddress) -join ', '
        Log "resolve $dom -> $ips"
    } catch { Log "resolve $dom ERROR: $($_.Exception.Message)" }
}
foreach ($url in 'https://example.com', 'https://www.youtube.com') {
    try {
        $r = Invoke-WebRequest -Uri $url -UseBasicParsing -TimeoutSec 20
        Log "https $url -> status=$($r.StatusCode) bytes=$($r.Content.Length)"
    } catch { Log "https $url ERROR: $($_.Exception.Message)" }
}
try {
    $st = Invoke-RestMethod "$api/status" -TimeoutSec 5
    $rt = $st.tun.router
    Log ("router telemetry: mode=$($st.tun.mode) transport=$($st.tun.transport) tunRxPkts=$($rt.tunRxPkts) tunTxPkts=$($rt.tunTxPkts) tunRxBytes=$($rt.tunRxBytes) tunTxBytes=$($rt.tunTxBytes) warpMode=$($rt.warpMode)")
} catch { Log "status#2 ERROR: $($_.Exception.Message)" }

Log "--- simulating abnormal termination (Stop-Process -Force on CLI; watchdog stays) ---"
if (-not $p.HasExited) { Stop-Process -Id $p.Id -Force }
Start-Sleep -Seconds 4

$nr = @(Get-DnsClientNrptRule -ErrorAction SilentlyContinue | Where-Object { $_.Comment -eq 'MilaYO' })
Log "after kill: nrpt remaining=$($nr.Count)"
$rt2 = @(Get-NetRoute -InterfaceAlias $adapterName -ErrorAction SilentlyContinue | Where-Object { $_.DestinationPrefix -in @('0.0.0.0/1', '128.0.0.0/1', '::/1', '8000::/1') })
Log "after kill: split routes remaining=$($rt2.Count)"
Log "after kill: guard-state exists=$(Test-Path $guardFile)"
Get-Process -Name 'milayo-cli' -ErrorAction SilentlyContinue | ForEach-Object { Log "process: pid=$($_.Id) name=$($_.Name) path=$($_.Path)" }
try {
    $r = Invoke-WebRequest -Uri 'https://example.com' -UseBasicParsing -TimeoutSec 12
    Log "after cleanup https example.com -> status=$($r.StatusCode)"
} catch { Log "after cleanup https example.com ERROR: $($_.Exception.Message)" }

Log "--- out tail ---"
Get-Content (Join-Path $work 'out.txt') -Tail 25 -ErrorAction SilentlyContinue | ForEach-Object { Log "out: $_" }
Log "--- err tail ---"
Get-Content (Join-Path $work 'err.txt') -Tail 10 -ErrorAction SilentlyContinue | ForEach-Object { Log "err: $_" }

Cleanup-Global
$left = @(Get-NetRoute -InterfaceAlias $adapterName -ErrorAction SilentlyContinue | Where-Object { $_.DestinationPrefix -in @('0.0.0.0/1', '128.0.0.0/1', '::/1', '8000::/1') })
Log "fallback cleanup done; leftover routes=$($left.Count)"
"=== DONE ===" | Out-File -FilePath $LogPath -Append -Encoding utf8
