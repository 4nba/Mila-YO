<#
.SYNOPSIS
    Bootstraps, checks, or updates Mila YO upstream MIT repositories pinned to exact commits
    (scripts\upstream-pins.json), applies required local patches (usque-rs `vendor/h3` +
    Windows `IP_UNICAST_IF` socket protectors), runs clippy + tests, and builds milayo-cli.exe.

.EXAMPLE
    # Prepare patched upstreams at the pinned commits on a fresh clone / CI runner (no build)
    .\scripts\update-upstreams.ps1 -PrepareOnly

.EXAMPLE
    # Read-only status: local HEAD vs pinned SHA vs upstream default branch
    .\scripts\update-upstreams.ps1 -CheckOnly

.EXAMPLE
    # Sync to pinned commits, reapply patches, run clippy + tests, rebuild milayo-cli.exe
    .\scripts\update-upstreams.ps1
#>
[CmdletBinding()]
param(
    [switch]$PrepareOnly,
    [switch]$CheckOnly,
    [switch]$SkipReleaseBuild
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$upstreamDir = Join-Path $root "upstream"
$patchesDir = Join-Path $root "patches"
$pinsFile = Join-Path $PSScriptRoot "upstream-pins.json"

if (-not (Test-Path $pinsFile)) {
    throw "Missing required upstream pin file: $pinsFile"
}
$pins = Get-Content -Raw -Encoding UTF8 $pinsFile | ConvertFrom-Json
$repos = @()
foreach ($r in $pins.repos) {
    $repos += @{
        Name = [string]$r.name
        Url  = [string]$r.url
        Sha  = ([string]$r.sha).ToLowerInvariant()
        Path = (Join-Path $upstreamDir ([string]$r.name))
    }
}

function Invoke-Git {
    param([string]$RepoPath, [Parameter(ValueFromRemainingArguments = $true)][string[]]$GitArgs)
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $out = & git -C $RepoPath @GitArgs 2>&1
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prevEap
    }
    if ($code -ne 0) {
        throw "git -C $RepoPath $($GitArgs -join ' ') failed: $($out -join [Environment]::NewLine)"
    }
    return $out
}

function Test-GitRepo {
    param([string]$RepoPath)
    return (Test-Path (Join-Path $RepoPath ".git"))
}

function Ensure-UpstreamAtPin {
    param($Repo)

    if (-not (Test-GitRepo $Repo.Path)) {
        Write-Host "[$($Repo.Name)] cloning $($Repo.Url)..." -ForegroundColor Cyan
        if (Test-Path $Repo.Path) { Remove-Item -Recurse -Force $Repo.Path }
        New-Item -ItemType Directory -Force -Path $Repo.Path | Out-Null
        Invoke-Git $Repo.Path "init" "--quiet" | Out-Null
        Invoke-Git $Repo.Path "remote" "add" "origin" $Repo.Url | Out-Null
    } else {
        $origin = (Invoke-Git $Repo.Path "remote" "get-url" "origin" | Select-Object -First 1).ToString().Trim()
        if ($origin -ne $Repo.Url) {
            Invoke-Git $Repo.Path "remote" "set-url" "origin" $Repo.Url | Out-Null
        }
    }

    $head = ""
    try { $head = ((Invoke-Git $Repo.Path "rev-parse" "HEAD") | Select-Object -First 1).ToString().Trim().ToLowerInvariant() } catch { $head = "" }
    if ($head -ne $Repo.Sha) {
        Write-Host "[$($Repo.Name)] checking out pinned commit $($Repo.Sha.Substring(0, 12))..." -ForegroundColor Yellow
        try {
            Invoke-Git $Repo.Path "fetch" "--depth" "1" "origin" $Repo.Sha | Out-Null
        } catch {
            throw "[$($Repo.Name)] failed to fetch pinned commit $($Repo.Sha): $_"
        }
        Invoke-Git $Repo.Path "checkout" "--force" "--detach" "FETCH_HEAD" | Out-Null
        Invoke-Git $Repo.Path "reset" "--hard" $Repo.Sha | Out-Null
    }
    $actual = ((Invoke-Git $Repo.Path "rev-parse" "HEAD") | Select-Object -First 1).ToString().Trim().ToLowerInvariant()
    if ($actual -ne $Repo.Sha) {
        throw "[$($Repo.Name)] HEAD $actual does not match pinned SHA $($Repo.Sha)"
    }
    Write-Host "[$($Repo.Name)] pinned at $($Repo.Sha.Substring(0, 12))" -ForegroundColor Green
}

function Ensure-UsqueH3Patch {
    $usqueRoot = Join-Path $upstreamDir "usque-rs"
    $extRs = Join-Path $usqueRoot "vendor\h3\src\ext.rs"
    if (-not (Test-Path $extRs)) {
        $src = Get-ChildItem "$env:USERPROFILE\.cargo\registry\src\*\h3-0.0.8" -ErrorAction SilentlyContinue | Select-Object -First 1
        if (-not $src) {
            Write-Host "  Fetching h3-0.0.8 from crates.io..." -ForegroundColor Yellow
            $tmpTgz = Join-Path $env:TEMP "h3-0.0.8.crate"
            $tmpDir = Join-Path $env:TEMP "h3-0.0.8-extract"
            if (Test-Path $tmpDir) { Remove-Item -Recurse -Force $tmpDir }
            New-Item -ItemType Directory -Force -Path $tmpDir | Out-Null
            Invoke-WebRequest -Uri "https://static.crates.io/crates/h3/h3-0.0.8.crate" -OutFile $tmpTgz
            tar -xzf $tmpTgz -C $tmpDir
            $src = Get-Item (Join-Path $tmpDir "h3-0.0.8")
        }
        $out = Join-Path $usqueRoot "vendor\h3"
        if (Test-Path $out) { Remove-Item -Recurse -Force $out }
        Copy-Item -Recurse -Force $src.FullName $out
    }
    $content = Get-Content -Raw -Encoding UTF8 $extRs
    if ($content -notmatch "CF_CONNECT_IP") {
        Write-Host "  Applying CF_CONNECT_IP patch to upstream/usque-rs/vendor/h3/src/ext.rs..." -ForegroundColor Yellow
        $content = $content -replace 'pub const CONNECT_UDP: Protocol = Protocol\(ProtocolInner::ConnectUdp\);',
            "pub const CONNECT_UDP: Protocol = Protocol(ProtocolInner::ConnectUdp);`r`n    /// Cloudflare MASQUE CONNECT-IP protocol`r`n    pub const CF_CONNECT_IP: Protocol = Protocol(ProtocolInner::CfConnectIp);"
        $content = $content -replace 'ProtocolInner::ConnectUdp => "connect-udp",',
            "ProtocolInner::ConnectUdp => `"connect-udp`",`r`n            ProtocolInner::CfConnectIp => `"cf-connect-ip`","
        $content = $content -replace 'enum ProtocolInner \{\r?\n    WebTransport,\r?\n    ConnectUdp,\r?\n\}',
            "enum ProtocolInner {`r`n    WebTransport,`r`n    ConnectUdp,`r`n    CfConnectIp,`r`n}"
        $content = $content -replace '"connect-udp" => Ok\(Self\(ProtocolInner::ConnectUdp\)\),',
            "`"connect-udp`" => Ok(Self(ProtocolInner::ConnectUdp)),`r`n            `"cf-connect-ip`" => Ok(Self(ProtocolInner::CfConnectIp)),"
        Set-Content -Path $extRs -Value $content -Encoding UTF8 -NoNewline
        if ((Get-Content -Raw -Encoding UTF8 $extRs) -notmatch "CF_CONNECT_IP") {
            throw "Failed to apply CF_CONNECT_IP patch to $extRs"
        }
    }
}

function Ensure-UsqueWindowsProtectPatch {
    $usqueRoot = Join-Path $upstreamDir "usque-rs"
    $patchFile = Join-Path $patchesDir "usque-windows-protect.patch"
    if (-not (Test-Path $patchFile)) {
        throw "Missing required patch file: $patchFile"
    }
    $libRs = Join-Path $usqueRoot "crates\usque-masque\src\lib.rs"
    $libContent = Get-Content -Raw -Encoding UTF8 $libRs
    if ($libContent -match "set_win_socket_protector") {
        Write-Host "  [usque-rs] Windows socket protector patch already applied." -ForegroundColor Green
        return
    }
    Write-Host "  Applying patches/usque-windows-protect.patch to upstream/usque-rs..." -ForegroundColor Yellow
    git -C $usqueRoot apply --whitespace=nowarn $patchFile
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to apply patches/usque-windows-protect.patch to usque-rs"
    }
}

function Ensure-UsqueH2FlowControlPatch {
    $usqueRoot = Join-Path $upstreamDir "usque-rs"
    $patchFile = Join-Path $patchesDir "usque-h2-flow-control.patch"
    if (-not (Test-Path $patchFile)) {
        throw "Missing required patch file: $patchFile"
    }
    $h2Rs = Join-Path $usqueRoot "crates\usque-masque\src\h2.rs"
    $h2Content = Get-Content -Raw -Encoding UTF8 $h2Rs
    if ($h2Content -match "release_capacity") {
        Write-Host "  [usque-rs] HTTP/2 flow-control patch already applied." -ForegroundColor Green
        return
    }
    Write-Host "  Applying patches/usque-h2-flow-control.patch to upstream/usque-rs..." -ForegroundColor Yellow
    git -C $usqueRoot apply --whitespace=nowarn $patchFile
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to apply patches/usque-h2-flow-control.patch to usque-rs"
    }
}

function Ensure-VelaWindowsProtectPatch {
    $velaRoot = Join-Path $upstreamDir "VelaMirel"
    $patchFile = Join-Path $patchesDir "vela-windows-protect.patch"
    if (-not (Test-Path $patchFile)) {
        throw "Missing required patch file: $patchFile"
    }
    $sysRs = Join-Path $velaRoot "rust-core\crates\vela-dpi\src\sys.rs"
    $sysContent = Get-Content -Raw -Encoding UTF8 $sysRs
    if ($sysContent -match "set_win_socket_protector") {
        Write-Host "  [VelaMirel] Windows socket protector patch already applied." -ForegroundColor Green
        return
    }
    Write-Host "  Applying patches/vela-windows-protect.patch to upstream/VelaMirel..." -ForegroundColor Yellow
    git -C $velaRoot apply --whitespace=nowarn $patchFile
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to apply patches/vela-windows-protect.patch to VelaMirel"
    }
}

function Ensure-VelaAiDnsMagicDnsFirstPatch {
    $velaRoot = Join-Path $upstreamDir "VelaMirel"
    $patchFile = Join-Path $patchesDir "vela-ai-dns-magicdns-first.patch"
    if (-not (Test-Path $patchFile)) {
        throw "Missing required patch file: $patchFile"
    }
    $resRs = Join-Path $velaRoot "rust-core\crates\vela-dns\src\resolver.rs"
    $resContent = Get-Content -Raw -Encoding UTF8 $resRs
    if ($resContent -match "bezmezhau \(DoT\)") {
        Write-Host "  [VelaMirel] AI DNS MagicDNS-first cascade patch already applied." -ForegroundColor Green
        return
    }
    Write-Host "  Applying patches/vela-ai-dns-magicdns-first.patch to upstream/VelaMirel..." -ForegroundColor Yellow
    git -C $velaRoot apply --whitespace=nowarn $patchFile
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to apply patches/vela-ai-dns-magicdns-first.patch to VelaMirel"
    }
}

function Ensure-VelaAiDomainsExpandPatch {
    $velaRoot = Join-Path $upstreamDir "VelaMirel"
    $patchFile = Join-Path $patchesDir "vela-ai-domains-expand.patch"
    if (-not (Test-Path $patchFile)) {
        throw "Missing required patch file: $patchFile"
    }
    $libRs = Join-Path $velaRoot "rust-core\crates\vela-dns\src\lib.rs"
    $libContent = Get-Content -Raw -Encoding UTF8 $libRs
    if ($libContent -match "cloudcode-pa\.googleapis\.com") {
        Write-Host "  [VelaMirel] AI Smart-DNS domain expansion patch already applied." -ForegroundColor Green
        return
    }
    Write-Host "  Applying patches/vela-ai-domains-expand.patch to upstream/VelaMirel..." -ForegroundColor Yellow
    git -C $velaRoot apply --whitespace=nowarn $patchFile
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to apply patches/vela-ai-domains-expand.patch to VelaMirel"
    }
}

function Ensure-VelaTunAiSniFallbackPatch {
    $velaRoot = Join-Path $upstreamDir "VelaMirel"
    $patchFile = Join-Path $patchesDir "vela-tun-ai-sni-fallback.patch"
    if (-not (Test-Path $patchFile)) {
        throw "Missing required patch file: $patchFile"
    }
    $tcpRs = Join-Path $velaRoot "rust-core\crates\vela-tun\src\tcp_stack.rs"
    $tcpContent = Get-Content -Raw -Encoding UTF8 $tcpRs
    if ($tcpContent -match "AI domains resolved by a browser") {
        Write-Host "  [VelaMirel] vela-tun AI SNI-proxy SNI fallback patch already applied." -ForegroundColor Green
        return
    }
    Write-Host "  Applying patches/vela-tun-ai-sni-fallback.patch to upstream/VelaMirel..." -ForegroundColor Yellow
    git -C $velaRoot apply --whitespace=nowarn $patchFile
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to apply patches/vela-tun-ai-sni-fallback.patch to VelaMirel"
    }
}

function Ensure-VelaTunRuDirectBypassPatch {
    $velaRoot = Join-Path $upstreamDir "VelaMirel"
    $patchFile = Join-Path $patchesDir "vela-tun-ru-direct-bypass.patch"
    if (-not (Test-Path $patchFile)) {
        throw "Missing required patch file: $patchFile"
    }
    $tcpRs = Join-Path $velaRoot "rust-core\crates\vela-tun\src\tcp_stack.rs"
    $tcpContent = Get-Content -Raw -Encoding UTF8 $tcpRs
    if ($tcpContent -match "is_russian_domestic_direct_domain\(sni\)") {
        Write-Host "  [VelaMirel] vela-tun Russian domestic direct-bypass patch already applied." -ForegroundColor Green
        return
    }
    Write-Host "  Applying patches/vela-tun-ru-direct-bypass.patch to upstream/VelaMirel..." -ForegroundColor Yellow
    git -C $velaRoot apply --whitespace=nowarn $patchFile
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to apply patches/vela-tun-ru-direct-bypass.patch to VelaMirel"
    }
}

Write-Host "=== Mila YO Upstream Sync (pinned SHAs) ===" -ForegroundColor Cyan

if ($CheckOnly) {
    foreach ($repo in $repos) {
        if (-not (Test-GitRepo $repo.Path)) {
            Write-Host "[$($repo.Name)] NOT CLONED (pin $($repo.Sha.Substring(0, 12)))" -ForegroundColor Yellow
            continue
        }
        $head = ((Invoke-Git $repo.Path "rev-parse" "HEAD") | Select-Object -First 1).ToString().Trim().ToLowerInvariant()
        $remoteLine = (& git ls-remote $repo.Url HEAD 2>$null | Select-Object -First 1)
        $remote = if ($remoteLine) { ($remoteLine.ToString() -split '\s+')[0].ToLowerInvariant() } else { "unknown" }
        $headNote = if ($head -eq $repo.Sha) { "local=pinned" } else { "local=$($head.Substring(0, 12)) differs from pinned=$($repo.Sha.Substring(0, 12))" }
        $remoteNote = if ($remote -eq $repo.Sha) { "upstream HEAD = pinned" } else { "upstream HEAD $($remote.Substring(0, 12)) differs from pinned (review & bump scripts/upstream-pins.json deliberately)" }
        Write-Host "[$($repo.Name)] $headNote; $remoteNote"
    }
    exit 0
}

foreach ($repo in $repos) {
    Ensure-UpstreamAtPin $repo
}

Ensure-UsqueH3Patch
Ensure-UsqueWindowsProtectPatch
Ensure-UsqueH2FlowControlPatch
Ensure-VelaWindowsProtectPatch
Ensure-VelaAiDnsMagicDnsFirstPatch
Ensure-VelaAiDomainsExpandPatch
Ensure-VelaTunAiSniFallbackPatch
Ensure-VelaTunRuDirectBypassPatch

if ($PrepareOnly) {
    Write-Host "`nUpstreams prepared at pinned commits and patched successfully." -ForegroundColor Green
    exit 0
}

Push-Location $root
try {
    Write-Host "`n=== Running clippy & workspace tests ===" -ForegroundColor Cyan
    cargo clippy -p milayo-core -p milayo-cli --all-targets -- -D warnings
    if ($LASTEXITCODE -ne 0) { throw "clippy failed" }

    cargo test --workspace
    if ($LASTEXITCODE -ne 0) {
        throw "cargo test --workspace failed after upstream update! Check API changes before shipping."
    }

    if (-not $SkipReleaseBuild) {
        Write-Host "`n=== Building release milayo-cli.exe ===" -ForegroundColor Cyan
        cargo build --release -p milayo-cli
        if ($LASTEXITCODE -ne 0) { throw "cargo build --release failed" }
        $distDir = Join-Path $root "dist"
        New-Item -ItemType Directory -Force -Path $distDir | Out-Null
        Copy-Item -Force (Join-Path $root "target\release\milayo-cli.exe") (Join-Path $distDir "milayo-cli.exe")
        $sizeMb = [math]::Round((Get-Item (Join-Path $distDir "milayo-cli.exe")).Length / 1MB, 2)
        Write-Host "`nBuilt & staged: $distDir\milayo-cli.exe ($sizeMb MB)" -ForegroundColor Green
    }
} finally {
    Pop-Location
}
