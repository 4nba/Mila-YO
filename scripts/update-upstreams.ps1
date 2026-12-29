<#
.SYNOPSIS
    Bootstraps, checks, or updates Mila YO upstream MIT repositories, applies required local patches
    (usque-rs `vendor/h3` + VelaMirel Windows `IP_UNICAST_IF` socket protector), runs tests,
    and builds `dist\milayo.exe`.

.EXAMPLE
    # Prepare patches on a fresh clone / GitHub Actions runner (no git pull, no build)
    .\scripts\update-upstreams.ps1 -PrepareOnly

.EXAMPLE
    # Check if upstream repositories have new commits (read-only)
    .\scripts\update-upstreams.ps1 -CheckOnly

.EXAMPLE
    # Pull latest upstream commits, reapply patches, run clippy + tests, and rebuild dist\milayo.exe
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

$repos = @(
    @{ Name = "VelaMirel";      Url = "https://github.com/FershAni/VelaMirel.git";          Path = (Join-Path $upstreamDir "VelaMirel") },
    @{ Name = "usque-rs";       Url = "https://github.com/FireMasterK/usque-rs.git";        Path = (Join-Path $upstreamDir "usque-rs") },
    @{ Name = "tg-ws-proxy-rs"; Url = "https://github.com/valnesfjord/tg-ws-proxy-rs.git";  Path = (Join-Path $upstreamDir "tg-ws-proxy-rs") }
)

function Ensure-UpstreamsCloned {
    New-Item -ItemType Directory -Force -Path $upstreamDir | Out-Null
    foreach ($repo in $repos) {
        if (-not (Test-Path (Join-Path $repo.Path "Cargo.toml")) -and -not (Test-Path (Join-Path $repo.Path "rust-core\Cargo.toml"))) {
            Write-Host "[$($repo.Name)] cloning from $($repo.Url)..." -ForegroundColor Cyan
            if (Test-Path $repo.Path) { Remove-Item -Recurse -Force $repo.Path }
            git clone --depth 1 $repo.Url $repo.Path
            if ($LASTEXITCODE -ne 0) { throw "git clone failed for $($repo.Name)" }
        }
    }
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

Write-Host "=== Mila YO Upstream Sync ===" -ForegroundColor Cyan
Ensure-UpstreamsCloned

if (-not $PrepareOnly) {
    $updatesAvailable = @()
    foreach ($repo in $repos) {
        Push-Location $repo.Path
        try {
            $branch = (git rev-parse --abbrev-ref HEAD).Trim()
            if ($branch -eq "HEAD") { $branch = "main" }
            $localSha = (git rev-parse --short HEAD).Trim()
            git fetch origin $branch --depth 1 --quiet 2>$null
            $remoteSha = (git rev-parse --short FETCH_HEAD).Trim()

            if ($localSha -eq $remoteSha) {
                Write-Host "[$($repo.Name)] up to date ($branch @ $localSha)" -ForegroundColor Green
            } else {
                Write-Host "[$($repo.Name)] UPDATE AVAILABLE: $localSha -> $remoteSha ($branch)" -ForegroundColor Yellow
                $updatesAvailable += $repo.Name
                if (-not $CheckOnly) {
                    git reset --hard FETCH_HEAD --quiet
                    Write-Host "  Updated $($repo.Name) to $remoteSha" -ForegroundColor Cyan
                }
            }
        } finally {
            Pop-Location
        }
    }

    if ($CheckOnly) {
        if ($updatesAvailable.Count -eq 0) {
            Write-Host "`nAll upstreams are up to date." -ForegroundColor Green
        } else {
            Write-Host "`nUpdates available for: $($updatesAvailable -join ', ')" -ForegroundColor Yellow
            Write-Host "Run .\scripts\update-upstreams.ps1 to apply, test, and rebuild."
        }
        exit 0
    }
}

Ensure-UsqueH3Patch
Ensure-UsqueWindowsProtectPatch
Ensure-VelaWindowsProtectPatch

if ($PrepareOnly) {
    Write-Host "`nUpstreams prepared and patched successfully." -ForegroundColor Green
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
