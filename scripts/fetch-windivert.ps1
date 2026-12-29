<#
.SYNOPSIS
    Downloads the official WinDivert 2.2.2-A x64 runtime (WinDivert.dll + WinDivert64.sys),
    verifies pinned SHA-256 hashes, and stages it for Mila YO's optional WinDivert module.

.DESCRIPTION
    WinDivert is NOT part of the MIT Mila YO archive: it is an optional third-party driver
    distributed under LGPLv3/GPLv2 by its authors (https://www.reqrypt.org/windivert.html).
    This script fetches it from the official GitHub release, checks hashes and stages the files.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\scripts\fetch-windivert.ps1
    powershell -ExecutionPolicy Bypass -File .\scripts\fetch-windivert.ps1 -TargetDir .\target\release
#>
[CmdletBinding()]
param(
    [string]$OutDir = "",
    [string]$TargetDir = ""
)

$ErrorActionPreference = 'Stop'
if (-not $OutDir) {
    $OutDir = Join-Path (Split-Path -Parent $PSScriptRoot) "tools\windivert\runtime"
}
$zipUrl = "https://github.com/basil00/WinDivert/releases/download/v2.2.2/WinDivert-2.2.2-A.zip"
$zipSha = "63cb41763bb4b20f600b6de04e991a9c2be73279e317d4d82f237b150c5f3f15"
$files = @{
    "WinDivert.dll"   = "c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2"
    "WinDivert64.sys" = "8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2"
}

function Get-Sha256([string]$Path) {
    (Get-FileHash -Path $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$tmpZip = Join-Path $env:TEMP "windivert-2.2.2-A.zip"
Write-Host "Downloading official WinDivert 2.2.2-A from GitHub..." -ForegroundColor Cyan
Invoke-WebRequest -Uri $zipUrl -OutFile $tmpZip -UseBasicParsing
$actualZip = Get-Sha256 $tmpZip
if ($actualZip -ne $zipSha) { throw "WinDivert zip SHA-256 mismatch: $actualZip" }

$extract = Join-Path $env:TEMP "windivert-2.2.2-A-extract"
if (Test-Path $extract) { Remove-Item -Recurse -Force $extract }
Expand-Archive -Path $tmpZip -DestinationPath $extract -Force
$x64 = Join-Path $extract "WinDivert-2.2.2-A\x64"
foreach ($name in $files.Keys) {
    $src = Join-Path $x64 $name
    if (-not (Test-Path $src)) { throw "Missing $src in archive" }
    $h = Get-Sha256 $src
    if ($h -ne $files[$name]) { throw "$name SHA-256 mismatch: $h" }
    Copy-Item -Force $src (Join-Path $OutDir $name)
}
Copy-Item -Force (Join-Path $extract "WinDivert-2.2.2-A\LICENSE") (Join-Path $OutDir "WinDivert-LICENSE.txt")
$sig = Get-AuthenticodeSignature (Join-Path $OutDir "WinDivert64.sys")
Write-Host "WinDivert64.sys signature: $($sig.Status) ($($sig.SignerCertificate.Subject))" -ForegroundColor Green
if ($TargetDir) {
    New-Item -ItemType Directory -Force -Path $TargetDir | Out-Null
    foreach ($name in @("WinDivert.dll", "WinDivert64.sys", "WinDivert-LICENSE.txt")) {
        Copy-Item -Force (Join-Path $OutDir $name) (Join-Path $TargetDir $name)
    }
    Write-Host "Copied WinDivert runtime to $TargetDir" -ForegroundColor Green
}
Write-Host "Staged WinDivert runtime at: $OutDir" -ForegroundColor Green
