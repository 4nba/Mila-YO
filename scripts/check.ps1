<#
.SYNOPSIS
    Local quality gate for Mila YO: fmt check, clippy, workspace tests, UI typecheck/build,
    and optional supply-chain checks (cargo audit / cargo deny when installed).

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\check.ps1
#>
[CmdletBinding()]
param(
    [switch]$SkipUi,
    [switch]$SkipAudit
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Push-Location $root
try {
    Write-Host "=== cargo fmt --check ===" -ForegroundColor Cyan
    cargo fmt -p milayo-core -p milayo-cli -p milayo-desktop -- --check
    if ($LASTEXITCODE -ne 0) { throw "cargo fmt --check failed" }

    Write-Host "=== cargo clippy (-D warnings, milayo crates) ===" -ForegroundColor Cyan
    cargo clippy -p milayo-core -p milayo-cli -p milayo-desktop --all-targets -- -D warnings
    if ($LASTEXITCODE -ne 0) { throw "clippy failed" }

    Write-Host "=== cargo test --workspace ===" -ForegroundColor Cyan
    cargo test --workspace
    if ($LASTEXITCODE -ne 0) { throw "cargo test failed" }

    if (-not $SkipUi) {
        Write-Host "=== UI: tsc && vite build ===" -ForegroundColor Cyan
        Push-Location (Join-Path $root "ui")
        try {
            npm run build
            if ($LASTEXITCODE -ne 0) { throw "UI build failed" }
        } finally { Pop-Location }
    }

    if (-not $SkipAudit) {
        if (Get-Command cargo-audit -ErrorAction SilentlyContinue) {
            Write-Host "=== cargo audit ===" -ForegroundColor Cyan
            cargo audit
            if ($LASTEXITCODE -ne 0) { throw "cargo audit reported vulnerabilities" }
        } else {
            Write-Host "cargo-audit is not installed; skipping (install with: cargo install cargo-audit --locked)" -ForegroundColor Yellow
        }
        if (Get-Command cargo-deny -ErrorAction SilentlyContinue) {
            Write-Host "=== cargo deny check ===" -ForegroundColor Cyan
            cargo deny check advisories bans licenses sources
            if ($LASTEXITCODE -ne 0) { throw "cargo deny reported issues" }
        } else {
            Write-Host "cargo-deny is not installed; skipping (install with: cargo install cargo-deny --locked)" -ForegroundColor Yellow
        }
    }

    Write-Host "`nAll Mila YO checks passed." -ForegroundColor Green
} finally {
    Pop-Location
}
