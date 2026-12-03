# ==============================================================================
# Simple 1-Command Windows Distribution & Installer Builder
# Usage: .\build-installer.bat  (or powershell -ExecutionPolicy Bypass -File .\build-installer.ps1)
# Outputs in .\dist\:
#   - kevbean-backup.exe
#   - install-kevbean-service.ps1  (100% portable using $PSScriptRoot)
#   - config.toml                  (preconfigured for F:/restic-repo)
#   - restic.exe                   (bundled if found in PATH)
#   - KevbeanBackupAgent-Setup.exe (optional Inno Setup GUI installer if ISCC is installed)
# ==============================================================================
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

Write-Host "[1/3] Building release binary (kevbean-backup.exe)..." -ForegroundColor Cyan
cargo build --release
if ($LASTEXITCODE -ne 0) { throw "cargo build --release failed" }

$distDir = Join-Path $PSScriptRoot "dist"
New-Item -ItemType Directory -Path $distDir -Force | Out-Null

$exeSrc    = Join-Path $PSScriptRoot "target\release\kevbean-backup.exe"
$scriptSrc = Join-Path $PSScriptRoot "installer\install-kevbean-service.ps1"
$cfgSrc    = @(
    (Join-Path $PSScriptRoot "config.toml"),
    (Join-Path $PSScriptRoot "Config.toml"),
    (Join-Path $PSScriptRoot "config.example.toml")
) | Where-Object { Test-Path $_ } | Select-Object -First 1

Write-Host "[2/3] Assembling portable distribution folder ($distDir)..." -ForegroundColor Cyan
Remove-Item (Join-Path $distDir "backup-agent.exe") -Force -ErrorAction SilentlyContinue
Copy-Item $exeSrc (Join-Path $distDir "kevbean-backup.exe") -Force
Copy-Item $scriptSrc (Join-Path $distDir "install-kevbean-service.ps1") -Force
if ($cfgSrc) {
    Copy-Item $cfgSrc (Join-Path $distDir "config.toml") -Force
}

$restic = (Get-Command restic.exe -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source)
if ($restic) {
    Copy-Item $restic (Join-Path $distDir "restic.exe") -Force
}

# Build GUI Setup.exe if Inno Setup 6 is available
$iscc = (Get-Command ISCC.exe -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source)
if (-not $iscc) {
    $candidates = @(
        "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe",
        "C:\Program Files (x86)\Inno Setup 6\ISCC.exe",
        "C:\Program Files\Inno Setup 6\ISCC.exe"
    )
    $iscc = $candidates | Where-Object { Test-Path $_ } | Select-Object -First 1
}

if ($iscc -and $restic) {
    $iconPath = if (Test-Path (Join-Path $PSScriptRoot "assets\kevbean.ico")) {
        Join-Path $PSScriptRoot "assets\kevbean.ico"
    } else {
        Join-Path $PSScriptRoot "kevbean.ico"
    }
    $issPath = Join-Path $PSScriptRoot "installer\KevbeanBackupAgent.iss"
    Write-Host "[3/3] Packaging KevbeanBackupAgent-Setup.exe via Inno Setup..." -ForegroundColor Cyan
    & $iscc "/DProjectDir=$PSScriptRoot" "/DResticPath=$restic" "/DIconPath=$iconPath" $issPath
    if ($LASTEXITCODE -ne 0) { throw "ISCC build failed" }
} else {
    Write-Host "[3/3] Inno Setup not found (skipping GUI Setup.exe; portable dist/ package is ready)." -ForegroundColor Yellow
}

Write-Host "`nDistribution package ready in: $distDir" -ForegroundColor Green
Get-ChildItem $distDir | ForEach-Object {
    Write-Host ("  - {0,-32} ({1:N2} MB)" -f $_.Name, ($_.Length / 1MB)) -ForegroundColor Green
}
