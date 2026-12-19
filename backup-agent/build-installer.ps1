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

Write-Host "[1/3] Building release binaries (kevbean-backup.exe & kevbean-tray.exe)..." -ForegroundColor Cyan
$cargoExe = (Get-Command cargo.exe -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source)
if (-not $cargoExe -and (Test-Path "$env:USERPROFILE\.cargo\bin\cargo.exe")) {
    $cargoExe = "$env:USERPROFILE\.cargo\bin\cargo.exe"
}
if (-not $cargoExe) { throw "cargo.exe tidak ditemukan di PATH atau %USERPROFILE%\.cargo\bin" }
& $cargoExe build --release --bins
if ($LASTEXITCODE -ne 0) { throw "cargo build --release --bins failed" }

$appVersion = "0.2.0"
$cargoToml = Join-Path $PSScriptRoot "Cargo.toml"
if (Test-Path $cargoToml) {
    $verMatch = Select-String -Path $cargoToml -Pattern '^\s*version\s*=\s*"([^"]+)"' | Select-Object -First 1
    if ($verMatch) {
        $appVersion = $verMatch.Matches[0].Groups[1].Value
    }
}

$distDir = Join-Path $PSScriptRoot "dist"
New-Item -ItemType Directory -Path $distDir -Force | Out-Null

$exeSrc    = Join-Path $PSScriptRoot "target\release\kevbean-backup.exe"
$traySrc   = Join-Path $PSScriptRoot "target\release\kevbean-tray.exe"
$scriptSrc = Join-Path $PSScriptRoot "installer\install-kevbean-service.ps1"
$cliWinSrc = Join-Path $PSScriptRoot "installer\install-cli.ps1"
$cliLinSrc = Join-Path $PSScriptRoot "installer\install.sh"
$cfgSrc    = @(
    (Join-Path $PSScriptRoot "config.toml"),
    (Join-Path $PSScriptRoot "Config.toml"),
    (Join-Path $PSScriptRoot "config.example.toml")
) | Where-Object { Test-Path $_ } | Select-Object -First 1

Write-Host "[2/3] Assembling portable distribution folder ($distDir)..." -ForegroundColor Cyan
Remove-Item (Join-Path $distDir "backup-agent.exe") -Force -ErrorAction SilentlyContinue
Copy-Item $exeSrc (Join-Path $distDir "kevbean-backup.exe") -Force
if (Test-Path $traySrc) { Copy-Item $traySrc (Join-Path $distDir "kevbean-tray.exe") -Force }
Copy-Item $scriptSrc (Join-Path $distDir "install-kevbean-service.ps1") -Force
if (Test-Path $cliWinSrc) { Copy-Item $cliWinSrc (Join-Path $distDir "install-cli.ps1") -Force }
if (Test-Path $cliLinSrc) { Copy-Item $cliLinSrc (Join-Path $distDir "install.sh") -Force }
if ($cfgSrc) {
    Copy-Item $cfgSrc (Join-Path $distDir "config.toml") -Force
}

$rulesSrc = Join-Path $PSScriptRoot "rules"
if (Test-Path $rulesSrc) {
    $distRules = Join-Path $distDir "rules"
    New-Item -ItemType Directory -Path $distRules -Force | Out-Null
    Copy-Item (Join-Path $rulesSrc "*") $distRules -Recurse -Force
}

$restic = (Get-Command restic.exe -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source)
if (-not $restic -and (Test-Path (Join-Path $distDir "restic.exe"))) {
    $restic = Join-Path $distDir "restic.exe"
}
if ($restic -and ($restic -ne (Join-Path $distDir "restic.exe"))) {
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
    Write-Host "[3/3] Packaging KevbeanBackupAgent-Setup.exe (v$appVersion) via Inno Setup..." -ForegroundColor Cyan
    $isccOk = $false
    for ($try = 1; $try -le 2; $try++) {
        & $iscc "/DProjectDir=$PSScriptRoot" "/DResticPath=$restic" "/DIconPath=$iconPath" "/DMyAppVersion=$appVersion" $issPath
        if ($LASTEXITCODE -eq 0) { $isccOk = $true; break }
        if ($try -lt 2) {
            Write-Host "      -> ISCC retry (kemungkinan file lock sementara dari antivirus)..." -ForegroundColor Yellow
            Start-Sleep -Seconds 2
        }
    }
    if (-not $isccOk) { throw "ISCC build failed" }
} else {
    Write-Host "[3/3] Inno Setup not found (skipping GUI Setup.exe; portable dist/ package is ready)." -ForegroundColor Yellow
}

Write-Host "`nDistribution package ready in: $distDir" -ForegroundColor Green
Get-ChildItem $distDir | ForEach-Object {
    Write-Host ("  - {0,-32} ({1:N2} MB)" -f $_.Name, ($_.Length / 1MB)) -ForegroundColor Green
}
