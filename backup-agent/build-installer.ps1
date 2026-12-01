# ==============================================================================
# Simple 1-Command Windows Installer Builder (Inno Setup -> Setup.exe)
# Usage: .\build-installer.bat  (or powershell -ExecutionPolicy Bypass -File .\build-installer.ps1)
# Output: .\dist\KevbeanBackupAgent-Setup.exe
# ==============================================================================
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

Write-Host "[1/3] Building release binary (backup-agent.exe)..." -ForegroundColor Cyan
cargo build --release
if ($LASTEXITCODE -ne 0) { throw "cargo build --release failed" }

# Locate Inno Setup Compiler (ISCC.exe)
$iscc = (Get-Command ISCC.exe -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source)
if (-not $iscc) {
    $candidates = @(
        "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe",
        "C:\Program Files (x86)\Inno Setup 6\ISCC.exe",
        "C:\Program Files\Inno Setup 6\ISCC.exe"
    )
    $iscc = $candidates | Where-Object { Test-Path $_ } | Select-Object -First 1
}
if (-not $iscc) {
    throw "Inno Setup 6 not found. Install it with: winget install --id JRSoftware.InnoSetup --scope user -e"
}

# Locate restic.exe to bundle inside the installer
$restic = (Get-Command restic.exe -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source)
if (-not $restic) {
    throw "restic.exe not found in PATH. Install it with: winget install --id restic.restic -e"
}

$distDir = Join-Path $PSScriptRoot "dist"
New-Item -ItemType Directory -Path $distDir -Force | Out-Null

$iconPath = if (Test-Path (Join-Path $PSScriptRoot "assets\kevbean.ico")) {
    Join-Path $PSScriptRoot "assets\kevbean.ico"
} else {
    Join-Path $PSScriptRoot "kevbean.ico"
}

$issPath = Join-Path $PSScriptRoot "installer\KevbeanBackupAgent.iss"
Write-Host "[2/3] Packaging KevbeanBackupAgent-Setup.exe (backup-agent + restic + auto-start Windows Service)..." -ForegroundColor Cyan
& $iscc "/DProjectDir=$PSScriptRoot" "/DResticPath=$restic" "/DIconPath=$iconPath" $issPath
if ($LASTEXITCODE -ne 0) { throw "ISCC build failed" }

# Also copy standalone portable exe to dist/
Copy-Item (Join-Path $PSScriptRoot "target\release\backup-agent.exe") (Join-Path $distDir "backup-agent.exe") -Force

$setupPath = Join-Path $distDir "KevbeanBackupAgent-Setup.exe"
$sizeMB = [math]::Round((Get-Item $setupPath).Length / 1MB, 2)

Write-Host "`n[3/3] SUCCESS! Installer created:" -ForegroundColor Green
Write-Host "  Setup EXE    : $setupPath ($sizeMB MB)" -ForegroundColor Green
Write-Host "  Portable EXE : $(Join-Path $distDir 'backup-agent.exe')" -ForegroundColor Green
Write-Host "`nJust double-click KevbeanBackupAgent-Setup.exe -> Next -> Install -> Service & VSS start automatically!" -ForegroundColor Yellow
