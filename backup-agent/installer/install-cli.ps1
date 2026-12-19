# ==============================================================================
# Kevbean Backup Agent — Windows CLI & Windows Server Installer
#
# Examples (PowerShell as Administrator):
#   # Desktop mode (Windows Service + System Tray + Native Toast)
#   powershell -ExecutionPolicy Bypass -File .\install-cli.ps1 -Mode desktop
#
#   # Headless Server mode (binds 0.0.0.0:8080, opens LAN firewall, 7-day retention, no tray)
#   powershell -ExecutionPolicy Bypass -File .\install-cli.ps1 -Mode server `
#     -RepoPath "D:/Backups/restic-repo" `
#     -Password "STRONG_PASSWORD" `
#     -Sources "C:/Data,D:/WebApps" `
#     -RetentionDays 7
# ==============================================================================
param(
    [ValidateSet("desktop", "server")]
    [string]$Mode = "desktop",
    [string]$Bind = "",
    [string]$RepoPath = "F:/restic-repo",
    [string]$Password = "CHANGE_ME_STRONG_PASSWORD",
    [string]$Sources = "",
    [int]$RetentionDays = 7,
    [switch]$NoTray,
    [switch]$ForceConfig
)

$ErrorActionPreference = "Stop"

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host "ERROR: Please run this CLI installer from an Administrator PowerShell window." -ForegroundColor Red
    exit 1
}

if ([string]::IsNullOrWhiteSpace($Bind)) {
    $Bind = if ($Mode -eq "server") { "0.0.0.0:8080" } else { "127.0.0.1:8080" }
}
if ([string]::IsNullOrWhiteSpace($Sources)) {
    $Sources = ($env:USERPROFILE -replace '\\', '/')
}

$ServiceName = "KevbeanBackupAgent"
$InstallDir  = "C:\Program Files\KevbeanBackupAgent"
$DataDir     = "C:\ProgramData\KevbeanBackupAgent"
$ExeTarget   = Join-Path $InstallDir "kevbean-backup.exe"
$TrayTarget  = Join-Path $InstallDir "kevbean-tray.exe"
$ConfigDest  = Join-Path $DataDir "config.toml"
$DbDest      = Join-Path $DataDir "backup_history.db"

Write-Host "=== Kevbean Backup Windows CLI Installer (Mode=$Mode, Bind=$Bind) ===" -ForegroundColor Cyan

# Locate binaries (either next to script in dist/ or in target/release/)
$projectRoot = Split-Path -Parent $PSScriptRoot
$srcAgent = @(
    (Join-Path $PSScriptRoot "kevbean-backup.exe"),
    (Join-Path $projectRoot "dist\kevbean-backup.exe"),
    (Join-Path $projectRoot "target\release\kevbean-backup.exe")
) | Where-Object { Test-Path $_ } | Select-Object -First 1

$srcTray = @(
    (Join-Path $PSScriptRoot "kevbean-tray.exe"),
    (Join-Path $projectRoot "dist\kevbean-tray.exe"),
    (Join-Path $projectRoot "target\release\kevbean-tray.exe")
) | Where-Object { Test-Path $_ } | Select-Object -First 1

if (-not $srcAgent) {
    throw "kevbean-backup.exe not found. Run 'cargo build --release' first."
}

Write-Host "[1/6] Stopping existing service & processes..." -ForegroundColor Cyan
Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
Get-Process -Name "kevbean-tray","kevbean-backup" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Seconds 1

Write-Host "[2/6] Installing binaries to $InstallDir..." -ForegroundColor Cyan
New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
New-Item -ItemType Directory -Path $DataDir -Force | Out-Null
New-Item -ItemType Directory -Path (Join-Path $DataDir "rules") -Force | Out-Null
New-Item -ItemType Directory -Path (Join-Path $DataDir "models") -Force | Out-Null

Copy-Item $srcAgent $ExeTarget -Force
if ($srcTray) {
    Copy-Item $srcTray $TrayTarget -Force
}

$srcRestic = @(
    (Join-Path $PSScriptRoot "restic.exe"),
    (Join-Path $projectRoot "dist\restic.exe"),
    (Get-Command restic.exe -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source)
) | Where-Object { $_ -and (Test-Path $_) } | Select-Object -First 1
if ($srcRestic -and ($srcRestic -ne (Join-Path $InstallDir "restic.exe"))) {
    Copy-Item $srcRestic (Join-Path $InstallDir "restic.exe") -Force
}

Write-Host "[3/6] Initializing config.toml (retention=${RetentionDays}d)..." -ForegroundColor Cyan
if ($ForceConfig -or -not (Test-Path $ConfigDest)) {
    $initArgs = @(
        "init-config",
        "--config", $ConfigDest,
        "--repo", $RepoPath,
        "--password", $Password,
        "--sources", $Sources,
        "--retention-days", "$RetentionDays",
        "--bind", $Bind
    )
    if ($ForceConfig) { $initArgs += "--force" }
    & $ExeTarget @initArgs
} else {
    Write-Host "      Existing config.toml preserved at $ConfigDest" -ForegroundColor DarkGray
}

Write-Host "[4/6] Adding $InstallDir to System PATH..." -ForegroundColor Cyan
$curPath = [Environment]::GetEnvironmentVariable("Path", "Machine")
$parts = if ($curPath) { $curPath -split ";" | Where-Object { $_.Trim() -ne "" } } else { @() }
if (-not ($parts | Where-Object { $_.TrimEnd("\") -ieq $InstallDir })) {
    [Environment]::SetEnvironmentVariable("Path", (($parts + $InstallDir) -join ";"), "Machine")
}

Write-Host "[5/6] Registering & starting Windows Service ($ServiceName)..." -ForegroundColor Cyan
& $ExeTarget service install --config "$ConfigDest" --db-path "$DbDest"
& $ExeTarget service start

if ($Mode -eq "server") {
    Write-Host "[6/6] Server mode: adding Windows Firewall rule for TCP 8080 (Private/Domain)..." -ForegroundColor Cyan
    $port = ($Bind -split ":")[-1]
    if (-not $port) { $port = "8080" }
    New-NetFirewallRule -DisplayName "Kevbean Backup Agent (TCP $port)" `
        -Direction Inbound -Protocol TCP -LocalPort $port -Profile Domain,Private -Action Allow `
        -ErrorAction SilentlyContinue | Out-Null
} elseif (-not $NoTray -and (Test-Path $TrayTarget)) {
    Write-Host "[6/6] Desktop mode: registering System Tray auto-start & launching kevbean-tray.exe..." -ForegroundColor Cyan
    Set-ItemProperty -Path "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run" -Name "KevbeanBackupTray" -Value "`"$TrayTarget`""
    Start-Process -FilePath $TrayTarget -WindowStyle Hidden
} else {
    Write-Host "[6/6] Skipping System Tray setup." -ForegroundColor DarkGray
}

Write-Host "`nInstallation complete!" -ForegroundColor Green
Write-Host "  Dashboard : http://$Bind" -ForegroundColor Green
Write-Host "  Config    : $ConfigDest" -ForegroundColor Green
Write-Host "  CLI       : kevbean-backup status | backup | prune" -ForegroundColor Green
