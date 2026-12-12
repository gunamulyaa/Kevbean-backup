# ==============================================================================
# Kevbean Local Backup Agent — Portable Windows Service Installer (LocalSystem + VSS)
# Jalankan skrip ini dari PowerShell (Run as Administrator) di dalam folder paket.
# Menggunakan $PSScriptRoot (100% portable, tanpa hardcoded path lokal).
# ==============================================================================
$ErrorActionPreference = "Stop"

$ServiceName = "KevbeanBackupAgent"
$InstallDir  = "C:\Program Files\KevbeanBackupAgent"
$DataDir     = "C:\ProgramData\KevbeanBackupAgent"
$ExeTarget   = Join-Path $InstallDir "kevbean-backup.exe"
$ConfigDest  = Join-Path $DataDir "config.toml"
$DbDest      = Join-Path $DataDir "backup_history.db"

# 1. Verifikasi Hak Akses Administrator
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host "ERROR: Skrip ini harus dijalankan sebagai Administrator!" -ForegroundColor Red
    Write-Host "Klik kanan PowerShell -> Run as Administrator, lalu jalankan ulang." -ForegroundColor Yellow
    exit 1
}

Write-Host "=== Kevbean Local Backup Agent — Windows Service Installer ===" -ForegroundColor Cyan

# 2. Cari binary kevbean-backup.exe di folder paket ($PSScriptRoot)
$SourceExe = Join-Path $PSScriptRoot "kevbean-backup.exe"
if (-not (Test-Path $SourceExe)) {
    Write-Host "ERROR: File 'kevbean-backup.exe' tidak ditemukan di: $PSScriptRoot" -ForegroundColor Red
    exit 1
}

# 3. Hentikan service / proses lama agar file tidak terkunci saat penyalinan
Write-Host "[1/6] Menghentikan service atau proses lama (jika ada)..." -ForegroundColor Cyan
$existingSvc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($existingSvc -and $existingSvc.Status -ne "Stopped") {
    Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 2
}
Get-Process -Name "kevbean-backup","backup-agent" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 500

# 4. Buat direktori instalasi & data standar Windows
Write-Host "[2/6] Menyiapkan direktori instalasi & data..." -ForegroundColor Cyan
New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
New-Item -ItemType Directory -Path $DataDir -Force | Out-Null

# 5. Salin binary utama (+ restic.exe / nssm.exe jika disertakan di paket)
Write-Host "[3/6] Menyalin kevbean-backup.exe ke $InstallDir ..." -ForegroundColor Cyan
Copy-Item -Path $SourceExe -Destination $ExeTarget -Force

foreach ($optTool in @("restic.exe", "nssm.exe")) {
    $srcTool = Join-Path $PSScriptRoot $optTool
    if (Test-Path $srcTool) {
        Copy-Item -Path $srcTool -Destination (Join-Path $InstallDir $optTool) -Force
        Write-Host "      -> Menyertakan $optTool" -ForegroundColor DarkGray
    }
}

# 6. Salin config.toml ke ProgramData TANPA menimpa konfigurasi yang sudah ada
Write-Host "[4/6] Menyiapkan konfigurasi di $ConfigDest ..." -ForegroundColor Cyan
if (-not (Test-Path $ConfigDest)) {
    $srcCfg = @(
        (Join-Path $PSScriptRoot "config.toml"),
        (Join-Path $PSScriptRoot "Config.toml"),
        (Join-Path $PSScriptRoot "config.example.toml")
    ) | Where-Object { Test-Path $_ } | Select-Object -First 1

    if ($srcCfg) {
        Copy-Item -Path $srcCfg -Destination $ConfigDest
        Write-Host "      -> Config awal disalin ke $ConfigDest" -ForegroundColor Green
    } else {
        Write-Host "      -> Peringatan: config.toml tidak ditemukan di folder paket. Buat $ConfigDest secara manual sebelum start." -ForegroundColor Yellow
    }
} else {
    Write-Host "      -> Config sudah ada, dipertahankan (tidak ditimpa)." -ForegroundColor DarkGray
}

$srcRulesDir = Join-Path $PSScriptRoot "rules"
if (Test-Path $srcRulesDir) {
    $destRulesDir = Join-Path $DataDir "rules"
    New-Item -ItemType Directory -Path $destRulesDir -Force | Out-Null
    Get-ChildItem -Path $srcRulesDir -File | ForEach-Object {
        $targetRule = Join-Path $destRulesDir $_.Name
        if (-not (Test-Path $targetRule)) {
            Copy-Item -Path $_.FullName -Destination $targetRule
        }
    }
    Write-Host "      -> YARA rules disiapkan di $destRulesDir" -ForegroundColor DarkGray
}

# 7. Tambahkan C:\Program Files\KevbeanBackupAgent ke System PATH (idempoten)
Write-Host "[5/6] Memastikan $InstallDir terdaftar pada System PATH..." -ForegroundColor Cyan
$currentMachinePath = [Environment]::GetEnvironmentVariable("Path", "Machine")
$pathEntries = @()
if ($currentMachinePath) {
    $pathEntries = $currentMachinePath -split ";" | Where-Object { $_.Trim() -ne "" }
}
$alreadyInPath = $pathEntries | Where-Object { $_.TrimEnd("\") -ieq $InstallDir.TrimEnd("\") }
if (-not $alreadyInPath) {
    $newPath = ($pathEntries + $InstallDir) -join ";"
    [Environment]::SetEnvironmentVariable("Path", $newPath, "Machine")
    Write-Host "      -> Ditambahkan ke System PATH." -ForegroundColor Green
} else {
    Write-Host "      -> Sudah terdaftar di System PATH." -ForegroundColor DarkGray
}

# 8. Registrasi & jalankan Windows Service sebagai LocalSystem (hak penuh Windows VSS) + auto-restart
Write-Host "[6/6] Mendaftarkan dan menjalankan Windows Service '$ServiceName' (LocalSystem)..." -ForegroundColor Cyan
$nssmPath = Join-Path $InstallDir "nssm.exe"
if (Test-Path $nssmPath) {
    & $nssmPath stop $ServiceName 2>$null | Out-Null
    & $nssmPath remove $ServiceName confirm 2>$null | Out-Null
    & $nssmPath install $ServiceName $ExeTarget "--config `"$ConfigDest`" --db-path `"$DbDest`""
    & $nssmPath set $ServiceName DisplayName "Kevbean Local Backup Agent"
    & $nssmPath set $ServiceName Description "Automated Restic backup agent with Windows VSS, scheduler, and local monitoring dashboard."
    & $nssmPath set $ServiceName AppDirectory $DataDir
    & $nssmPath set $ServiceName ObjectName LocalSystem
    & $nssmPath set $ServiceName Start SERVICE_AUTO_START
    & $nssmPath set $ServiceName AppRestartDelay 5000
} else {
    & $ExeTarget service install --config $ConfigDest --db-path $DbDest
    if ($LASTEXITCODE -ne 0) { throw "Gagal mendaftarkan Windows Service." }
}

sc.exe failure $ServiceName reset= 86400 actions= restart/5000/restart/10000/restart/30000 | Out-Null
sc.exe failureflag $ServiceName 1 | Out-Null

Start-Service -Name $ServiceName
Start-Sleep -Seconds 2
$svc = Get-Service -Name $ServiceName

Write-Host ""
Write-Host "==============================================================" -ForegroundColor Green
Write-Host "  Instalasi Berhasil!" -ForegroundColor Green
Write-Host "  Service   : $($svc.Name) ($($svc.Status))" -ForegroundColor Green
Write-Host "  Account   : LocalSystem (Windows VSS Ready)" -ForegroundColor Green
Write-Host "  Binary    : $ExeTarget" -ForegroundColor Green
Write-Host "  Config    : $ConfigDest" -ForegroundColor Green
Write-Host "  Database  : $DbDest" -ForegroundColor Green
Write-Host "  Dashboard : http://127.0.0.1:8080" -ForegroundColor Green
Write-Host "==============================================================" -ForegroundColor Green
