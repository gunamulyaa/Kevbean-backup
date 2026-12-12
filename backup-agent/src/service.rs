use anyhow::{anyhow, Context, Result};
use serde::Serialize;
use std::path::{Path, PathBuf};

pub const WINDOWS_SERVICE_NAME: &str = "KevbeanBackupAgent";
pub const WINDOWS_SERVICE_DISPLAY: &str = "Kevbean Local Backup Agent";
pub const WINDOWS_SERVICE_DESC: &str =
    "Automated Restic backup agent with Windows VSS support, flexible scheduler, and local monitoring/restore dashboard.";
pub const LINUX_SERVICE_NAME: &str = "kevbean-backup-agent.service";

pub const PORTABLE_WINDOWS_INSTALLER_PS1: &str = r#"# ==============================================================================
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
    # Jika nssm.exe disertakan, gunakan NSSM sebagai wrapper service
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
    # Mode native Windows Service (windows-service crate, tanpa Error 1053)
    & $ExeTarget service install --config $ConfigDest --db-path $DbDest
    if ($LASTEXITCODE -ne 0) { throw "Gagal mendaftarkan Windows Service." }
}

# Atur recovery policy Windows Service (auto-restart otomatis jika terjadi crash/error)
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
"#;

#[derive(Debug, Clone, Serialize)]
pub struct ServiceStatusInfo {
    pub os_family: String,
    pub service_name: String,
    pub installed: bool,
    pub running: bool,
    pub state_label: String,
    pub running_as_service: bool,
    pub is_elevated: bool,
    pub vss_supported: bool,
    pub vss_ready: bool,
    pub executable_path: String,
    pub config_path: String,
    pub db_path: String,
    pub install_command: String,
    pub uninstall_command: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ServiceScriptResponse {
    pub filename: String,
    pub target_os: String,
    pub content: String,
    pub instructions: Vec<String>,
}

pub fn abs_path_string(p: &Path) -> String {
    std::fs::canonicalize(p)
        .unwrap_or_else(|_| {
            if p.is_absolute() {
                p.to_path_buf()
            } else {
                std::env::current_dir()
                    .map(|cwd| cwd.join(p))
                    .unwrap_or_else(|_| p.to_path_buf())
            }
        })
        .to_string_lossy()
        .replace(r"\\?\", "")
}

pub fn current_exe_string() -> String {
    std::env::current_exe()
        .map(|p| abs_path_string(&p))
        .unwrap_or_else(|_| "kevbean-backup".to_string())
}

pub fn is_process_elevated() -> bool {
    #[cfg(windows)]
    {
        std::process::Command::new("net")
            .arg("session")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }
    #[cfg(not(windows))]
    {
        std::process::Command::new("id")
            .arg("-u")
            .output()
            .ok()
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .map(|s| s.trim() == "0")
            .unwrap_or(false)
    }
}

pub fn get_service_status(
    config_path: &Path,
    db_path: &Path,
    running_as_service: bool,
) -> ServiceStatusInfo {
    let exe = current_exe_string();
    let cfg = abs_path_string(config_path);
    let db = abs_path_string(db_path);
    let elevated = running_as_service || is_process_elevated();

    #[cfg(windows)]
    {
        let (installed, running, state_label) = query_windows_service_status();
        ServiceStatusInfo {
            os_family: "windows".to_string(),
            service_name: WINDOWS_SERVICE_NAME.to_string(),
            installed,
            running,
            state_label,
            running_as_service,
            is_elevated: elevated,
            vss_supported: true,
            vss_ready: elevated,
            install_command: "powershell -ExecutionPolicy Bypass -File .\\install-kevbean-service.ps1"
                .to_string(),
            uninstall_command: format!("\"{exe}\" service uninstall"),
            executable_path: exe,
            config_path: cfg,
            db_path: db,
        }
    }

    #[cfg(not(windows))]
    {
        let (installed, running, state_label) = query_linux_service_status(false);
        ServiceStatusInfo {
            os_family: "linux".to_string(),
            service_name: LINUX_SERVICE_NAME.to_string(),
            installed,
            running,
            state_label,
            running_as_service,
            is_elevated: elevated,
            vss_supported: false,
            vss_ready: false,
            install_command: "sudo bash ./install-kevbean-linux.sh".to_string(),
            uninstall_command: format!("sudo \"{exe}\" service uninstall"),
            executable_path: exe,
            config_path: cfg,
            db_path: db,
        }
    }
}

pub fn generate_service_install_script(
    _config_path: &Path,
    _db_path: &Path,
    target_os: Option<&str>,
) -> ServiceScriptResponse {
    let os = target_os
        .map(|s| s.trim().to_lowercase())
        .filter(|s| s == "windows" || s == "linux")
        .unwrap_or_else(|| {
            if cfg!(windows) {
                "windows".to_string()
            } else {
                "linux".to_string()
            }
        });

    if os == "windows" {
        ServiceScriptResponse {
            filename: "install-kevbean-service.ps1".to_string(),
            target_os: "windows".to_string(),
            content: PORTABLE_WINDOWS_INSTALLER_PS1.to_string(),
            instructions: vec![
                "Letakkan install-kevbean-service.ps1, kevbean-backup.exe, config.toml (dan opsional restic.exe) di dalam satu folder yang sama.".to_string(),
                "Buka PowerShell sebagai Administrator (Run as Administrator) pada folder tersebut.".to_string(),
                "Jalankan: powershell -ExecutionPolicy Bypass -File .\\install-kevbean-service.ps1".to_string(),
                "Service KevbeanBackupAgent otomatis terpasang di C:\\Program Files\\KevbeanBackupAgent dengan data di C:\\ProgramData\\KevbeanBackupAgent dan hak LocalSystem (Windows VSS aktif penuh).".to_string(),
            ],
        }
    } else {
        let content = format!(
            r#"#!/usr/bin/env bash
# ==============================================================================
# Kevbean Local Backup Agent — Portable Linux systemd Service Installer
# Jalankan sebagai root di folder paket: sudo bash install-kevbean-linux.sh
# ==============================================================================
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "ERROR: Jalankan sebagai root (sudo bash $0)." >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${{BASH_SOURCE[0]}}")" && pwd)"
INSTALL_DIR="/opt/kevbean-backup"
DATA_DIR="/etc/kevbean-backup"
SERVICE_FILE="/etc/systemd/system/{svc}"

mkdir -p "$INSTALL_DIR" "$DATA_DIR"

if [[ -f "$SCRIPT_DIR/kevbean-backup" ]]; then
  cp "$SCRIPT_DIR/kevbean-backup" "$INSTALL_DIR/kevbean-backup"
  chmod +x "$INSTALL_DIR/kevbean-backup"
fi

if [[ ! -f "$DATA_DIR/config.toml" ]]; then
  if [[ -f "$SCRIPT_DIR/config.toml" ]]; then
    cp "$SCRIPT_DIR/config.toml" "$DATA_DIR/config.toml"
  elif [[ -f "$SCRIPT_DIR/config.example.toml" ]]; then
    cp "$SCRIPT_DIR/config.example.toml" "$DATA_DIR/config.toml"
  fi
fi

cat > "$SERVICE_FILE" <<'EOF'
[Unit]
Description=Kevbean Local Backup Agent & Monitoring Dashboard
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=/etc/kevbean-backup
ExecStart=/opt/kevbean-backup/kevbean-backup --config /etc/kevbean-backup/config.toml --db-path /etc/kevbean-backup/backup_history.db
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now {svc}
systemctl status {svc} --no-pager
"#,
            svc = LINUX_SERVICE_NAME,
        );

        ServiceScriptResponse {
            filename: "install-kevbean-linux.sh".to_string(),
            target_os: "linux".to_string(),
            content,
            instructions: vec![
                "Letakkan binary Linux `kevbean-backup` dan `config.toml` di folder yang sama dengan skrip ini.".to_string(),
                "Jalankan: sudo bash install-kevbean-linux.sh".to_string(),
                "Pantau log kapan saja: journalctl -u kevbean-backup-agent.service -f".to_string(),
            ],
        }
    }
}

pub fn handle_service_cli(
    action: &str,
    config_path: &Path,
    db_path: &Path,
    user_mode: bool,
) -> Result<()> {
    match action {
        "install" => install_service(config_path, db_path, user_mode),
        "uninstall" => uninstall_service(user_mode),
        "start" => start_service(user_mode),
        "stop" => stop_service(user_mode),
        "status" => {
            let info = get_service_status(config_path, db_path, false);
            println!("Service Name : {}", info.service_name);
            println!("OS           : {}", info.os_family);
            println!("Installed    : {}", info.installed);
            println!("Running      : {} ({})", info.running, info.state_label);
            println!(
                "Elevated/VSS : elevated={}, vss_ready={}",
                info.is_elevated, info.vss_ready
            );
            println!("Executable   : {}", info.executable_path);
            println!("Config       : {}", info.config_path);
            println!("Database     : {}", info.db_path);
            Ok(())
        }
        other => Err(anyhow!(
            "Subcommand service tidak dikenal: '{other}'. Gunakan: install | uninstall | start | stop | status"
        )),
    }
}

// ============================================================================
// WINDOWS NATIVE SERVICE IMPLEMENTATION (windows-service crate — No Error 1053)
// ============================================================================
#[cfg(windows)]
mod win_impl {
    use super::*;
    use std::ffi::OsString;
    use std::sync::OnceLock;
    use std::time::Duration;
    use tokio::sync::watch;
    use windows_service::service::{
        ServiceAccess, ServiceControl, ServiceControlAccept, ServiceErrorControl, ServiceExitCode,
        ServiceInfo, ServiceStartType, ServiceState, ServiceStatus, ServiceType,
    };
    use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
    use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
    use windows_service::{define_windows_service, service_dispatcher};

    static SERVICE_PATHS: OnceLock<(PathBuf, PathBuf)> = OnceLock::new();

    define_windows_service!(ffi_service_main, windows_service_main);

    pub fn run_as_windows_service(config_path: PathBuf, db_path: PathBuf) -> Result<()> {
        let _ = SERVICE_PATHS.set((config_path, db_path));
        service_dispatcher::start(WINDOWS_SERVICE_NAME, ffi_service_main).context(
            "Gagal mendaftarkan dispatcher Windows Service (harus dijalankan oleh Windows SCM).",
        )?;
        Ok(())
    }

    fn windows_service_main(_arguments: Vec<OsString>) {
        if let Err(err) = run_service_inner() {
            eprintln!("[windows-service] Fatal error: {err:#}");
        }
    }

    fn run_service_inner() -> Result<()> {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let event_handler = move |control_event| -> ServiceControlHandlerResult {
            match control_event {
                ServiceControl::Stop | ServiceControl::Shutdown => {
                    let _ = shutdown_tx.send(true);
                    ServiceControlHandlerResult::NoError
                }
                ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
                _ => ServiceControlHandlerResult::NotImplemented,
            }
        };

        let status_handle = service_control_handler::register(WINDOWS_SERVICE_NAME, event_handler)
            .context("Gagal registrasi service control handler")?;

        // Immediately notify SCM that startup is in progress (prevents Error 1053 timeout)
        let _ = status_handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: ServiceState::StartPending,
            controls_accepted: ServiceControlAccept::empty(),
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 1,
            wait_hint: Duration::from_secs(10),
            process_id: None,
        });

        let (config_path, db_path) = SERVICE_PATHS.get().cloned().unwrap_or_else(|| {
            let cfg = crate::config::resolve_config_path(None, true);
            let db = crate::config::resolve_db_path(None, &cfg);
            (cfg, db)
        });

        let rt = tokio::runtime::Runtime::new().context("Gagal membuat Tokio runtime")?;

        status_handle
            .set_service_status(ServiceStatus {
                service_type: ServiceType::OWN_PROCESS,
                current_state: ServiceState::Running,
                controls_accepted: ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
                exit_code: ServiceExitCode::Win32(0),
                checkpoint: 0,
                wait_hint: Duration::default(),
                process_id: None,
            })
            .context("Gagal set status Running")?;

        let run_result = rt.block_on(crate::run_agent_runtime(
            config_path,
            db_path,
            true,
            shutdown_rx,
            None,
        ));

        let _ = status_handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: ServiceState::StopPending,
            controls_accepted: ServiceControlAccept::empty(),
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 1,
            wait_hint: Duration::from_secs(5),
            process_id: None,
        });

        let exit_code = if run_result.is_ok() {
            ServiceExitCode::Win32(0)
        } else {
            ServiceExitCode::ServiceSpecific(1)
        };

        let _ = status_handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: ServiceState::Stopped,
            controls_accepted: ServiceControlAccept::empty(),
            exit_code,
            checkpoint: 0,
            wait_hint: Duration::default(),
            process_id: None,
        });

        run_result
    }

    pub fn query_windows_service_status() -> (bool, bool, String) {
        let Ok(manager) =
            ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        else {
            return (false, false, "Unavailable".to_string());
        };

        let Ok(service) = manager.open_service(WINDOWS_SERVICE_NAME, ServiceAccess::QUERY_STATUS)
        else {
            return (false, false, "Not Installed".to_string());
        };

        match service.query_status() {
            Ok(st) => {
                let running = st.current_state == ServiceState::Running;
                let label = format!("{:?}", st.current_state);
                (true, running, label)
            }
            Err(_) => (true, false, "Unknown".to_string()),
        }
    }

    pub fn install_windows_service(config_path: &Path, db_path: &Path) -> Result<()> {
        let exe_path = std::env::current_exe().context("Gagal membaca lokasi executable")?;
        let abs_cfg = abs_path_string(config_path);
        let abs_db = abs_path_string(db_path);

        let manager = ServiceManager::local_computer(
            None::<&str>,
            ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
        )
        .context("Gagal membuka Windows Service Manager. Pastikan dijalankan sebagai Administrator.")?;

        let service_info = ServiceInfo {
            name: OsString::from(WINDOWS_SERVICE_NAME),
            display_name: OsString::from(WINDOWS_SERVICE_DISPLAY),
            service_type: ServiceType::OWN_PROCESS,
            start_type: ServiceStartType::AutoStart,
            error_control: ServiceErrorControl::Normal,
            executable_path: exe_path,
            launch_arguments: vec![
                OsString::from("--service"),
                OsString::from("--config"),
                OsString::from(&abs_cfg),
                OsString::from("--db-path"),
                OsString::from(&abs_db),
            ],
            dependencies: vec![],
            account_name: None, // LocalSystem (hak penuh untuk Windows VSS tanpa E_ACCESSDENIED)
            account_password: None,
        };

        let service = match manager.open_service(
            WINDOWS_SERVICE_NAME,
            ServiceAccess::CHANGE_CONFIG | ServiceAccess::QUERY_STATUS,
        ) {
            Ok(existing) => {
                existing
                    .change_config(&service_info)
                    .context("Gagal memperbarui konfigurasi Windows Service yang sudah ada")?;
                existing
            }
            Err(_) => manager
                .create_service(&service_info, ServiceAccess::CHANGE_CONFIG)
                .context("Gagal membuat Windows Service")?,
        };

        let _ = service.set_description(WINDOWS_SERVICE_DESC);

        // Configure automatic restart on failure
        let _ = std::process::Command::new("sc.exe")
            .args([
                "failure",
                WINDOWS_SERVICE_NAME,
                "reset=",
                "86400",
                "actions=",
                "restart/5000/restart/10000/restart/30000",
            ])
            .status();

        println!(
            "Windows Service '{WINDOWS_SERVICE_NAME}' berhasil diinstal (AutoStart, LocalSystem/VSS, Auto-Restart)."
        );
        println!("Config   : {abs_cfg}");
        println!("Database : {abs_db}");
        Ok(())
    }

    pub fn uninstall_windows_service() -> Result<()> {
        let manager =
            ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT).context(
                "Gagal membuka Windows Service Manager. Pastikan dijalankan sebagai Administrator.",
            )?;

        let service = manager
            .open_service(
                WINDOWS_SERVICE_NAME,
                ServiceAccess::STOP | ServiceAccess::QUERY_STATUS | ServiceAccess::DELETE,
            )
            .context("Windows Service tidak ditemukan atau akses ditolak.")?;

        if let Ok(st) = service.query_status() {
            if st.current_state != ServiceState::Stopped {
                let _ = service.stop();
                std::thread::sleep(Duration::from_secs(2));
            }
        }

        service
            .delete()
            .context("Gagal menghapus Windows Service")?;
        println!("Windows Service '{WINDOWS_SERVICE_NAME}' berhasil dihapus.");
        Ok(())
    }

    pub fn start_windows_service() -> Result<()> {
        let manager =
            ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT).context(
                "Gagal membuka Windows Service Manager. Pastikan dijalankan sebagai Administrator.",
            )?;

        let service = manager
            .open_service(WINDOWS_SERVICE_NAME, ServiceAccess::START)
            .context("Windows Service belum diinstal atau akses ditolak.")?;

        service
            .start::<OsString>(&[])
            .context("Gagal menjalankan Windows Service")?;
        println!("Windows Service '{WINDOWS_SERVICE_NAME}' berhasil dijalankan.");
        Ok(())
    }

    pub fn stop_windows_service() -> Result<()> {
        let manager =
            ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT).context(
                "Gagal membuka Windows Service Manager. Pastikan dijalankan sebagai Administrator.",
            )?;

        let service = manager
            .open_service(WINDOWS_SERVICE_NAME, ServiceAccess::STOP)
            .context("Windows Service belum diinstal atau akses ditolak.")?;

        service
            .stop()
            .context("Gagal menghentikan Windows Service")?;
        println!("Permintaan berhenti dikirim ke Windows Service '{WINDOWS_SERVICE_NAME}'.");
        Ok(())
    }
}

#[cfg(windows)]
pub use win_impl::run_as_windows_service;

#[cfg(windows)]
fn query_windows_service_status() -> (bool, bool, String) {
    win_impl::query_windows_service_status()
}

pub fn install_service(config_path: &Path, db_path: &Path, user_mode: bool) -> Result<()> {
    #[cfg(windows)]
    {
        let _ = user_mode;
        win_impl::install_windows_service(config_path, db_path)
    }
    #[cfg(not(windows))]
    {
        install_linux_service(config_path, db_path, user_mode)
    }
}

pub fn uninstall_service(user_mode: bool) -> Result<()> {
    #[cfg(windows)]
    {
        let _ = user_mode;
        win_impl::uninstall_windows_service()
    }
    #[cfg(not(windows))]
    {
        uninstall_linux_service(user_mode)
    }
}

pub fn start_service(user_mode: bool) -> Result<()> {
    #[cfg(windows)]
    {
        let _ = user_mode;
        win_impl::start_windows_service()
    }
    #[cfg(not(windows))]
    {
        control_linux_service("start", user_mode)
    }
}

pub fn stop_service(user_mode: bool) -> Result<()> {
    #[cfg(windows)]
    {
        let _ = user_mode;
        win_impl::stop_windows_service()
    }
    #[cfg(not(windows))]
    {
        control_linux_service("stop", user_mode)
    }
}

// ============================================================================
// LINUX SYSTEMD SERVICE IMPLEMENTATION
// ============================================================================
#[cfg(not(windows))]
fn linux_unit_path(user_mode: bool) -> Result<PathBuf> {
    if user_mode {
        let home = std::env::var("HOME").context("Variabel HOME tidak ditemukan")?;
        Ok(PathBuf::from(home)
            .join(".config/systemd/user")
            .join(LINUX_SERVICE_NAME))
    } else {
        Ok(PathBuf::from("/etc/systemd/system").join(LINUX_SERVICE_NAME))
    }
}

#[cfg(not(windows))]
fn query_linux_service_status(user_mode: bool) -> (bool, bool, String) {
    let unit_exists = linux_unit_path(user_mode)
        .map(|p| p.exists())
        .unwrap_or(false)
        || linux_unit_path(true).map(|p| p.exists()).unwrap_or(false);

    if !unit_exists {
        return (false, false, "Not Installed".to_string());
    }

    let mut cmd = std::process::Command::new("systemctl");
    if user_mode {
        cmd.arg("--user");
    }
    cmd.args(["is-active", LINUX_SERVICE_NAME]);
    match cmd.output() {
        Ok(out) => {
            let state = String::from_utf8_lossy(&out.stdout).trim().to_string();
            let running = state == "active";
            (
                true,
                running,
                if state.is_empty() {
                    "Unknown".to_string()
                } else {
                    state
                },
            )
        }
        Err(_) => (true, false, "Unknown".to_string()),
    }
}

#[cfg(not(windows))]
fn install_linux_service(config_path: &Path, db_path: &Path, user_mode: bool) -> Result<()> {
    let unit_path = linux_unit_path(user_mode)?;
    if let Some(parent) = unit_path.parent() {
        std::fs::create_dir_all(parent)?;
    }

    let exe = current_exe_string();
    let cfg = abs_path_string(config_path);
    let db = abs_path_string(db_path);
    let work_dir = Path::new(&cfg)
        .parent()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_else(|| ".".to_string());
    let wanted_by = if user_mode {
        "default.target"
    } else {
        "multi-user.target"
    };

    let unit_content = format!(
        "[Unit]\nDescription=Kevbean Local Backup Agent & Monitoring Dashboard\nAfter=network-online.target\nWants=network-online.target\n\n[Service]\nType=simple\nWorkingDirectory={work_dir}\nExecStart={exe} --config {cfg} --db-path {db}\nRestart=on-failure\nRestartSec=5\n\n[Install]\nWantedBy={wanted_by}\n"
    );

    std::fs::write(&unit_path, unit_content)
        .with_context(|| format!("Gagal menulis unit systemd ke {}", unit_path.display()))?;

    run_systemctl(&["daemon-reload"], user_mode)?;
    run_systemctl(&["enable", LINUX_SERVICE_NAME], user_mode)?;
    println!("Linux systemd service berhasil diinstal di {}", unit_path.display());
    Ok(())
}

#[cfg(not(windows))]
fn uninstall_linux_service(user_mode: bool) -> Result<()> {
    let _ = run_systemctl(&["stop", LINUX_SERVICE_NAME], user_mode);
    let _ = run_systemctl(&["disable", LINUX_SERVICE_NAME], user_mode);
    let unit_path = linux_unit_path(user_mode)?;
    if unit_path.exists() {
        std::fs::remove_file(&unit_path)?;
    }
    let _ = run_systemctl(&["daemon-reload"], user_mode);
    println!("Linux systemd service berhasil dihapus.");
    Ok(())
}

#[cfg(not(windows))]
fn control_linux_service(action: &str, user_mode: bool) -> Result<()> {
    run_systemctl(&[action, LINUX_SERVICE_NAME], user_mode)?;
    println!("Linux systemd service '{LINUX_SERVICE_NAME}' -> {action} berhasil.");
    Ok(())
}

#[cfg(not(windows))]
fn run_systemctl(args: &[&str], user_mode: bool) -> Result<()> {
    let mut cmd = std::process::Command::new("systemctl");
    if user_mode {
        cmd.arg("--user");
    }
    cmd.args(args);
    let out = cmd.output().context("Gagal menjalankan systemctl")?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(anyhow!("systemctl {:?} gagal: {}", args, stderr.trim()));
    }
    Ok(())
}
