use anyhow::{anyhow, Context, Result};
use serde::Serialize;
use std::path::{Path, PathBuf};

pub const WINDOWS_SERVICE_NAME: &str = "KevbeanBackupAgent";
pub const WINDOWS_SERVICE_DISPLAY: &str = "Kevbean Local Backup Agent";
pub const WINDOWS_SERVICE_DESC: &str =
    "Automated Restic backup agent with Windows VSS support, flexible scheduler, and local monitoring/restore dashboard.";
pub const LINUX_SERVICE_NAME: &str = "kevbean-backup-agent.service";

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
        .unwrap_or_else(|_| "backup-agent".to_string())
}

pub fn is_process_elevated() -> bool {
    #[cfg(windows)]
    {
        // Fast check using `net session` or PowerShell WindowsPrincipal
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
            install_command: format!(
                "\"{exe}\" service install --config \"{cfg}\" --db \"{db}\""
            ),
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
            install_command: format!(
                "sudo \"{exe}\" service install --config \"{cfg}\" --db \"{db}\""
            ),
            uninstall_command: format!("sudo \"{exe}\" service uninstall"),
            executable_path: exe,
            config_path: cfg,
            db_path: db,
        }
    }
}

pub fn generate_service_install_script(
    config_path: &Path,
    db_path: &Path,
    target_os: Option<&str>,
) -> ServiceScriptResponse {
    let exe = current_exe_string();
    let cfg = abs_path_string(config_path);
    let db = abs_path_string(db_path);
    let work_dir = Path::new(&cfg)
        .parent()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_else(|| ".".to_string());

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
        let content = format!(
            r#"# ==============================================================================
# Kevbean Local Backup Agent — Windows Service Installer (LocalSystem + VSS)
# Run this script in PowerShell as Administrator.
# ==============================================================================
$ErrorActionPreference = "Stop"

$ExePath    = "{exe}"
$ConfigPath = "{cfg}"
$DbPath     = "{db}"

# Verify Administrator privileges
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {{
    Write-Host "ERROR: Please run PowerShell as Administrator!" -ForegroundColor Red
    exit 1
}}

Write-Host "[1/2] Installing Windows Service ({svc})..." -ForegroundColor Cyan
& "$ExePath" service install --config "$ConfigPath" --db "$DbPath"

Write-Host "[2/2] Starting Windows Service ({svc})..." -ForegroundColor Cyan
& "$ExePath" service start

Write-Host "`nDone! Service is installed as LocalSystem (Windows VSS enabled)." -ForegroundColor Green
Write-Host "Dashboard: http://localhost:8080" -ForegroundColor Green
"#,
            exe = exe,
            cfg = cfg,
            db = db,
            svc = WINDOWS_SERVICE_NAME,
        );

        ServiceScriptResponse {
            filename: "install-kevbean-service.ps1".to_string(),
            target_os: "windows".to_string(),
            content,
            instructions: vec![
                "Stop any manually running backup-agent.exe window first (so port 8080 is free).".to_string(),
                "Open PowerShell as Administrator.".to_string(),
                "Run: powershell -ExecutionPolicy Bypass -File .\\install-kevbean-service.ps1".to_string(),
                "The service runs as LocalSystem with automatic startup and full Windows VSS permissions for backing up open/in-use files.".to_string(),
            ],
        }
    } else {
        let linux_exe = if cfg!(windows) {
            "/usr/local/bin/backup-agent"
        } else {
            &exe
        };
        let linux_dir = if cfg!(windows) {
            "/etc/kevbean-backup"
        } else {
            &work_dir
        };
        let linux_cfg = if cfg!(windows) {
            "/etc/kevbean-backup/config.toml"
        } else {
            &cfg
        };
        let linux_db = if cfg!(windows) {
            "/etc/kevbean-backup/backup_history.db"
        } else {
            &db
        };

        let content = format!(
            r#"#!/usr/bin/env bash
# ==============================================================================
# Kevbean Local Backup Agent — Linux systemd Service Installer
# Run as root: sudo bash install-kevbean-service.sh
# ==============================================================================
set -euo pipefail

SERVICE_FILE="/etc/systemd/system/{svc}"

if [[ $EUID -ne 0 ]]; then
  echo "ERROR: Please run as root (sudo bash $0)." >&2
  exit 1
fi

cat > "$SERVICE_FILE" <<'EOF'
[Unit]
Description=Kevbean Local Backup Agent & Monitoring Dashboard
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory={work_dir}
ExecStart={exe} --config {cfg} --db {db}
Restart=on-failure
RestartSec=5
Environment=RUST_LOG=info

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now {svc}
systemctl status {svc} --no-pager
"#,
            svc = LINUX_SERVICE_NAME,
            work_dir = linux_dir,
            exe = linux_exe,
            cfg = linux_cfg,
            db = linux_db,
        );

        ServiceScriptResponse {
            filename: "install-kevbean-service.sh".to_string(),
            target_os: "linux".to_string(),
            content,
            instructions: vec![
                "Place the compiled Linux `backup-agent` binary and lowercase `config.toml` in their target folder.".to_string(),
                "Review paths inside `install-kevbean-service.sh` if migrating from Windows.".to_string(),
                "Run: sudo bash install-kevbean-service.sh".to_string(),
                "Check logs anytime with: journalctl -u kevbean-backup-agent.service -f".to_string(),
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
            println!("Elevated/VSS : elevated={}, vss_ready={}", info.is_elevated, info.vss_ready);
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
// WINDOWS NATIVE SERVICE IMPLEMENTATION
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
        service_dispatcher::start(WINDOWS_SERVICE_NAME, ffi_service_main)
            .context("Gagal mendaftarkan dispatcher Windows Service (harus dijalankan oleh Windows SCM).")?;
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

        let (config_path, db_path) = SERVICE_PATHS.get().cloned().unwrap_or_else(|| {
            let cfg = crate::config::resolve_config_path(None);
            let db = crate::config::resolve_db_path(None, &cfg);
            (cfg, db)
        });

        let rt = tokio::runtime::Runtime::new().context("Gagal membuat Tokio runtime")?;
        let run_result = rt.block_on(crate::run_agent_runtime(
            config_path,
            db_path,
            true,
            shutdown_rx,
        ));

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
                OsString::from("--db"),
                OsString::from(&abs_db),
            ],
            dependencies: vec![],
            account_name: None, // LocalSystem (memiliki hak Administrator + Windows VSS)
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
        println!(
            "Windows Service '{WINDOWS_SERVICE_NAME}' berhasil diinstal (AutoStart, LocalSystem/VSS)."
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
        "[Unit]\nDescription=Kevbean Local Backup Agent & Monitoring Dashboard\nAfter=network-online.target\nWants=network-online.target\n\n[Service]\nType=simple\nWorkingDirectory={work_dir}\nExecStart={exe} --config {cfg} --db {db}\nRestart=on-failure\nRestartSec=5\n\n[Install]\nWantedBy={wanted_by}\n"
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
