use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

#[cfg(windows)]
pub const DEFAULT_SERVICE_DATA_DIR: &str = r"C:\ProgramData\KevbeanBackupAgent";
#[cfg(windows)]
pub const DEFAULT_SERVICE_INSTALL_DIR: &str = r"C:\Program Files\KevbeanBackupAgent";
#[cfg(not(windows))]
pub const DEFAULT_SERVICE_DATA_DIR: &str = "/etc/kevbean-backup";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    pub repository: RepoConfig,
    pub backup: BackupConfig,
    #[serde(default)]
    pub retention: RetentionConfig,
    #[serde(default)]
    pub schedule: ScheduleConfig,
    #[serde(default)]
    pub notifications: NotificationConfig,
    #[serde(default)]
    pub security: SecurityConfig,
    #[serde(default)]
    pub update: UpdateConfig,
    #[serde(default)]
    pub monitor: MonitorConfig,
    #[serde(default)]
    pub ml: MlConfig,
    #[serde(default)]
    pub server: ServerConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    /// HTTP bind address (e.g. "127.0.0.1:8080" for desktop or "0.0.0.0:8080" for server/LAN).
    /// Overridden by `BACKUP_AGENT_BIND` environment variable when set.
    #[serde(default = "default_bind_addr")]
    pub bind_addr: String,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            bind_addr: default_bind_addr(),
        }
    }
}

fn default_bind_addr() -> String {
    "127.0.0.1:8080".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RetentionConfig {
    /// Enable automatic snapshot retention cleanup (`restic forget --prune`).
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Number of daily snapshots to keep (default: 7 days).
    #[serde(default = "default_retention_keep_daily")]
    pub keep_daily: u32,
    /// Optional number of weekly snapshots to keep (0 = disabled).
    #[serde(default)]
    pub keep_weekly: u32,
    /// Optional number of monthly snapshots to keep (0 = disabled).
    #[serde(default)]
    pub keep_monthly: u32,
    /// Automatically run retention prune right after a successful backup.
    #[serde(default = "default_true")]
    pub auto_prune: bool,
}

impl Default for RetentionConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            keep_daily: default_retention_keep_daily(),
            keep_weekly: 0,
            keep_monthly: 0,
            auto_prune: true,
        }
    }
}

impl RetentionConfig {
    pub fn normalized(&self) -> Self {
        let keep_daily = self.keep_daily.clamp(1, 365);
        let keep_weekly = self.keep_weekly.min(104);
        let keep_monthly = self.keep_monthly.min(60);
        Self {
            enabled: self.enabled,
            keep_daily,
            keep_weekly,
            keep_monthly,
            auto_prune: self.auto_prune,
        }
    }
}

fn default_retention_keep_daily() -> u32 {
    7
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NotificationConfig {
    /// Enable Windows Native Toast notifications (delivered via kevbean-tray or interactive agent).
    #[serde(default = "default_true")]
    pub toast_enabled: bool,
    #[serde(default = "default_true")]
    pub notify_backup_success: bool,
    #[serde(default = "default_true")]
    pub notify_backup_warning: bool,
    #[serde(default = "default_true")]
    pub notify_backup_failed: bool,
    #[serde(default = "default_true")]
    pub notify_hardware_critical: bool,
    #[serde(default = "default_true")]
    pub notify_security_alerts: bool,
}

impl Default for NotificationConfig {
    fn default() -> Self {
        Self {
            toast_enabled: true,
            notify_backup_success: true,
            notify_backup_warning: true,
            notify_backup_failed: true,
            notify_hardware_critical: true,
            notify_security_alerts: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MlConfig {
    /// Enable integrated ML & Deep Learning (ONNX) engine across Device Monitor, EDR, and Smart Backup.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Directory containing optional external `.onnx` model overrides (`telemetry_autoencoder.onnx`, `malware_static.onnx`).
    #[serde(default = "default_ml_models_dir")]
    pub models_dir: String,
    /// Anomaly detection sensitivity: "low" | "medium" | "high"
    #[serde(default = "default_ml_sensitivity")]
    pub anomaly_sensitivity: String,
    /// AI EDR action mode: "alert_only" (safe default) | "auto_quarantine"
    #[serde(default = "default_ml_edr_mode")]
    pub ai_edr_mode: String,
    /// Confidence threshold (0.50..0.99) required for AI alert/quarantine verdicts.
    #[serde(default = "default_ml_quarantine_threshold")]
    pub ai_quarantine_threshold: f32,
    /// Enable smart backup deferral recommendation when system load is high or on low battery.
    #[serde(default = "default_true")]
    pub smart_schedule_defer: bool,
}

impl Default for MlConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            models_dir: default_ml_models_dir(),
            anomaly_sensitivity: default_ml_sensitivity(),
            ai_edr_mode: default_ml_edr_mode(),
            ai_quarantine_threshold: default_ml_quarantine_threshold(),
            smart_schedule_defer: true,
        }
    }
}

impl MlConfig {
    pub fn normalized(&self) -> Self {
        let sens = match self.anomaly_sensitivity.trim().to_lowercase().as_str() {
            "low" => "low".to_string(),
            "high" => "high".to_string(),
            _ => "medium".to_string(),
        };
        let mode = match self.ai_edr_mode.trim().to_lowercase().as_str() {
            "auto_quarantine" => "auto_quarantine".to_string(),
            _ => "alert_only".to_string(),
        };
        let models_dir = if self.models_dir.trim().is_empty() {
            default_ml_models_dir()
        } else {
            self.models_dir.trim().to_string()
        };
        Self {
            enabled: self.enabled,
            models_dir,
            anomaly_sensitivity: sens,
            ai_edr_mode: mode,
            ai_quarantine_threshold: self.ai_quarantine_threshold.clamp(0.60, 0.99),
            smart_schedule_defer: self.smart_schedule_defer,
        }
    }
}

fn default_ml_models_dir() -> String {
    "models".to_string()
}
fn default_ml_sensitivity() -> String {
    "medium".to_string()
}
fn default_ml_edr_mode() -> String {
    "alert_only".to_string()
}
fn default_ml_quarantine_threshold() -> f32 {
    0.92
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MonitorConfig {
    /// Enable background device telemetry monitoring & 24h history storage.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Real-time sampling interval in seconds (default 2s, clamped 1..30).
    #[serde(default = "default_monitor_sample_secs")]
    pub sample_interval_secs: u64,
    /// SQLite history persistence interval in seconds (default 30s, clamped 10..300).
    #[serde(default = "default_monitor_persist_secs")]
    pub persist_interval_secs: u64,
    /// Number of hours of metrics & alert history retained in SQLite (default 24h).
    #[serde(default = "default_monitor_retention_hours")]
    pub retention_hours: u64,
    /// Alert thresholds for abnormal hardware usage / low battery / high temperature.
    #[serde(default)]
    pub thresholds: MonitorThresholds,
}

impl Default for MonitorConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            sample_interval_secs: default_monitor_sample_secs(),
            persist_interval_secs: default_monitor_persist_secs(),
            retention_hours: default_monitor_retention_hours(),
            thresholds: MonitorThresholds::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MonitorThresholds {
    #[serde(default = "default_cpu_warn_pct")]
    pub cpu_warn_pct: f32,
    #[serde(default = "default_cpu_crit_pct")]
    pub cpu_crit_pct: f32,
    #[serde(default = "default_ram_warn_pct")]
    pub ram_warn_pct: f32,
    #[serde(default = "default_ram_crit_pct")]
    pub ram_crit_pct: f32,
    #[serde(default = "default_disk_warn_pct")]
    pub disk_warn_pct: f32,
    #[serde(default = "default_disk_crit_pct")]
    pub disk_crit_pct: f32,
    #[serde(default = "default_temp_warn_c")]
    pub temp_warn_c: f32,
    #[serde(default = "default_temp_crit_c")]
    pub temp_crit_c: f32,
    #[serde(default = "default_battery_low_warn_pct")]
    pub battery_low_warn_pct: f32,
    #[serde(default = "default_battery_low_crit_pct")]
    pub battery_low_crit_pct: f32,
}

impl Default for MonitorThresholds {
    fn default() -> Self {
        Self {
            cpu_warn_pct: default_cpu_warn_pct(),
            cpu_crit_pct: default_cpu_crit_pct(),
            ram_warn_pct: default_ram_warn_pct(),
            ram_crit_pct: default_ram_crit_pct(),
            disk_warn_pct: default_disk_warn_pct(),
            disk_crit_pct: default_disk_crit_pct(),
            temp_warn_c: default_temp_warn_c(),
            temp_crit_c: default_temp_crit_c(),
            battery_low_warn_pct: default_battery_low_warn_pct(),
            battery_low_crit_pct: default_battery_low_crit_pct(),
        }
    }
}

impl MonitorThresholds {
    pub fn normalized(&self) -> Self {
        let cpu_warn = self.cpu_warn_pct.clamp(10.0, 99.0);
        let cpu_crit = self.cpu_crit_pct.clamp(cpu_warn, 100.0);
        let ram_warn = self.ram_warn_pct.clamp(10.0, 99.0);
        let ram_crit = self.ram_crit_pct.clamp(ram_warn, 100.0);
        let disk_warn = self.disk_warn_pct.clamp(10.0, 99.0);
        let disk_crit = self.disk_crit_pct.clamp(disk_warn, 100.0);
        let temp_warn = self.temp_warn_c.clamp(40.0, 110.0);
        let temp_crit = self.temp_crit_c.clamp(temp_warn, 120.0);
        let batt_crit = self.battery_low_crit_pct.clamp(2.0, 50.0);
        let batt_warn = self.battery_low_warn_pct.clamp(batt_crit, 80.0);
        Self {
            cpu_warn_pct: cpu_warn,
            cpu_crit_pct: cpu_crit,
            ram_warn_pct: ram_warn,
            ram_crit_pct: ram_crit,
            disk_warn_pct: disk_warn,
            disk_crit_pct: disk_crit,
            temp_warn_c: temp_warn,
            temp_crit_c: temp_crit,
            battery_low_warn_pct: batt_warn,
            battery_low_crit_pct: batt_crit,
        }
    }
}

fn default_monitor_sample_secs() -> u64 {
    2
}
fn default_monitor_persist_secs() -> u64 {
    30
}
fn default_monitor_retention_hours() -> u64 {
    24
}
fn default_cpu_warn_pct() -> f32 {
    80.0
}
fn default_cpu_crit_pct() -> f32 {
    95.0
}
fn default_ram_warn_pct() -> f32 {
    80.0
}
fn default_ram_crit_pct() -> f32 {
    92.0
}
fn default_disk_warn_pct() -> f32 {
    85.0
}
fn default_disk_crit_pct() -> f32 {
    95.0
}
fn default_temp_warn_c() -> f32 {
    80.0
}
fn default_temp_crit_c() -> f32 {
    92.0
}
fn default_battery_low_warn_pct() -> f32 {
    20.0
}
fn default_battery_low_crit_pct() -> f32 {
    10.0
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateConfig {
    /// GitHub repository in `owner/repo` format used to check/download latest releases.
    #[serde(default = "default_github_repo")]
    pub github_repo: String,
    /// Optional local path to a newer `kevbean-backup.exe` (for 1-click local/offline updates).
    #[serde(default)]
    pub local_binary_path: String,
}

impl Default for UpdateConfig {
    fn default() -> Self {
        Self {
            github_repo: default_github_repo(),
            local_binary_path: String::new(),
        }
    }
}

fn default_github_repo() -> String {
    "gunamulyaa/Kevbean-backup".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityConfig {
    /// Enable/disable background EDR, AV, and vulnerability scanning workers.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Directories monitored in real-time and scanned by AV/YARA.
    /// If empty, defaults to `[backup].sources` (or safe user watch directories).
    #[serde(default)]
    pub watch_paths: Vec<String>,
    /// Additional paths/patterns excluded from both EDR real-time watch & AV scans.
    /// (The backup repository, quarantine folder, rules/feeds folders, DB, and official backup processes
    /// are ALWAYS excluded automatically via SharedExclusions.)
    #[serde(default)]
    pub excluded_paths: Vec<String>,
    /// Additional trusted process names (lowercase executable names) never flagged by process monitor.
    #[serde(default)]
    pub trusted_processes: Vec<String>,
    /// Directory containing `.yar` YARA rules (relative to config dir if not absolute).
    #[serde(default = "default_rules_dir")]
    pub rules_dir: String,
    /// Isolated directory for quarantined files (relative to config dir if not absolute).
    #[serde(default = "default_quarantine_dir")]
    pub quarantine_dir: String,
    /// Local cache directory for downloaded CVE/IOC threat feeds (relative to config dir if not absolute).
    #[serde(default = "default_feeds_dir")]
    pub feeds_dir: String,
    /// Automatically move files matching AV/YARA/IOC detections to quarantine.
    #[serde(default = "default_true")]
    pub auto_quarantine: bool,
    /// Max file size (MB) scanned by YARA/SHA-256 to protect disk I/O and backup performance.
    #[serde(default = "default_max_scan_file_mb")]
    pub max_scan_file_mb: u64,
    /// Scheduled Threat Intelligence sync interval in hours (0 disables periodic online sync).
    #[serde(default = "default_feed_sync_interval_hours")]
    pub feed_sync_interval_hours: u64,
    /// Optional remote threat feed URLs (gracefully falls back to local cache when offline).
    #[serde(default)]
    pub feed_urls: ThreatFeedUrls,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreatFeedUrls {
    /// Remote JSON feed URL for CVE entries (e.g. CISA KEV catalog).
    #[serde(default = "default_cve_feed_url")]
    pub cve_url: String,
    /// Remote JSON/text feed URL for malicious SHA-256 / IOC hashes (e.g. abuse.ch MalwareBazaar / Feodo).
    #[serde(default = "default_ioc_feed_url")]
    pub ioc_url: String,
}

impl Default for ThreatFeedUrls {
    fn default() -> Self {
        Self {
            cve_url: default_cve_feed_url(),
            ioc_url: default_ioc_feed_url(),
        }
    }
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            watch_paths: Vec::new(),
            excluded_paths: Vec::new(),
            trusted_processes: Vec::new(),
            rules_dir: default_rules_dir(),
            quarantine_dir: default_quarantine_dir(),
            feeds_dir: default_feeds_dir(),
            auto_quarantine: true,
            max_scan_file_mb: default_max_scan_file_mb(),
            feed_sync_interval_hours: default_feed_sync_interval_hours(),
            feed_urls: ThreatFeedUrls::default(),
        }
    }
}

fn default_rules_dir() -> String {
    "rules".to_string()
}

fn default_quarantine_dir() -> String {
    "quarantine".to_string()
}

fn default_feeds_dir() -> String {
    "feeds".to_string()
}

fn default_max_scan_file_mb() -> u64 {
    32
}

fn default_feed_sync_interval_hours() -> u64 {
    6
}

fn default_cve_feed_url() -> String {
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
        .to_string()
}

fn default_ioc_feed_url() -> String {
    "https://bazaar.abuse.ch/export/txt/sha256/recent/".to_string()
}

#[derive(Debug, Clone)]
pub struct ResolvedSecurityDirs {
    pub rules_dir: PathBuf,
    pub quarantine_dir: PathBuf,
    pub feeds_dir: PathBuf,
}

impl Config {
    /// Resolves `rules/`, `quarantine/`, and `feeds/` paths relative to the directory holding `config.toml`
    /// (unless configured as absolute paths), so both interactive and Windows Service runs stay consistent.
    pub fn resolve_security_dirs(&self, config_path: &Path) -> ResolvedSecurityDirs {
        let base_dir = config_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));

        let resolve = |raw: &str, fallback: &str| -> PathBuf {
            let trimmed = raw.trim();
            let candidate = if trimmed.is_empty() {
                PathBuf::from(fallback)
            } else {
                PathBuf::from(trimmed)
            };
            if candidate.is_absolute() {
                candidate
            } else {
                base_dir.join(candidate)
            }
        };

        ResolvedSecurityDirs {
            rules_dir: resolve(&self.security.rules_dir, "rules"),
            quarantine_dir: resolve(&self.security.quarantine_dir, "quarantine"),
            feeds_dir: resolve(&self.security.feeds_dir, "feeds"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepoConfig {
    pub path: String,
    pub password: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupConfig {
    pub sources: Vec<String>,
    #[serde(default)]
    pub excludes: Vec<String>,
    /// Use Windows Volume Shadow Copy Service (`--use-fs-snapshot`) to back up open/locked files.
    #[serde(default = "default_true")]
    pub use_vss: bool,
    /// If VSS fails due to insufficient privileges (e.g. non-admin interactive run),
    /// automatically retry backup without `--use-fs-snapshot`.
    #[serde(default = "default_true")]
    pub vss_fallback: bool,
    /// Restic compression mode: "auto" (recommended, fast) | "off" (fastest) | "max" (smallest, slow).
    #[serde(default = "default_compression")]
    pub compression: String,
    /// Number of files Restic reads in parallel (`--read-concurrency`, default 4 for faster small-file throughput).
    #[serde(default = "default_read_concurrency")]
    pub read_concurrency: u32,
    /// Automatically exclude heavy regeneratable dev/toolchain caches (.cargo, .rustup, .ollama, .vscode extensions, etc.).
    #[serde(default = "default_true")]
    pub skip_dev_caches: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScheduleMode {
    Disabled,
    Daily,
    MultipleDaily,
    Weekly,
}

impl Default for ScheduleMode {
    fn default() -> Self {
        Self::Disabled
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MultipleDailyStrategy {
    FixedTimes,
    IntervalHours,
}

impl Default for MultipleDailyStrategy {
    fn default() -> Self {
        Self::FixedTimes
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScheduleConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub mode: ScheduleMode,
    /// Local 24-hour time ("HH:MM") used by `daily` and `weekly` modes.
    #[serde(default = "default_time")]
    pub time: String,
    /// Strategy for `multiple_daily`: `fixed_times` or `interval_hours`.
    #[serde(default)]
    pub multiple_strategy: MultipleDailyStrategy,
    /// Local 24-hour times ("HH:MM") used when `mode = "multiple_daily"` and `multiple_strategy = "fixed_times"`.
    #[serde(default = "default_multiple_times")]
    pub times: Vec<String>,
    /// Interval in hours (1..=12) used when `mode = "multiple_daily"` and `multiple_strategy = "interval_hours"`.
    #[serde(default = "default_interval_hours")]
    pub interval_hours: u32,
    /// Weekdays used by `weekly` mode: "mon", "tue", "wed", "thu", "fri", "sat", "sun".
    #[serde(default = "default_weekdays")]
    pub weekdays: Vec<String>,
}

impl Default for ScheduleConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: ScheduleMode::Disabled,
            time: default_time(),
            multiple_strategy: MultipleDailyStrategy::FixedTimes,
            times: default_multiple_times(),
            interval_hours: default_interval_hours(),
            weekdays: default_weekdays(),
        }
    }
}

fn default_true() -> bool {
    true
}

fn default_compression() -> String {
    "auto".to_string()
}

fn default_read_concurrency() -> u32 {
    4
}

fn default_time() -> String {
    "02:00".to_string()
}

fn default_multiple_times() -> Vec<String> {
    vec!["08:00".to_string(), "14:00".to_string(), "20:00".to_string()]
}

fn default_interval_hours() -> u32 {
    6
}

fn default_weekdays() -> Vec<String> {
    vec!["mon".to_string(), "wed".to_string(), "fri".to_string()]
}

impl Config {
    pub fn load<P: AsRef<Path>>(path: P) -> Result<Self> {
        let path_ref = path.as_ref();
        let content = fs::read_to_string(path_ref).with_context(|| {
            format!(
                "Gagal membaca file {}. Pastikan file ada di folder proyek atau tentukan dengan --config.",
                path_ref.display()
            )
        })?;
        let config: Config = toml::from_str(&content)
            .with_context(|| format!("Format {} tidak valid.", path_ref.display()))?;
        Ok(config)
    }

    pub fn save<P: AsRef<Path>>(&self, path: P) -> Result<()> {
        let path_ref = path.as_ref();
        if let Some(parent) = path_ref.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = fs::create_dir_all(parent);
            }
        }
        let serialized =
            toml::to_string_pretty(self).context("Gagal menyusun serialisasi TOML config")?;
        fs::write(path_ref, serialized)
            .with_context(|| format!("Gagal menyimpan konfigurasi ke {}", path_ref.display()))?;
        Ok(())
    }

    pub fn normalized_compression(&self) -> &'static str {
        match self.backup.compression.trim().to_lowercase().as_str() {
            "auto" => "auto",
            "fastest" => "fastest",
            "off" => "off",
            "max" => "max",
            _ => "auto",
        }
    }

    pub fn normalized_read_concurrency(&self) -> u32 {
        self.backup.read_concurrency.clamp(1, 16)
    }
}

/// Resolves the config file path dynamically without relying on a fragile relative CWD:
/// 1. Explicit `--config` CLI flag
/// 2. `KEVBEAN_CONFIG` / `BACKUP_AGENT_CONFIG` environment variable
/// 3. When running as OS service: standard system data directory (`C:\ProgramData\KevbeanBackupAgent\config.toml`)
/// 4. Current working directory (`config.toml` / `Config.toml`)
/// 5. Next to executable (`<exe_dir>\config.toml` / `Config.toml`)
/// 6. Standard system data directory fallback
pub fn resolve_config_path(explicit: Option<&str>, running_as_service: bool) -> PathBuf {
    if let Some(p) = explicit {
        return PathBuf::from(p);
    }

    if let Ok(env_p) = std::env::var("KEVBEAN_CONFIG").or_else(|_| std::env::var("BACKUP_AGENT_CONFIG")) {
        let trimmed = env_p.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }

    let program_data_cfg = PathBuf::from(DEFAULT_SERVICE_DATA_DIR).join("config.toml");

    if running_as_service && program_data_cfg.exists() {
        return program_data_cfg;
    }

    if !running_as_service {
        let cwd_lower = PathBuf::from("config.toml");
        if cwd_lower.exists() {
            return cwd_lower;
        }
        let cwd_upper = PathBuf::from("Config.toml");
        if cwd_upper.exists() {
            return cwd_upper;
        }
    }

    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let exe_lower = dir.join("config.toml");
            if exe_lower.exists() {
                return exe_lower;
            }
            let exe_upper = dir.join("Config.toml");
            if exe_upper.exists() {
                return exe_upper;
            }
        }
    }

    if program_data_cfg.exists() || running_as_service {
        return program_data_cfg;
    }

    PathBuf::from("config.toml")
}

/// Resolves the SQLite database path so OS services keep the DB consistently alongside `config.toml`
/// (e.g. `C:\ProgramData\KevbeanBackupAgent\backup_history.db`).
pub fn resolve_db_path(explicit: Option<&str>, config_path: &Path) -> PathBuf {
    if let Some(p) = explicit {
        return PathBuf::from(p);
    }
    if let Ok(env_p) = std::env::var("KEVBEAN_DB").or_else(|_| std::env::var("BACKUP_AGENT_DB")) {
        let trimmed = env_p.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    if let Some(parent) = config_path.parent() {
        if !parent.as_os_str().is_empty() {
            return parent.join(crate::db::DEFAULT_DB_PATH);
        }
    }
    PathBuf::from(crate::db::DEFAULT_DB_PATH)
}

/// Resolves the `restic` executable: checks alongside `kevbean-backup.exe` first,
/// then standard Program Files install dir on Windows, then falls back to `PATH`.
pub fn resolve_restic_binary() -> PathBuf {
    let bin_name = if cfg!(windows) { "restic.exe" } else { "restic" };
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let bundled = dir.join(bin_name);
            if bundled.exists() {
                return bundled;
            }
        }
    }
    #[cfg(windows)]
    {
        let installed = PathBuf::from(DEFAULT_SERVICE_INSTALL_DIR).join(bin_name);
        if installed.exists() {
            return installed;
        }
    }
    PathBuf::from(bin_name)
}
