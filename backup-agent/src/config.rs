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
    pub schedule: ScheduleConfig,
    #[serde(default)]
    pub security: SecurityConfig,
    #[serde(default)]
    pub update: UpdateConfig,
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
