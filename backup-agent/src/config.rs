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
    /// Restic compression mode: "max" | "auto" | "off" (defaults to "max" to save space on external drives).
    #[serde(default = "default_compression")]
    pub compression: String,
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
    "max".to_string()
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
            "off" => "off",
            "max" => "max",
            _ => "max",
        }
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
