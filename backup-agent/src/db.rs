use anyhow::{Context, Result};
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub const DEFAULT_DB_PATH: &str = "backup_history.db";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupJob {
    pub id: i64,
    pub start_time: String,
    pub end_time: String,
    pub status: String,
    pub files_new: i64,
    pub files_changed: i64,
    pub data_added_bytes: i64,
    pub duration_secs: f64,
    pub error_message: Option<String>,
    pub trigger_source: String,
    pub used_vss: bool,
}

#[derive(Debug, Clone)]
pub struct NewBackupJob {
    pub start_time: String,
    pub end_time: String,
    pub status: String,
    pub files_new: i64,
    pub files_changed: i64,
    pub data_added_bytes: i64,
    pub duration_secs: f64,
    pub error_message: Option<String>,
    pub trigger_source: String,
    pub used_vss: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RestoreJob {
    pub id: i64,
    pub start_time: String,
    pub end_time: String,
    pub restore_type: String,
    pub snapshot_id: String,
    pub target_path: String,
    pub include_paths: Option<String>,
    pub overwrite_policy: String,
    pub verify: bool,
    pub dry_run: bool,
    pub status: String,
    pub files_restored: i64,
    pub bytes_restored: i64,
    pub duration_secs: f64,
    pub error_message: Option<String>,
}

#[derive(Debug, Clone)]
pub struct NewRestoreJob {
    pub start_time: String,
    pub end_time: String,
    pub restore_type: String,
    pub snapshot_id: String,
    pub target_path: String,
    pub include_paths: Option<String>,
    pub overwrite_policy: String,
    pub verify: bool,
    pub dry_run: bool,
    pub status: String,
    pub files_restored: i64,
    pub bytes_restored: i64,
    pub duration_secs: f64,
    pub error_message: Option<String>,
}

// ============================================================================
// EDR, Antivirus, Quarantine, Vulnerability & Threat Intelligence Models
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityEvent {
    pub id: i64,
    pub timestamp: String,
    pub event_type: String,
    pub severity: String,
    pub title: String,
    pub details_json: String,
    pub action_taken: String,
    pub resolved: bool,
}

#[derive(Debug, Clone)]
pub struct NewSecurityEvent {
    pub timestamp: String,
    pub event_type: String,
    pub severity: String,
    pub title: String,
    pub details_json: String,
    pub action_taken: String,
    pub resolved: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantineItem {
    pub id: i64,
    pub timestamp: String,
    pub original_path: String,
    pub quarantine_path: String,
    pub sha256: String,
    pub detection_rule: String,
    pub status: String,
}

#[derive(Debug, Clone)]
pub struct NewQuarantineItem {
    pub timestamp: String,
    pub original_path: String,
    pub quarantine_path: String,
    pub sha256: String,
    pub detection_rule: String,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VulnFinding {
    pub id: i64,
    pub scan_timestamp: String,
    pub category: String,
    pub target_name: String,
    pub identifier: String,
    pub severity: String,
    pub description: String,
    pub status: String,
}

#[derive(Debug, Clone)]
pub struct NewVulnFinding {
    pub scan_timestamp: String,
    pub category: String,
    pub target_name: String,
    pub identifier: String,
    pub severity: String,
    pub description: String,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreatFeedMeta {
    pub feed_name: String,
    pub last_updated: String,
    pub record_count: i64,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EdrSummaryCounts {
    pub total_events: i64,
    pub unresolved_events: i64,
    pub critical_high_events: i64,
    pub quarantined_active: i64,
    pub open_vulns: i64,
    pub open_ports: i64,
    pub ioc_findings: i64,
    pub cve_findings: i64,
}

// ============================================================================
// Device Monitoring (24h Time-Series, Threshold Alerts & Multi-Device Fleet)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceMetricPoint {
    pub timestamp: String,
    pub ts_epoch: i64,
    pub cpu_pct: f32,
    pub ram_pct: f32,
    pub ram_used_bytes: u64,
    pub ram_total_bytes: u64,
    pub swap_pct: f32,
    pub disk_max_pct: f32,
    pub disk_read_bps: u64,
    pub disk_write_bps: u64,
    pub net_rx_bps: u64,
    pub net_tx_bps: u64,
    pub max_temp_c: Option<f32>,
    pub battery_pct: Option<f32>,
    pub battery_charging: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MonitorAlertRecord {
    pub id: i64,
    pub timestamp: String,
    pub ts_epoch: i64,
    pub metric: String,
    pub severity: String,
    pub value: f32,
    pub threshold: f32,
    pub message: String,
}

#[derive(Debug, Clone)]
pub struct NewMonitorAlert {
    pub timestamp: String,
    pub ts_epoch: i64,
    pub metric: String,
    pub severity: String,
    pub value: f32,
    pub threshold: f32,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MonitoredDeviceRecord {
    pub id: i64,
    pub name: String,
    pub base_url: String,
    pub notes: String,
    pub created_at: String,
}

// ============================================================================
// Machine Learning & Deep Learning Tables (Baselines, Anomalies, Forecasts, Verdicts)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MlHourlyBaselineRecord {
    pub hour: u8, // 0..23
    pub sample_count: i64,
    pub cpu_mean: f64,
    pub cpu_var: f64,
    pub ram_mean: f64,
    pub ram_var: f64,
    pub disk_io_log_mean: f64,
    pub disk_io_log_var: f64,
    pub net_log_mean: f64,
    pub net_log_var: f64,
    pub ac_plugged_ratio: f64,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MlAnomalyRecord {
    pub id: i64,
    pub timestamp: String,
    pub ts_epoch: i64,
    pub score: f32,           // 0..100
    pub ae_error: f32,        // ONNX Autoencoder MSE
    pub stat_zscore: f32,     // Max hourly Z-score
    pub severity: String,     // "UNUSUAL" | "ANOMALY"
    pub primary_metric: String,
    pub explanation: String,
}

#[derive(Debug, Clone)]
pub struct NewMlAnomaly {
    pub timestamp: String,
    pub ts_epoch: i64,
    pub score: f32,
    pub ae_error: f32,
    pub stat_zscore: f32,
    pub severity: String,
    pub primary_metric: String,
    pub explanation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MlForecastRecord {
    pub id: i64,
    pub timestamp: String,
    pub target_key: String,   // e.g. "disk:C:\\" or "battery:health"
    pub metric_label: String,
    pub current_value: f64,
    pub daily_slope: f64,
    pub days_to_critical: Option<f64>,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MlFileVerdictRecord {
    pub id: i64,
    pub timestamp: String,
    pub ts_epoch: i64,
    pub file_path: String,
    pub file_size: u64,
    pub entropy: f32,
    pub threat_prob: f32,     // 0.0..1.0
    pub verdict: String,      // "BENIGN" | "SUSPICIOUS" | "MALICIOUS"
    pub model_source: String, // "onnx_embedded" | "onnx_external"
    pub action_taken: String, // "LOGGED" | "ALERTED" | "QUARANTINED"
    pub reasons: String,
}

#[derive(Debug, Clone)]
pub struct NewMlFileVerdict {
    pub timestamp: String,
    pub ts_epoch: i64,
    pub file_path: String,
    pub file_size: u64,
    pub entropy: f32,
    pub threat_prob: f32,
    pub verdict: String,
    pub model_source: String,
    pub action_taken: String,
    pub reasons: String,
}

#[derive(Debug, Clone)]
pub struct Database {
    path: PathBuf,
}

impl Database {
    pub fn new<P: AsRef<Path>>(path: P) -> Result<Self> {
        let path_buf = path.as_ref().to_path_buf();
        if let Some(parent) = path_buf.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).with_context(|| {
                    format!(
                        "Gagal membuat direktori database SQLite: {}",
                        parent.display()
                    )
                })?;
            }
        }
        let db = Self { path: path_buf };
        db.init()?;
        Ok(db)
    }

    fn connect(&self) -> Result<Connection> {
        let conn = Connection::open(&self.path)
            .with_context(|| format!("Gagal membuka database SQLite: {}", self.path.display()))?;
        conn.execute_batch("PRAGMA journal_mode = WAL; PRAGMA busy_timeout = 5000;")
            .context("Gagal mengatur PRAGMA SQLite")?;
        Ok(conn)
    }

    pub fn init(&self) -> Result<()> {
        let conn = self.connect()?;
        conn.execute(
            "CREATE TABLE IF NOT EXISTS backup_jobs (
                id               INTEGER PRIMARY KEY AUTOINCREMENT,
                start_time       TEXT NOT NULL,
                end_time         TEXT NOT NULL,
                status           TEXT NOT NULL,
                files_new        INTEGER NOT NULL DEFAULT 0,
                files_changed    INTEGER NOT NULL DEFAULT 0,
                data_added_bytes INTEGER NOT NULL DEFAULT 0,
                duration_secs    REAL NOT NULL DEFAULT 0.0,
                error_message    TEXT,
                trigger_source   TEXT NOT NULL DEFAULT 'MANUAL',
                used_vss         INTEGER NOT NULL DEFAULT 0
            )",
            [],
        )
        .context("Gagal menginisialisasi tabel backup_jobs")?;

        // Non-destructive migration for existing backup_history.db files
        let _ = conn.execute(
            "ALTER TABLE backup_jobs ADD COLUMN trigger_source TEXT NOT NULL DEFAULT 'MANUAL'",
            [],
        );
        let _ = conn.execute(
            "ALTER TABLE backup_jobs ADD COLUMN used_vss INTEGER NOT NULL DEFAULT 0",
            [],
        );

        conn.execute(
            "CREATE TABLE IF NOT EXISTS restore_jobs (
                id                 INTEGER PRIMARY KEY AUTOINCREMENT,
                start_time         TEXT NOT NULL,
                end_time           TEXT NOT NULL,
                restore_type       TEXT NOT NULL,
                snapshot_id        TEXT NOT NULL,
                target_path        TEXT NOT NULL,
                include_paths      TEXT,
                overwrite_policy   TEXT NOT NULL DEFAULT 'always',
                verify             INTEGER NOT NULL DEFAULT 0,
                dry_run            INTEGER NOT NULL DEFAULT 0,
                status             TEXT NOT NULL,
                files_restored     INTEGER NOT NULL DEFAULT 0,
                bytes_restored     INTEGER NOT NULL DEFAULT 0,
                duration_secs      REAL NOT NULL DEFAULT 0.0,
                error_message      TEXT
            )",
            [],
        )
        .context("Gagal menginisialisasi tabel restore_jobs")?;

        // EDR / AV / Quarantine / Vulnerability / Threat Intelligence tables (safe additive migration)
        conn.execute(
            "CREATE TABLE IF NOT EXISTS security_events (
                id           INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp    TEXT NOT NULL,
                event_type   TEXT NOT NULL,
                severity     TEXT NOT NULL,
                title        TEXT NOT NULL,
                details_json TEXT NOT NULL DEFAULT '{}',
                action_taken TEXT NOT NULL DEFAULT 'LOGGED',
                resolved     INTEGER NOT NULL DEFAULT 0
            )",
            [],
        )
        .context("Gagal menginisialisasi tabel security_events")?;

        conn.execute(
            "CREATE TABLE IF NOT EXISTS quarantine_vault (
                id              INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp       TEXT NOT NULL,
                original_path   TEXT NOT NULL,
                quarantine_path TEXT NOT NULL,
                sha256          TEXT NOT NULL,
                detection_rule  TEXT NOT NULL,
                status          TEXT NOT NULL DEFAULT 'QUARANTINED'
            )",
            [],
        )
        .context("Gagal menginisialisasi tabel quarantine_vault")?;

        conn.execute(
            "CREATE TABLE IF NOT EXISTS vuln_findings (
                id             INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_timestamp TEXT NOT NULL,
                category       TEXT NOT NULL,
                target_name    TEXT NOT NULL,
                identifier     TEXT NOT NULL,
                severity       TEXT NOT NULL,
                description    TEXT NOT NULL,
                status         TEXT NOT NULL DEFAULT 'OPEN'
            )",
            [],
        )
        .context("Gagal menginisialisasi tabel vuln_findings")?;

        conn.execute(
            "CREATE TABLE IF NOT EXISTS threat_feeds_meta (
                feed_name    TEXT PRIMARY KEY,
                last_updated TEXT NOT NULL,
                record_count INTEGER NOT NULL DEFAULT 0,
                status       TEXT NOT NULL
            )",
            [],
        )
        .context("Gagal menginisialisasi tabel threat_feeds_meta")?;

        conn.execute_batch(
            "CREATE INDEX IF NOT EXISTS idx_security_events_ts ON security_events(timestamp DESC);
             CREATE INDEX IF NOT EXISTS idx_security_events_sev ON security_events(severity);
             CREATE INDEX IF NOT EXISTS idx_quarantine_status ON quarantine_vault(status);
             CREATE INDEX IF NOT EXISTS idx_vuln_category ON vuln_findings(category, severity);",
        )
        .context("Gagal membuat index tabel keamanan")?;

        // Device monitoring tables (24h metrics, threshold alerts & multi-device fleet)
        conn.execute(
            "CREATE TABLE IF NOT EXISTS device_metrics_history (
                id               INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp        TEXT NOT NULL,
                ts_epoch         INTEGER NOT NULL,
                cpu_pct          REAL NOT NULL DEFAULT 0.0,
                ram_pct          REAL NOT NULL DEFAULT 0.0,
                ram_used_bytes   INTEGER NOT NULL DEFAULT 0,
                ram_total_bytes  INTEGER NOT NULL DEFAULT 0,
                swap_pct         REAL NOT NULL DEFAULT 0.0,
                disk_max_pct     REAL NOT NULL DEFAULT 0.0,
                disk_read_bps    INTEGER NOT NULL DEFAULT 0,
                disk_write_bps   INTEGER NOT NULL DEFAULT 0,
                net_rx_bps       INTEGER NOT NULL DEFAULT 0,
                net_tx_bps       INTEGER NOT NULL DEFAULT 0,
                max_temp_c       REAL,
                battery_pct      REAL,
                battery_charging INTEGER
            )",
            [],
        )
        .context("Gagal menginisialisasi tabel device_metrics_history")?;

        conn.execute(
            "CREATE TABLE IF NOT EXISTS monitor_alerts (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp   TEXT NOT NULL,
                ts_epoch    INTEGER NOT NULL,
                metric      TEXT NOT NULL,
                severity    TEXT NOT NULL,
                value       REAL NOT NULL DEFAULT 0.0,
                threshold   REAL NOT NULL DEFAULT 0.0,
                message     TEXT NOT NULL
            )",
            [],
        )
        .context("Gagal menginisialisasi tabel monitor_alerts")?;

        conn.execute(
            "CREATE TABLE IF NOT EXISTS monitored_devices (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                name        TEXT NOT NULL,
                base_url    TEXT NOT NULL UNIQUE,
                notes       TEXT NOT NULL DEFAULT '',
                created_at  TEXT NOT NULL
            )",
            [],
        )
        .context("Gagal menginisialisasi tabel monitored_devices")?;

        conn.execute_batch(
            "CREATE INDEX IF NOT EXISTS idx_device_metrics_epoch ON device_metrics_history(ts_epoch DESC);
             CREATE INDEX IF NOT EXISTS idx_monitor_alerts_epoch ON monitor_alerts(ts_epoch DESC);",
        )
        .context("Gagal membuat index tabel device monitoring")?;

        // Machine Learning & Deep Learning tables
        conn.execute(
            "CREATE TABLE IF NOT EXISTS ml_hourly_baselines (
                hour             INTEGER PRIMARY KEY,
                sample_count     INTEGER NOT NULL DEFAULT 0,
                cpu_mean         REAL NOT NULL DEFAULT 0.0,
                cpu_var          REAL NOT NULL DEFAULT 25.0,
                ram_mean         REAL NOT NULL DEFAULT 0.0,
                ram_var          REAL NOT NULL DEFAULT 25.0,
                disk_io_log_mean REAL NOT NULL DEFAULT 0.0,
                disk_io_log_var  REAL NOT NULL DEFAULT 1.0,
                net_log_mean     REAL NOT NULL DEFAULT 0.0,
                net_log_var      REAL NOT NULL DEFAULT 1.0,
                ac_plugged_ratio REAL NOT NULL DEFAULT 0.5,
                updated_at       TEXT NOT NULL
            )",
            [],
        )
        .context("Gagal menginisialisasi tabel ml_hourly_baselines")?;

        conn.execute(
            "CREATE TABLE IF NOT EXISTS ml_anomalies (
                id             INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp      TEXT NOT NULL,
                ts_epoch       INTEGER NOT NULL,
                score          REAL NOT NULL DEFAULT 0.0,
                ae_error       REAL NOT NULL DEFAULT 0.0,
                stat_zscore    REAL NOT NULL DEFAULT 0.0,
                severity       TEXT NOT NULL,
                primary_metric TEXT NOT NULL,
                explanation    TEXT NOT NULL
            )",
            [],
        )
        .context("Gagal menginisialisasi tabel ml_anomalies")?;

        conn.execute(
            "CREATE TABLE IF NOT EXISTS ml_forecasts (
                id               INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp        TEXT NOT NULL,
                target_key       TEXT NOT NULL UNIQUE,
                metric_label     TEXT NOT NULL,
                current_value    REAL NOT NULL DEFAULT 0.0,
                daily_slope      REAL NOT NULL DEFAULT 0.0,
                days_to_critical REAL,
                summary          TEXT NOT NULL
            )",
            [],
        )
        .context("Gagal menginisialisasi tabel ml_forecasts")?;

        conn.execute(
            "CREATE TABLE IF NOT EXISTS ml_file_verdicts (
                id           INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp    TEXT NOT NULL,
                ts_epoch     INTEGER NOT NULL,
                file_path    TEXT NOT NULL,
                file_size    INTEGER NOT NULL DEFAULT 0,
                entropy      REAL NOT NULL DEFAULT 0.0,
                threat_prob  REAL NOT NULL DEFAULT 0.0,
                verdict      TEXT NOT NULL,
                model_source TEXT NOT NULL,
                action_taken TEXT NOT NULL,
                reasons      TEXT NOT NULL
            )",
            [],
        )
        .context("Gagal menginisialisasi tabel ml_file_verdicts")?;

        conn.execute_batch(
            "CREATE INDEX IF NOT EXISTS idx_ml_anomalies_epoch ON ml_anomalies(ts_epoch DESC);
             CREATE INDEX IF NOT EXISTS idx_ml_verdicts_epoch ON ml_file_verdicts(ts_epoch DESC);",
        )
        .context("Gagal membuat index tabel ML")?;

        Ok(())
    }

    pub fn insert_job(&self, job: &NewBackupJob) -> Result<i64> {
        let conn = self.connect()?;
        conn.execute(
            "INSERT INTO backup_jobs (
                start_time,
                end_time,
                status,
                files_new,
                files_changed,
                data_added_bytes,
                duration_secs,
                error_message,
                trigger_source,
                used_vss
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                job.start_time,
                job.end_time,
                job.status,
                job.files_new,
                job.files_changed,
                job.data_added_bytes,
                job.duration_secs,
                job.error_message,
                job.trigger_source,
                i64::from(job.used_vss),
            ],
        )
        .context("Gagal menyimpan riwayat backup_jobs ke SQLite")?;

        Ok(conn.last_insert_rowid())
    }

    pub fn list_jobs(&self, limit: i64) -> Result<Vec<BackupJob>> {
        let conn = self.connect()?;
        let mut stmt = conn
            .prepare(
                "SELECT
                    id,
                    start_time,
                    end_time,
                    status,
                    files_new,
                    files_changed,
                    data_added_bytes,
                    duration_secs,
                    error_message,
                    COALESCE(trigger_source, 'MANUAL'),
                    COALESCE(used_vss, 0)
                 FROM backup_jobs
                 ORDER BY id DESC
                 LIMIT ?1",
            )
            .context("Gagal menyiapkan query list backup_jobs")?;

        let rows = stmt
            .query_map(params![limit], |row| {
                Ok(BackupJob {
                    id: row.get(0)?,
                    start_time: row.get(1)?,
                    end_time: row.get(2)?,
                    status: row.get(3)?,
                    files_new: row.get(4)?,
                    files_changed: row.get(5)?,
                    data_added_bytes: row.get(6)?,
                    duration_secs: row.get(7)?,
                    error_message: row.get(8)?,
                    trigger_source: row.get(9)?,
                    used_vss: row.get::<_, i64>(10)? != 0,
                })
            })
            .context("Gagal membaca baris backup_jobs")?;

        let mut jobs = Vec::new();
        for row in rows {
            jobs.push(row.context("Gagal mem-parsing baris backup_jobs")?);
        }
        Ok(jobs)
    }

    pub fn insert_restore_job(&self, job: &NewRestoreJob) -> Result<i64> {
        let conn = self.connect()?;
        conn.execute(
            "INSERT INTO restore_jobs (
                start_time,
                end_time,
                restore_type,
                snapshot_id,
                target_path,
                include_paths,
                overwrite_policy,
                verify,
                dry_run,
                status,
                files_restored,
                bytes_restored,
                duration_secs,
                error_message
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
            params![
                job.start_time,
                job.end_time,
                job.restore_type,
                job.snapshot_id,
                job.target_path,
                job.include_paths,
                job.overwrite_policy,
                i64::from(job.verify),
                i64::from(job.dry_run),
                job.status,
                job.files_restored,
                job.bytes_restored,
                job.duration_secs,
                job.error_message,
            ],
        )
        .context("Gagal menyimpan riwayat restore_jobs ke SQLite")?;

        Ok(conn.last_insert_rowid())
    }

    pub fn list_restore_jobs(&self, limit: i64) -> Result<Vec<RestoreJob>> {
        let conn = self.connect()?;
        let mut stmt = conn
            .prepare(
                "SELECT
                    id,
                    start_time,
                    end_time,
                    restore_type,
                    snapshot_id,
                    target_path,
                    include_paths,
                    overwrite_policy,
                    verify,
                    dry_run,
                    status,
                    files_restored,
                    bytes_restored,
                    duration_secs,
                    error_message
                 FROM restore_jobs
                 ORDER BY id DESC
                 LIMIT ?1",
            )
            .context("Gagal menyiapkan query list restore_jobs")?;

        let rows = stmt
            .query_map(params![limit], |row| {
                Ok(RestoreJob {
                    id: row.get(0)?,
                    start_time: row.get(1)?,
                    end_time: row.get(2)?,
                    restore_type: row.get(3)?,
                    snapshot_id: row.get(4)?,
                    target_path: row.get(5)?,
                    include_paths: row.get(6)?,
                    overwrite_policy: row.get(7)?,
                    verify: row.get::<_, i64>(8)? != 0,
                    dry_run: row.get::<_, i64>(9)? != 0,
                    status: row.get(10)?,
                    files_restored: row.get(11)?,
                    bytes_restored: row.get(12)?,
                    duration_secs: row.get(13)?,
                    error_message: row.get(14)?,
                })
            })
            .context("Gagal membaca baris restore_jobs")?;

        let mut jobs = Vec::new();
        for row in rows {
            jobs.push(row.context("Gagal mem-parsing baris restore_jobs")?);
        }
        Ok(jobs)
    }

    // ------------------------------------------------------------------------
    // Security Events CRUD
    // ------------------------------------------------------------------------

    pub fn insert_security_event(&self, ev: &NewSecurityEvent) -> Result<i64> {
        let conn = self.connect()?;
        conn.execute(
            "INSERT INTO security_events (
                timestamp, event_type, severity, title, details_json, action_taken, resolved
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                ev.timestamp,
                ev.event_type,
                ev.severity.to_uppercase(),
                ev.title,
                ev.details_json,
                ev.action_taken,
                i64::from(ev.resolved),
            ],
        )
        .context("Gagal menyimpan security_events ke SQLite")?;
        Ok(conn.last_insert_rowid())
    }

    pub fn list_security_events(
        &self,
        severity: Option<&str>,
        limit: i64,
    ) -> Result<Vec<SecurityEvent>> {
        let conn = self.connect()?;
        let mut events = Vec::new();

        if let Some(sev) = severity.filter(|s| !s.trim().is_empty() && !s.eq_ignore_ascii_case("ALL")) {
            let sev_upper = sev.trim().to_uppercase();
            let mut stmt = conn
                .prepare(
                    "SELECT id, timestamp, event_type, severity, title, details_json, action_taken, resolved
                     FROM security_events
                     WHERE UPPER(severity) = ?1
                     ORDER BY id DESC
                     LIMIT ?2",
                )
                .context("Gagal menyiapkan query list security_events (filtered)")?;
            let rows = stmt
                .query_map(params![sev_upper, limit], |row| {
                    Ok(SecurityEvent {
                        id: row.get(0)?,
                        timestamp: row.get(1)?,
                        event_type: row.get(2)?,
                        severity: row.get(3)?,
                        title: row.get(4)?,
                        details_json: row.get(5)?,
                        action_taken: row.get(6)?,
                        resolved: row.get::<_, i64>(7)? != 0,
                    })
                })
                .context("Gagal membaca baris security_events")?;
            for row in rows {
                events.push(row.context("Gagal mem-parsing baris security_events")?);
            }
        } else {
            let mut stmt = conn
                .prepare(
                    "SELECT id, timestamp, event_type, severity, title, details_json, action_taken, resolved
                     FROM security_events
                     ORDER BY id DESC
                     LIMIT ?1",
                )
                .context("Gagal menyiapkan query list security_events")?;
            let rows = stmt
                .query_map(params![limit], |row| {
                    Ok(SecurityEvent {
                        id: row.get(0)?,
                        timestamp: row.get(1)?,
                        event_type: row.get(2)?,
                        severity: row.get(3)?,
                        title: row.get(4)?,
                        details_json: row.get(5)?,
                        action_taken: row.get(6)?,
                        resolved: row.get::<_, i64>(7)? != 0,
                    })
                })
                .context("Gagal membaca baris security_events")?;
            for row in rows {
                events.push(row.context("Gagal mem-parsing baris security_events")?);
            }
        }

        Ok(events)
    }

    // ------------------------------------------------------------------------
    // Quarantine Vault CRUD
    // ------------------------------------------------------------------------

    pub fn insert_quarantine_item(&self, item: &NewQuarantineItem) -> Result<i64> {
        let conn = self.connect()?;
        conn.execute(
            "INSERT INTO quarantine_vault (
                timestamp, original_path, quarantine_path, sha256, detection_rule, status
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                item.timestamp,
                item.original_path,
                item.quarantine_path,
                item.sha256,
                item.detection_rule,
                item.status,
            ],
        )
        .context("Gagal menyimpan quarantine_vault ke SQLite")?;
        Ok(conn.last_insert_rowid())
    }

    pub fn get_quarantine_item(&self, id: i64) -> Result<Option<QuarantineItem>> {
        let conn = self.connect()?;
        let mut stmt = conn
            .prepare(
                "SELECT id, timestamp, original_path, quarantine_path, sha256, detection_rule, status
                 FROM quarantine_vault
                 WHERE id = ?1",
            )
            .context("Gagal menyiapkan query get quarantine_vault")?;
        let mut rows = stmt
            .query_map(params![id], |row| {
                Ok(QuarantineItem {
                    id: row.get(0)?,
                    timestamp: row.get(1)?,
                    original_path: row.get(2)?,
                    quarantine_path: row.get(3)?,
                    sha256: row.get(4)?,
                    detection_rule: row.get(5)?,
                    status: row.get(6)?,
                })
            })
            .context("Gagal membaca quarantine_vault by id")?;
        match rows.next() {
            Some(row) => Ok(Some(row.context("Gagal parsing quarantine_vault")?)),
            None => Ok(None),
        }
    }

    pub fn list_quarantine_items(&self, limit: i64) -> Result<Vec<QuarantineItem>> {
        let conn = self.connect()?;
        let mut stmt = conn
            .prepare(
                "SELECT id, timestamp, original_path, quarantine_path, sha256, detection_rule, status
                 FROM quarantine_vault
                 ORDER BY id DESC
                 LIMIT ?1",
            )
            .context("Gagal menyiapkan query list quarantine_vault")?;
        let rows = stmt
            .query_map(params![limit], |row| {
                Ok(QuarantineItem {
                    id: row.get(0)?,
                    timestamp: row.get(1)?,
                    original_path: row.get(2)?,
                    quarantine_path: row.get(3)?,
                    sha256: row.get(4)?,
                    detection_rule: row.get(5)?,
                    status: row.get(6)?,
                })
            })
            .context("Gagal membaca baris quarantine_vault")?;
        let mut items = Vec::new();
        for row in rows {
            items.push(row.context("Gagal parsing baris quarantine_vault")?);
        }
        Ok(items)
    }

    pub fn update_quarantine_status(&self, id: i64, status: &str) -> Result<bool> {
        let conn = self.connect()?;
        let changed = conn
            .execute(
                "UPDATE quarantine_vault SET status = ?1 WHERE id = ?2",
                params![status, id],
            )
            .context("Gagal memperbarui status quarantine_vault")?;
        Ok(changed > 0)
    }

    // ------------------------------------------------------------------------
    // Vulnerability / Port / IOC Findings CRUD
    // ------------------------------------------------------------------------

    /// Replaces active findings for a specific category (e.g., "PORT", "CVE", "IOC") atomically
    /// so every fresh scan shows accurate current findings without stale duplicates.
    pub fn replace_vuln_findings_for_category(
        &self,
        category: &str,
        findings: &[NewVulnFinding],
    ) -> Result<usize> {
        let mut conn = self.connect()?;
        let tx = conn
            .transaction()
            .context("Gagal memulai transaksi vuln_findings")?;
        tx.execute(
            "DELETE FROM vuln_findings WHERE UPPER(category) = UPPER(?1)",
            params![category],
        )
        .context("Gagal membersihkan temuan lama vuln_findings")?;

        {
            let mut stmt = tx
                .prepare(
                    "INSERT INTO vuln_findings (
                        scan_timestamp, category, target_name, identifier, severity, description, status
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                )
                .context("Gagal menyiapkan insert vuln_findings")?;

            for f in findings {
                stmt.execute(params![
                    f.scan_timestamp,
                    f.category.to_uppercase(),
                    f.target_name,
                    f.identifier,
                    f.severity.to_uppercase(),
                    f.description,
                    f.status.to_uppercase(),
                ])
                .context("Gagal menyisipkan baris vuln_findings")?;
            }
        }

        tx.commit().context("Gagal commit transaksi vuln_findings")?;
        Ok(findings.len())
    }

    pub fn list_vuln_findings(
        &self,
        category: Option<&str>,
        severity: Option<&str>,
        limit: i64,
    ) -> Result<Vec<VulnFinding>> {
        let conn = self.connect()?;
        let cat_filter = category
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("ALL"))
            .map(str::to_uppercase);
        let sev_filter = severity
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("ALL"))
            .map(str::to_uppercase);

        let mut stmt = conn
            .prepare(
                "SELECT id, scan_timestamp, category, target_name, identifier, severity, description, status
                 FROM vuln_findings
                 WHERE (?1 IS NULL OR UPPER(category) = ?1)
                   AND (?2 IS NULL OR UPPER(severity) = ?2)
                 ORDER BY
                   CASE UPPER(severity)
                     WHEN 'CRITICAL' THEN 1
                     WHEN 'HIGH' THEN 2
                     WHEN 'MEDIUM' THEN 3
                     WHEN 'LOW' THEN 4
                     ELSE 5
                   END,
                   id DESC
                 LIMIT ?3",
            )
            .context("Gagal menyiapkan query list vuln_findings")?;

        let rows = stmt
            .query_map(params![cat_filter, sev_filter, limit], |row| {
                Ok(VulnFinding {
                    id: row.get(0)?,
                    scan_timestamp: row.get(1)?,
                    category: row.get(2)?,
                    target_name: row.get(3)?,
                    identifier: row.get(4)?,
                    severity: row.get(5)?,
                    description: row.get(6)?,
                    status: row.get(7)?,
                })
            })
            .context("Gagal membaca baris vuln_findings")?;

        let mut items = Vec::new();
        for row in rows {
            items.push(row.context("Gagal parsing baris vuln_findings")?);
        }
        Ok(items)
    }

    // ------------------------------------------------------------------------
    // Threat Feeds Metadata CRUD
    // ------------------------------------------------------------------------

    pub fn upsert_threat_feed_meta(&self, meta: &ThreatFeedMeta) -> Result<()> {
        let conn = self.connect()?;
        conn.execute(
            "INSERT INTO threat_feeds_meta (feed_name, last_updated, record_count, status)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(feed_name) DO UPDATE SET
               last_updated = excluded.last_updated,
               record_count = excluded.record_count,
               status       = excluded.status",
            params![
                meta.feed_name,
                meta.last_updated,
                meta.record_count,
                meta.status,
            ],
        )
        .context("Gagal menyimpan threat_feeds_meta ke SQLite")?;
        Ok(())
    }

    pub fn list_threat_feeds_meta(&self) -> Result<Vec<ThreatFeedMeta>> {
        let conn = self.connect()?;
        let mut stmt = conn
            .prepare(
                "SELECT feed_name, last_updated, record_count, status
                 FROM threat_feeds_meta
                 ORDER BY feed_name ASC",
            )
            .context("Gagal menyiapkan query list threat_feeds_meta")?;
        let rows = stmt
            .query_map([], |row| {
                Ok(ThreatFeedMeta {
                    feed_name: row.get(0)?,
                    last_updated: row.get(1)?,
                    record_count: row.get(2)?,
                    status: row.get(3)?,
                })
            })
            .context("Gagal membaca threat_feeds_meta")?;
        let mut items = Vec::new();
        for row in rows {
            items.push(row.context("Gagal parsing threat_feeds_meta")?);
        }
        Ok(items)
    }

    pub fn edr_summary_counts(&self) -> Result<EdrSummaryCounts> {
        let conn = self.connect()?;
        let total_events: i64 = conn.query_row(
            "SELECT COUNT(*) FROM security_events",
            [],
            |r| r.get(0),
        )?;
        let unresolved_events: i64 = conn.query_row(
            "SELECT COUNT(*) FROM security_events WHERE resolved = 0",
            [],
            |r| r.get(0),
        )?;
        let critical_high_events: i64 = conn.query_row(
            "SELECT COUNT(*) FROM security_events WHERE resolved = 0 AND UPPER(severity) IN ('CRITICAL', 'HIGH')",
            [],
            |r| r.get(0),
        )?;
        let quarantined_active: i64 = conn.query_row(
            "SELECT COUNT(*) FROM quarantine_vault WHERE UPPER(status) = 'QUARANTINED'",
            [],
            |r| r.get(0),
        )?;
        let open_vulns: i64 = conn.query_row(
            "SELECT COUNT(*) FROM vuln_findings WHERE UPPER(status) = 'OPEN'",
            [],
            |r| r.get(0),
        )?;
        let open_ports: i64 = conn.query_row(
            "SELECT COUNT(*) FROM vuln_findings WHERE UPPER(category) = 'PORT'",
            [],
            |r| r.get(0),
        )?;
        let ioc_findings: i64 = conn.query_row(
            "SELECT COUNT(*) FROM vuln_findings WHERE UPPER(category) = 'IOC'",
            [],
            |r| r.get(0),
        )?;
        let cve_findings: i64 = conn.query_row(
            "SELECT COUNT(*) FROM vuln_findings WHERE UPPER(category) = 'CVE'",
            [],
            |r| r.get(0),
        )?;

        Ok(EdrSummaryCounts {
            total_events,
            unresolved_events,
            critical_high_events,
            quarantined_active,
            open_vulns,
            open_ports,
            ioc_findings,
            cve_findings,
        })
    }

    // ========================================================================
    // Device Monitoring CRUD & Time-Series Helpers
    // ========================================================================

    pub fn insert_device_metric(&self, point: &DeviceMetricPoint) -> Result<i64> {
        let conn = self.connect()?;
        conn.execute(
            "INSERT INTO device_metrics_history (
                timestamp,
                ts_epoch,
                cpu_pct,
                ram_pct,
                ram_used_bytes,
                ram_total_bytes,
                swap_pct,
                disk_max_pct,
                disk_read_bps,
                disk_write_bps,
                net_rx_bps,
                net_tx_bps,
                max_temp_c,
                battery_pct,
                battery_charging
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
            params![
                point.timestamp,
                point.ts_epoch,
                point.cpu_pct as f64,
                point.ram_pct as f64,
                point.ram_used_bytes as i64,
                point.ram_total_bytes as i64,
                point.swap_pct as f64,
                point.disk_max_pct as f64,
                point.disk_read_bps as i64,
                point.disk_write_bps as i64,
                point.net_rx_bps as i64,
                point.net_tx_bps as i64,
                point.max_temp_c.map(|v| v as f64),
                point.battery_pct.map(|v| v as f64),
                point.battery_charging.map(i64::from),
            ],
        )
        .context("Gagal menyimpan sample device_metrics_history ke SQLite")?;
        Ok(conn.last_insert_rowid())
    }

    pub fn list_device_metrics_since(
        &self,
        since_epoch: i64,
        max_points: usize,
    ) -> Result<Vec<DeviceMetricPoint>> {
        let conn = self.connect()?;
        let mut stmt = conn
            .prepare(
                "SELECT timestamp, ts_epoch, cpu_pct, ram_pct, ram_used_bytes, ram_total_bytes,
                        swap_pct, disk_max_pct, disk_read_bps, disk_write_bps,
                        net_rx_bps, net_tx_bps, max_temp_c, battery_pct, battery_charging
                 FROM device_metrics_history
                 WHERE ts_epoch >= ?1
                 ORDER BY ts_epoch ASC",
            )
            .context("Gagal menyiapkan query device_metrics_history")?;

        let rows = stmt
            .query_map(params![since_epoch], |row| {
                let batt_chg: Option<i64> = row.get(14)?;
                Ok(DeviceMetricPoint {
                    timestamp: row.get(0)?,
                    ts_epoch: row.get(1)?,
                    cpu_pct: row.get::<_, f64>(2)? as f32,
                    ram_pct: row.get::<_, f64>(3)? as f32,
                    ram_used_bytes: row.get::<_, i64>(4)?.max(0) as u64,
                    ram_total_bytes: row.get::<_, i64>(5)?.max(0) as u64,
                    swap_pct: row.get::<_, f64>(6)? as f32,
                    disk_max_pct: row.get::<_, f64>(7)? as f32,
                    disk_read_bps: row.get::<_, i64>(8)?.max(0) as u64,
                    disk_write_bps: row.get::<_, i64>(9)?.max(0) as u64,
                    net_rx_bps: row.get::<_, i64>(10)?.max(0) as u64,
                    net_tx_bps: row.get::<_, i64>(11)?.max(0) as u64,
                    max_temp_c: row.get::<_, Option<f64>>(12)?.map(|v| v as f32),
                    battery_pct: row.get::<_, Option<f64>>(13)?.map(|v| v as f32),
                    battery_charging: batt_chg.map(|v| v != 0),
                })
            })
            .context("Gagal mengeksekusi query device_metrics_history")?;

        let mut all = Vec::new();
        for item in rows {
            all.push(item.context("Gagal membaca baris device_metrics_history")?);
        }

        if max_points > 0 && all.len() > max_points {
            let total = all.len();
            let mut sampled = Vec::with_capacity(max_points);
            for i in 0..max_points {
                let idx = if i + 1 == max_points {
                    total - 1
                } else {
                    (i * (total - 1)) / (max_points - 1).max(1)
                };
                sampled.push(all[idx].clone());
            }
            return Ok(sampled);
        }

        Ok(all)
    }

    pub fn prune_device_metrics_before(&self, cutoff_epoch: i64) -> Result<usize> {
        let conn = self.connect()?;
        let deleted = conn
            .execute(
                "DELETE FROM device_metrics_history WHERE ts_epoch < ?1",
                params![cutoff_epoch],
            )
            .context("Gagal membersihkan device_metrics_history lama")?;
        Ok(deleted)
    }

    pub fn insert_monitor_alert(&self, alert: &NewMonitorAlert) -> Result<i64> {
        let conn = self.connect()?;
        conn.execute(
            "INSERT INTO monitor_alerts (
                timestamp, ts_epoch, metric, severity, value, threshold, message
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                alert.timestamp,
                alert.ts_epoch,
                alert.metric,
                alert.severity,
                alert.value as f64,
                alert.threshold as f64,
                alert.message,
            ],
        )
        .context("Gagal menyimpan monitor_alerts ke SQLite")?;
        Ok(conn.last_insert_rowid())
    }

    pub fn list_monitor_alerts(
        &self,
        since_epoch: i64,
        limit: i64,
    ) -> Result<Vec<MonitorAlertRecord>> {
        let conn = self.connect()?;
        let mut stmt = conn
            .prepare(
                "SELECT id, timestamp, ts_epoch, metric, severity, value, threshold, message
                 FROM monitor_alerts
                 WHERE ts_epoch >= ?1
                 ORDER BY ts_epoch DESC, id DESC
                 LIMIT ?2",
            )
            .context("Gagal menyiapkan query monitor_alerts")?;

        let rows = stmt
            .query_map(params![since_epoch, limit.clamp(1, 500)], |row| {
                Ok(MonitorAlertRecord {
                    id: row.get(0)?,
                    timestamp: row.get(1)?,
                    ts_epoch: row.get(2)?,
                    metric: row.get(3)?,
                    severity: row.get(4)?,
                    value: row.get::<_, f64>(5)? as f32,
                    threshold: row.get::<_, f64>(6)? as f32,
                    message: row.get(7)?,
                })
            })
            .context("Gagal mengeksekusi query monitor_alerts")?;

        let mut list = Vec::new();
        for item in rows {
            list.push(item.context("Gagal membaca baris monitor_alerts")?);
        }
        Ok(list)
    }

    pub fn prune_monitor_alerts_before(&self, cutoff_epoch: i64) -> Result<usize> {
        let conn = self.connect()?;
        let deleted = conn
            .execute(
                "DELETE FROM monitor_alerts WHERE ts_epoch < ?1",
                params![cutoff_epoch],
            )
            .context("Gagal membersihkan monitor_alerts lama")?;
        Ok(deleted)
    }

    pub fn clear_monitor_alerts(&self) -> Result<usize> {
        let conn = self.connect()?;
        let deleted = conn
            .execute("DELETE FROM monitor_alerts", [])
            .context("Gagal menghapus riwayat monitor_alerts")?;
        Ok(deleted)
    }

    pub fn list_monitored_devices(&self) -> Result<Vec<MonitoredDeviceRecord>> {
        let conn = self.connect()?;
        let mut stmt = conn
            .prepare(
                "SELECT id, name, base_url, notes, created_at
                 FROM monitored_devices
                 ORDER BY id ASC",
            )
            .context("Gagal menyiapkan query monitored_devices")?;

        let rows = stmt
            .query_map([], |row| {
                Ok(MonitoredDeviceRecord {
                    id: row.get(0)?,
                    name: row.get(1)?,
                    base_url: row.get(2)?,
                    notes: row.get(3)?,
                    created_at: row.get(4)?,
                })
            })
            .context("Gagal mengeksekusi query monitored_devices")?;

        let mut list = Vec::new();
        for item in rows {
            list.push(item.context("Gagal membaca baris monitored_devices")?);
        }
        Ok(list)
    }

    pub fn insert_monitored_device(
        &self,
        name: &str,
        base_url: &str,
        notes: &str,
        created_at: &str,
    ) -> Result<MonitoredDeviceRecord> {
        let conn = self.connect()?;
        conn.execute(
            "INSERT INTO monitored_devices (name, base_url, notes, created_at)
             VALUES (?1, ?2, ?3, ?4)",
            params![name, base_url, notes, created_at],
        )
        .context("Gagal menambahkan device ke monitored_devices (pastikan URL belum terdaftar)")?;
        let id = conn.last_insert_rowid();
        Ok(MonitoredDeviceRecord {
            id,
            name: name.to_string(),
            base_url: base_url.to_string(),
            notes: notes.to_string(),
            created_at: created_at.to_string(),
        })
    }

    pub fn get_monitored_device(&self, id: i64) -> Result<Option<MonitoredDeviceRecord>> {
        let conn = self.connect()?;
        let mut stmt = conn
            .prepare(
                "SELECT id, name, base_url, notes, created_at
                 FROM monitored_devices
                 WHERE id = ?1",
            )
            .context("Gagal menyiapkan query get_monitored_device")?;
        let mut rows = stmt
            .query_map(params![id], |row| {
                Ok(MonitoredDeviceRecord {
                    id: row.get(0)?,
                    name: row.get(1)?,
                    base_url: row.get(2)?,
                    notes: row.get(3)?,
                    created_at: row.get(4)?,
                })
            })
            .context("Gagal mengeksekusi get_monitored_device")?;
        match rows.next() {
            Some(Ok(rec)) => Ok(Some(rec)),
            Some(Err(e)) => Err(anyhow::Error::from(e)),
            None => Ok(None),
        }
    }

    pub fn delete_monitored_device(&self, id: i64) -> Result<bool> {
        let conn = self.connect()?;
        let deleted = conn
            .execute("DELETE FROM monitored_devices WHERE id = ?1", params![id])
            .context("Gagal menghapus device dari monitored_devices")?;
        Ok(deleted > 0)
    }

    // ========================================================================
    // Machine Learning & Deep Learning CRUD Helpers
    // ========================================================================

    pub fn list_ml_hourly_baselines(&self) -> Result<Vec<MlHourlyBaselineRecord>> {
        let conn = self.connect()?;
        let mut stmt = conn
            .prepare(
                "SELECT hour, sample_count, cpu_mean, cpu_var, ram_mean, ram_var,
                        disk_io_log_mean, disk_io_log_var, net_log_mean, net_log_var,
                        ac_plugged_ratio, updated_at
                 FROM ml_hourly_baselines
                 ORDER BY hour ASC",
            )
            .context("Gagal menyiapkan query ml_hourly_baselines")?;
        let rows = stmt
            .query_map([], |row| {
                Ok(MlHourlyBaselineRecord {
                    hour: row.get::<_, i64>(0)?.clamp(0, 23) as u8,
                    sample_count: row.get(1)?,
                    cpu_mean: row.get(2)?,
                    cpu_var: row.get(3)?,
                    ram_mean: row.get(4)?,
                    ram_var: row.get(5)?,
                    disk_io_log_mean: row.get(6)?,
                    disk_io_log_var: row.get(7)?,
                    net_log_mean: row.get(8)?,
                    net_log_var: row.get(9)?,
                    ac_plugged_ratio: row.get(10)?,
                    updated_at: row.get(11)?,
                })
            })
            .context("Gagal mengeksekusi query ml_hourly_baselines")?;
        let mut list = Vec::new();
        for r in rows {
            list.push(r.context("Gagal membaca ml_hourly_baselines")?);
        }
        Ok(list)
    }

    pub fn upsert_ml_hourly_baseline(&self, rec: &MlHourlyBaselineRecord) -> Result<()> {
        let conn = self.connect()?;
        conn.execute(
            "INSERT INTO ml_hourly_baselines (
                hour, sample_count, cpu_mean, cpu_var, ram_mean, ram_var,
                disk_io_log_mean, disk_io_log_var, net_log_mean, net_log_var,
                ac_plugged_ratio, updated_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
            ON CONFLICT(hour) DO UPDATE SET
                sample_count = excluded.sample_count,
                cpu_mean = excluded.cpu_mean,
                cpu_var = excluded.cpu_var,
                ram_mean = excluded.ram_mean,
                ram_var = excluded.ram_var,
                disk_io_log_mean = excluded.disk_io_log_mean,
                disk_io_log_var = excluded.disk_io_log_var,
                net_log_mean = excluded.net_log_mean,
                net_log_var = excluded.net_log_var,
                ac_plugged_ratio = excluded.ac_plugged_ratio,
                updated_at = excluded.updated_at",
            params![
                rec.hour as i64,
                rec.sample_count,
                rec.cpu_mean,
                rec.cpu_var,
                rec.ram_mean,
                rec.ram_var,
                rec.disk_io_log_mean,
                rec.disk_io_log_var,
                rec.net_log_mean,
                rec.net_log_var,
                rec.ac_plugged_ratio,
                rec.updated_at,
            ],
        )
        .context("Gagal menyimpan ml_hourly_baselines")?;
        Ok(())
    }

    pub fn insert_ml_anomaly(&self, item: &NewMlAnomaly) -> Result<i64> {
        let conn = self.connect()?;
        conn.execute(
            "INSERT INTO ml_anomalies (
                timestamp, ts_epoch, score, ae_error, stat_zscore,
                severity, primary_metric, explanation
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                item.timestamp,
                item.ts_epoch,
                item.score as f64,
                item.ae_error as f64,
                item.stat_zscore as f64,
                item.severity,
                item.primary_metric,
                item.explanation,
            ],
        )
        .context("Gagal menyimpan ml_anomalies")?;
        Ok(conn.last_insert_rowid())
    }

    pub fn list_ml_anomalies(&self, since_epoch: i64, limit: i64) -> Result<Vec<MlAnomalyRecord>> {
        let conn = self.connect()?;
        let mut stmt = conn
            .prepare(
                "SELECT id, timestamp, ts_epoch, score, ae_error, stat_zscore,
                        severity, primary_metric, explanation
                 FROM ml_anomalies
                 WHERE ts_epoch >= ?1
                 ORDER BY ts_epoch DESC, id DESC
                 LIMIT ?2",
            )
            .context("Gagal menyiapkan query ml_anomalies")?;
        let rows = stmt
            .query_map(params![since_epoch, limit.clamp(1, 500)], |row| {
                Ok(MlAnomalyRecord {
                    id: row.get(0)?,
                    timestamp: row.get(1)?,
                    ts_epoch: row.get(2)?,
                    score: row.get::<_, f64>(3)? as f32,
                    ae_error: row.get::<_, f64>(4)? as f32,
                    stat_zscore: row.get::<_, f64>(5)? as f32,
                    severity: row.get(6)?,
                    primary_metric: row.get(7)?,
                    explanation: row.get(8)?,
                })
            })
            .context("Gagal mengeksekusi query ml_anomalies")?;
        let mut list = Vec::new();
        for r in rows {
            list.push(r.context("Gagal membaca ml_anomalies")?);
        }
        Ok(list)
    }

    pub fn prune_ml_anomalies_before(&self, cutoff_epoch: i64) -> Result<usize> {
        let conn = self.connect()?;
        let deleted = conn
            .execute(
                "DELETE FROM ml_anomalies WHERE ts_epoch < ?1",
                params![cutoff_epoch],
            )
            .context("Gagal pruning ml_anomalies")?;
        Ok(deleted)
    }

    pub fn upsert_ml_forecast(&self, rec: &MlForecastRecord) -> Result<()> {
        let conn = self.connect()?;
        conn.execute(
            "INSERT INTO ml_forecasts (
                timestamp, target_key, metric_label, current_value,
                daily_slope, days_to_critical, summary
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
            ON CONFLICT(target_key) DO UPDATE SET
                timestamp = excluded.timestamp,
                metric_label = excluded.metric_label,
                current_value = excluded.current_value,
                daily_slope = excluded.daily_slope,
                days_to_critical = excluded.days_to_critical,
                summary = excluded.summary",
            params![
                rec.timestamp,
                rec.target_key,
                rec.metric_label,
                rec.current_value,
                rec.daily_slope,
                rec.days_to_critical,
                rec.summary,
            ],
        )
        .context("Gagal menyimpan ml_forecasts")?;
        Ok(())
    }

    pub fn list_ml_forecasts(&self) -> Result<Vec<MlForecastRecord>> {
        let conn = self.connect()?;
        let mut stmt = conn
            .prepare(
                "SELECT id, timestamp, target_key, metric_label, current_value,
                        daily_slope, days_to_critical, summary
                 FROM ml_forecasts
                 ORDER BY target_key ASC",
            )
            .context("Gagal menyiapkan query ml_forecasts")?;
        let rows = stmt
            .query_map([], |row| {
                Ok(MlForecastRecord {
                    id: row.get(0)?,
                    timestamp: row.get(1)?,
                    target_key: row.get(2)?,
                    metric_label: row.get(3)?,
                    current_value: row.get(4)?,
                    daily_slope: row.get(5)?,
                    days_to_critical: row.get(6)?,
                    summary: row.get(7)?,
                })
            })
            .context("Gagal mengeksekusi query ml_forecasts")?;
        let mut list = Vec::new();
        for r in rows {
            list.push(r.context("Gagal membaca ml_forecasts")?);
        }
        Ok(list)
    }

    pub fn insert_ml_file_verdict(&self, item: &NewMlFileVerdict) -> Result<i64> {
        let conn = self.connect()?;
        conn.execute(
            "INSERT INTO ml_file_verdicts (
                timestamp, ts_epoch, file_path, file_size, entropy,
                threat_prob, verdict, model_source, action_taken, reasons
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                item.timestamp,
                item.ts_epoch,
                item.file_path,
                item.file_size as i64,
                item.entropy as f64,
                item.threat_prob as f64,
                item.verdict,
                item.model_source,
                item.action_taken,
                item.reasons,
            ],
        )
        .context("Gagal menyimpan ml_file_verdicts")?;
        Ok(conn.last_insert_rowid())
    }

    pub fn list_ml_file_verdicts(&self, limit: i64) -> Result<Vec<MlFileVerdictRecord>> {
        let conn = self.connect()?;
        let mut stmt = conn
            .prepare(
                "SELECT id, timestamp, ts_epoch, file_path, file_size, entropy,
                        threat_prob, verdict, model_source, action_taken, reasons
                 FROM ml_file_verdicts
                 ORDER BY ts_epoch DESC, id DESC
                 LIMIT ?1",
            )
            .context("Gagal menyiapkan query ml_file_verdicts")?;
        let rows = stmt
            .query_map(params![limit.clamp(1, 500)], |row| {
                Ok(MlFileVerdictRecord {
                    id: row.get(0)?,
                    timestamp: row.get(1)?,
                    ts_epoch: row.get(2)?,
                    file_path: row.get(3)?,
                    file_size: row.get::<_, i64>(4)?.max(0) as u64,
                    entropy: row.get::<_, f64>(5)? as f32,
                    threat_prob: row.get::<_, f64>(6)? as f32,
                    verdict: row.get(7)?,
                    model_source: row.get(8)?,
                    action_taken: row.get(9)?,
                    reasons: row.get(10)?,
                })
            })
            .context("Gagal mengeksekusi query ml_file_verdicts")?;
        let mut list = Vec::new();
        for r in rows {
            list.push(r.context("Gagal membaca ml_file_verdicts")?);
        }
        Ok(list)
    }

    pub fn prune_ml_verdicts_before(&self, cutoff_epoch: i64) -> Result<usize> {
        let conn = self.connect()?;
        let deleted = conn
            .execute(
                "DELETE FROM ml_file_verdicts WHERE ts_epoch < ?1",
                params![cutoff_epoch],
            )
            .context("Gagal pruning ml_file_verdicts")?;
        Ok(deleted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sqlite_migration_creates_backup_and_edr_tables_safely() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "kevbean_db_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        let db_path = tmp_dir.join("test_history.db");

        let db = Database::new(&db_path).expect("Database::new should succeed");
        let tables: Vec<String> = {
            let conn = db.connect().expect("connect should succeed");
            let mut stmt = conn
                .prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
                .unwrap();
            let result = stmt
                .query_map([], |row| row.get(0))
                .unwrap()
                .map(|r| r.unwrap())
                .collect();
            result
        };

        for expected in [
            "backup_jobs",
            "restore_jobs",
            "security_events",
            "quarantine_vault",
            "vuln_findings",
            "threat_feeds_meta",
            "device_metrics_history",
            "monitor_alerts",
            "monitored_devices",
            "ml_hourly_baselines",
            "ml_anomalies",
            "ml_forecasts",
            "ml_file_verdicts",
        ] {
            assert!(
                tables.iter().any(|t| t == expected),
                "Expected table '{expected}' in {tables:?}"
            );
        }

        // Verify CRUD works on new tables without affecting backup_jobs
        let ev_id = db
            .insert_security_event(&NewSecurityEvent {
                timestamp: "2026-01-01T00:00:00Z".into(),
                event_type: "TEST".into(),
                severity: "HIGH".into(),
                title: "Test Alert".into(),
                details_json: "{}".into(),
                action_taken: "LOGGED".into(),
                resolved: false,
            })
            .unwrap();
        assert!(ev_id > 0);
        assert_eq!(db.list_security_events(Some("HIGH"), 10).unwrap().len(), 1);

        db.upsert_threat_feed_meta(&ThreatFeedMeta {
            feed_name: "cve_kev".into(),
            last_updated: "2026-01-01T00:00:00Z".into(),
            record_count: 100,
            status: "OK".into(),
        })
        .unwrap();
        assert_eq!(db.list_threat_feeds_meta().unwrap().len(), 1);

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}
