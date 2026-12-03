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
}
