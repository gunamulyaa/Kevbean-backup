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
}

#[derive(Debug, Clone)]
pub struct Database {
    path: PathBuf,
}

impl Database {
    pub fn new<P: AsRef<Path>>(path: P) -> Result<Self> {
        let db = Self {
            path: path.as_ref().to_path_buf(),
        };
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
                error_message    TEXT
            )",
            [],
        )
        .context("Gagal menginisialisasi tabel backup_jobs")?;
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
                error_message
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                job.start_time,
                job.end_time,
                job.status,
                job.files_new,
                job.files_changed,
                job.data_added_bytes,
                job.duration_secs,
                job.error_message,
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
                    error_message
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
                })
            })
            .context("Gagal membaca baris backup_jobs")?;

        let mut jobs = Vec::new();
        for row in rows {
            jobs.push(row.context("Gagal mem-parsing baris backup_jobs")?);
        }
        Ok(jobs)
    }
}
