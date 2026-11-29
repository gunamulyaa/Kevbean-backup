use crate::backup;
use crate::config::Config;
use crate::db::Database;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{Html, IntoResponse};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::Utc;
use rust_embed::RustEmbed;
use serde::Serialize;
use serde_json::json;
use std::sync::Arc;
use tokio::sync::Mutex;

#[derive(RustEmbed)]
#[folder = "assets/"]
struct Assets;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum AgentStatus {
    Idle,
    Running,
}

#[derive(Debug, Clone, Serialize)]
pub struct StatusResponse {
    pub status: AgentStatus,
    pub progress_percent: f64,
    pub files_done: u64,
    pub total_files: u64,
    pub bytes_done: u64,
    pub total_bytes: u64,
    pub seconds_elapsed: u64,
    pub seconds_remaining: Option<u64>,
    pub current_file: Option<String>,
    pub started_at: Option<String>,
    pub last_status: Option<String>,
    pub last_error: Option<String>,
}

pub struct AppState {
    pub config: Config,
    pub db: Database,
    pub status: AgentStatus,
    pub progress_percent: f64,
    pub files_done: u64,
    pub total_files: u64,
    pub bytes_done: u64,
    pub total_bytes: u64,
    pub seconds_elapsed: u64,
    pub seconds_remaining: Option<u64>,
    pub current_file: Option<String>,
    pub started_at: Option<String>,
    pub last_status: Option<String>,
    pub last_error: Option<String>,
}

impl AppState {
    pub fn new(config: Config, db: Database) -> Self {
        Self {
            config,
            db,
            status: AgentStatus::Idle,
            progress_percent: 0.0,
            files_done: 0,
            total_files: 0,
            bytes_done: 0,
            total_bytes: 0,
            seconds_elapsed: 0,
            seconds_remaining: None,
            current_file: None,
            started_at: None,
            last_status: None,
            last_error: None,
        }
    }

    pub fn snapshot(&self) -> StatusResponse {
        StatusResponse {
            status: self.status,
            progress_percent: self.progress_percent,
            files_done: self.files_done,
            total_files: self.total_files,
            bytes_done: self.bytes_done,
            total_bytes: self.total_bytes,
            seconds_elapsed: self.seconds_elapsed,
            seconds_remaining: self.seconds_remaining,
            current_file: self.current_file.clone(),
            started_at: self.started_at.clone(),
            last_status: self.last_status.clone(),
            last_error: self.last_error.clone(),
        }
    }
}

pub type SharedState = Arc<Mutex<AppState>>;

pub fn create_router(state: SharedState) -> Router {
    Router::new()
        .route("/", get(index_handler))
        .route("/api/status", get(status_handler))
        .route("/api/history", get(history_handler))
        .route("/api/backup/now", post(trigger_backup_handler))
        .with_state(state)
}

async fn index_handler() -> impl IntoResponse {
    match Assets::get("index.html") {
        Some(file) => {
            let html = String::from_utf8_lossy(file.data.as_ref()).into_owned();
            Html(html).into_response()
        }
        None => (
            StatusCode::NOT_FOUND,
            "Dashboard asset (assets/index.html) tidak ditemukan.",
        )
            .into_response(),
    }
}

async fn status_handler(State(state): State<SharedState>) -> Json<StatusResponse> {
    let guard = state.lock().await;
    Json(guard.snapshot())
}

async fn history_handler(State(state): State<SharedState>) -> impl IntoResponse {
    let db = {
        let guard = state.lock().await;
        guard.db.clone()
    };

    match tokio::task::spawn_blocking(move || db.list_jobs(100)).await {
        Ok(Ok(jobs)) => (StatusCode::OK, Json(json!(jobs))).into_response(),
        Ok(Err(err)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("Gagal membaca riwayat backup: {err}") })),
        )
            .into_response(),
        Err(join_err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("Internal task error: {join_err}") })),
        )
            .into_response(),
    }
}

async fn trigger_backup_handler(State(state): State<SharedState>) -> impl IntoResponse {
    let (config, db) = {
        let mut guard = state.lock().await;
        if guard.status == AgentStatus::Running {
            return (
                StatusCode::CONFLICT,
                Json(json!({
                    "status": "CONFLICT",
                    "message": "Backup sedang berjalan. Tunggu hingga selesai sebelum memulai backup baru."
                })),
            )
                .into_response();
        }

        guard.status = AgentStatus::Running;
        guard.progress_percent = 0.0;
        guard.files_done = 0;
        guard.total_files = 0;
        guard.bytes_done = 0;
        guard.total_bytes = 0;
        guard.seconds_elapsed = 0;
        guard.seconds_remaining = None;
        guard.current_file = None;
        guard.started_at = Some(Utc::now().to_rfc3339());
        guard.last_error = None;

        (guard.config.clone(), guard.db.clone())
    };

    let state_for_task = Arc::clone(&state);
    tokio::spawn(async move {
        backup::run_backup_job(config, db, state_for_task).await;
    });

    (
        StatusCode::ACCEPTED,
        Json(json!({
            "status": "STARTED",
            "message": "Backup manual berhasil dipicu di background."
        })),
    )
        .into_response()
}
