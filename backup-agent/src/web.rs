use crate::backup;
use crate::config::{Config, ScheduleConfig};
use crate::db::Database;
use crate::restore::{self, BmrKitRequest, RestoreRequest};
use crate::scheduler;
use crate::service;
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::StatusCode;
use axum::response::{Html, IntoResponse};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{Local, Utc};
use rust_embed::RustEmbed;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::path::PathBuf;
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum AgentOperation {
    Backup,
    Restore,
}

#[derive(Debug, Clone, Serialize)]
pub struct StatusResponse {
    pub status: AgentStatus,
    pub active_operation: Option<AgentOperation>,
    pub active_restore_type: Option<String>,
    pub active_snapshot_id: Option<String>,
    pub active_target_path: Option<String>,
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
    pub next_scheduled_run: Option<String>,
    pub last_scheduled_run: Option<String>,
    pub schedule_summary: String,
    pub use_vss: bool,
    pub running_as_service: bool,
}

pub struct AppState {
    pub config: Config,
    pub db: Database,
    pub config_path: PathBuf,
    pub db_path: PathBuf,
    pub running_as_service: bool,
    pub status: AgentStatus,
    pub active_operation: Option<AgentOperation>,
    pub active_restore_type: Option<String>,
    pub active_snapshot_id: Option<String>,
    pub active_target_path: Option<String>,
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
    pub schedule_revision: u64,
    pub next_scheduled_run: Option<String>,
    pub last_scheduled_run: Option<String>,
}

impl AppState {
    pub fn new(
        config: Config,
        db: Database,
        config_path: PathBuf,
        db_path: PathBuf,
        running_as_service: bool,
    ) -> Self {
        let initial_next = scheduler::compute_next_run(&config.schedule, Local::now())
            .map(|dt| dt.to_rfc3339());
        Self {
            config,
            db,
            config_path,
            db_path,
            running_as_service,
            status: AgentStatus::Idle,
            active_operation: None,
            active_restore_type: None,
            active_snapshot_id: None,
            active_target_path: None,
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
            schedule_revision: 0,
            next_scheduled_run: initial_next,
            last_scheduled_run: None,
        }
    }

    pub fn snapshot(&self) -> StatusResponse {
        StatusResponse {
            status: self.status,
            active_operation: self.active_operation,
            active_restore_type: self.active_restore_type.clone(),
            active_snapshot_id: self.active_snapshot_id.clone(),
            active_target_path: self.active_target_path.clone(),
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
            next_scheduled_run: self.next_scheduled_run.clone(),
            last_scheduled_run: self.last_scheduled_run.clone(),
            schedule_summary: scheduler::describe_schedule(&self.config.schedule),
            use_vss: self.config.backup.use_vss,
            running_as_service: self.running_as_service,
        }
    }
}

pub type SharedState = Arc<Mutex<AppState>>;

#[derive(Debug, Deserialize)]
struct SnapshotBrowseQuery {
    dir: Option<String>,
    q: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ServiceScriptQuery {
    os: Option<String>,
}

#[derive(Debug, Deserialize)]
struct UpdateScheduleRequest {
    schedule: ScheduleConfig,
    #[serde(default)]
    use_vss: Option<bool>,
    #[serde(default)]
    vss_fallback: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct ServiceActionRequest {
    action: String,
    #[serde(default)]
    user_mode: bool,
}

pub fn create_router(state: SharedState) -> Router {
    Router::new()
        .route("/", get(index_handler))
        .route("/api/status", get(status_handler))
        .route("/api/history", get(history_handler))
        .route("/api/backup/now", post(trigger_backup_handler))
        .route("/api/schedule", get(get_schedule_handler).post(update_schedule_handler))
        .route("/api/service/status", get(service_status_handler))
        .route("/api/service/script", get(service_script_handler))
        .route("/api/service/action", post(service_action_handler))
        .route("/api/snapshots", get(snapshots_handler))
        .route("/api/snapshots/:id/files", get(snapshot_files_handler))
        .route("/api/system/volumes", get(system_volumes_handler))
        .route("/api/restore/history", get(restore_history_handler))
        .route("/api/restore/start", post(trigger_restore_handler))
        .route("/api/bmr/profile", get(bmr_profile_handler))
        .route("/api/bmr/capture", post(bmr_capture_handler))
        .route("/api/bmr/recovery-kit", post(bmr_recovery_kit_handler))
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
                    "message": "Agent sedang menjalankan proses backup atau restore. Tunggu hingga selesai."
                })),
            )
                .into_response();
        }

        guard.status = AgentStatus::Running;
        guard.active_operation = Some(AgentOperation::Backup);
        guard.active_restore_type = None;
        guard.active_snapshot_id = None;
        guard.active_target_path = None;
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
        backup::run_backup_job(config, db, state_for_task, "MANUAL").await;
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

async fn get_schedule_handler(State(state): State<SharedState>) -> impl IntoResponse {
    let guard = state.lock().await;
    let next_run = scheduler::compute_next_run(&guard.config.schedule, Local::now())
        .map(|dt| dt.to_rfc3339());
    Json(json!({
        "schedule": guard.config.schedule,
        "use_vss": guard.config.backup.use_vss,
        "vss_fallback": guard.config.backup.vss_fallback,
        "description": scheduler::describe_schedule(&guard.config.schedule),
        "next_scheduled_run": next_run,
        "last_scheduled_run": guard.last_scheduled_run,
    }))
}

async fn update_schedule_handler(
    State(state): State<SharedState>,
    Json(mut req): Json<UpdateScheduleRequest>,
) -> impl IntoResponse {
    if let Err(err) = scheduler::normalize_and_validate_schedule(&mut req.schedule) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": err })),
        )
            .into_response();
    }

    let (updated_config, config_path, next_run, description) = {
        let mut guard = state.lock().await;
        guard.config.schedule = req.schedule;
        if let Some(use_vss) = req.use_vss {
            guard.config.backup.use_vss = use_vss;
        }
        if let Some(vss_fallback) = req.vss_fallback {
            guard.config.backup.vss_fallback = vss_fallback;
        }
        guard.schedule_revision = guard.schedule_revision.wrapping_add(1);
        let next = scheduler::compute_next_run(&guard.config.schedule, Local::now())
            .map(|dt| dt.to_rfc3339());
        guard.next_scheduled_run = next.clone();
        let desc = scheduler::describe_schedule(&guard.config.schedule);
        (guard.config.clone(), guard.config_path.clone(), next, desc)
    };

    let save_res = tokio::task::spawn_blocking(move || updated_config.save(&config_path)).await;
    match save_res {
        Ok(Ok(())) => (
            StatusCode::OK,
            Json(json!({
                "status": "SAVED",
                "message": format!("Pengaturan jadwal & VSS disimpan ({description})."),
                "description": description,
                "next_scheduled_run": next_run,
            })),
        )
            .into_response(),
        Ok(Err(err)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({
                "error": format!("Jadwal aktif di memori, namun gagal menulis config.toml: {err:#}")
            })),
        )
            .into_response(),
        Err(join_err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("Internal task error: {join_err}") })),
        )
            .into_response(),
    }
}

async fn service_status_handler(State(state): State<SharedState>) -> impl IntoResponse {
    let (config_path, db_path, running_as_service) = {
        let guard = state.lock().await;
        (
            guard.config_path.clone(),
            guard.db_path.clone(),
            guard.running_as_service,
        )
    };

    match tokio::task::spawn_blocking(move || {
        service::get_service_status(&config_path, &db_path, running_as_service)
    })
    .await
    {
        Ok(info) => (StatusCode::OK, Json(json!(info))).into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("Gagal membaca status service: {err}") })),
        )
            .into_response(),
    }
}

async fn service_script_handler(
    State(state): State<SharedState>,
    Query(query): Query<ServiceScriptQuery>,
) -> impl IntoResponse {
    let (config_path, db_path) = {
        let guard = state.lock().await;
        (guard.config_path.clone(), guard.db_path.clone())
    };
    let os_opt = query.os;
    let res = service::generate_service_install_script(&config_path, &db_path, os_opt.as_deref());
    (StatusCode::OK, Json(json!(res))).into_response()
}

async fn service_action_handler(
    State(state): State<SharedState>,
    Json(req): Json<ServiceActionRequest>,
) -> impl IntoResponse {
    let action = req.action.trim().to_lowercase();
    if !matches!(action.as_str(), "install" | "uninstall" | "start" | "stop") {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Action tidak valid. Gunakan install, uninstall, start, atau stop." })),
        )
            .into_response();
    }

    let (config_path, db_path) = {
        let guard = state.lock().await;
        (guard.config_path.clone(), guard.db_path.clone())
    };
    let user_mode = req.user_mode;
    let action_clone = action.clone();

    let result = tokio::task::spawn_blocking(move || match action_clone.as_str() {
        "install" => service::install_service(&config_path, &db_path, user_mode),
        "uninstall" => service::uninstall_service(user_mode),
        "start" => service::start_service(user_mode),
        "stop" => service::stop_service(user_mode),
        _ => unreachable!(),
    })
    .await;

    match result {
        Ok(Ok(())) => (
            StatusCode::OK,
            Json(json!({
                "status": "OK",
                "message": format!("Perintah service '{action}' berhasil dijalankan.")
            })),
        )
            .into_response(),
        Ok(Err(err)) => (
            StatusCode::FORBIDDEN,
            Json(json!({
                "error": format!("{err:#}")
            })),
        )
            .into_response(),
        Err(join_err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("Internal task error: {join_err}") })),
        )
            .into_response(),
    }
}

async fn snapshots_handler(State(state): State<SharedState>) -> impl IntoResponse {
    let config = {
        let guard = state.lock().await;
        guard.config.clone()
    };

    match restore::list_snapshots(&config).await {
        Ok(snapshots) => (StatusCode::OK, Json(json!(snapshots))).into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("{err:#}") })),
        )
            .into_response(),
    }
}

async fn snapshot_files_handler(
    State(state): State<SharedState>,
    AxumPath(snapshot_id): AxumPath<String>,
    Query(query): Query<SnapshotBrowseQuery>,
) -> impl IntoResponse {
    let config = {
        let guard = state.lock().await;
        guard.config.clone()
    };

    match restore::list_snapshot_files(
        &config,
        &snapshot_id,
        query.dir.as_deref(),
        query.q.as_deref(),
    )
    .await
    {
        Ok(res) => (StatusCode::OK, Json(json!(res))).into_response(),
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": format!("{err:#}") })),
        )
            .into_response(),
    }
}

async fn system_volumes_handler() -> impl IntoResponse {
    match restore::list_host_volumes().await {
        Ok(vols) => (StatusCode::OK, Json(json!(vols))).into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("{err:#}") })),
        )
            .into_response(),
    }
}

async fn restore_history_handler(State(state): State<SharedState>) -> impl IntoResponse {
    let db = {
        let guard = state.lock().await;
        guard.db.clone()
    };

    match tokio::task::spawn_blocking(move || db.list_restore_jobs(100)).await {
        Ok(Ok(jobs)) => (StatusCode::OK, Json(json!(jobs))).into_response(),
        Ok(Err(err)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("Gagal membaca riwayat restore: {err}") })),
        )
            .into_response(),
        Err(join_err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("Internal task error: {join_err}") })),
        )
            .into_response(),
    }
}

async fn trigger_restore_handler(
    State(state): State<SharedState>,
    Json(request): Json<RestoreRequest>,
) -> impl IntoResponse {
    if let Err(validation_err) = restore::validate_restore_request(&request) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "status": "INVALID_REQUEST",
                "message": validation_err
            })),
        )
            .into_response();
    }

    let (config, db) = {
        let mut guard = state.lock().await;
        if guard.status == AgentStatus::Running {
            return (
                StatusCode::CONFLICT,
                Json(json!({
                    "status": "CONFLICT",
                    "message": "Agent sedang menjalankan proses backup atau restore. Tunggu hingga selesai."
                })),
            )
                .into_response();
        }

        guard.status = AgentStatus::Running;
        guard.active_operation = Some(AgentOperation::Restore);
        guard.active_restore_type = Some(request.mode.as_str().to_string());
        guard.active_snapshot_id = Some(request.snapshot_id.clone());
        guard.active_target_path = Some(request.target_path.clone());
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

    let mode_label = request.mode.as_str().to_string();
    let dry_run = request.dry_run;
    let state_for_task = Arc::clone(&state);
    tokio::spawn(async move {
        restore::run_restore_job(config, db, state_for_task, request).await;
    });

    (
        StatusCode::ACCEPTED,
        Json(json!({
            "status": "STARTED",
            "mode": mode_label,
            "dry_run": dry_run,
            "message": if dry_run {
                format!("Simulasi (Dry-Run) restore {mode_label} dimulai di background.")
            } else {
                format!("Proses restore {mode_label} berhasil dimulai di background.")
            }
        })),
    )
        .into_response()
}

async fn bmr_profile_handler(State(state): State<SharedState>) -> impl IntoResponse {
    let config = {
        let guard = state.lock().await;
        guard.config.clone()
    };

    match restore::collect_bmr_profile(&config).await {
        Ok(profile) => (StatusCode::OK, Json(json!(profile))).into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("{err:#}") })),
        )
            .into_response(),
    }
}

async fn bmr_capture_handler(State(state): State<SharedState>) -> impl IntoResponse {
    let config = {
        let guard = state.lock().await;
        if guard.status == AgentStatus::Running {
            return (
                StatusCode::CONFLICT,
                Json(json!({
                    "error": "Agent sedang menjalankan backup/restore. Tunggu hingga selesai sebelum capture BMR profile."
                })),
            )
                .into_response();
        }
        guard.config.clone()
    };

    match restore::capture_and_backup_bmr_profile(&config).await {
        Ok(result) => (StatusCode::OK, Json(json!(result))).into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("{err:#}") })),
        )
            .into_response(),
    }
}

async fn bmr_recovery_kit_handler(
    State(state): State<SharedState>,
    Json(request): Json<BmrKitRequest>,
) -> impl IntoResponse {
    let config = {
        let guard = state.lock().await;
        guard.config.clone()
    };

    match restore::generate_bmr_recovery_kit(&config, &request).await {
        Ok(kit) => (StatusCode::OK, Json(json!(kit))).into_response(),
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": format!("{err:#}") })),
        )
            .into_response(),
    }
}
