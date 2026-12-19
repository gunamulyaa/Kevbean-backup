use crate::backup;
use crate::config::{
    Config, MlConfig, MonitorThresholds, NotificationConfig, RetentionConfig, ScheduleConfig,
};
use crate::db::Database;
use crate::edr::EdrRuntime;
use crate::ml::MlRuntime;
use crate::notifications::NotificationHub;
use crate::restore::{self, BmrKitRequest, RestoreRequest};
use crate::scheduler;
use crate::service;
use crate::system_monitor::{self, DeviceMonitorRuntime, DeviceSnapshot, DeviceSummaryCard};
use crate::updater;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path as AxumPath, Query, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use chrono::{Local, Utc};
use rust_embed::RustEmbed;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::{watch, Mutex};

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
    pub cancel_requested: bool,
    pub repository_path: String,
    pub backup_sources: Vec<String>,
    pub compression: String,
    pub read_concurrency: u32,
    pub skip_dev_caches: bool,
    pub app_version: String,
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
    pub cancel_requested: bool,
    pub backup_cancel_tx: Option<watch::Sender<bool>>,
    pub shutdown_tx: Option<Arc<watch::Sender<bool>>>,
    pub edr: Option<Arc<EdrRuntime>>,
    pub monitor: Option<Arc<DeviceMonitorRuntime>>,
    pub ml: Option<Arc<MlRuntime>>,
    pub notifications: Option<Arc<NotificationHub>>,
}

impl AppState {
    pub fn new(
        config: Config,
        db: Database,
        config_path: PathBuf,
        db_path: PathBuf,
        running_as_service: bool,
        shutdown_tx: Option<Arc<watch::Sender<bool>>>,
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
            cancel_requested: false,
            backup_cancel_tx: None,
            shutdown_tx,
            edr: None,
            monitor: None,
            ml: None,
            notifications: None,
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
            cancel_requested: self.cancel_requested,
            repository_path: self.config.repository.path.clone(),
            backup_sources: self.config.backup.sources.clone(),
            compression: self.config.normalized_compression().to_string(),
            read_concurrency: self.config.normalized_read_concurrency(),
            skip_dev_caches: self.config.backup.skip_dev_caches,
            app_version: updater::CURRENT_VERSION.to_string(),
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
struct UpdateDestinationRequest {
    repository_path: String,
    compression: Option<String>,
    read_concurrency: Option<u32>,
    skip_dev_caches: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct UpdateSettingsRequest {
    github_repo: Option<String>,
    local_binary_path: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ApplyUpdateRequest {
    /// "github" | "local" | "url"
    source: String,
    download_url: Option<String>,
    local_path: Option<String>,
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
        .route("/favicon.ico", get(favicon_ico_handler))
        .route("/favicon.png", get(favicon_png_handler))
        .route("/kevbean.ico", get(favicon_ico_handler))
        .route("/kevbean.png", get(kevbean_png_handler))
        .route("/api/status", get(status_handler))
        .route("/api/history", get(history_handler))
        .route("/api/backup/now", post(trigger_backup_handler))
        .route("/api/backup/cancel", post(cancel_backup_handler))
        .route("/api/backup/destination", post(update_destination_handler))
        .route("/api/schedule", get(get_schedule_handler).post(update_schedule_handler))
        .route("/api/service/status", get(service_status_handler))
        .route("/api/service/script", get(service_script_handler))
        .route("/api/service/action", post(service_action_handler))
        .route("/api/download/info", get(download_info_handler))
        .route("/api/download/installer", get(download_installer_handler))
        .route("/api/download/service-script", get(download_service_script_handler))
        .route("/api/download/msi", get(download_msi_handler))
        .route("/api/download/exe", get(download_exe_handler))
        .route("/api/download/linux", get(download_linux_handler))
        .route("/api/snapshots", get(snapshots_handler))
        .route("/api/snapshots/:id/files", get(snapshot_files_handler))
        .route("/api/system/volumes", get(system_volumes_handler))
        .route("/api/restore/history", get(restore_history_handler))
        .route("/api/restore/start", post(trigger_restore_handler))
        .route("/api/bmr/profile", get(bmr_profile_handler))
        .route("/api/bmr/capture", post(bmr_capture_handler))
        .route("/api/bmr/recovery-kit", post(bmr_recovery_kit_handler))
        // Integrated Security, EDR, Antivirus, Quarantine & Vulnerability Scanner API
        .route("/api/edr/summary", get(edr_summary_handler))
        .route("/api/edr/events", get(edr_events_handler))
        .route("/api/edr/quarantine", get(edr_quarantine_list_handler))
        .route(
            "/api/edr/quarantine/:id/restore",
            post(edr_quarantine_restore_handler),
        )
        .route(
            "/api/edr/quarantine/:id",
            delete(edr_quarantine_delete_handler),
        )
        .route("/api/edr/vulns", get(edr_vulns_handler))
        .route("/api/edr/scan", post(edr_scan_handler))
        // Device Monitoring & Multi-Device Telemetry API
        .route("/api/monitor/snapshot", get(monitor_local_snapshot_handler))
        .route("/api/monitor/history", get(monitor_local_history_handler))
        .route(
            "/api/monitor/alerts",
            get(monitor_local_alerts_handler).delete(monitor_local_clear_alerts_handler),
        )
        .route(
            "/api/monitor/thresholds",
            get(monitor_local_get_thresholds_handler).post(monitor_local_update_thresholds_handler),
        )
        .route(
            "/api/monitor/devices",
            get(monitor_list_devices_handler).post(monitor_add_device_handler),
        )
        .route(
            "/api/monitor/devices/:id",
            delete(monitor_delete_device_handler),
        )
        .route(
            "/api/monitor/devices/:id/snapshot",
            get(monitor_device_snapshot_handler),
        )
        .route(
            "/api/monitor/devices/:id/history",
            get(monitor_device_history_handler),
        )
        .route(
            "/api/monitor/devices/:id/alerts",
            get(monitor_device_alerts_handler).delete(monitor_device_clear_alerts_handler),
        )
        .route(
            "/api/monitor/devices/:id/thresholds",
            post(monitor_device_update_thresholds_handler),
        )
        .route(
            "/api/monitor/devices/:id/ml/insights",
            get(monitor_device_ml_insights_handler),
        )
        // Machine Learning & Deep Learning (ONNX) API
        .route("/api/ml/overview", get(ml_overview_handler))
        .route("/api/ml/device/insights", get(ml_device_insights_handler))
        .route("/api/ml/security/verdicts", get(ml_security_verdicts_handler))
        .route(
            "/api/ml/security/analyze-file",
            post(ml_security_analyze_file_handler),
        )
        .route(
            "/api/ml/backup/recommendations",
            get(ml_backup_recommendations_handler),
        )
        .route("/api/ml/config", post(ml_update_config_handler))
        .route("/api/ml/reload-models", post(ml_reload_models_handler))
        // Retention Policy (default 7 days) & Windows Native Toast Notifications API
        .route(
            "/api/retention",
            get(get_retention_handler).post(update_retention_handler),
        )
        .route("/api/retention/prune", post(run_retention_prune_handler))
        .route(
            "/api/notifications/config",
            get(get_notifications_config_handler).post(update_notifications_config_handler),
        )
        .route("/api/notifications/poll", get(poll_notifications_handler))
        .route("/api/notifications/test", post(test_notification_handler))
        // Self-Update routes
        .route("/api/update/check", get(check_update_handler))
        .route("/api/update/config", post(save_update_config_handler))
        .route("/api/update/apply", post(apply_update_handler))
        .route(
            "/api/update/upload",
            post(upload_update_handler).layer(DefaultBodyLimit::max(128 * 1024 * 1024)),
        )
        .with_state(state)
}

async fn index_handler() -> Response {
    match Assets::get("index.html") {
        Some(file) => {
            let html = String::from_utf8_lossy(file.data.as_ref()).into_owned();
            let mut resp = Html(html).into_response();
            resp.headers_mut().insert(
                header::CACHE_CONTROL,
                HeaderValue::from_static("no-store, must-revalidate"),
            );
            resp
        }
        None => (
            StatusCode::NOT_FOUND,
            "Dashboard asset (assets/index.html) tidak ditemukan.",
        )
            .into_response(),
    }
}

async fn favicon_ico_handler() -> Response {
    match Assets::get("kevbean.ico") {
        Some(file) => {
            let mut resp = Response::new(axum::body::Body::from(file.data.into_owned()));
            resp.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("image/x-icon"),
            );
            resp.headers_mut().insert(
                header::CACHE_CONTROL,
                HeaderValue::from_static("no-cache, must-revalidate"),
            );
            resp
        }
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn favicon_png_handler() -> Response {
    let asset = Assets::get("favicon.png").or_else(|| Assets::get("kevbean.png"));
    match asset {
        Some(file) => {
            let mut resp = Response::new(axum::body::Body::from(file.data.into_owned()));
            resp.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("image/png"),
            );
            resp.headers_mut().insert(
                header::CACHE_CONTROL,
                HeaderValue::from_static("no-cache, must-revalidate"),
            );
            resp
        }
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn kevbean_png_handler() -> Response {
    match Assets::get("kevbean.png") {
        Some(file) => {
            let mut resp = Response::new(axum::body::Body::from(file.data.into_owned()));
            resp.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("image/png"),
            );
            resp.headers_mut().insert(
                header::CACHE_CONTROL,
                HeaderValue::from_static("no-cache, must-revalidate"),
            );
            resp
        }
        None => StatusCode::NOT_FOUND.into_response(),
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
    let (config, db, cancel_rx) = {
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

        let (cancel_tx, cancel_rx) = watch::channel(false);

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
        guard.cancel_requested = false;
        guard.backup_cancel_tx = Some(cancel_tx);

        (guard.config.clone(), guard.db.clone(), cancel_rx)
    };

    let state_for_task = Arc::clone(&state);
    tokio::spawn(async move {
        backup::run_backup_job(config, db, state_for_task, "MANUAL", cancel_rx).await;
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

async fn cancel_backup_handler(State(state): State<SharedState>) -> impl IntoResponse {
    let mut guard = state.lock().await;
    if guard.status != AgentStatus::Running
        || guard.active_operation != Some(AgentOperation::Backup)
    {
        return (
            StatusCode::CONFLICT,
            Json(json!({
                "status": "IDLE",
                "message": "Tidak ada proses backup yang sedang berjalan."
            })),
        )
            .into_response();
    }

    if guard.cancel_requested {
        return (
            StatusCode::ACCEPTED,
            Json(json!({
                "status": "CANCELLING",
                "message": "Pembatalan backup sudah diminta. Sedang menghentikan proses restic..."
            })),
        )
            .into_response();
    }

    guard.cancel_requested = true;
    if let Some(tx) = &guard.backup_cancel_tx {
        let _ = tx.send(true);
    }

    (
        StatusCode::ACCEPTED,
        Json(json!({
            "status": "CANCELLING",
            "message": "Permintaan pembatalan backup dikirim. Menghentikan proses restic..."
        })),
    )
        .into_response()
}

async fn update_destination_handler(
    State(state): State<SharedState>,
    Json(req): Json<UpdateDestinationRequest>,
) -> impl IntoResponse {
    let new_path = req.repository_path.trim().to_string();
    if new_path.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Path tujuan backup tidak boleh kosong." })),
        )
            .into_response();
    }

    let (mut cfg_to_save, config_path) = {
        let guard = state.lock().await;
        if guard.status == AgentStatus::Running {
            return (
                StatusCode::CONFLICT,
                Json(json!({
                    "error": "Tidak dapat mengganti tujuan backup saat backup/restore sedang berjalan."
                })),
            )
                .into_response();
        }
        (guard.config.clone(), guard.config_path.clone())
    };

    cfg_to_save.repository.path = new_path.clone();
    if let Some(comp) = req.compression.as_deref() {
        cfg_to_save.backup.compression = match comp.trim().to_lowercase().as_str() {
            "auto" => "auto".to_string(),
            "fastest" => "fastest".to_string(),
            "off" => "off".to_string(),
            "max" => "max".to_string(),
            _ => "auto".to_string(),
        };
    }
    if let Some(rc) = req.read_concurrency {
        cfg_to_save.backup.read_concurrency = rc.clamp(1, 16);
    }
    if let Some(skip) = req.skip_dev_caches {
        cfg_to_save.backup.skip_dev_caches = skip;
    }

    let final_comp = cfg_to_save.normalized_compression().to_string();
    let final_rc = cfg_to_save.normalized_read_concurrency();
    let final_skip = cfg_to_save.backup.skip_dev_caches;

    let cfg_clone = cfg_to_save.clone();
    let path_clone = config_path.clone();
    match tokio::task::spawn_blocking(move || cfg_clone.save(&path_clone)).await {
        Ok(Ok(())) => {
            let mut guard = state.lock().await;
            guard.config.repository.path = new_path.clone();
            guard.config.backup.compression = final_comp.clone();
            guard.config.backup.read_concurrency = final_rc;
            guard.config.backup.skip_dev_caches = final_skip;
            (
                StatusCode::OK,
                Json(json!({
                    "repository_path": new_path,
                    "compression": final_comp,
                    "read_concurrency": final_rc,
                    "skip_dev_caches": final_skip,
                    "message": format!("Pengaturan backup disimpan ({new_path}, compression={final_comp}, concurrency={final_rc}).")
                })),
            )
                .into_response()
        }
        Ok(Err(err)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("Gagal menyimpan config.toml: {err:#}") })),
        )
            .into_response(),
        Err(join_err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("Internal task error: {join_err}") })),
        )
            .into_response(),
    }
}

async fn check_update_handler(State(state): State<SharedState>) -> impl IntoResponse {
    let (config, config_path, running_as_service) = {
        let guard = state.lock().await;
        (
            guard.config.clone(),
            guard.config_path.clone(),
            guard.running_as_service,
        )
    };
    let report = updater::check_for_updates(&config, &config_path, running_as_service).await;
    (StatusCode::OK, Json(report))
}

async fn save_update_config_handler(
    State(state): State<SharedState>,
    Json(req): Json<UpdateSettingsRequest>,
) -> impl IntoResponse {
    let (mut cfg, config_path) = {
        let guard = state.lock().await;
        (guard.config.clone(), guard.config_path.clone())
    };

    if let Some(repo) = req.github_repo {
        cfg.update.github_repo = repo.trim().to_string();
    }
    if let Some(local_p) = req.local_binary_path {
        cfg.update.local_binary_path = local_p.trim().to_string();
    }

    let cfg_for_save = cfg.clone();
    let path_for_save = config_path.clone();
    match tokio::task::spawn_blocking(move || cfg_for_save.save(&path_for_save)).await {
        Ok(Ok(())) => {
            let mut guard = state.lock().await;
            guard.config.update = cfg.update.clone();
            (
                StatusCode::OK,
                Json(json!({
                    "github_repo": cfg.update.github_repo,
                    "local_binary_path": cfg.update.local_binary_path,
                    "message": "Pengaturan sumber update berhasil disimpan."
                })),
            )
                .into_response()
        }
        Ok(Err(err)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("Gagal menyimpan config.toml: {err:#}") })),
        )
            .into_response(),
        Err(join_err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("Internal task error: {join_err}") })),
        )
            .into_response(),
    }
}

fn trigger_interactive_shutdown_if_needed(
    running_as_service: bool,
    shutdown_tx: Option<Arc<watch::Sender<bool>>>,
) {
    if !running_as_service {
        if let Some(tx) = shutdown_tx {
            tokio::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_millis(600)).await;
                let _ = tx.send(true);
            });
        }
    }
}

async fn apply_update_handler(
    State(state): State<SharedState>,
    Json(req): Json<ApplyUpdateRequest>,
) -> impl IntoResponse {
    let (config, config_path, db_path, running_as_service, shutdown_tx) = {
        let guard = state.lock().await;
        if guard.status == AgentStatus::Running {
            return (
                StatusCode::CONFLICT,
                Json(json!({
                    "error": "Tidak dapat update saat proses backup/restore sedang berjalan. Tunggu selesai atau batalkan terlebih dahulu."
                })),
            )
                .into_response();
        }
        (
            guard.config.clone(),
            guard.config_path.clone(),
            guard.db_path.clone(),
            guard.running_as_service,
            guard.shutdown_tx.clone(),
        )
    };

    let source = req.source.trim().to_lowercase();
    let staged_res = match source.as_str() {
        "github" => {
            let url = if let Some(u) = req.download_url.filter(|s| !s.trim().is_empty()) {
                u
            } else {
                let check =
                    updater::check_for_updates(&config, &config_path, running_as_service).await;
                match check.github_download_url {
                    Some(u) => u,
                    None => {
                        return (
                            StatusCode::BAD_REQUEST,
                            Json(json!({
                                "error": check.github_error.unwrap_or_else(|| "Tidak ditemukan asset kevbean-backup.exe pada GitHub Release terbaru.".to_string())
                            })),
                        )
                            .into_response();
                    }
                }
            };
            updater::stage_from_url(&url, &config_path).await
        }
        "url" => {
            let Some(url) = req.download_url.filter(|s| !s.trim().is_empty()) else {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": "URL download update kosong." })),
                )
                    .into_response();
            };
            updater::stage_from_url(&url, &config_path).await
        }
        "local" => {
            let raw_path = req
                .local_path
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| config.update.local_binary_path.clone());
            if raw_path.trim().is_empty() {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": "Path file kevbean-backup.exe lokal belum diisi." })),
                )
                    .into_response();
            }
            let local_pb = PathBuf::from(raw_path.trim());
            let cfg_clone = config_path.clone();
            match tokio::task::spawn_blocking(move || {
                updater::stage_from_local_path(&local_pb, &cfg_clone)
            })
            .await
            {
                Ok(r) => r,
                Err(e) => Err(anyhow::anyhow!("Task staging error: {e}")),
            }
        }
        other => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": format!("Sumber update tidak dikenal: '{other}'") })),
            )
                .into_response();
        }
    };

    let staged_exe = match staged_res {
        Ok(p) => p,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": format!("{err:#}") })),
            )
                .into_response();
        }
    };

    if let Err(err) =
        updater::launch_detached_self_update(&staged_exe, &config_path, &db_path, running_as_service)
    {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("Gagal memulai proses self-update: {err:#}") })),
        )
            .into_response();
    }

    trigger_interactive_shutdown_if_needed(running_as_service, shutdown_tx);

    (
        StatusCode::ACCEPTED,
        Json(json!({
            "status": "UPDATING",
            "message": "Update sedang diterapkan. Agent akan restart otomatis dalam beberapa detik..."
        })),
    )
        .into_response()
}

async fn upload_update_handler(
    State(state): State<SharedState>,
    body: Bytes,
) -> impl IntoResponse {
    if body.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "File upload kosong." })),
        )
            .into_response();
    }

    let (config_path, db_path, running_as_service, shutdown_tx) = {
        let guard = state.lock().await;
        if guard.status == AgentStatus::Running {
            return (
                StatusCode::CONFLICT,
                Json(json!({
                    "error": "Tidak dapat update saat proses backup/restore sedang berjalan."
                })),
            )
                .into_response();
        }
        (
            guard.config_path.clone(),
            guard.db_path.clone(),
            guard.running_as_service,
            guard.shutdown_tx.clone(),
        )
    };

    let cfg_clone = config_path.clone();
    let staged_res =
        tokio::task::spawn_blocking(move || updater::stage_from_bytes(&body, &cfg_clone)).await;

    let staged_exe = match staged_res {
        Ok(Ok(p)) => p,
        Ok(Err(err)) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": format!("{err:#}") })),
            )
                .into_response();
        }
        Err(join_err) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": format!("Internal upload error: {join_err}") })),
            )
                .into_response();
        }
    };

    if let Err(err) =
        updater::launch_detached_self_update(&staged_exe, &config_path, &db_path, running_as_service)
    {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("Gagal memulai proses self-update: {err:#}") })),
        )
            .into_response();
    }

    trigger_interactive_shutdown_if_needed(running_as_service, shutdown_tx);

    (
        StatusCode::ACCEPTED,
        Json(json!({
            "status": "UPDATING",
            "message": "File kevbean-backup.exe diterima. Mengganti binary dan me-restart agent otomatis..."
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

fn find_windows_installer(
    config_path: &std::path::Path,
    local_binary_path: &str,
) -> Option<(PathBuf, &'static str)> {
    let filenames = [
        ("KevbeanBackupAgent-Setup.exe", "KevbeanBackupAgent-Setup.exe"),
        ("KevbeanBackupAgent-Setup.msi", "KevbeanBackupAgent-Setup.msi"),
    ];
    let mut dirs = Vec::new();
    let local_trimmed = local_binary_path.trim();
    if !local_trimmed.is_empty() {
        let lp = PathBuf::from(local_trimmed);
        if let Some(parent) = lp.parent() {
            if !parent.as_os_str().is_empty() {
                dirs.push(parent.to_path_buf());
                dirs.push(parent.join("dist"));
            }
        }
    }
    if let Some(parent) = config_path.parent() {
        if !parent.as_os_str().is_empty() {
            dirs.push(parent.join("dist"));
            dirs.push(parent.to_path_buf());
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        dirs.push(cwd.join("dist"));
        dirs.push(cwd);
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            dirs.push(dir.to_path_buf());
            dirs.push(dir.join("dist"));
            if let Some(grand) = dir.parent().and_then(|p| p.parent()) {
                dirs.push(grand.join("dist"));
            }
        }
    }
    for dir in dirs {
        for (name, download_name) in filenames {
            let p = dir.join(name);
            if p.is_file() {
                return Some((p, download_name));
            }
        }
    }
    None
}

fn find_msi_path(config_path: &std::path::Path) -> Option<PathBuf> {
    let mut candidates = Vec::new();
    if let Some(parent) = config_path.parent() {
        if !parent.as_os_str().is_empty() {
            candidates.push(parent.join("dist").join("KevbeanBackupAgent-Setup.msi"));
            candidates.push(parent.join("KevbeanBackupAgent-Setup.msi"));
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        candidates.push(cwd.join("dist").join("KevbeanBackupAgent-Setup.msi"));
        candidates.push(cwd.join("KevbeanBackupAgent-Setup.msi"));
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join("KevbeanBackupAgent-Setup.msi"));
            candidates.push(dir.join("dist").join("KevbeanBackupAgent-Setup.msi"));
            if let Some(grand) = dir.parent().and_then(|p| p.parent()) {
                candidates.push(grand.join("dist").join("KevbeanBackupAgent-Setup.msi"));
            }
        }
    }
    candidates.into_iter().find(|p| p.is_file())
}

fn find_exe_path(config_path: &std::path::Path) -> Option<PathBuf> {
    let mut candidates = Vec::new();
    if let Some(parent) = config_path.parent() {
        if !parent.as_os_str().is_empty() {
            candidates.push(parent.join("dist").join("kevbean-backup.exe"));
            candidates.push(parent.join("target").join("release").join("kevbean-backup.exe"));
            candidates.push(parent.join("dist").join("backup-agent.exe"));
            candidates.push(parent.join("target").join("release").join("backup-agent.exe"));
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        candidates.push(cwd.join("dist").join("kevbean-backup.exe"));
        candidates.push(cwd.join("target").join("release").join("kevbean-backup.exe"));
        candidates.push(cwd.join("dist").join("backup-agent.exe"));
        candidates.push(cwd.join("target").join("release").join("backup-agent.exe"));
    }
    if let Ok(exe) = std::env::current_exe() {
        if exe
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.eq_ignore_ascii_case("exe"))
            .unwrap_or(false)
        {
            candidates.push(exe);
        }
    }
    candidates.into_iter().find(|p| p.is_file())
}

async fn download_info_handler(State(state): State<SharedState>) -> impl IntoResponse {
    let (config_path, local_binary_path) = {
        let guard = state.lock().await;
        (
            guard.config_path.clone(),
            guard.config.update.local_binary_path.clone(),
        )
    };

    let installer = find_windows_installer(&config_path, &local_binary_path);
    let msi_path = find_msi_path(&config_path);
    let exe_path = find_exe_path(&config_path);

    let (installer_available, installer_filename, installer_size) = match installer {
        Some((p, name)) => {
            let sz = std::fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
            (true, name, sz)
        }
        None => (false, "KevbeanBackupAgent-Setup.exe", 0),
    };

    let msi_size = msi_path
        .as_ref()
        .and_then(|p| std::fs::metadata(p).ok())
        .map(|m| m.len())
        .unwrap_or(0);
    let exe_size = exe_path
        .as_ref()
        .and_then(|p| std::fs::metadata(p).ok())
        .map(|m| m.len())
        .unwrap_or(0);

    Json(json!({
        "installer_available": installer_available,
        "installer_filename": installer_filename,
        "installer_size_bytes": installer_size,
        "msi_available": msi_path.is_some(),
        "msi_filename": "KevbeanBackupAgent-Setup.msi",
        "msi_size_bytes": msi_size,
        "exe_available": exe_path.is_some(),
        "exe_filename": "kevbean-backup.exe",
        "exe_size_bytes": exe_size,
        "service_script_filename": "install-kevbean-service.ps1",
        "linux_filename": "install-kevbean-linux.sh",
    }))
}

async fn download_service_script_handler() -> Response {
    let mut resp = Response::new(axum::body::Body::from(
        service::PORTABLE_WINDOWS_INSTALLER_PS1,
    ));
    let headers = resp.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    headers.insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_static("attachment; filename=\"install-kevbean-service.ps1\""),
    );
    resp
}

async fn download_installer_handler(State(state): State<SharedState>) -> Response {
    let (config_path, local_binary_path) = {
        let guard = state.lock().await;
        (
            guard.config_path.clone(),
            guard.config.update.local_binary_path.clone(),
        )
    };
    match find_windows_installer(&config_path, &local_binary_path) {
        Some((path, name)) => serve_attachment(path, name).await,
        None => (
            StatusCode::NOT_FOUND,
            Json(json!({
                "error": "Installer belum dibuat. Jalankan build-installer.bat terlebih dahulu."
            })),
        )
            .into_response(),
    }
}

async fn serve_attachment(path: PathBuf, filename: &str) -> Response {
    match tokio::fs::read(&path).await {
        Ok(bytes) => {
            let mut resp = Response::new(axum::body::Body::from(bytes));
            let headers = resp.headers_mut();
            headers.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/octet-stream"),
            );
            if let Ok(val) =
                HeaderValue::from_str(&format!("attachment; filename=\"{filename}\""))
            {
                headers.insert(header::CONTENT_DISPOSITION, val);
            }
            resp
        }
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("Gagal membaca file {filename}: {err}") })),
        )
            .into_response(),
    }
}

async fn download_msi_handler(State(state): State<SharedState>) -> Response {
    let config_path = {
        let guard = state.lock().await;
        guard.config_path.clone()
    };
    match find_msi_path(&config_path) {
        Some(path) => serve_attachment(path, "KevbeanBackupAgent-Setup.msi").await,
        None => (
            StatusCode::NOT_FOUND,
            Json(json!({
                "error": "File installer MSI belum dibuat. Jalankan .\\build-msi.ps1 terlebih dahulu."
            })),
        )
            .into_response(),
    }
}

async fn download_exe_handler(State(state): State<SharedState>) -> Response {
    let config_path = {
        let guard = state.lock().await;
        guard.config_path.clone()
    };
    match find_exe_path(&config_path) {
        Some(path) => serve_attachment(path, "kevbean-backup.exe").await,
        None => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "File kevbean-backup.exe tidak ditemukan." })),
        )
            .into_response(),
    }
}

async fn download_linux_handler(State(state): State<SharedState>) -> Response {
    let (config_path, db_path) = {
        let guard = state.lock().await;
        (guard.config_path.clone(), guard.db_path.clone())
    };
    let res = service::generate_service_install_script(&config_path, &db_path, Some("linux"));
    let mut resp = Response::new(axum::body::Body::from(res.content));
    let headers = resp.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/x-shellscript; charset=utf-8"),
    );
    headers.insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_static("attachment; filename=\"install-kevbean-linux.sh\""),
    );
    resp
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

// ============================================================================
// Security, EDR, Antivirus, Quarantine & Vulnerability API Handlers
// ============================================================================

#[derive(Debug, Deserialize)]
struct EdrEventsQuery {
    severity: Option<String>,
    limit: Option<i64>,
}

#[derive(Debug, Deserialize)]
struct EdrVulnsQuery {
    category: Option<String>,
    severity: Option<String>,
    limit: Option<i64>,
}

#[derive(Debug, Deserialize, Default)]
struct EdrScanRequest {
    #[serde(default)]
    mode: Option<String>,
}

async fn edr_summary_handler(State(state): State<SharedState>) -> impl IntoResponse {
    let (db, edr_opt, backup_active, enabled) = {
        let guard = state.lock().await;
        let is_backup = guard.status == AgentStatus::Running
            && guard.active_operation == Some(AgentOperation::Backup);
        (
            guard.db.clone(),
            guard.edr.clone(),
            is_backup,
            guard.config.security.enabled,
        )
    };

    let db_for_counts = db.clone();
    let counts_res = tokio::task::spawn_blocking(move || {
        let counts = db_for_counts.edr_summary_counts()?;
        let feeds = db_for_counts.list_threat_feeds_meta()?;
        Ok::<_, anyhow::Error>((counts, feeds))
    })
    .await;

    let (counts, feeds) = match counts_res {
        Ok(Ok(pair)) => pair,
        Ok(Err(err)) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": format!("Gagal membaca ringkasan EDR: {err}") })),
            )
                .into_response();
        }
        Err(err) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": format!("Internal task error: {err}") })),
            )
                .into_response();
        }
    };

    let (scan_status, rules_loaded, ioc_hashes_loaded, auto_quarantine, excluded_dirs, watch_paths) =
        if let Some(edr) = edr_opt {
            let st = edr.scan_status.lock().await.clone();
            let (rules_cnt, ioc_cnt) = {
                let av = edr.av.read().await;
                (av.loaded_rule_files(), av.ioc_hash_count())
            };
            let watch: Vec<String> = edr
                .resolve_watch_paths()
                .into_iter()
                .map(|p| p.to_string_lossy().into_owned())
                .collect();
            (
                Some(st),
                rules_cnt,
                ioc_cnt,
                edr.config.security.auto_quarantine,
                edr.exclusions.excluded_directories().to_vec(),
                watch,
            )
        } else {
            (None, 0, 0, false, Vec::new(), Vec::new())
        };

    (
        StatusCode::OK,
        Json(json!({
            "enabled": enabled,
            "backup_active": backup_active,
            "scan_status": scan_status,
            "counts": counts,
            "rules_loaded": rules_loaded,
            "ioc_hashes_loaded": ioc_hashes_loaded,
            "auto_quarantine": auto_quarantine,
            "excluded_directories": excluded_dirs,
            "watch_paths": watch_paths,
            "feeds": feeds,
        })),
    )
        .into_response()
}

async fn edr_events_handler(
    State(state): State<SharedState>,
    Query(query): Query<EdrEventsQuery>,
) -> impl IntoResponse {
    let db = {
        let guard = state.lock().await;
        guard.db.clone()
    };
    let severity = query.severity;
    let limit = query.limit.unwrap_or(100).clamp(1, 500);

    match tokio::task::spawn_blocking(move || db.list_security_events(severity.as_deref(), limit))
        .await
    {
        Ok(Ok(events)) => (StatusCode::OK, Json(json!(events))).into_response(),
        Ok(Err(err)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("Gagal membaca security_events: {err}") })),
        )
            .into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("Internal task error: {err}") })),
        )
            .into_response(),
    }
}

async fn edr_quarantine_list_handler(State(state): State<SharedState>) -> impl IntoResponse {
    let db = {
        let guard = state.lock().await;
        guard.db.clone()
    };

    match tokio::task::spawn_blocking(move || db.list_quarantine_items(200)).await {
        Ok(Ok(items)) => (StatusCode::OK, Json(json!(items))).into_response(),
        Ok(Err(err)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("Gagal membaca quarantine_vault: {err}") })),
        )
            .into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("Internal task error: {err}") })),
        )
            .into_response(),
    }
}

async fn edr_quarantine_restore_handler(
    State(state): State<SharedState>,
    AxumPath(id): AxumPath<i64>,
) -> impl IntoResponse {
    let (edr_opt, db) = {
        let guard = state.lock().await;
        (guard.edr.clone(), guard.db.clone())
    };

    let result = if let Some(edr) = edr_opt {
        edr.restore_quarantined(id).await
    } else {
        tokio::task::spawn_blocking(move || crate::edr::quarantine::restore_quarantined_item(&db, id))
            .await
            .map_err(|e| anyhow::anyhow!("Internal task error: {e}"))
            .and_then(|r| r)
    };

    match result {
        Ok(item) => (
            StatusCode::OK,
            Json(json!({
                "status": "RESTORED",
                "item": item,
                "message": format!("File berhasil dikembalikan ke {}", item.original_path),
            })),
        )
            .into_response(),
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": format!("{err:#}") })),
        )
            .into_response(),
    }
}

async fn edr_quarantine_delete_handler(
    State(state): State<SharedState>,
    AxumPath(id): AxumPath<i64>,
) -> impl IntoResponse {
    let (edr_opt, db) = {
        let guard = state.lock().await;
        (guard.edr.clone(), guard.db.clone())
    };

    let result = tokio::task::spawn_blocking(move || {
        if let Some(edr) = edr_opt {
            edr.delete_quarantined(id)
        } else {
            crate::edr::quarantine::delete_quarantined_item(&db, id)
        }
    })
    .await;

    match result {
        Ok(Ok(item)) => (
            StatusCode::OK,
            Json(json!({
                "status": "DELETED",
                "item": item,
                "message": format!("File karantina #{id} dihapus permanen."),
            })),
        )
            .into_response(),
        Ok(Err(err)) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": format!("{err:#}") })),
        )
            .into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("Internal task error: {err}") })),
        )
            .into_response(),
    }
}

async fn edr_vulns_handler(
    State(state): State<SharedState>,
    Query(query): Query<EdrVulnsQuery>,
) -> impl IntoResponse {
    let db = {
        let guard = state.lock().await;
        guard.db.clone()
    };
    let category = query.category;
    let severity = query.severity;
    let limit = query.limit.unwrap_or(200).clamp(1, 500);

    match tokio::task::spawn_blocking(move || {
        let findings = db.list_vuln_findings(category.as_deref(), severity.as_deref(), limit)?;
        let feeds = db.list_threat_feeds_meta()?;
        Ok::<_, anyhow::Error>((findings, feeds))
    })
    .await
    {
        Ok(Ok((findings, feeds))) => (
            StatusCode::OK,
            Json(json!({
                "findings": findings,
                "feeds": feeds,
            })),
        )
            .into_response(),
        Ok(Err(err)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("Gagal membaca vuln_findings: {err}") })),
        )
            .into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("Internal task error: {err}") })),
        )
            .into_response(),
    }
}

async fn edr_scan_handler(
    State(state): State<SharedState>,
    payload: Option<Json<EdrScanRequest>>,
) -> impl IntoResponse {
    let (edr_opt, backup_active) = {
        let guard = state.lock().await;
        let is_backup = guard.status == AgentStatus::Running
            && guard.active_operation == Some(AgentOperation::Backup);
        (guard.edr.clone(), is_backup)
    };

    let Some(edr) = edr_opt else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({
                "error": "Modul Security & EDR tidak aktif atau gagal diinisialisasi."
            })),
        )
            .into_response();
    };

    if backup_active {
        return (
            StatusCode::CONFLICT,
            Json(json!({
                "status": "DEFERRED",
                "message": "Backup sedang aktif berjalan. Pemindaian/sync EDR ditunda otomatis agar proses backup tetap lancar."
            })),
        )
            .into_response();
    }

    let mode = payload
        .and_then(|Json(req)| req.mode)
        .map(|m| m.trim().to_lowercase())
        .filter(|m| !m.is_empty())
        .unwrap_or_else(|| "full".to_string());

    {
        let st = edr.scan_status.lock().await;
        if st.scanning {
            return (
                StatusCode::CONFLICT,
                Json(json!({
                    "status": "BUSY",
                    "message": format!(
                        "Pemindaian EDR ({}) sedang berjalan. Tunggu hingga selesai.",
                        st.active_mode.as_deref().unwrap_or("scan")
                    )
                })),
            )
                .into_response();
        }
    }

    let mode_for_task = mode.clone();
    tokio::spawn(async move {
        if let Err(err) = edr.run_scan_mode(&mode_for_task).await {
            eprintln!("[edr/scan] Error saat menjalankan mode '{mode_for_task}': {err:#}");
        }
    });

    (
        StatusCode::ACCEPTED,
        Json(json!({
            "status": "STARTED",
            "mode": mode,
            "message": format!("Pemindaian keamanan ({mode}) dimulai di background.")
        })),
    )
        .into_response()
}

// ============================================================================
// Device Monitoring & Multi-Device Telemetry HTTP Handlers
// ============================================================================

#[derive(Debug, Deserialize)]
struct MonitorHistoryQuery {
    range: Option<String>,
}

#[derive(Debug, Deserialize)]
struct MonitorAlertsQuery {
    hours: Option<u64>,
    limit: Option<i64>,
}

#[derive(Debug, Deserialize)]
struct AddMonitoredDeviceRequest {
    name: String,
    base_url: String,
    #[serde(default)]
    notes: String,
}

fn build_monitor_http_client() -> Result<reqwest::Client, reqwest::Error> {
    reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(3))
        .connect_timeout(std::time::Duration::from_millis(1500))
        .build()
}

fn normalize_remote_base_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Err("URL device tidak boleh kosong.".to_string());
    }
    let with_scheme = if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        trimmed.to_string()
    } else {
        format!("http://{trimmed}")
    };
    let parsed = reqwest::Url::parse(&with_scheme)
        .map_err(|e| format!("Format URL tidak valid ({with_scheme}): {e}"))?;
    match parsed.scheme() {
        "http" | "https" => {}
        _ => return Err("URL hanya mendukung skema http:// atau https://.".to_string()),
    }
    if parsed.host_str().is_none() {
        return Err("URL harus menyertakan hostname atau IP address.".to_string());
    }
    Ok(with_scheme.trim_end_matches('/').to_string())
}

async fn resolve_remote_device_url(
    state: &SharedState,
    id_str: &str,
) -> Result<Option<String>, (StatusCode, String)> {
    if id_str.eq_ignore_ascii_case("local") {
        return Ok(None);
    }
    let id: i64 = id_str
        .parse()
        .map_err(|_| (StatusCode::BAD_REQUEST, "ID device tidak valid.".to_string()))?;
    let db = {
        let guard = state.lock().await;
        guard.db.clone()
    };
    match tokio::task::spawn_blocking(move || db.get_monitored_device(id)).await {
        Ok(Ok(Some(rec))) => Ok(Some(rec.base_url)),
        Ok(Ok(None)) => Err((
            StatusCode::NOT_FOUND,
            format!("Device #{id} tidak ditemukan."),
        )),
        Ok(Err(err)) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Gagal membaca device #{id}: {err}"),
        )),
        Err(err) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Internal task error: {err}"),
        )),
    }
}

async fn monitor_local_snapshot_handler(State(state): State<SharedState>) -> Response {
    let monitor = {
        let guard = state.lock().await;
        guard.monitor.clone()
    };
    let Some(monitor) = monitor else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": "Modul Device Monitor belum aktif." })),
        )
            .into_response();
    };
    match monitor.latest_snapshot().await {
        Some(snap) => (StatusCode::OK, Json(snap)).into_response(),
        None => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": "Menunggu sampel metrik pertama..." })),
        )
            .into_response(),
    }
}

async fn monitor_local_history_handler(
    State(state): State<SharedState>,
    Query(query): Query<MonitorHistoryQuery>,
) -> Response {
    let monitor = {
        let guard = state.lock().await;
        guard.monitor.clone()
    };
    let Some(monitor) = monitor else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": "Modul Device Monitor belum aktif." })),
        )
            .into_response();
    };

    let range = query
        .range
        .unwrap_or_else(|| "24h".to_string())
        .trim()
        .to_lowercase();
    match monitor.history_points(&range).await {
        Ok(points) => (
            StatusCode::OK,
            Json(json!({
                "range": range,
                "count": points.len(),
                "points": points,
            })),
        )
            .into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("Gagal membaca riwayat metrik: {err}") })),
        )
            .into_response(),
    }
}

async fn monitor_local_alerts_handler(
    State(state): State<SharedState>,
    Query(query): Query<MonitorAlertsQuery>,
) -> Response {
    let (db, monitor) = {
        let guard = state.lock().await;
        (guard.db.clone(), guard.monitor.clone())
    };
    let hours = query.hours.unwrap_or(24).clamp(1, 168);
    let limit = query.limit.unwrap_or(150).clamp(1, 500);
    let since_epoch = Utc::now().timestamp() - (hours as i64 * 3600);

    let (active_alerts, thresholds) = match monitor {
        Some(m) => {
            let snap = m.latest_snapshot().await;
            let cfg = m.get_config().await;
            (
                snap.map(|s| s.active_alerts).unwrap_or_default(),
                cfg.thresholds.normalized(),
            )
        }
        None => (Vec::new(), MonitorThresholds::default()),
    };

    match tokio::task::spawn_blocking(move || db.list_monitor_alerts(since_epoch, limit)).await {
        Ok(Ok(history)) => (
            StatusCode::OK,
            Json(json!({
                "active_alerts": active_alerts,
                "history": history,
                "thresholds": thresholds,
            })),
        )
            .into_response(),
        Ok(Err(err)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("Gagal membaca riwayat alert: {err}") })),
        )
            .into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("Internal task error: {err}") })),
        )
            .into_response(),
    }
}

async fn monitor_local_clear_alerts_handler(State(state): State<SharedState>) -> Response {
    let db = {
        let guard = state.lock().await;
        guard.db.clone()
    };
    match tokio::task::spawn_blocking(move || db.clear_monitor_alerts()).await {
        Ok(Ok(deleted)) => (
            StatusCode::OK,
            Json(json!({
                "deleted": deleted,
                "message": format!("{deleted} riwayat peringatan berhasil dibersihkan.")
            })),
        )
            .into_response(),
        Ok(Err(err)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("Gagal membersihkan riwayat alert: {err}") })),
        )
            .into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("Internal task error: {err}") })),
        )
            .into_response(),
    }
}

async fn monitor_local_get_thresholds_handler(State(state): State<SharedState>) -> Response {
    let thresholds = {
        let guard = state.lock().await;
        guard.config.monitor.thresholds.normalized()
    };
    (StatusCode::OK, Json(thresholds)).into_response()
}

async fn monitor_local_update_thresholds_handler(
    State(state): State<SharedState>,
    Json(req): Json<MonitorThresholds>,
) -> Response {
    let normalized = req.normalized();
    let (config_path, config_to_save, monitor_opt) = {
        let mut guard = state.lock().await;
        guard.config.monitor.thresholds = normalized.clone();
        (
            guard.config_path.clone(),
            guard.config.clone(),
            guard.monitor.clone(),
        )
    };

    if let Some(monitor) = monitor_opt {
        monitor.update_thresholds(normalized.clone()).await;
    }

    if let Err(err) = config_to_save.save(&config_path) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("Gagal menyimpan batas peringatan ke config.toml: {err}") })),
        )
            .into_response();
    }

    (
        StatusCode::OK,
        Json(json!({
            "thresholds": normalized,
            "message": "Batas peringatan (thresholds) berhasil diperbarui dan disimpan."
        })),
    )
        .into_response()
}

async fn monitor_list_devices_handler(State(state): State<SharedState>) -> Response {
    let (db, monitor_opt) = {
        let guard = state.lock().await;
        (guard.db.clone(), guard.monitor.clone())
    };

    let mut cards: Vec<DeviceSummaryCard> = Vec::new();

    // 1. Always add local host card first
    if let Some(monitor) = monitor_opt {
        if let Some(snap) = monitor.latest_snapshot().await {
            cards.push(system_monitor::summary_from_local_snapshot(&snap));
        } else {
            cards.push(DeviceSummaryCard {
                device_id: "local".to_string(),
                is_local: true,
                name: "This Device (Loading...)".to_string(),
                base_url: None,
                notes: "Local Agent".to_string(),
                online: true,
                error: None,
                health_status: "HEALTHY".to_string(),
                hostname: "localhost".to_string(),
                os_name: std::env::consts::OS.to_string(),
                uptime_secs: 0,
                cpu_pct: 0.0,
                ram_pct: 0.0,
                disk_max_pct: 0.0,
                max_temp_c: None,
                battery_present: false,
                battery_pct: None,
                battery_state: None,
                active_alert_count: 0,
                critical_alert_count: 0,
                last_updated: None,
            });
        }
    }

    // 2. Poll all registered remote devices concurrently
    let remotes = match tokio::task::spawn_blocking(move || db.list_monitored_devices()).await {
        Ok(Ok(list)) => list,
        _ => Vec::new(),
    };

    if !remotes.is_empty() {
        let client = build_monitor_http_client().ok();
        let mut tasks = Vec::with_capacity(remotes.len());
        for dev in remotes {
            let client_opt = client.clone();
            tasks.push(tokio::spawn(async move {
                let url = format!("{}/api/monitor/snapshot", dev.base_url.trim_end_matches('/'));
                let fetch_res = match client_opt {
                    Some(c) => match c.get(&url).send().await {
                        Ok(resp) if resp.status().is_success() => {
                            resp.json::<DeviceSnapshot>().await.map_err(|e| format!("Invalid JSON: {e}"))
                        }
                        Ok(resp) => Err(format!("HTTP {}", resp.status().as_u16())),
                        Err(e) => Err(format!("Unreachable: {e}")),
                    },
                    None => Err("HTTP client unavailable".to_string()),
                };

                match fetch_res {
                    Ok(snap) => {
                        let disk_max_pct = snap
                            .disks
                            .iter()
                            .map(|d| d.usage_pct)
                            .fold(0.0_f32, f32::max);
                        let crit_cnt = snap
                            .active_alerts
                            .iter()
                            .filter(|a| a.severity == "CRITICAL")
                            .count();
                        DeviceSummaryCard {
                            device_id: dev.id.to_string(),
                            is_local: false,
                            name: dev.name,
                            base_url: Some(dev.base_url),
                            notes: dev.notes,
                            online: true,
                            error: None,
                            health_status: snap.health_status,
                            hostname: snap.system.hostname,
                            os_name: snap.system.os_name,
                            uptime_secs: snap.system.uptime_secs,
                            cpu_pct: snap.cpu.total_usage_pct,
                            ram_pct: snap.memory.usage_pct,
                            disk_max_pct,
                            max_temp_c: snap.max_temp_c,
                            battery_present: snap.battery.present,
                            battery_pct: snap.battery.charge_pct,
                            battery_state: Some(snap.battery.state),
                            active_alert_count: snap.active_alerts.len(),
                            critical_alert_count: crit_cnt,
                            last_updated: Some(snap.timestamp),
                        }
                    }
                    Err(err_msg) => DeviceSummaryCard {
                        device_id: dev.id.to_string(),
                        is_local: false,
                        name: dev.name,
                        base_url: Some(dev.base_url),
                        notes: dev.notes,
                        online: false,
                        error: Some(err_msg),
                        health_status: "OFFLINE".to_string(),
                        hostname: "—".to_string(),
                        os_name: "—".to_string(),
                        uptime_secs: 0,
                        cpu_pct: 0.0,
                        ram_pct: 0.0,
                        disk_max_pct: 0.0,
                        max_temp_c: None,
                        battery_present: false,
                        battery_pct: None,
                        battery_state: None,
                        active_alert_count: 0,
                        critical_alert_count: 0,
                        last_updated: None,
                    },
                }
            }));
        }

        for t in tasks {
            if let Ok(card) = t.await {
                cards.push(card);
            }
        }
    }

    let total_alerts: usize = cards.iter().map(|c| c.active_alert_count).sum();
    let total_critical: usize = cards.iter().map(|c| c.critical_alert_count).sum();

    (
        StatusCode::OK,
        Json(json!({
            "devices": cards,
            "total_devices": cards.len(),
            "total_active_alerts": total_alerts,
            "total_critical_alerts": total_critical,
        })),
    )
        .into_response()
}

async fn monitor_add_device_handler(
    State(state): State<SharedState>,
    Json(req): Json<AddMonitoredDeviceRequest>,
) -> Response {
    let name = req.name.trim().to_string();
    if name.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Nama device tidak boleh kosong." })),
        )
            .into_response();
    }
    let normalized_url = match normalize_remote_base_url(&req.base_url) {
        Ok(u) => u,
        Err(msg) => {
            return (StatusCode::BAD_REQUEST, Json(json!({ "error": msg }))).into_response();
        }
    };
    let notes = req.notes.trim().to_string();
    let created_at = Utc::now().to_rfc3339();
    let db = {
        let guard = state.lock().await;
        guard.db.clone()
    };

    match tokio::task::spawn_blocking(move || {
        db.insert_monitored_device(&name, &normalized_url, &notes, &created_at)
    })
    .await
    {
        Ok(Ok(device)) => (
            StatusCode::CREATED,
            Json(json!({
                "device": device,
                "message": "Device berhasil ditambahkan ke daftar monitoring."
            })),
        )
            .into_response(),
        Ok(Err(err)) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": format!("{err}") })),
        )
            .into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("Internal task error: {err}") })),
        )
            .into_response(),
    }
}

async fn monitor_delete_device_handler(
    State(state): State<SharedState>,
    AxumPath(id_str): AxumPath<String>,
) -> Response {
    if id_str.eq_ignore_ascii_case("local") {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Device lokal tidak dapat dihapus." })),
        )
            .into_response();
    }
    let Ok(id) = id_str.parse::<i64>() else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "ID device tidak valid." })),
        )
            .into_response();
    };
    let db = {
        let guard = state.lock().await;
        guard.db.clone()
    };
    match tokio::task::spawn_blocking(move || db.delete_monitored_device(id)).await {
        Ok(Ok(true)) => (
            StatusCode::OK,
            Json(json!({ "message": format!("Device #{id} dihapus dari daftar monitoring.") })),
        )
            .into_response(),
        Ok(Ok(false)) => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": format!("Device #{id} tidak ditemukan.") })),
        )
            .into_response(),
        Ok(Err(err)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("Gagal menghapus device: {err}") })),
        )
            .into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("Internal task error: {err}") })),
        )
            .into_response(),
    }
}

async fn proxy_remote_json(
    method: reqwest::Method,
    url: &str,
    body: Option<serde_json::Value>,
) -> Response {
    let client = match build_monitor_http_client() {
        Ok(c) => c,
        Err(err) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": format!("HTTP client error: {err}") })),
            )
                .into_response();
        }
    };

    let mut req = client.request(method, url);
    if let Some(b) = body {
        req = req.json(&b);
    }

    match req.send().await {
        Ok(resp) => {
            let status = StatusCode::from_u16(resp.status().as_u16())
                .unwrap_or(StatusCode::BAD_GATEWAY);
            match resp.json::<serde_json::Value>().await {
                Ok(val) => (status, Json(val)).into_response(),
                Err(err) => (
                    StatusCode::BAD_GATEWAY,
                    Json(json!({ "error": format!("Respon remote device tidak valid: {err}") })),
                )
                    .into_response(),
            }
        }
        Err(err) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "error": format!("Tidak dapat menghubungi remote device ({url}): {err}") })),
        )
            .into_response(),
    }
}

async fn monitor_device_snapshot_handler(
    State(state): State<SharedState>,
    AxumPath(id_str): AxumPath<String>,
) -> Response {
    match resolve_remote_device_url(&state, &id_str).await {
        Ok(None) => monitor_local_snapshot_handler(State(state)).await,
        Ok(Some(base)) => {
            proxy_remote_json(
                reqwest::Method::GET,
                &format!("{base}/api/monitor/snapshot"),
                None,
            )
            .await
        }
        Err((code, msg)) => (code, Json(json!({ "error": msg }))).into_response(),
    }
}

async fn monitor_device_history_handler(
    State(state): State<SharedState>,
    AxumPath(id_str): AxumPath<String>,
    Query(query): Query<MonitorHistoryQuery>,
) -> Response {
    match resolve_remote_device_url(&state, &id_str).await {
        Ok(None) => monitor_local_history_handler(State(state), Query(query)).await,
        Ok(Some(base)) => {
            let range = query.range.unwrap_or_else(|| "24h".to_string());
            let url = format!("{base}/api/monitor/history?range={range}");
            proxy_remote_json(reqwest::Method::GET, &url, None).await
        }
        Err((code, msg)) => (code, Json(json!({ "error": msg }))).into_response(),
    }
}

async fn monitor_device_alerts_handler(
    State(state): State<SharedState>,
    AxumPath(id_str): AxumPath<String>,
    Query(query): Query<MonitorAlertsQuery>,
) -> Response {
    match resolve_remote_device_url(&state, &id_str).await {
        Ok(None) => monitor_local_alerts_handler(State(state), Query(query)).await,
        Ok(Some(base)) => {
            let hours = query.hours.unwrap_or(24);
            let limit = query.limit.unwrap_or(150);
            let url = format!("{base}/api/monitor/alerts?hours={hours}&limit={limit}");
            proxy_remote_json(reqwest::Method::GET, &url, None).await
        }
        Err((code, msg)) => (code, Json(json!({ "error": msg }))).into_response(),
    }
}

async fn monitor_device_clear_alerts_handler(
    State(state): State<SharedState>,
    AxumPath(id_str): AxumPath<String>,
) -> Response {
    match resolve_remote_device_url(&state, &id_str).await {
        Ok(None) => monitor_local_clear_alerts_handler(State(state)).await,
        Ok(Some(base)) => {
            proxy_remote_json(
                reqwest::Method::DELETE,
                &format!("{base}/api/monitor/alerts"),
                None,
            )
            .await
        }
        Err((code, msg)) => (code, Json(json!({ "error": msg }))).into_response(),
    }
}

async fn monitor_device_update_thresholds_handler(
    State(state): State<SharedState>,
    AxumPath(id_str): AxumPath<String>,
    Json(req): Json<MonitorThresholds>,
) -> Response {
    match resolve_remote_device_url(&state, &id_str).await {
        Ok(None) => monitor_local_update_thresholds_handler(State(state), Json(req)).await,
        Ok(Some(base)) => {
            let body = serde_json::to_value(&req).unwrap_or_else(|_| json!({}));
            proxy_remote_json(
                reqwest::Method::POST,
                &format!("{base}/api/monitor/thresholds"),
                Some(body),
            )
            .await
        }
        Err((code, msg)) => (code, Json(json!({ "error": msg }))).into_response(),
    }
}

// ============================================================================
// Machine Learning & Deep Learning (ONNX) HTTP Handlers
// ============================================================================

#[derive(Debug, Deserialize)]
struct MlAnalyzeFileRequest {
    path: String,
}

#[derive(Debug, Deserialize)]
struct MlVerdictsQuery {
    limit: Option<i64>,
}

async fn ml_overview_handler(State(state): State<SharedState>) -> Response {
    let ml_opt = {
        let guard = state.lock().await;
        guard.ml.clone()
    };
    let Some(ml) = ml_opt else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": "Modul AI/ML belum aktif." })),
        )
            .into_response();
    };
    let ov = ml.overview().await;
    (StatusCode::OK, Json(ov)).into_response()
}

async fn ml_device_insights_handler(State(state): State<SharedState>) -> Response {
    let ml_opt = {
        let guard = state.lock().await;
        guard.ml.clone()
    };
    let Some(ml) = ml_opt else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": "Modul AI/ML belum aktif." })),
        )
            .into_response();
    };
    let (latest, anomalies) = ml.device_insights().await;
    let cfg = ml.get_config().await;
    (
        StatusCode::OK,
        Json(json!({
            "enabled": cfg.enabled,
            "config": cfg,
            "insights": latest,
            "anomalies_24h": anomalies,
        })),
    )
        .into_response()
}

async fn monitor_device_ml_insights_handler(
    State(state): State<SharedState>,
    AxumPath(id_str): AxumPath<String>,
) -> Response {
    match resolve_remote_device_url(&state, &id_str).await {
        Ok(None) => ml_device_insights_handler(State(state)).await,
        Ok(Some(base)) => {
            proxy_remote_json(
                reqwest::Method::GET,
                &format!("{base}/api/ml/device/insights"),
                None,
            )
            .await
        }
        Err((code, msg)) => (code, Json(json!({ "error": msg }))).into_response(),
    }
}

async fn ml_security_verdicts_handler(
    State(state): State<SharedState>,
    Query(query): Query<MlVerdictsQuery>,
) -> Response {
    let ml_opt = {
        let guard = state.lock().await;
        guard.ml.clone()
    };
    let Some(ml) = ml_opt else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": "Modul AI/ML belum aktif." })),
        )
            .into_response();
    };
    let limit = query.limit.unwrap_or(100).clamp(1, 300);
    let (verdicts, guard_status, model_source) = ml.security_verdicts(limit).await;
    let cfg = ml.get_config().await;
    (
        StatusCode::OK,
        Json(json!({
            "enabled": cfg.enabled,
            "config": cfg,
            "model_source": model_source,
            "ransomware_guard": guard_status,
            "verdicts": verdicts,
        })),
    )
        .into_response()
}

async fn ml_security_analyze_file_handler(
    State(state): State<SharedState>,
    Json(req): Json<MlAnalyzeFileRequest>,
) -> Response {
    let ml_opt = {
        let guard = state.lock().await;
        guard.ml.clone()
    };
    let Some(ml) = ml_opt else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": "Modul AI/ML belum aktif." })),
        )
            .into_response();
    };
    let raw = req.path.trim().trim_matches('"');
    if raw.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Path file tidak boleh kosong." })),
        )
            .into_response();
    }
    let path = PathBuf::from(raw);
    if !path.is_file() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": format!("File tidak ditemukan: {}", path.display()) })),
        )
            .into_response();
    }
    match ml.analyze_file_on_demand(path).await {
        Ok(analysis) => (StatusCode::OK, Json(analysis)).into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("Gagal menganalisis file dengan AI: {err}") })),
        )
            .into_response(),
    }
}

async fn ml_backup_recommendations_handler(State(state): State<SharedState>) -> Response {
    let (ml_opt, monitor_opt, repo_path) = {
        let guard = state.lock().await;
        (
            guard.ml.clone(),
            guard.monitor.clone(),
            guard.config.repository.path.clone(),
        )
    };
    let Some(ml) = ml_opt else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": "Modul AI/ML belum aktif." })),
        )
            .into_response();
    };
    let recs = ml
        .smart_backup_recommendations(monitor_opt.as_deref(), &repo_path)
        .await;
    (StatusCode::OK, Json(recs)).into_response()
}

async fn ml_update_config_handler(
    State(state): State<SharedState>,
    Json(req): Json<MlConfig>,
) -> Response {
    let normalized = req.normalized();
    let (config_path, config_to_save, ml_opt) = {
        let mut guard = state.lock().await;
        guard.config.ml = normalized.clone();
        (
            guard.config_path.clone(),
            guard.config.clone(),
            guard.ml.clone(),
        )
    };
    if let Some(ml) = ml_opt {
        ml.update_config(normalized.clone()).await;
    }
    if let Err(err) = config_to_save.save(&config_path) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("Gagal menyimpan konfigurasi AI ke config.toml: {err}") })),
        )
            .into_response();
    }
    (
        StatusCode::OK,
        Json(json!({
            "config": normalized,
            "message": "Konfigurasi AI/ML berhasil diperbarui dan disimpan."
        })),
    )
        .into_response()
}

async fn ml_reload_models_handler(State(state): State<SharedState>) -> Response {
    let ml_opt = {
        let guard = state.lock().await;
        guard.ml.clone()
    };
    let Some(ml) = ml_opt else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": "Modul AI/ML belum aktif." })),
        )
            .into_response();
    };
    match ml.reload_models().await {
        Ok((ae_src, mal_src)) => (
            StatusCode::OK,
            Json(json!({
                "autoencoder_model": ae_src,
                "malware_model": mal_src,
                "message": "Model Deep Learning (.onnx) berhasil dimuat ulang."
            })),
        )
            .into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("Gagal memuat ulang model ONNX: {err}") })),
        )
            .into_response(),
    }
}

// ============================================================================
// Retention Policy (default 7 days) & Windows Native Toast Notifications
// ============================================================================

#[derive(Debug, Deserialize)]
struct NotificationPollQuery {
    since_id: Option<u64>,
}

async fn get_retention_handler(State(state): State<SharedState>) -> Response {
    let retention = {
        let guard = state.lock().await;
        guard.config.retention.normalized()
    };
    (StatusCode::OK, Json(retention)).into_response()
}

async fn update_retention_handler(
    State(state): State<SharedState>,
    Json(req): Json<RetentionConfig>,
) -> Response {
    let norm = req.normalized();
    let (config_path, config_to_save) = {
        let mut guard = state.lock().await;
        guard.config.retention = norm.clone();
        (guard.config_path.clone(), guard.config.clone())
    };
    if let Err(err) = config_to_save.save(&config_path) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("Failed to save retention policy: {err}") })),
        )
            .into_response();
    }
    (
        StatusCode::OK,
        Json(json!({
            "retention": norm,
            "message": format!("Retention policy saved (keep {} daily snapshots).", norm.keep_daily)
        })),
    )
        .into_response()
}

async fn run_retention_prune_handler(State(state): State<SharedState>) -> Response {
    let config = {
        let guard = state.lock().await;
        if guard.status == AgentStatus::Running {
            return (
                StatusCode::CONFLICT,
                Json(json!({ "error": "Cannot run retention prune while a backup or restore is active." })),
            )
                .into_response();
        }
        guard.config.clone()
    };

    match backup::run_retention_prune(&config).await {
        Ok(rep) => (StatusCode::OK, Json(rep)).into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": err })),
        )
            .into_response(),
    }
}

async fn get_notifications_config_handler(State(state): State<SharedState>) -> Response {
    let (cfg, recent) = {
        let guard = state.lock().await;
        let rec = guard
            .notifications
            .as_ref()
            .map(|h| h.recent(15))
            .unwrap_or_default();
        (guard.config.notifications.clone(), rec)
    };
    (
        StatusCode::OK,
        Json(json!({
            "config": cfg,
            "recent": recent,
        })),
    )
        .into_response()
}

async fn update_notifications_config_handler(
    State(state): State<SharedState>,
    Json(req): Json<NotificationConfig>,
) -> Response {
    let (config_path, config_to_save, hub_opt) = {
        let mut guard = state.lock().await;
        guard.config.notifications = req.clone();
        (
            guard.config_path.clone(),
            guard.config.clone(),
            guard.notifications.clone(),
        )
    };
    if let Some(hub) = hub_opt {
        hub.update_config(req.clone());
    }
    if let Err(err) = config_to_save.save(&config_path) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("Failed to save notification settings: {err}") })),
        )
            .into_response();
    }
    (
        StatusCode::OK,
        Json(json!({
            "config": req,
            "message": "Notification settings saved."
        })),
    )
        .into_response()
}

async fn poll_notifications_handler(
    State(state): State<SharedState>,
    Query(query): Query<NotificationPollQuery>,
) -> Response {
    let hub_opt = {
        let guard = state.lock().await;
        guard.notifications.clone()
    };
    let since_id = query.since_id.unwrap_or(0);
    let (latest_id, events) = match hub_opt {
        Some(h) => h.poll_since(since_id),
        None => (0, Vec::new()),
    };
    (
        StatusCode::OK,
        Json(json!({
            "latest_id": latest_id,
            "events": events,
        })),
    )
        .into_response()
}

async fn test_notification_handler(State(state): State<SharedState>) -> Response {
    let hub_opt = {
        let guard = state.lock().await;
        guard.notifications.clone()
    };
    let Some(hub) = hub_opt else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": "Notification hub not initialized." })),
        )
            .into_response();
    };
    let ev = hub.notify(
        "INFO",
        "TEST",
        "Test Notification",
        "Windows Native Toast notifications are active and connected to Kevbean Backup.",
    );
    (
        StatusCode::OK,
        Json(json!({
            "sent": ev.is_some(),
            "event": ev,
            "message": "Test notification dispatched (ensure kevbean-tray is running in Windows Service mode)."
        })),
    )
        .into_response()
}
