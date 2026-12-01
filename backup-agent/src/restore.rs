use crate::config::Config;
use crate::db::{Database, NewRestoreJob};
use crate::web::{AgentStatus, SharedState};
use anyhow::{anyhow, Context, Result};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::Stdio;
use std::time::Instant;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;

pub const BMR_PROFILE_FILE: &str = "bmr_profile.json";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RestoreMode {
    FileFolder,
    Volume,
    Bmr,
}

impl RestoreMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            RestoreMode::FileFolder => "FILE_FOLDER",
            RestoreMode::Volume => "VOLUME",
            RestoreMode::Bmr => "BMR",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum OverwritePolicy {
    Always,
    IfChanged,
    IfNewer,
    Never,
}

impl Default for OverwritePolicy {
    fn default() -> Self {
        Self::IfChanged
    }
}

impl OverwritePolicy {
    pub fn as_str(&self) -> &'static str {
        match self {
            OverwritePolicy::Always => "always",
            OverwritePolicy::IfChanged => "if-changed",
            OverwritePolicy::IfNewer => "if-newer",
            OverwritePolicy::Never => "never",
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct RestoreRequest {
    pub mode: RestoreMode,
    #[serde(default = "default_latest")]
    pub snapshot_id: String,
    pub target_path: String,
    #[serde(default)]
    pub include_paths: Vec<String>,
    #[serde(default)]
    pub source_volume: Option<String>,
    #[serde(default)]
    pub overwrite: OverwritePolicy,
    #[serde(default)]
    pub mirror_delete: bool,
    #[serde(default)]
    pub verify: bool,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub confirm_destructive: bool,
}

fn default_latest() -> String {
    "latest".to_string()
}

#[derive(Debug, Clone, Serialize)]
pub struct SnapshotInfo {
    pub id: String,
    pub short_id: String,
    pub time: String,
    pub hostname: String,
    pub username: Option<String>,
    pub paths: Vec<String>,
    pub tags: Vec<String>,
    pub total_files: Option<u64>,
    pub total_bytes: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct RawSnapshot {
    id: String,
    short_id: String,
    time: String,
    #[serde(default)]
    hostname: String,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    paths: Vec<String>,
    #[serde(default)]
    tags: Vec<String>,
    #[serde(default)]
    summary: Option<RawSnapshotSummary>,
}

#[derive(Debug, Deserialize)]
struct RawSnapshotSummary {
    #[serde(default)]
    total_files_processed: Option<u64>,
    #[serde(default)]
    total_bytes_processed: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SnapshotNode {
    pub name: String,
    pub node_type: String,
    pub path: String,
    pub size: u64,
    pub mtime: Option<String>,
    pub permissions: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SnapshotBrowseResponse {
    pub snapshot_id: String,
    pub current_dir: String,
    pub parent_dir: Option<String>,
    pub detected_volumes: Vec<String>,
    pub entries: Vec<SnapshotNode>,
    pub total_entries: usize,
    pub truncated: bool,
}

#[derive(Debug, Deserialize)]
struct RawLsNode {
    #[serde(default)]
    message_type: Option<String>,
    #[serde(default)]
    struct_type: Option<String>,
    #[serde(default)]
    name: String,
    #[serde(rename = "type", default)]
    node_type: String,
    #[serde(default)]
    path: String,
    #[serde(default)]
    size: u64,
    #[serde(default)]
    mtime: Option<String>,
    #[serde(default)]
    permissions: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostVolume {
    pub mount_point: String,
    pub label: String,
    pub filesystem: String,
    pub total_bytes: u64,
    pub free_bytes: u64,
    pub drive_type: String,
    pub is_system_drive: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BmrDiskInfo {
    pub id: String,
    pub model: String,
    pub size_bytes: u64,
    pub partition_style: String,
    pub bus_type: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BmrPartitionInfo {
    pub disk: String,
    pub partition_id: String,
    pub mount_or_drive: String,
    pub filesystem: String,
    pub size_bytes: u64,
    pub label: String,
    pub is_boot_or_efi: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BmrSystemProfile {
    pub captured_at: String,
    pub hostname: String,
    pub os_family: String,
    pub os_version: String,
    pub firmware_mode: String,
    pub disks: Vec<BmrDiskInfo>,
    pub partitions: Vec<BmrPartitionInfo>,
    pub volumes: Vec<HostVolume>,
    pub repository_path: String,
    pub backup_sources: Vec<String>,
    pub profile_file_exists: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct BmrCaptureResult {
    pub profile_path: String,
    pub backed_up_to_repo: bool,
    pub snapshot_message: String,
    pub profile: BmrSystemProfile,
}

#[derive(Debug, Clone, Deserialize)]
pub struct BmrKitRequest {
    #[serde(default = "default_latest")]
    pub snapshot_id: String,
    #[serde(default)]
    pub target_os: Option<String>,
    #[serde(default)]
    pub target_disk_hint: Option<String>,
    #[serde(default)]
    pub target_mount: Option<String>,
    #[serde(default)]
    pub source_subpath: Option<String>,
    #[serde(default)]
    pub firmware_mode: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BmrRecoveryKitResponse {
    pub filename: String,
    pub target_os: String,
    pub snapshot_id: String,
    pub script_content: String,
    pub checklist: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct ResticRestoreStatus {
    #[serde(default)]
    percent_done: f64,
    #[serde(default)]
    total_files: u64,
    #[serde(default)]
    files_restored: u64,
    #[serde(default)]
    total_bytes: u64,
    #[serde(default)]
    bytes_restored: u64,
    #[serde(default)]
    seconds_elapsed: u64,
    seconds_remaining: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct ResticRestoreSummary {
    #[serde(default)]
    total_files: u64,
    #[serde(default)]
    files_restored: u64,
    #[serde(default)]
    total_bytes: u64,
    #[serde(default)]
    bytes_restored: u64,
}

struct RestoreOutcome {
    success: bool,
    files_restored: i64,
    bytes_restored: i64,
    duration_secs: f64,
    error_message: Option<String>,
}

pub fn validate_snapshot_id(snapshot_id: &str) -> Result<String, String> {
    let trimmed = snapshot_id.trim();
    if trimmed.is_empty() {
        return Err("Snapshot ID tidak boleh kosong.".to_string());
    }
    if trimmed.len() > 64 {
        return Err("Snapshot ID terlalu panjang.".to_string());
    }
    if trimmed == "latest"
        || trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        if trimmed.starts_with('-') {
            return Err("Snapshot ID tidak valid.".to_string());
        }
        Ok(trimmed.to_string())
    } else {
        Err("Snapshot ID mengandung karakter yang tidak valid.".to_string())
    }
}

pub fn validate_restore_request(req: &RestoreRequest) -> Result<(), String> {
    validate_snapshot_id(&req.snapshot_id)?;

    let target = req.target_path.trim();
    if target.is_empty() {
        return Err("Target path restore tidak boleh kosong.".to_string());
    }
    if target.contains('\0') || target.contains('\n') || target.contains('\r') {
        return Err("Target path mengandung karakter yang tidak valid.".to_string());
    }

    if let Some(ref vol) = req.source_volume {
        let v = vol.trim();
        if !v.is_empty() && (!v.starts_with('/') || v.contains("..") || v.contains('\0')) {
            return Err(
                "Source volume harus berupa path snapshot valid yang diawali '/' (contoh: /C atau /mnt/data)."
                    .to_string(),
            );
        }
    }

    for inc in &req.include_paths {
        if inc.contains('\0') || inc.contains('\n') || inc.contains('\r') {
            return Err("Include path mengandung karakter yang tidak valid.".to_string());
        }
    }

    // Safety guard: never allow live overwrite of the active OS system root during Volume/BMR restore
    if !req.dry_run && matches!(req.mode, RestoreMode::Volume | RestoreMode::Bmr) {
        if is_live_system_root(target) {
            return Err(
                "Demi keamanan, Volume/BMR restore tidak diizinkan menimpa drive/root OS aktif secara langsung. Gunakan Dry-Run, arahkan ke disk/mountpoint sekunder, atau jalankan BMR Recovery Kit dari WinPE / Linux Live USB."
                    .to_string(),
            );
        }
    }

    if !req.dry_run && req.mirror_delete && !req.confirm_destructive {
        return Err(
            "Opsi Mirror (--delete) akan menghapus file di target yang tidak ada di snapshot. Centang konfirmasi keamanan terlebih dahulu."
                .to_string(),
        );
    }

    if !req.dry_run && req.mode == RestoreMode::Bmr && !req.confirm_destructive {
        return Err(
            "Mode BMR Target-Disk Restore memerlukan centang konfirmasi keamanan terlebih dahulu."
                .to_string(),
        );
    }

    Ok(())
}

fn is_live_system_root(target: &str) -> bool {
    let normalized = target.trim().replace('\\', "/");
    let trimmed = normalized.trim_end_matches('/');

    #[cfg(windows)]
    {
        let sys_drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_string());
        let sys_norm = sys_drive.trim().trim_end_matches(&['\\', '/'][..]);
        if trimmed.eq_ignore_ascii_case(sys_norm) {
            return true;
        }
        false
    }

    #[cfg(not(windows))]
    {
        trimmed.is_empty() || normalized == "/"
    }
}

pub async fn list_snapshots(config: &Config) -> Result<Vec<SnapshotInfo>> {
    let output = Command::new(crate::config::resolve_restic_binary())
        .args(["-r", &config.repository.path, "snapshots", "--json"])
        .env("RESTIC_PASSWORD", &config.repository.password)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
        .context("Gagal menjalankan restic snapshots. Pastikan restic tersedia di PATH.")?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(anyhow!(
            "restic snapshots gagal ({}): {}",
            output.status,
            stderr.trim()
        ));
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let trimmed = stdout.trim();
    if trimmed.is_empty() || trimmed == "null" {
        return Ok(Vec::new());
    }

    let raw: Vec<RawSnapshot> = serde_json::from_str(trimmed)
        .context("Gagal mem-parsing output JSON dari restic snapshots")?;

    let mut list: Vec<SnapshotInfo> = raw
        .into_iter()
        .map(|s| SnapshotInfo {
            id: s.id,
            short_id: s.short_id,
            time: s.time,
            hostname: s.hostname,
            username: s.username,
            paths: s.paths,
            tags: s.tags,
            total_files: s.summary.as_ref().and_then(|x| x.total_files_processed),
            total_bytes: s.summary.as_ref().and_then(|x| x.total_bytes_processed),
        })
        .collect();

    // Sort newest first by RFC3339 timestamp string
    list.sort_by(|a, b| b.time.cmp(&a.time));
    Ok(list)
}

pub async fn list_snapshot_files(
    config: &Config,
    snapshot_id: &str,
    dir: Option<&str>,
    search: Option<&str>,
) -> Result<SnapshotBrowseResponse> {
    let safe_id = validate_snapshot_id(snapshot_id).map_err(|e| anyhow!(e))?;

    let output = Command::new(crate::config::resolve_restic_binary())
        .args(["-r", &config.repository.path, "ls", &safe_id, "--json"])
        .env("RESTIC_PASSWORD", &config.repository.password)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
        .context("Gagal menjalankan restic ls")?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(anyhow!(
            "restic ls gagal ({}): {}",
            output.status,
            stderr.trim()
        ));
    }

    let current_dir = normalize_snapshot_dir(dir.unwrap_or("/"));
    let search_lower = search
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty());

    let mut all_nodes: Vec<SnapshotNode> = Vec::new();
    let mut detected_volumes: BTreeSet<String> = BTreeSet::new();

    let stdout = String::from_utf8_lossy(&output.stdout);
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(raw) = serde_json::from_str::<RawLsNode>(trimmed) else {
            continue;
        };
        let is_node = raw.message_type.as_deref() == Some("node")
            || raw.struct_type.as_deref() == Some("node");
        if !is_node || raw.path.is_empty() {
            continue;
        }

        let norm_path = normalize_snapshot_dir(&raw.path);
        // Detect top-level root/volume segments (e.g., /C, /D, /home, /mnt)
        if let Some(first_seg) = norm_path.trim_start_matches('/').split('/').next() {
            if !first_seg.is_empty() && raw.node_type == "dir" {
                let candidate = format!("/{first_seg}");
                if norm_path == candidate {
                    detected_volumes.insert(candidate);
                }
            }
        }

        all_nodes.push(SnapshotNode {
            name: raw.name,
            node_type: raw.node_type,
            path: norm_path,
            size: raw.size,
            mtime: raw.mtime,
            permissions: raw.permissions,
        });
    }

    let mut filtered: Vec<SnapshotNode> = if let Some(ref q) = search_lower {
        all_nodes
            .into_iter()
            .filter(|n| n.path.to_lowercase().contains(q) || n.name.to_lowercase().contains(q))
            .collect()
    } else {
        // Direct children of `current_dir`
        let mut children: BTreeMap<String, SnapshotNode> = BTreeMap::new();
        for node in all_nodes {
            if let Some(parent) = parent_of_snapshot_path(&node.path) {
                if parent == current_dir {
                    children.insert(node.path.clone(), node);
                }
            }
        }
        children.into_values().collect()
    };

    // Sort directories first, then alphabetically by path
    filtered.sort_by(|a, b| {
        let a_dir = a.node_type == "dir";
        let b_dir = b.node_type == "dir";
        b_dir
            .cmp(&a_dir)
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });

    let total_entries = filtered.len();
    let max_entries = if search_lower.is_some() { 500 } else { 1000 };
    let truncated = total_entries > max_entries;
    if truncated {
        filtered.truncate(max_entries);
    }

    let parent_dir = if current_dir == "/" {
        None
    } else {
        parent_of_snapshot_path(&current_dir)
    };

    Ok(SnapshotBrowseResponse {
        snapshot_id: safe_id,
        current_dir,
        parent_dir,
        detected_volumes: detected_volumes.into_iter().collect(),
        entries: filtered,
        total_entries,
        truncated,
    })
}

fn normalize_snapshot_dir(input: &str) -> String {
    let replaced = input.trim().replace('\\', "/");
    if replaced.is_empty() || replaced == "/" {
        return "/".to_string();
    }
    let with_leading = if replaced.starts_with('/') {
        replaced
    } else {
        format!("/{replaced}")
    };
    let trimmed = with_leading.trim_end_matches('/');
    if trimmed.is_empty() {
        "/".to_string()
    } else {
        trimmed.to_string()
    }
}

fn parent_of_snapshot_path(path: &str) -> Option<String> {
    if path == "/" || path.is_empty() {
        return None;
    }
    let trimmed = path.trim_end_matches('/');
    match trimmed.rfind('/') {
        Some(0) => Some("/".to_string()),
        Some(idx) => Some(trimmed[..idx].to_string()),
        None => Some("/".to_string()),
    }
}

/// Runs a Restic restore job asynchronously, streams live progress to `SharedState`,
/// stores the result into SQLite (`restore_jobs`), and returns agent state to `IDLE`.
pub async fn run_restore_job(
    config: Config,
    db: Database,
    state: SharedState,
    request: RestoreRequest,
) {
    let start_time = Utc::now().to_rfc3339();
    let started_instant = Instant::now();

    println!(
        "[restore] Memulai restore ({}) snapshot={} -> target={} (dry_run={})...",
        request.mode.as_str(),
        request.snapshot_id,
        request.target_path,
        request.dry_run
    );

    let outcome = execute_restic_restore(&config, &state, &request, started_instant).await;
    let end_time = Utc::now().to_rfc3339();

    let status_label = if outcome.success { "SUCCESS" } else { "FAILED" };
    let include_json = match request.mode {
        RestoreMode::FileFolder if !request.include_paths.is_empty() => {
            serde_json::to_string(&request.include_paths).ok()
        }
        RestoreMode::Volume | RestoreMode::Bmr => request
            .source_volume
            .as_ref()
            .filter(|v| !v.trim().is_empty())
            .map(|v| serde_json::to_string(&vec![v]).unwrap_or_default()),
        _ => None,
    };

    let new_job = NewRestoreJob {
        start_time,
        end_time,
        restore_type: request.mode.as_str().to_string(),
        snapshot_id: request.snapshot_id.clone(),
        target_path: request.target_path.clone(),
        include_paths: include_json,
        overwrite_policy: request.overwrite.as_str().to_string(),
        verify: request.verify,
        dry_run: request.dry_run,
        status: status_label.to_string(),
        files_restored: outcome.files_restored,
        bytes_restored: outcome.bytes_restored,
        duration_secs: outcome.duration_secs,
        error_message: outcome.error_message.clone(),
    };

    let job_to_save = new_job.clone();
    let db_clone = db.clone();
    match tokio::task::spawn_blocking(move || db_clone.insert_restore_job(&job_to_save)).await {
        Ok(Ok(row_id)) => {
            println!(
                "[restore] Job #{row_id} tersimpan ke SQLite | mode={} | status={} | durasi={:.2}s",
                new_job.restore_type, new_job.status, new_job.duration_secs
            );
        }
        Ok(Err(err)) => {
            eprintln!("[restore] Gagal menyimpan riwayat restore ke SQLite: {err:#}");
        }
        Err(join_err) => {
            eprintln!("[restore] Task penyimpanan SQLite gagal dieksekusi: {join_err}");
        }
    }

    let mut guard = state.lock().await;
    guard.status = AgentStatus::Idle;
    guard.active_operation = None;
    guard.active_restore_type = None;
    guard.active_snapshot_id = None;
    guard.active_target_path = None;
    guard.current_file = None;
    guard.seconds_remaining = None;
    guard.last_status = Some(format!("RESTORE_{}", new_job.status));
    guard.last_error = outcome.error_message;
    if outcome.success {
        guard.progress_percent = 100.0;
    }
}

async fn execute_restic_restore(
    config: &Config,
    state: &SharedState,
    request: &RestoreRequest,
    started_instant: Instant,
) -> RestoreOutcome {
    let snapshot_spec = match request.mode {
        RestoreMode::Volume | RestoreMode::Bmr => match request.source_volume.as_deref() {
            Some(vol) if !vol.trim().is_empty() && vol.trim() != "/" => {
                format!("{}:{}", request.snapshot_id.trim(), vol.trim())
            }
            _ => request.snapshot_id.trim().to_string(),
        },
        RestoreMode::FileFolder => request.snapshot_id.trim().to_string(),
    };

    let mut args = vec![
        "-r".to_string(),
        config.repository.path.clone(),
        "restore".to_string(),
        snapshot_spec,
        "--target".to_string(),
        request.target_path.trim().to_string(),
        "--overwrite".to_string(),
        request.overwrite.as_str().to_string(),
        "--json".to_string(),
    ];

    if request.verify && !request.dry_run {
        args.push("--verify".to_string());
    }
    if request.dry_run {
        args.push("--dry-run".to_string());
    }
    if request.mirror_delete && matches!(request.mode, RestoreMode::Volume | RestoreMode::Bmr) {
        args.push("--delete".to_string());
    }
    if request.mode == RestoreMode::FileFolder {
        for inc in &request.include_paths {
            let trimmed = inc.trim();
            if !trimmed.is_empty() {
                args.push("--include".to_string());
                args.push(trimmed.to_string());
            }
        }
    }

    let mut child = match Command::new(crate::config::resolve_restic_binary())
        .args(&args)
        .env("RESTIC_PASSWORD", &config.repository.password)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
    {
        Ok(child) => child,
        Err(err) => {
            return RestoreOutcome {
                success: false,
                files_restored: 0,
                bytes_restored: 0,
                duration_secs: started_instant.elapsed().as_secs_f64(),
                error_message: Some(format!(
                    "Gagal menjalankan restic restore. Pastikan restic tersedia di PATH: {err}"
                )),
            };
        }
    };

    let stdout = child.stdout.take();
    let stderr = child.stderr.take();

    let stderr_task = tokio::spawn(async move {
        let mut collected = Vec::new();
        if let Some(stderr) = stderr {
            let mut lines = BufReader::new(stderr).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                eprintln!("[restic restore stderr] {line}");
                collected.push(line);
            }
        }
        collected.join("\n")
    });

    let mut summary: Option<ResticRestoreSummary> = None;
    let mut json_errors: Vec<String> = Vec::new();

    if let Some(stdout) = stdout {
        let mut lines = BufReader::new(stdout).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            match serde_json::from_str::<serde_json::Value>(trimmed) {
                Ok(val) => match val.get("message_type").and_then(|v| v.as_str()) {
                    Some("status") => {
                        if let Ok(st) = serde_json::from_value::<ResticRestoreStatus>(val) {
                            let pct = (st.percent_done * 100.0).clamp(0.0, 100.0);
                            println!(
                                "[RESTORE PROGRES] {:.1}% ({}/{} file)",
                                pct, st.files_restored, st.total_files
                            );
                            let mut guard = state.lock().await;
                            guard.progress_percent = pct;
                            guard.files_done = st.files_restored;
                            guard.total_files = st.total_files;
                            guard.bytes_done = st.bytes_restored;
                            guard.total_bytes = st.total_bytes;
                            guard.seconds_elapsed = st.seconds_elapsed;
                            guard.seconds_remaining = st.seconds_remaining;
                        }
                    }
                    Some("summary") => {
                        if let Ok(sum) = serde_json::from_value::<ResticRestoreSummary>(val) {
                            println!(
                                "[RESTORE SUMMARY] files={}/{} bytes={}/{}",
                                sum.files_restored,
                                sum.total_files,
                                sum.bytes_restored,
                                sum.total_bytes
                            );
                            let mut guard = state.lock().await;
                            guard.progress_percent = 100.0;
                            guard.files_done = sum.files_restored;
                            guard.total_files = sum.total_files.max(sum.files_restored);
                            guard.bytes_done = sum.bytes_restored;
                            guard.total_bytes = sum.total_bytes.max(sum.bytes_restored);
                            guard.seconds_remaining = Some(0);
                            summary = Some(sum);
                        }
                    }
                    Some("error") | Some("exit_error") => {
                        let msg = val
                            .get("message")
                            .and_then(|v| v.as_str())
                            .or_else(|| {
                                val.get("error")
                                    .and_then(|e| e.get("message"))
                                    .and_then(|v| v.as_str())
                            })
                            .unwrap_or(trimmed);
                        json_errors.push(msg.to_string());
                    }
                    _ => {}
                },
                Err(_) => {
                    println!("[restic restore stdout] {trimmed}");
                }
            }
        }
    }

    let exit_result = child.wait().await;
    let stderr_output = stderr_task.await.unwrap_or_default();
    let elapsed_secs = started_instant.elapsed().as_secs_f64();

    match exit_result {
        Ok(exit_status) if exit_status.success() => {
            let (files_restored, bytes_restored) = match summary {
                Some(sum) => (to_i64(sum.files_restored), to_i64(sum.bytes_restored)),
                None => (0, 0),
            };
            RestoreOutcome {
                success: true,
                files_restored,
                bytes_restored,
                duration_secs: elapsed_secs,
                error_message: None,
            }
        }
        Ok(exit_status) => {
            let mut parts = Vec::new();
            parts.push(match exit_status.code() {
                Some(code) => format!("restic restore keluar dengan kode status {code}"),
                None => "restic restore dihentikan oleh sinyal sistem".to_string(),
            });
            if !stderr_output.trim().is_empty() {
                parts.push(stderr_output.trim().to_string());
            }
            if !json_errors.is_empty() {
                parts.push(json_errors.join("\n"));
            }
            let (files_restored, bytes_restored) = match summary {
                Some(sum) => (to_i64(sum.files_restored), to_i64(sum.bytes_restored)),
                None => (0, 0),
            };
            RestoreOutcome {
                success: false,
                files_restored,
                bytes_restored,
                duration_secs: elapsed_secs,
                error_message: Some(parts.join("\n")),
            }
        }
        Err(err) => {
            let mut msg = format!("Gagal menunggu proses restic restore selesai: {err}");
            if !stderr_output.trim().is_empty() {
                msg.push('\n');
                msg.push_str(stderr_output.trim());
            }
            RestoreOutcome {
                success: false,
                files_restored: 0,
                bytes_restored: 0,
                duration_secs: elapsed_secs,
                error_message: Some(msg),
            }
        }
    }
}

pub async fn list_host_volumes() -> Result<Vec<HostVolume>> {
    #[cfg(windows)]
    {
        list_host_volumes_windows().await
    }
    #[cfg(not(windows))]
    {
        list_host_volumes_unix().await
    }
}

#[cfg(windows)]
async fn list_host_volumes_windows() -> Result<Vec<HostVolume>> {
    let script = r#"
$vols = @(Get-Volume | Where-Object { $_.DriveLetter } | ForEach-Object {
    [PSCustomObject]@{
        mount_point = "$($_.DriveLetter):\"
        label = if ($_.FileSystemLabel) { $_.FileSystemLabel } else { "" }
        filesystem = if ($_.FileSystem) { $_.FileSystem } else { "Unknown" }
        total_bytes = [int64]($_.Size)
        free_bytes = [int64]($_.SizeRemaining)
        drive_type = "$($_.DriveType)"
    }
})
$vols | ConvertTo-Json -Compress
"#;

    let output = Command::new("powershell")
        .args(["-NoProfile", "-Command", script])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
        .context("Gagal membaca daftar volume Windows")?;

    if !output.status.success() {
        return Ok(Vec::new());
    }

    let raw = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if raw.is_empty() || raw == "null" {
        return Ok(Vec::new());
    }

    let sys_drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_string());
    let sys_prefix = format!("{}\\", sys_drive.trim_end_matches(&['\\', '/'][..]));

    let val: serde_json::Value = serde_json::from_str(&raw).unwrap_or(serde_json::Value::Array(vec![]));
    let items = match val {
        serde_json::Value::Array(arr) => arr,
        serde_json::Value::Object(_) => vec![val],
        _ => vec![],
    };

    let mut volumes = Vec::new();
    for item in items {
        let mount = item
            .get("mount_point")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string();
        if mount.is_empty() {
            continue;
        }
        volumes.push(HostVolume {
            is_system_drive: mount.eq_ignore_ascii_case(&sys_prefix),
            mount_point: mount,
            label: item
                .get("label")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string(),
            filesystem: item
                .get("filesystem")
                .and_then(|v| v.as_str())
                .unwrap_or("Unknown")
                .to_string(),
            total_bytes: item.get("total_bytes").and_then(|v| v.as_u64()).unwrap_or(0),
            free_bytes: item.get("free_bytes").and_then(|v| v.as_u64()).unwrap_or(0),
            drive_type: item
                .get("drive_type")
                .and_then(|v| v.as_str())
                .unwrap_or("Fixed")
                .to_string(),
        });
    }
    Ok(volumes)
}

#[cfg(not(windows))]
async fn list_host_volumes_unix() -> Result<Vec<HostVolume>> {
    let output = Command::new("df")
        .args(["-B1", "-T", "-P"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
        .context("Gagal menjalankan df untuk mendeteksi volume")?;

    if !output.status.success() {
        return Ok(Vec::new());
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut volumes = Vec::new();
    for line in stdout.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 7 {
            continue;
        }
        let dev = cols[0];
        let fs = cols[1];
        if matches!(fs, "tmpfs" | "devtmpfs" | "squashfs" | "overlay" | "proc" | "sysfs") {
            continue;
        }
        let total = cols[2].parse::<u64>().unwrap_or(0);
        let free = cols[4].parse::<u64>().unwrap_or(0);
        let mount = cols[6..].join(" ");
        volumes.push(HostVolume {
            is_system_drive: mount == "/",
            mount_point: mount,
            label: dev.to_string(),
            filesystem: fs.to_string(),
            total_bytes: total,
            free_bytes: free,
            drive_type: "Mounted".to_string(),
        });
    }
    Ok(volumes)
}

pub async fn collect_bmr_profile(config: &Config) -> Result<BmrSystemProfile> {
    let profile_file_exists = Path::new(BMR_PROFILE_FILE).exists();

    #[cfg(windows)]
    {
        collect_bmr_profile_windows(config, profile_file_exists).await
    }
    #[cfg(not(windows))]
    {
        let volumes = list_host_volumes().await.unwrap_or_default();
        collect_bmr_profile_unix(config, volumes, profile_file_exists).await
    }
}

#[cfg(windows)]
async fn collect_bmr_profile_windows(
    config: &Config,
    profile_file_exists: bool,
) -> Result<BmrSystemProfile> {
    let script = r#"
$os = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue
$fw = if (Test-Path "HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State") { "UEFI" } else {
    try {
        $pe = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control" -ErrorAction Stop).PEFirmwareType
        if ($pe -eq 2) { "UEFI" } elseif ($pe -eq 1) { "BIOS" } else { "Unknown" }
    } catch { "Unknown" }
}
$sysDrive = if ($env:SystemDrive) { $env:SystemDrive.TrimEnd('\','/') } else { "C:" }
$volMap = @{}
$vols = @(Get-Volume -ErrorAction SilentlyContinue | Where-Object { $_.DriveLetter -and [int][char]$_.DriveLetter -ne 0 } | ForEach-Object {
    $dl = "$($_.DriveLetter)"
    $volMap[$dl] = $_
    $mp = "${dl}:\"
    [PSCustomObject]@{
        mount_point = $mp
        label = if ($_.FileSystemLabel) { $_.FileSystemLabel } else { "" }
        filesystem = if ($_.FileSystem) { $_.FileSystem } else { "Unknown" }
        total_bytes = [int64]($_.Size)
        free_bytes = [int64]($_.SizeRemaining)
        drive_type = "$($_.DriveType)"
        is_system_drive = ($mp.TrimEnd('\','/') -ieq $sysDrive)
    }
})
$disks = @(Get-Disk -ErrorAction SilentlyContinue | ForEach-Object {
    [PSCustomObject]@{
        id = "Disk $($_.Number)"
        model = if ($_.FriendlyName) { $_.FriendlyName } else { "Unknown Disk" }
        size_bytes = [int64]($_.Size)
        partition_style = "$($_.PartitionStyle)"
        bus_type = "$($_.BusType)"
    }
})
$parts = @(Get-Partition -ErrorAction SilentlyContinue | ForEach-Object {
    $dl = if ($_.DriveLetter -and [int][char]$_.DriveLetter -ne 0) { "$($_.DriveLetter)" } else { "" }
    $vol = if ($dl -and $volMap.ContainsKey($dl)) { $volMap[$dl] } else { $null }
    [PSCustomObject]@{
        disk = "Disk $($_.DiskNumber)"
        partition_id = "Partition $($_.PartitionNumber)"
        mount_or_drive = if ($dl) { "${dl}:\" } else { "" }
        filesystem = if ($vol -and $vol.FileSystem) { "$($vol.FileSystem)" } else { "$($_.Type)" }
        size_bytes = [int64]($_.Size)
        label = if ($vol -and $vol.FileSystemLabel) { "$($vol.FileSystemLabel)" } else { "$($_.Type)" }
        is_boot_or_efi = [bool]($_.IsBoot -or $_.IsSystem -or ($_.Type -match "System|Recovery"))
    }
})
[PSCustomObject]@{
    hostname = $env:COMPUTERNAME
    os_version = if ($os) { "$($os.Caption) ($($os.Version))" } else { "Windows" }
    firmware_mode = $fw
    disks = $disks
    partitions = $parts
    volumes = $vols
} | ConvertTo-Json -Depth 4 -Compress
"#;

    let output = Command::new("powershell")
        .args(["-NoProfile", "-Command", script])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await;

    let mut hostname = std::env::var("COMPUTERNAME").unwrap_or_else(|_| "Windows-Host".to_string());
    let mut os_version = "Windows".to_string();
    let mut firmware_mode = "Unknown".to_string();
    let mut disks = Vec::new();
    let mut partitions = Vec::new();
    let mut volumes = Vec::new();

    if let Ok(out) = output {
        if out.status.success() {
            let raw = String::from_utf8_lossy(&out.stdout);
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(raw.trim()) {
                if let Some(h) = val.get("hostname").and_then(|v| v.as_str()) {
                    hostname = h.to_string();
                }
                if let Some(osv) = val.get("os_version").and_then(|v| v.as_str()) {
                    os_version = osv.to_string();
                }
                if let Some(fw) = val.get("firmware_mode").and_then(|v| v.as_str()) {
                    firmware_mode = fw.to_string();
                }
                if let Some(d_val) = val.get("disks") {
                    let arr = match d_val {
                        serde_json::Value::Array(a) => a.clone(),
                        serde_json::Value::Object(_) => vec![d_val.clone()],
                        _ => vec![],
                    };
                    for item in arr {
                        if let Ok(d) = serde_json::from_value::<BmrDiskInfo>(item) {
                            disks.push(d);
                        }
                    }
                }
                if let Some(p_val) = val.get("partitions") {
                    let arr = match p_val {
                        serde_json::Value::Array(a) => a.clone(),
                        serde_json::Value::Object(_) => vec![p_val.clone()],
                        _ => vec![],
                    };
                    for item in arr {
                        if let Ok(p) = serde_json::from_value::<BmrPartitionInfo>(item) {
                            partitions.push(p);
                        }
                    }
                }
                if let Some(v_val) = val.get("volumes") {
                    let arr = match v_val {
                        serde_json::Value::Array(a) => a.clone(),
                        serde_json::Value::Object(_) => vec![v_val.clone()],
                        _ => vec![],
                    };
                    for item in arr {
                        if let Ok(v) = serde_json::from_value::<HostVolume>(item) {
                            volumes.push(v);
                        }
                    }
                }
            }
        }
    }

    Ok(BmrSystemProfile {
        captured_at: Utc::now().to_rfc3339(),
        hostname,
        os_family: "windows".to_string(),
        os_version,
        firmware_mode,
        disks,
        partitions,
        volumes,
        repository_path: config.repository.path.clone(),
        backup_sources: config.backup.sources.clone(),
        profile_file_exists,
    })
}

#[cfg(not(windows))]
async fn collect_bmr_profile_unix(
    config: &Config,
    volumes: Vec<HostVolume>,
    profile_file_exists: bool,
) -> Result<BmrSystemProfile> {
    let hostname = std::fs::read_to_string("/etc/hostname")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "linux-host".to_string());

    let os_version = std::fs::read_to_string("/etc/os-release")
        .ok()
        .and_then(|content| {
            content.lines().find_map(|line| {
                line.strip_prefix("PRETTY_NAME=")
                    .map(|v| v.trim_matches('"').to_string())
            })
        })
        .unwrap_or_else(|| "Linux".to_string());

    let firmware_mode = if Path::new("/sys/firmware/efi").exists() {
        "UEFI".to_string()
    } else {
        "BIOS".to_string()
    };

    let mut disks = Vec::new();
    let mut partitions = Vec::new();

    if let Ok(out) = Command::new("lsblk")
        .args([
            "-b",
            "-J",
            "-o",
            "NAME,MODEL,SIZE,TYPE,PTTYPE,TRAN,FSTYPE,MOUNTPOINT,LABEL",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
    {
        if out.status.success() {
            if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&out.stdout) {
                if let Some(devices) = val.get("blockdevices").and_then(|v| v.as_array()) {
                    for dev in devices {
                        let dev_type = dev.get("type").and_then(|v| v.as_str()).unwrap_or("");
                        let name = dev.get("name").and_then(|v| v.as_str()).unwrap_or("");
                        if dev_type == "disk" {
                            disks.push(BmrDiskInfo {
                                id: format!("/dev/{name}"),
                                model: dev
                                    .get("model")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("Disk")
                                    .trim()
                                    .to_string(),
                                size_bytes: dev.get("size").and_then(|v| v.as_u64()).unwrap_or(0),
                                partition_style: dev
                                    .get("pttype")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("unknown")
                                    .to_uppercase(),
                                bus_type: dev
                                    .get("tran")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("unknown")
                                    .to_uppercase(),
                            });
                            if let Some(children) = dev.get("children").and_then(|v| v.as_array()) {
                                for child in children {
                                    let cname =
                                        child.get("name").and_then(|v| v.as_str()).unwrap_or("");
                                    let mount = child
                                        .get("mountpoint")
                                        .and_then(|v| v.as_str())
                                        .unwrap_or("");
                                    let fstype = child
                                        .get("fstype")
                                        .and_then(|v| v.as_str())
                                        .unwrap_or("");
                                    partitions.push(BmrPartitionInfo {
                                        disk: format!("/dev/{name}"),
                                        partition_id: format!("/dev/{cname}"),
                                        mount_or_drive: mount.to_string(),
                                        filesystem: fstype.to_string(),
                                        size_bytes: child
                                            .get("size")
                                            .and_then(|v| v.as_u64())
                                            .unwrap_or(0),
                                        label: child
                                            .get("label")
                                            .and_then(|v| v.as_str())
                                            .unwrap_or("")
                                            .to_string(),
                                        is_boot_or_efi: mount.starts_with("/boot")
                                            || fstype.eq_ignore_ascii_case("vfat"),
                                    });
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    Ok(BmrSystemProfile {
        captured_at: Utc::now().to_rfc3339(),
        hostname,
        os_family: "linux".to_string(),
        os_version,
        firmware_mode,
        disks,
        partitions,
        volumes,
        repository_path: config.repository.path.clone(),
        backup_sources: config.backup.sources.clone(),
        profile_file_exists,
    })
}

pub async fn capture_and_backup_bmr_profile(config: &Config) -> Result<BmrCaptureResult> {
    let mut profile = collect_bmr_profile(config).await?;
    profile.profile_file_exists = true;

    let pretty = serde_json::to_string_pretty(&profile)
        .context("Gagal serialisasi BMR profile ke JSON")?;
    tokio::fs::write(BMR_PROFILE_FILE, &pretty)
        .await
        .with_context(|| format!("Gagal menulis file {BMR_PROFILE_FILE}"))?;

    let output = Command::new(crate::config::resolve_restic_binary())
        .args([
            "-r",
            &config.repository.path,
            "backup",
            "--tag",
            "bmr-profile",
            "--json",
            BMR_PROFILE_FILE,
        ])
        .env("RESTIC_PASSWORD", &config.repository.password)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await;

    let (backed_up_to_repo, snapshot_message) = match output {
        Ok(out) if out.status.success() => (
            true,
            format!(
                "Profil BMR disimpan ke {BMR_PROFILE_FILE} dan berhasil di-backup ke repositori Restic dengan tag 'bmr-profile'."
            ),
        ),
        Ok(out) => {
            let err = String::from_utf8_lossy(&out.stderr);
            (
                false,
                format!(
                    "Profil BMR disimpan lokal ke {BMR_PROFILE_FILE}, namun gagal di-backup ke Restic: {}",
                    err.trim()
                ),
            )
        }
        Err(err) => (
            false,
            format!(
                "Profil BMR disimpan lokal ke {BMR_PROFILE_FILE}, namun restic gagal dijalankan: {err}"
            ),
        ),
    };

    Ok(BmrCaptureResult {
        profile_path: BMR_PROFILE_FILE.to_string(),
        backed_up_to_repo,
        snapshot_message,
        profile,
    })
}

pub async fn generate_bmr_recovery_kit(
    config: &Config,
    req: &BmrKitRequest,
) -> Result<BmrRecoveryKitResponse> {
    let safe_id = validate_snapshot_id(&req.snapshot_id).map_err(|e| anyhow!(e))?;
    let profile = match tokio::fs::read_to_string(BMR_PROFILE_FILE).await {
        Ok(content) => serde_json::from_str::<BmrSystemProfile>(&content).ok(),
        Err(_) => collect_bmr_profile(config).await.ok(),
    };

    let target_os = req
        .target_os
        .as_deref()
        .map(|s| s.trim().to_lowercase())
        .filter(|s| s == "windows" || s == "linux")
        .unwrap_or_else(|| {
            if cfg!(windows) {
                "windows".to_string()
            } else {
                "linux".to_string()
            }
        });

    let firmware = req
        .firmware_mode
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(|s| s.trim().to_uppercase())
        .or_else(|| profile.as_ref().map(|p| p.firmware_mode.clone()))
        .unwrap_or_else(|| "UEFI".to_string());

    let snapshot_spec = match req.source_subpath.as_deref() {
        Some(sub) if !sub.trim().is_empty() && sub.trim() != "/" => {
            format!("{safe_id}:{}", sub.trim())
        }
        _ => safe_id.clone(),
    };

    let host_summary = profile
        .as_ref()
        .map(|p| {
            let disk_lines = p
                .disks
                .iter()
                .map(|d| {
                    format!(
                        "#   - {} | {} | {:.1} GB | {}",
                        d.id,
                        d.model,
                        d.size_bytes as f64 / 1_073_741_824.0,
                        d.partition_style
                    )
                })
                .collect::<Vec<_>>()
                .join("\n");
            format!(
                "# Source Host     : {} ({})\n# Firmware Mode   : {}\n# Detected Disks  :\n{}",
                p.hostname,
                p.os_version,
                p.firmware_mode,
                if disk_lines.is_empty() {
                    "#   (none detected)".to_string()
                } else {
                    disk_lines
                }
            )
        })
        .unwrap_or_else(|| "# Source Host     : (unavailable)".to_string());

    if target_os == "windows" {
        let disk_num = req
            .target_disk_hint
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("0");
        let target_mount = req
            .target_mount
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("W:\\");
        let bcd_flag = if firmware == "BIOS" { "BIOS" } else { "UEFI" };

        let script = format!(
            r#"# ==============================================================================
# Kevbean Local Backup Agent — Windows Bare-Metal Recovery (BMR) Script (WinPE)
# Generated at    : {now}
# Repository      : {repo}
# Snapshot Spec   : {spec}
# Target Firmware : {firmware}
{host_summary}
# ==============================================================================
# IMPORTANT: Run this script ONLY from Windows Recovery Environment (WinPE / Windows Setup USB).
# Never execute diskpart clean on your active running system disk!
# ==============================================================================

$ErrorActionPreference = "Stop"

$RepoPath      = "{repo}"
$SnapshotSpec  = "{spec}"
$TargetDiskNum = "{disk_num}"
$TargetDrive   = "{target_mount}"
$EfiDrive      = "S:"

Write-Host "=== Kevbean Windows BMR Recovery Kit ===" -ForegroundColor Cyan
Write-Host "Repository   : $RepoPath"
Write-Host "Snapshot     : $SnapshotSpec"
Write-Host "Target Disk  : Disk $TargetDiskNum"
Write-Host "Target Mount : $TargetDrive"
Write-Host ""

# 1. Prompt for Restic password securely (not stored in plaintext in this script)
if (-not $env:RESTIC_PASSWORD) {{
    $sec = Read-Host "Enter Restic Repository Password" -AsSecureString
    $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec)
    $env:RESTIC_PASSWORD = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr)
}}

# 2. OPTIONAL — Partition & Format Blank Target Disk (GPT / {bcd_flag})
$prep = Read-Host "Format & repartition Disk $TargetDiskNum? Type 'YES-WIPE-DISK' to wipe, or press Enter to skip"
if ($prep -eq "YES-WIPE-DISK") {{
    $diskpartScript = @"
select disk $TargetDiskNum
clean
convert gpt
create partition efi size=260
format quick fs=fat32 label="System"
assign letter=S
create partition msr size=16
create partition primary
format quick fs=ntfs label="Windows"
assign letter=W
exit
"@
    $dpFile = "$env:TEMP\bmr_diskpart.txt"
    $diskpartScript | Out-File -Encoding ASCII $dpFile
    diskpart /s $dpFile
}}

# 3. Restore OS / System Volume using Restic
Write-Host "`n[1/2] Restoring files from Restic snapshot '$SnapshotSpec' to '$TargetDrive'..." -ForegroundColor Yellow
restic -r "$RepoPath" restore "$SnapshotSpec" --target "$TargetDrive" --overwrite always --verify

# 4. Repair Windows Bootloader ({bcd_flag})
$repairBoot = Read-Host "`nRepair Windows Bootloader using bcdboot? (y/N)"
if ($repairBoot -eq "y" -or $repairBoot -eq "Y") {{
    $winDir = Join-Path $TargetDrive "Windows"
    Write-Host "[2/2] Running bcdboot $winDir /s $EfiDrive /f {bcd_flag} ..." -ForegroundColor Yellow
    bcdboot "$winDir" /s "$EfiDrive" /f {bcd_flag}
}}

Write-Host "`nBMR Recovery completed. Remove recovery media and reboot." -ForegroundColor Green
"#,
            now = Utc::now().to_rfc3339(),
            repo = config.repository.path,
            spec = snapshot_spec,
            firmware = firmware,
            host_summary = host_summary,
            disk_num = disk_num,
            target_mount = target_mount,
            bcd_flag = bcd_flag,
        );

        let checklist = vec![
            "Boot the target machine into Windows PE (WinPE) or Windows Installation USB (Shift+F10 to open terminal).".to_string(),
            "Ensure `restic.exe` and your backup repository (external drive / network share) are accessible.".to_string(),
            "Verify disk numbers first with `diskpart -> list disk` before confirming disk wipe.".to_string(),
            "Run `powershell -ExecutionPolicy Bypass -File bmr-recover-windows.ps1` and enter your Restic password.".to_string(),
            "Confirm bootloader restoration (`bcdboot`) succeeds, then remove the USB and reboot.".to_string(),
        ];

        Ok(BmrRecoveryKitResponse {
            filename: "bmr-recover-windows.ps1".to_string(),
            target_os,
            snapshot_id: safe_id,
            script_content: script,
            checklist,
        })
    } else {
        let disk_dev = req
            .target_disk_hint
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("/dev/sda");
        let target_mount = req
            .target_mount
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("/mnt/target");

        let script = format!(
            r#"#!/usr/bin/env bash
# ==============================================================================
# Kevbean Local Backup Agent — Linux Bare-Metal Recovery (BMR) Script (Live USB)
# Generated at    : {now}
# Repository      : {repo}
# Snapshot Spec   : {spec}
# Target Firmware : {firmware}
{host_summary}
# ==============================================================================
# IMPORTANT: Run this script ONLY as root from a Linux Live USB / Rescue ISO.
# Never wipe your active running OS disk!
# ==============================================================================
set -euo pipefail

REPO_PATH="{repo}"
SNAPSHOT_SPEC="{spec}"
TARGET_DISK="{disk_dev}"
TARGET_MOUNT="{target_mount}"
FIRMWARE="{firmware}"

echo "=== Kevbean Linux BMR Recovery Kit ==="
echo "Repository   : $REPO_PATH"
echo "Snapshot     : $SNAPSHOT_SPEC"
echo "Target Disk  : $TARGET_DISK"
echo "Target Mount : $TARGET_MOUNT"
echo ""

if [[ $EUID -ne 0 ]]; then
  echo "ERROR: Please run as root (sudo bash $0)." >&2
  exit 1
fi

if [[ -z "${{RESTIC_PASSWORD:-}}" ]]; then
  read -r -s -p "Enter Restic Repository Password: " RESTIC_PASSWORD
  export RESTIC_PASSWORD
  echo ""
fi

# 1. OPTIONAL — Partition & Format Blank Target Disk
read -r -p "Partition & format $TARGET_DISK? Type 'YES-WIPE-DISK' to wipe, or press Enter to skip: " WIPE
if [[ "$WIPE" == "YES-WIPE-DISK" ]]; then
  if [[ "$FIRMWARE" == "UEFI" ]]; then
    parted -s "$TARGET_DISK" mklabel gpt \
      mkpart ESP fat32 1MiB 513MiB \
      set 1 esp on \
      mkpart primary ext4 513MiB 100%
    EFI_PART="${{TARGET_DISK}}1"
    ROOT_PART="${{TARGET_DISK}}2"
    [[ "$TARGET_DISK" == *"nvme"* ]] && EFI_PART="${{TARGET_DISK}}p1" && ROOT_PART="${{TARGET_DISK}}p2"
    mkfs.fat -F32 "$EFI_PART"
    mkfs.ext4 -F "$ROOT_PART"
    mkdir -p "$TARGET_MOUNT"
    mount "$ROOT_PART" "$TARGET_MOUNT"
    mkdir -p "$TARGET_MOUNT/boot/efi"
    mount "$EFI_PART" "$TARGET_MOUNT/boot/efi"
  else
    parted -s "$TARGET_DISK" mklabel msdos \
      mkpart primary ext4 1MiB 100% \
      set 1 boot on
    ROOT_PART="${{TARGET_DISK}}1"
    [[ "$TARGET_DISK" == *"nvme"* ]] && ROOT_PART="${{TARGET_DISK}}p1"
    mkfs.ext4 -F "$ROOT_PART"
    mkdir -p "$TARGET_MOUNT"
    mount "$ROOT_PART" "$TARGET_MOUNT"
  fi
fi

# 2. Restore Filesystem from Restic Snapshot
echo "[1/3] Restoring Restic snapshot '$SNAPSHOT_SPEC' into '$TARGET_MOUNT'..."
mkdir -p "$TARGET_MOUNT"
restic -r "$REPO_PATH" restore "$SNAPSHOT_SPEC" --target "$TARGET_MOUNT" --overwrite always --verify

# 3. Reinstall GRUB Bootloader & Update initramfs (via chroot)
read -r -p "Chroot and reinstall GRUB bootloader on $TARGET_DISK? (y/N): " DO_GRUB
if [[ "$DO_GRUB" == "y" || "$DO_GRUB" == "Y" ]]; then
  echo "[2/3] Binding virtual filesystems..."
  for fs in dev dev/pts proc sys run; do
    mkdir -p "$TARGET_MOUNT/$fs"
    mount --bind "/$fs" "$TARGET_MOUNT/$fs"
  done

  echo "[3/3] Installing GRUB & regenerating grub.cfg..."
  if [[ "$FIRMWARE" == "UEFI" ]]; then
    chroot "$TARGET_MOUNT" grub-install --target=x86_64-efi --efi-directory=/boot/efi --bootloader-id=linux --recheck
  else
    chroot "$TARGET_MOUNT" grub-install "$TARGET_DISK"
  fi
  chroot "$TARGET_MOUNT" update-grub || chroot "$TARGET_MOUNT" grub-mkconfig -o /boot/grub/grub.cfg

  for fs in run sys proc dev/pts dev; do
    umount -l "$TARGET_MOUNT/$fs" || true
  done
fi

echo "Done! Verify /etc/fstab UUIDs (run 'blkid') before rebooting."
"#,
            now = Utc::now().to_rfc3339(),
            repo = config.repository.path,
            spec = snapshot_spec,
            firmware = firmware,
            host_summary = host_summary,
            disk_dev = disk_dev,
            target_mount = target_mount,
        );

        let checklist = vec![
            "Boot the target machine from an Ubuntu/Debian (or matching) Live USB ISO.".to_string(),
            "Install `restic` in the live session (`sudo apt update && sudo apt install -y restic`) and mount your backup repository.".to_string(),
            "Verify target disk device name with `lsblk` before running the script.".to_string(),
            "Run `sudo bash bmr-recover-linux.sh` and enter your Restic repository password.".to_string(),
            "Update `/mnt/target/etc/fstab` UUIDs to match `blkid` if you created new partitions, unmount, and reboot.".to_string(),
        ];

        Ok(BmrRecoveryKitResponse {
            filename: "bmr-recover-linux.sh".to_string(),
            target_os,
            snapshot_id: safe_id,
            script_content: script,
            checklist,
        })
    }
}

fn to_i64(val: u64) -> i64 {
    i64::try_from(val).unwrap_or(i64::MAX)
}
