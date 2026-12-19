use crate::config::Config;
use crate::db::{Database, NewBackupJob};
use crate::web::{AgentStatus, SharedState};
use chrono::Utc;
use serde::Deserialize;
use std::path::Path;
use std::process::Stdio;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;
use tokio::sync::watch;

#[derive(Debug, Deserialize)]
struct ResticStatus {
    #[serde(default)]
    percent_done: f64,
    #[serde(default)]
    total_files: u64,
    #[serde(default)]
    files_done: u64,
    #[serde(default)]
    total_bytes: u64,
    #[serde(default)]
    bytes_done: u64,
    #[serde(default)]
    seconds_elapsed: u64,
    seconds_remaining: Option<u64>,
    #[serde(default)]
    current_files: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct ResticSummary {
    #[serde(default)]
    files_new: u64,
    #[serde(default)]
    files_changed: u64,
    #[serde(default)]
    data_added: u64,
    #[serde(default)]
    total_files_processed: u64,
    #[serde(default)]
    total_bytes_processed: u64,
    #[serde(default)]
    total_duration: f64,
}

struct BackupOutcome {
    status: &'static str, // "SUCCESS" | "PARTIAL" | "FAILED" | "CANCELLED"
    snapshot_created: bool,
    files_new: i64,
    files_changed: i64,
    data_added_bytes: i64,
    duration_secs: f64,
    error_message: Option<String>,
    used_vss: bool,
}

fn cancelled_outcome(started_instant: Instant, used_vss: bool) -> BackupOutcome {
    BackupOutcome {
        status: "CANCELLED",
        snapshot_created: false,
        files_new: 0,
        files_changed: 0,
        data_added_bytes: 0,
        duration_secs: started_instant.elapsed().as_secs_f64(),
        error_message: Some("Backup dibatalkan oleh pengguna.".to_string()),
        used_vss,
    }
}

/// Menjalankan satu job backup `restic` secara asynchronous (dengan dukungan Windows VSS),
/// memperbarui progres secara real-time pada `SharedState`, menyimpan hasil ke SQLite,
/// lalu mengembalikan status agent ke `IDLE`.
pub async fn run_backup_job(
    config: Config,
    db: Database,
    state: SharedState,
    trigger_source: &str,
    mut cancel_rx: watch::Receiver<bool>,
) {
    let start_time = Utc::now().to_rfc3339();
    let started_instant = Instant::now();
    let want_vss = cfg!(windows) && config.backup.use_vss;

    println!(
        "[backup] Memulai backup ({trigger_source}, vss={want_vss}, compression={}, concurrency={}, skip_dev_caches={}) untuk {:?} -> {} pada {start_time}...",
        config.normalized_compression(),
        config.normalized_read_concurrency(),
        config.backup.skip_dev_caches,
        config.backup.sources,
        config.repository.path
    );

    let mut outcome = if *cancel_rx.borrow() {
        cancelled_outcome(started_instant, want_vss)
    } else {
        match ensure_repository_ready(&config, &mut cancel_rx).await {
            Ok(()) => execute_restic(&config, &state, started_instant, want_vss, &mut cancel_rx).await,
            Err(err_msg) if err_msg == "CANCELLED" => cancelled_outcome(started_instant, want_vss),
            Err(err_msg) => {
                eprintln!("[backup] Validasi repository gagal: {err_msg}");
                BackupOutcome {
                    status: "FAILED",
                    snapshot_created: false,
                    files_new: 0,
                    files_changed: 0,
                    data_added_bytes: 0,
                    duration_secs: started_instant.elapsed().as_secs_f64(),
                    error_message: Some(err_msg),
                    used_vss: false,
                }
            }
        }
    };

    // Fallback tanpa VSS HANYA jika snapshot gagal total dibuat (bukan exit code 3 / PARTIAL / CANCELLED)
    // DAN pesan error secara spesifik menunjukkan kegagalan hak akses VSS.
    if outcome.status != "CANCELLED"
        && !*cancel_rx.borrow()
        && !outcome.snapshot_created
        && want_vss
        && config.backup.vss_fallback
    {
        let is_vss_perm_err = outcome
            .error_message
            .as_deref()
            .map(|m| {
                let lower = m.to_lowercase();
                lower.contains("vss error:")
                    || lower.contains("e_accessdenied")
                    || lower.contains("sufficient backup privileges")
                    || lower.contains("creating vss snapshot failed")
            })
            .unwrap_or(false);

        if is_vss_perm_err {
            eprintln!(
                "[backup] Peringatan VSS: hak akses tidak mencukupi (jalankan sebagai Administrator atau Windows Service agar VSS aktif). Mencoba ulang tanpa VSS..."
            );
            let mut retry =
                execute_restic(&config, &state, started_instant, false, &mut cancel_rx).await;
            if retry.snapshot_created {
                let note = "Catatan: Backup berjalan tanpa VSS (fallback non-Admin). Jalankan sebagai Windows Service (LocalSystem) atau Administrator agar VSS aktif penuh.";
                retry.error_message = Some(match retry.error_message {
                    Some(prev) => format!("{note}\n\n{prev}"),
                    None => note.to_string(),
                });
            }
            outcome = retry;
        }
    }

    let end_time = Utc::now().to_rfc3339();

    let new_job = NewBackupJob {
        start_time,
        end_time,
        status: outcome.status.to_string(),
        files_new: outcome.files_new,
        files_changed: outcome.files_changed,
        data_added_bytes: outcome.data_added_bytes,
        duration_secs: outcome.duration_secs,
        error_message: outcome.error_message.clone(),
        trigger_source: trigger_source.to_string(),
        used_vss: outcome.used_vss,
    };

    let job_to_save = new_job.clone();
    let db_clone = db.clone();
    match tokio::task::spawn_blocking(move || db_clone.insert_job(&job_to_save)).await {
        Ok(Ok(row_id)) => {
            println!(
                "[backup] Job #{row_id} tersimpan ke SQLite | trigger={} | vss={} | status={} | durasi={:.2}s",
                new_job.trigger_source, new_job.used_vss, new_job.status, new_job.duration_secs
            );
        }
        Ok(Err(err)) => {
            eprintln!("[backup] Gagal menyimpan riwayat backup ke SQLite: {err:#}");
        }
        Err(join_err) => {
            eprintln!("[backup] Task penyimpanan SQLite gagal dieksekusi: {join_err}");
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
    guard.cancel_requested = false;
    guard.backup_cancel_tx = None;
    guard.last_status = Some(new_job.status.clone());
    guard.last_error = if outcome.status == "SUCCESS" || outcome.status == "CANCELLED" {
        None
    } else {
        outcome.error_message.clone()
    };
    if outcome.snapshot_created {
        guard.progress_percent = 100.0;
    }
    let notifier = guard.notifications.clone();
    drop(guard);

    // Trigger desktop / Windows Native Toast notification for backup result
    if let Some(hub) = notifier {
        match outcome.status {
            "SUCCESS" => {
                let mb = outcome.data_added_bytes as f64 / (1024.0 * 1024.0);
                hub.notify(
                    "SUCCESS",
                    "BACKUP",
                    "Backup Completed Successfully",
                    &format!(
                        "{} new, {} modified (+{:.1} MB) in {:.1}s.",
                        outcome.files_new, outcome.files_changed, mb, outcome.duration_secs
                    ),
                );
            }
            "PARTIAL" => {
                hub.notify(
                    "WARNING",
                    "BACKUP",
                    "Backup Completed with Warnings",
                    "Snapshot created, but some files were locked or skipped. Open Backup History for details.",
                );
            }
            "FAILED" => {
                let reason = outcome
                    .error_message
                    .as_deref()
                    .unwrap_or("Backup failed — check destination drive & logs.");
                let short: String = reason.chars().take(160).collect();
                hub.notify("CRITICAL", "BACKUP", "Backup Failed", &short);
            }
            _ => {}
        }
    }

    // Automatic retention cleanup (`restic forget --keep-daily <N> --prune`) when configured
    let retention = config.retention.normalized();
    if outcome.snapshot_created && retention.enabled && retention.auto_prune {
        println!(
            "[retention] Running automatic retention prune (keep-daily={}, keep-weekly={}, keep-monthly={})...",
            retention.keep_daily, retention.keep_weekly, retention.keep_monthly
        );
        match run_retention_prune(&config).await {
            Ok(rep) => println!("[retention] Auto-prune completed: {}", rep.summary),
            Err(err) => eprintln!("[retention] Auto-prune warning: {err}"),
        }
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct PruneReport {
    pub keep_daily: u32,
    pub keep_weekly: u32,
    pub keep_monthly: u32,
    pub duration_secs: f64,
    pub summary: String,
    pub output: String,
}

/// Executes `restic forget --keep-daily <N> [--keep-weekly ...] [--keep-monthly ...] --prune`
/// according to the active `[retention]` policy in `config.toml` (default: 7 days).
pub async fn run_retention_prune(config: &Config) -> Result<PruneReport, String> {
    let retention = config.retention.normalized();
    let started = Instant::now();
    let mut args = vec![
        "-r".to_string(),
        config.repository.path.clone(),
        "forget".to_string(),
        "--keep-daily".to_string(),
        retention.keep_daily.to_string(),
    ];
    if retention.keep_weekly > 0 {
        args.push("--keep-weekly".to_string());
        args.push(retention.keep_weekly.to_string());
    }
    if retention.keep_monthly > 0 {
        args.push("--keep-monthly".to_string());
        args.push(retention.keep_monthly.to_string());
    }
    args.push("--prune".to_string());

    let output = Command::new(crate::config::resolve_restic_binary())
        .args(&args)
        .env("RESTIC_PASSWORD", &config.repository.password)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
        .map_err(|e| format!("Failed to execute restic forget --prune: {e}"))?;

    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    let duration_secs = (started.elapsed().as_secs_f64() * 10.0).round() / 10.0;

    if !output.status.success() {
        let err_text = if !stderr.is_empty() { stderr } else { stdout };
        return Err(format!("Restic retention prune failed: {err_text}"));
    }

    let summary = format!(
        "Retention policy applied (keep {} daily{}{}) in {:.1}s.",
        retention.keep_daily,
        if retention.keep_weekly > 0 {
            format!(", {} weekly", retention.keep_weekly)
        } else {
            String::new()
        },
        if retention.keep_monthly > 0 {
            format!(", {} monthly", retention.keep_monthly)
        } else {
            String::new()
        },
        duration_secs
    );

    Ok(PruneReport {
        keep_daily: retention.keep_daily,
        keep_weekly: retention.keep_weekly,
        keep_monthly: retention.keep_monthly,
        duration_secs,
        summary,
        output: if stdout.is_empty() { stderr } else { stdout },
    })
}

fn is_remote_repo_url(repo_path: &str) -> bool {
    let lower = repo_path.trim().to_lowercase();
    lower.starts_with("s3:")
        || lower.starts_with("sftp:")
        || lower.starts_with("rest:")
        || lower.starts_with("rclone:")
        || lower.starts_with("b2:")
        || lower.starts_with("azure:")
        || lower.starts_with("gs:")
        || lower.starts_with("swift:")
}

/// Validates that the target local/external drive (e.g., `F:\`) is mounted/attached,
/// and automatically runs `restic init` if the repository folder has not yet been initialized.
async fn ensure_repository_ready(
    config: &Config,
    cancel_rx: &mut watch::Receiver<bool>,
) -> Result<(), String> {
    if *cancel_rx.borrow() {
        return Err("CANCELLED".to_string());
    }
    let repo_raw = config.repository.path.trim();
    if repo_raw.is_empty() {
        return Err("Konfigurasi repository.path pada config.toml kosong.".to_string());
    }

    if is_remote_repo_url(repo_raw) {
        return Ok(());
    }

    // Check Windows drive letter availability (e.g. "F:/restic-repo" -> "F:\")
    let bytes = repo_raw.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        let drive_letter = (bytes[0] as char).to_ascii_uppercase();
        let drive_root = format!("{drive_letter}:\\");
        if !Path::new(&drive_root).exists() {
            return Err(format!(
                "Drive tujuan backup ({drive_root}) tidak terdeteksi atau sedang tercabut. Pastikan drive eksternal {drive_letter}: terpasang sebelum menjalankan backup."
            ));
        }
    }

    // Check if the repository is already initialized (Restic always creates a `config` file in the repo root)
    let repo_dir = Path::new(repo_raw);
    let repo_config_file = repo_dir.join("config");
    if repo_config_file.exists() {
        return Ok(());
    }

    println!(
        "[backup] Repository di '{}' belum diinisialisasi. Menjalankan 'restic init' secara otomatis...",
        repo_raw
    );

    if let Err(err) = std::fs::create_dir_all(repo_dir) {
        return Err(format!(
            "Drive tersedia, namun gagal membuat folder repository '{repo_raw}': {err}"
        ));
    }

    let init_child = Command::new(crate::config::resolve_restic_binary())
        .args(["-r", repo_raw, "init"])
        .env("RESTIC_PASSWORD", &config.repository.password)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|err| {
            format!(
                "Gagal menjalankan 'restic init' otomatis untuk '{repo_raw}'. Pastikan restic terinstal: {err}"
            )
        })?;

    let init_output = tokio::select! {
        res = init_child.wait_with_output() => {
            res.map_err(|err| format!("Gagal menunggu proses 'restic init': {err}"))?
        }
        changed = cancel_rx.changed() => {
            if changed.is_ok() && *cancel_rx.borrow() {
                return Err("CANCELLED".to_string());
            }
            return Err("CANCELLED".to_string());
        }
    };

    if !init_output.status.success() {
        let stderr = String::from_utf8_lossy(&init_output.stderr);
        let stdout = String::from_utf8_lossy(&init_output.stdout);
        let detail = if !stderr.trim().is_empty() {
            stderr.trim()
        } else {
            stdout.trim()
        };
        return Err(format!(
            "Inisialisasi otomatis repository Restic di '{repo_raw}' gagal ({}): {detail}",
            init_output.status
        ));
    }

    println!("[backup] Repository Restic di '{repo_raw}' berhasil diinisialisasi otomatis.");
    Ok(())
}

/// Cleans up stale Restic repository locks after a user-requested backup cancellation.
async fn unlock_repository_after_cancel(config: &Config) {
    let repo_raw = config.repository.path.trim();
    if repo_raw.is_empty() {
        return;
    }
    let unlock_fut = Command::new(crate::config::resolve_restic_binary())
        .args(["-r", repo_raw, "unlock"])
        .env("RESTIC_PASSWORD", &config.repository.password)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .status();

    match tokio::time::timeout(Duration::from_secs(10), unlock_fut).await {
        Ok(Ok(status)) if status.success() => {
            println!("[backup] Repository lock dibersihkan otomatis setelah pembatalan (restic unlock).");
        }
        Ok(Ok(status)) => {
            eprintln!("[backup] Peringatan: 'restic unlock' selesai dengan status {status}.");
        }
        Ok(Err(err)) => {
            eprintln!("[backup] Peringatan: gagal menjalankan 'restic unlock': {err}");
        }
        Err(_) => {
            eprintln!("[backup] Peringatan: 'restic unlock' melebihi batas waktu 10 detik.");
        }
    }
}

async fn execute_restic(
    config: &Config,
    state: &SharedState,
    started_instant: Instant,
    use_vss: bool,
    cancel_rx: &mut watch::Receiver<bool>,
) -> BackupOutcome {
    if *cancel_rx.borrow() {
        return cancelled_outcome(started_instant, use_vss);
    }
    if config.backup.sources.is_empty() {
        return BackupOutcome {
            status: "FAILED",
            snapshot_created: false,
            files_new: 0,
            files_changed: 0,
            data_added_bytes: 0,
            duration_secs: started_instant.elapsed().as_secs_f64(),
            error_message: Some("Daftar backup.sources pada config.toml kosong.".to_string()),
            used_vss: false,
        };
    }

const DEV_CACHE_EXCLUDES: &[&str] = &[
    "**/.cargo/**",
    "**/.rustup/**",
    "**/.ollama/**",
    "**/.vscode/extensions/**",
    "**/.vscode-shared/**",
    "**/.gradle/caches/**",
    "**/.m2/repository/**",
    "**/AppData/Local/npm-cache/**",
    "**/AppData/Local/pip/Cache/**",
    "**/AppData/Local/uv/cache/**",
    "**/AppData/Local/Yarn/Cache/**",
    "**/AppData/Local/pnpm/store/**",
    "**/AppData/Local/NuGet/**",
    "**/AppData/Local/JetBrains/**",
    "**/AppData/Local/Google/Chrome/User Data/**/Service Worker/CacheStorage/**",
    "**/AppData/Local/Microsoft/Edge/User Data/**/Service Worker/CacheStorage/**",
];

    let compression = config.normalized_compression();
    let read_concurrency = config.normalized_read_concurrency();
    let mut args = vec![
        "-r".to_string(),
        config.repository.path.clone(),
        "--compression".to_string(),
        compression.to_string(),
        "--pack-size".to_string(),
        "32".to_string(),
        "backup".to_string(),
        "--json".to_string(),
        "--exclude-caches".to_string(),
        "--read-concurrency".to_string(),
        read_concurrency.to_string(),
    ];

    if cfg!(windows) {
        // Lewati placeholder cloud-only OneDrive/iCloud agar tidak memicu "Access to the cloud file is denied"
        args.push("--exclude-cloud-files".to_string());
        // Lewati Windows App Execution Aliases (reparse point irregular yang selalu memicu exit code 3)
        args.push("--iexclude".to_string());
        args.push("**/AppData/Local/Microsoft/WindowsApps/**".to_string());
        // Lewati file lock internal OneDrive
        args.push("--iexclude".to_string());
        args.push("**/.849C9593-D756-4E56-8D6E-42412F2A707B".to_string());
    }

    if use_vss {
        args.push("--use-fs-snapshot".to_string());
    }

    for src in &config.backup.sources {
        args.push(src.clone());
    }

    for exc in &config.backup.excludes {
        if !exc.trim().is_empty() {
            args.push("--iexclude".to_string());
            args.push(exc.clone());
        }
    }

    if config.backup.skip_dev_caches {
        for dev_exc in DEV_CACHE_EXCLUDES {
            args.push("--iexclude".to_string());
            args.push((*dev_exc).to_string());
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
            return BackupOutcome {
                status: "FAILED",
                snapshot_created: false,
                files_new: 0,
                files_changed: 0,
                data_added_bytes: 0,
                duration_secs: started_instant.elapsed().as_secs_f64(),
                error_message: Some(format!(
                    "Gagal menjalankan restic. Pastikan restic sudah terinstal dan ada di PATH: {err}"
                )),
                used_vss: false,
            };
        }
    };

    let stdout = child.stdout.take();
    let stderr = child.stderr.take();

    // Baca stderr secara paralel agar buffer pipe tidak penuh (mencegah deadlock)
    let stderr_task = tokio::spawn(async move {
        let mut collected = Vec::new();
        let mut total_lines = 0usize;
        if let Some(stderr) = stderr {
            let mut lines = BufReader::new(stderr).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                total_lines += 1;
                if total_lines <= 30 {
                    eprintln!("[restic stderr] {line}");
                    collected.push(line);
                }
            }
        }
        if total_lines > 30 {
            collected.push(format!("... (+{} baris stderr lainnya diringkas)", total_lines - 30));
        }
        collected.join("\n")
    });

    let mut summary: Option<ResticSummary> = None;
    let mut json_errors: Vec<String> = Vec::new();
    let mut total_json_errors: usize = 0;
    let mut cancelled = *cancel_rx.borrow();

    if !cancelled {
        if let Some(stdout) = stdout {
            let mut lines = BufReader::new(stdout).lines();
            loop {
                tokio::select! {
                    changed = cancel_rx.changed() => {
                        if changed.is_ok() && *cancel_rx.borrow() {
                            cancelled = true;
                            break;
                        }
                    }
                    line_res = lines.next_line() => {
                        let Ok(Some(line)) = line_res else {
                            break;
                        };
                        let trimmed = line.trim();
                        if trimmed.is_empty() {
                            continue;
                        }

                        match serde_json::from_str::<serde_json::Value>(trimmed) {
                            Ok(val) => match val.get("message_type").and_then(|v| v.as_str()) {
                                Some("status") => {
                                    if let Ok(st) = serde_json::from_value::<ResticStatus>(val) {
                                        let pct = (st.percent_done * 100.0).clamp(0.0, 100.0);
                                        println!(
                                            "[PROGRES] {:.1}% ({}/{} file)",
                                            pct, st.files_done, st.total_files
                                        );

                                        let mut guard = state.lock().await;
                                        guard.progress_percent = pct;
                                        guard.files_done = st.files_done;
                                        guard.total_files = st.total_files;
                                        guard.bytes_done = st.bytes_done;
                                        guard.total_bytes = st.total_bytes;
                                        guard.seconds_elapsed = st.seconds_elapsed;
                                        guard.seconds_remaining = st.seconds_remaining;
                                        guard.current_file = st.current_files.last().cloned();
                                    }
                                }
                                Some("summary") => {
                                    if let Ok(sum) = serde_json::from_value::<ResticSummary>(val) {
                                        println!("\n=== RINGKASAN BACKUP ===");
                                        println!("File Baru      : {}", sum.files_new);
                                        println!("File Berubah   : {}", sum.files_changed);
                                        println!("Data Ditambah  : {} bytes", sum.data_added);
                                        println!("Total Durasi   : {:.2} detik", sum.total_duration);

                                        let mut guard = state.lock().await;
                                        guard.progress_percent = 100.0;
                                        if sum.total_files_processed > 0 {
                                            guard.files_done = sum.total_files_processed;
                                            guard.total_files = sum.total_files_processed;
                                        }
                                        if sum.total_bytes_processed > 0 {
                                            guard.bytes_done = sum.total_bytes_processed;
                                            guard.total_bytes = sum.total_bytes_processed;
                                        }
                                        guard.seconds_remaining = Some(0);
                                        guard.current_file = None;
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
                                    let item = val.get("item").and_then(|v| v.as_str());
                                    let formatted = match item {
                                        Some(it) if !it.is_empty() && !msg.contains(it) => format!("{it}: {msg}"),
                                        _ => msg.to_string(),
                                    };
                                    total_json_errors += 1;
                                    if json_errors.len() < 25 {
                                        json_errors.push(formatted);
                                    }
                                }
                                _ => {}
                            },
                            Err(_) => {
                                println!("[restic stdout] {trimmed}");
                            }
                        }
                    }
                }
            }
        }
    }

    if cancelled || *cancel_rx.borrow() {
        println!("[backup] Pembatalan backup diminta pengguna. Menghentikan proses restic...");
        let _ = child.kill().await;
        let _ = child.wait().await;
        stderr_task.abort();
        unlock_repository_after_cancel(config).await;
        return cancelled_outcome(started_instant, use_vss);
    }

    let exit_result = tokio::select! {
        res = child.wait() => Some(res),
        changed = cancel_rx.changed() => {
            if changed.is_ok() && *cancel_rx.borrow() {
                None
            } else {
                Some(child.wait().await)
            }
        }
    };

    let Some(exit_result) = exit_result else {
        println!("[backup] Pembatalan backup diminta saat proses restic selesai. Menghentikan...");
        let _ = child.kill().await;
        let _ = child.wait().await;
        stderr_task.abort();
        unlock_repository_after_cancel(config).await;
        return cancelled_outcome(started_instant, use_vss);
    };

    let stderr_output = stderr_task.await.unwrap_or_default();
    let elapsed_secs = started_instant.elapsed().as_secs_f64();

    match exit_result {
        Ok(exit_status) if exit_status.success() => {
            println!("Status Akhir: SUKSES");
            let (files_new, files_changed, data_added_bytes, duration_secs) = match summary {
                Some(sum) => (
                    to_i64(sum.files_new),
                    to_i64(sum.files_changed),
                    to_i64(sum.data_added),
                    if sum.total_duration > 0.0 {
                        sum.total_duration
                    } else {
                        elapsed_secs
                    },
                ),
                None => (0, 0, 0, elapsed_secs),
            };

            BackupOutcome {
                status: "SUCCESS",
                snapshot_created: true,
                files_new,
                files_changed,
                data_added_bytes,
                duration_secs,
                error_message: None,
                used_vss: use_vss,
            }
        }
        Ok(exit_status) if exit_status.code() == Some(3) && summary.is_some() => {
            // Restic exit code 3: snapshot berhasil dibuat, namun sebagian file tidak dapat dibaca
            println!(
                "Status Akhir: PARTIAL (Exit code 3 — snapshot tersimpan, {total_json_errors} item dilewati)"
            );
            let sum = summary.unwrap();
            let mut parts = vec![format!(
                "Snapshot berhasil dibuat, namun {total_json_errors} file tidak dapat dibaca dan dilewati (exit code 3):"
            )];
            if !json_errors.is_empty() {
                parts.push(json_errors.join("\n"));
                if total_json_errors > json_errors.len() {
                    parts.push(format!(
                        "... (+{} item lainnya diringkas)",
                        total_json_errors - json_errors.len()
                    ));
                }
            } else if !stderr_output.trim().is_empty() {
                parts.push(stderr_output.trim().to_string());
            }

            BackupOutcome {
                status: "PARTIAL",
                snapshot_created: true,
                files_new: to_i64(sum.files_new),
                files_changed: to_i64(sum.files_changed),
                data_added_bytes: to_i64(sum.data_added),
                duration_secs: if sum.total_duration > 0.0 {
                    sum.total_duration
                } else {
                    elapsed_secs
                },
                error_message: Some(parts.join("\n")),
                used_vss: use_vss,
            }
        }
        Ok(exit_status) => {
            eprintln!("Status Akhir: GAGAL (Exit code: {:?})", exit_status.code());
            let mut parts = Vec::new();
            parts.push(match exit_status.code() {
                Some(code) => format!("restic keluar dengan kode status {code}"),
                None => "restic dihentikan oleh sinyal sistem".to_string(),
            });
            if !stderr_output.trim().is_empty() {
                parts.push(stderr_output.trim().to_string());
            }
            if !json_errors.is_empty() {
                parts.push(json_errors.join("\n"));
                if total_json_errors > json_errors.len() {
                    parts.push(format!(
                        "... (+{} error lainnya diringkas)",
                        total_json_errors - json_errors.len()
                    ));
                }
            }

            let (files_new, files_changed, data_added_bytes) = match summary {
                Some(sum) => (
                    to_i64(sum.files_new),
                    to_i64(sum.files_changed),
                    to_i64(sum.data_added),
                ),
                None => (0, 0, 0),
            };

            BackupOutcome {
                status: "FAILED",
                snapshot_created: false,
                files_new,
                files_changed,
                data_added_bytes,
                duration_secs: elapsed_secs,
                error_message: Some(parts.join("\n")),
                used_vss: use_vss,
            }
        }
        Err(err) => {
            let mut msg = format!("Gagal menunggu proses restic selesai: {err}");
            if !stderr_output.trim().is_empty() {
                msg.push('\n');
                msg.push_str(stderr_output.trim());
            }
            BackupOutcome {
                status: "FAILED",
                snapshot_created: false,
                files_new: 0,
                files_changed: 0,
                data_added_bytes: 0,
                duration_secs: elapsed_secs,
                error_message: Some(msg),
                used_vss: use_vss,
            }
        }
    }
}

fn to_i64(val: u64) -> i64 {
    i64::try_from(val).unwrap_or(i64::MAX)
}
