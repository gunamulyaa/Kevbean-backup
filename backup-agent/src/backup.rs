use crate::config::Config;
use crate::db::{Database, NewBackupJob};
use crate::web::{AgentStatus, SharedState};
use chrono::Utc;
use serde::Deserialize;
use std::process::Stdio;
use std::time::Instant;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;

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
    success: bool,
    files_new: i64,
    files_changed: i64,
    data_added_bytes: i64,
    duration_secs: f64,
    error_message: Option<String>,
    used_vss: bool,
}

/// Menjalankan satu job backup `restic` secara asynchronous (dengan dukungan Windows VSS),
/// memperbarui progres secara real-time pada `SharedState`, menyimpan hasil ke SQLite,
/// lalu mengembalikan status agent ke `IDLE`.
pub async fn run_backup_job(
    config: Config,
    db: Database,
    state: SharedState,
    trigger_source: &str,
) {
    let start_time = Utc::now().to_rfc3339();
    let started_instant = Instant::now();
    let want_vss = cfg!(windows) && config.backup.use_vss;

    println!(
        "[backup] Memulai backup ({trigger_source}, vss={want_vss}) untuk {:?} pada {start_time}...",
        config.backup.sources
    );

    let mut outcome = execute_restic(&config, &state, started_instant, want_vss).await;

    // Jika Windows VSS gagal karena kurang hak akses (non-admin) dan vss_fallback aktif,
    // coba ulang otomatis tanpa --use-fs-snapshot agar backup tetap berjalan.
    if !outcome.success && want_vss && config.backup.vss_fallback {
        let is_vss_perm_err = outcome
            .error_message
            .as_deref()
            .map(|m| {
                let lower = m.to_lowercase();
                lower.contains("vss")
                    || lower.contains("e_accessdenied")
                    || lower.contains("shadow")
                    || lower.contains("sufficient backup privileges")
            })
            .unwrap_or(false);

        if is_vss_perm_err {
            eprintln!(
                "[backup] Peringatan VSS: hak akses tidak mencukupi (jalankan sebagai Administrator atau Windows Service agar VSS aktif). Mencoba ulang tanpa VSS..."
            );
            let mut retry = execute_restic(&config, &state, started_instant, false).await;
            if retry.success {
                retry.error_message = Some(
                    "Catatan: Backup berhasil (fallback tanpa VSS). Jalankan sebagai Windows Service (LocalSystem) atau Administrator agar VSS aktif untuk file yang sedang terbuka."
                        .to_string(),
                );
            }
            outcome = retry;
        }
    }

    let end_time = Utc::now().to_rfc3339();

    let status_label = if outcome.success { "SUCCESS" } else { "FAILED" };
    let new_job = NewBackupJob {
        start_time,
        end_time,
        status: status_label.to_string(),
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
    guard.last_status = Some(new_job.status);
    guard.last_error = if outcome.success {
        None
    } else {
        outcome.error_message
    };
    if outcome.success {
        guard.progress_percent = 100.0;
    }
}

async fn execute_restic(
    config: &Config,
    state: &SharedState,
    started_instant: Instant,
    use_vss: bool,
) -> BackupOutcome {
    if config.backup.sources.is_empty() {
        return BackupOutcome {
            success: false,
            files_new: 0,
            files_changed: 0,
            data_added_bytes: 0,
            duration_secs: started_instant.elapsed().as_secs_f64(),
            error_message: Some("Daftar backup.sources pada config.toml kosong.".to_string()),
            used_vss: false,
        };
    }

    let mut args = vec![
        "-r".to_string(),
        config.repository.path.clone(),
        "backup".to_string(),
        "--json".to_string(),
    ];

    if use_vss {
        args.push("--use-fs-snapshot".to_string());
    }

    for src in &config.backup.sources {
        args.push(src.clone());
    }

    for exc in &config.backup.excludes {
        if !exc.trim().is_empty() {
            args.push("--exclude".to_string());
            args.push(exc.clone());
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
                success: false,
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
        if let Some(stderr) = stderr {
            let mut lines = BufReader::new(stderr).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                eprintln!("[restic stderr] {line}");
                collected.push(line);
            }
        }
        collected.join("\n")
    });

    let mut summary: Option<ResticSummary> = None;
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
                        json_errors.push(msg.to_string());
                    }
                    _ => {}
                },
                Err(_) => {
                    println!("[restic stdout] {trimmed}");
                }
            }
        }
    }

    let exit_result = child.wait().await;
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
                success: true,
                files_new,
                files_changed,
                data_added_bytes,
                duration_secs,
                error_message: None,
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
                success: false,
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
                success: false,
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
