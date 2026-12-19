use crate::db::NewSecurityEvent;
use crate::edr::exclusions::normalize_path_str;
use crate::edr::EdrRuntime;
use chrono::Utc;
use notify::{Config as NotifyConfig, Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use serde_json::json;
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};
use tokio::sync::{mpsc, watch};

const BURST_WINDOW_SECS: u64 = 10;
const BURST_EVENT_THRESHOLD: usize = 40;
const BURST_ALERT_COOLDOWN_SECS: u64 = 60;
const PROCESS_POLL_INTERVAL_SECS: u64 = 5;

/// Spawns the real-time filesystem watcher (using `notify`) in a fault-isolated background task.
/// Watches configured `watch_paths` (or `[backup].sources`), skips `SharedExclusions`, detects
/// ransomware-like mass file modifications, and scans created/modified files via YARA/SHA-256.
pub fn spawn_file_monitor(
    runtime: Arc<EdrRuntime>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let watch_paths = runtime.resolve_watch_paths();
        if watch_paths.is_empty() {
            println!("[edr/fs] Tidak ada watch_paths yang tersedia; real-time file monitor dalam mode standby.");
            return;
        }

        let (tx, mut rx) = mpsc::channel::<notify::Result<Event>>(512);
        let watcher_res = RecommendedWatcher::new(
            move |res| {
                let _ = tx.try_send(res);
            },
            NotifyConfig::default(),
        );

        let mut watcher = match watcher_res {
            Ok(w) => w,
            Err(err) => {
                eprintln!("[edr/fs] Gagal menginisialisasi filesystem watcher (backup tetap aman): {err}");
                let _ = runtime.db.insert_security_event(&NewSecurityEvent {
                    timestamp: Utc::now().to_rfc3339(),
                    event_type: "MONITOR_ERROR".to_string(),
                    severity: "MEDIUM".to_string(),
                    title: "Real-time file monitor gagal start".to_string(),
                    details_json: json!({ "error": err.to_string() }).to_string(),
                    action_taken: "ISOLATED".to_string(),
                    resolved: false,
                });
                return;
            }
        };

        let mut active_watches = 0usize;
        for path in &watch_paths {
            if !path.exists() {
                continue;
            }
            if runtime.exclusions.is_path_excluded(path) {
                continue;
            }
            match watcher.watch(path, RecursiveMode::Recursive) {
                Ok(()) => {
                    active_watches += 1;
                    println!("[edr/fs] Memantau real-time: {}", path.display());
                }
                Err(err) => {
                    eprintln!(
                        "[edr/fs] Peringatan: gagal watch {}: {err}",
                        path.display()
                    );
                }
            }
        }

        if active_watches == 0 {
            println!("[edr/fs] Tidak ada direktori valid yang dapat dipantau; watcher standby.");
            return;
        }

        let mut recent_writes: VecDeque<Instant> = VecDeque::new();
        let mut last_burst_alert: Option<Instant> = None;
        let mut recent_scanned: HashMap<String, Instant> = HashMap::new();

        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                maybe_ev = rx.recv() => {
                    let Some(ev_res) = maybe_ev else {
                        break;
                    };
                    let event = match ev_res {
                        Ok(ev) => ev,
                        Err(err) => {
                            eprintln!("[edr/fs] Peringatan event watcher: {err}");
                            continue;
                        }
                    };

                    let is_write_like = matches!(
                        event.kind,
                        EventKind::Create(_) | EventKind::Modify(_) | EventKind::Remove(_)
                    );
                    if !is_write_like {
                        continue;
                    }

                    let now = Instant::now();
                    for path in event.paths {
                        if runtime.exclusions.is_path_excluded(&path) {
                            continue;
                        }
                        if runtime.is_in_restore_grace(&path).await {
                            continue;
                        }

                        // 1. Mass modification / ransomware burst heuristic (skip while official backup runs)
                        if !runtime.is_backup_active().await {
                            recent_writes.push_back(now);
                            while let Some(&front) = recent_writes.front() {
                                if now.duration_since(front) > Duration::from_secs(BURST_WINDOW_SECS) {
                                    recent_writes.pop_front();
                                } else {
                                    break;
                                }
                            }
                            if recent_writes.len() >= BURST_EVENT_THRESHOLD {
                                let cooled_down = last_burst_alert
                                    .map(|t| now.duration_since(t) >= Duration::from_secs(BURST_ALERT_COOLDOWN_SECS))
                                    .unwrap_or(true);
                                if cooled_down {
                                    last_burst_alert = Some(now);
                                    let count = recent_writes.len();
                                    let sample_path = path.to_string_lossy().into_owned();
                                    let _ = runtime.db.insert_security_event(&NewSecurityEvent {
                                        timestamp: Utc::now().to_rfc3339(),
                                        event_type: "MASS_FILE_MODIFICATION".to_string(),
                                        severity: "HIGH".to_string(),
                                        title: format!(
                                            "Suspicious mass file changes detected ({count} events in {BURST_WINDOW_SECS}s)"
                                        ),
                                        details_json: json!({
                                            "event_count": count,
                                            "window_secs": BURST_WINDOW_SECS,
                                            "sample_path": sample_path,
                                        })
                                        .to_string(),
                                        action_taken: "ALERTED".to_string(),
                                        resolved: false,
                                    });
                                }
                            }
                        }

                        // 2. Real-time AV/YARA/IOC scan on created or modified regular files
                        if matches!(event.kind, EventKind::Create(_) | EventKind::Modify(_))
                            && path.is_file()
                        {
                            let key = normalize_path_str(&path);
                            let recently = recent_scanned
                                .get(&key)
                                .map(|t| now.duration_since(*t) < Duration::from_secs(3))
                                .unwrap_or(false);
                            if recently {
                                continue;
                            }
                            recent_scanned.insert(key, now);
                            if recent_scanned.len() > 2048 {
                                recent_scanned.retain(|_, t| now.duration_since(*t) < Duration::from_secs(30));
                            }

                            let rt_clone = Arc::clone(&runtime);
                            let path_clone: PathBuf = path;
                            tokio::spawn(async move {
                                // Small settle delay so file writer finishes flushing bytes
                                tokio::time::sleep(Duration::from_millis(120)).await;
                                match rt_clone.inspect_and_handle_file(&path_clone).await {
                                    Ok(Some(_)) => {
                                        // Already detected/handled by signature AV
                                    }
                                    Ok(None) => {
                                        // Run zero-day ONNX AI static classifier & behavioral ransomware guard
                                        let ml_opt = if let Some(st) = &rt_clone.app_state {
                                            st.lock().await.ml.clone()
                                        } else {
                                            None
                                        };
                                        if let Some(ml) = ml_opt {
                                            if let Some((analysis, should_quarantine)) =
                                                ml.inspect_realtime_file(&path_clone).await
                                            {
                                                if should_quarantine && path_clone.exists() {
                                                    let rule = format!(
                                                        "AI_ONNX_ZeroDay ({:.0}%)",
                                                        analysis.threat_prob * 100.0
                                                    );
                                                    let sha = crate::edr::av::sha256_file(&path_clone)
                                                        .unwrap_or_else(|_| "unknown".to_string());
                                                    let desc = format!(
                                                        "AI Deep Learning static classifier detected {} (entropy {:.2}): {}",
                                                        analysis.verdict,
                                                        analysis.entropy,
                                                        analysis.reasons.join("; ")
                                                    );
                                                    let _ = crate::edr::quarantine::quarantine_file(
                                                        &rt_clone.db,
                                                        &rt_clone.dirs.quarantine_dir,
                                                        &rt_clone.exclusions,
                                                        &path_clone,
                                                        &sha,
                                                        &rule,
                                                        "HIGH",
                                                        &desc,
                                                    );
                                                }
                                            }
                                        }
                                    }
                                    Err(err) => {
                                        eprintln!(
                                            "[edr/fs] Gagal memindai file {}: {err}",
                                            path_clone.display()
                                        );
                                    }
                                }
                            });
                        }
                    }
                }
            }
        }

        drop(watcher);
    })
}

#[derive(Debug, Clone)]
pub struct SuspiciousProcessMatch {
    pub rule_name: &'static str,
    pub severity: &'static str,
    pub description: &'static str,
}

/// Evaluates a process name & command line against EDR behavioral detection rules
/// (shadow copy deletion, backup catalog tampering, encoded PowerShell / LOLBins).
pub fn evaluate_suspicious_cmdline(proc_name: &str, cmdline: &str) -> Option<SuspiciousProcessMatch> {
    let name = proc_name.trim().to_lowercase();
    let cmd = cmdline.trim().to_lowercase();
    if cmd.is_empty() {
        return None;
    }

    // 1. Ransomware Shadow Copy / Backup Destruction
    if (name.contains("vssadmin") || cmd.contains("vssadmin"))
        && (cmd.contains("delete shadows") || cmd.contains("resize shadowstorage"))
    {
        return Some(SuspiciousProcessMatch {
            rule_name: "VSS_SHADOW_COPY_DELETION",
            severity: "CRITICAL",
            description: "Attempted deletion or resizing of Windows Volume Shadow Copies (ransomware indicator)",
        });
    }

    if (name.contains("wmic") || cmd.contains("wmic"))
        && cmd.contains("shadowcopy")
        && cmd.contains("delete")
    {
        return Some(SuspiciousProcessMatch {
            rule_name: "WMIC_SHADOWCOPY_DELETE",
            severity: "CRITICAL",
            description: "Attempted WMIC shadow copy deletion (ransomware indicator)",
        });
    }

    if (name.contains("wbadmin") || cmd.contains("wbadmin"))
        && (cmd.contains("delete catalog") || cmd.contains("delete systemstatebackup"))
    {
        return Some(SuspiciousProcessMatch {
            rule_name: "WBADMIN_BACKUP_TAMPERING",
            severity: "CRITICAL",
            description: "Attempted deletion of Windows Backup catalog/system state",
        });
    }

    if (name.contains("bcdedit") || cmd.contains("bcdedit"))
        && (cmd.contains("recoveryenabled no") || cmd.contains("bootstatuspolicy ignoreallfailures"))
    {
        return Some(SuspiciousProcessMatch {
            rule_name: "BCDEDIT_RECOVERY_DISABLE",
            severity: "CRITICAL",
            description: "Attempted disabling of Windows recovery boot mode via bcdedit",
        });
    }

    if (name.contains("powershell") || name.contains("pwsh"))
        && cmd.contains("win32_shadowcopy")
        && cmd.contains("delete")
    {
        return Some(SuspiciousProcessMatch {
            rule_name: "PS_SHADOWCOPY_DELETE",
            severity: "CRITICAL",
            description: "PowerShell command deleting Win32_ShadowCopy instances",
        });
    }

    // 2. Suspicious Encoded / Fileless Script Execution (LOLBins)
    if (name.contains("powershell") || name.contains("pwsh"))
        && (cmd.contains(" -enc ")
            || cmd.contains(" -encodedcommand ")
            || cmd.contains("downloadstring(")
            || (cmd.contains("frombase64string") && cmd.contains("iex")))
    {
        return Some(SuspiciousProcessMatch {
            rule_name: "SUSPICIOUS_ENCODED_POWERSHELL",
            severity: "HIGH",
            description: "Encoded or download-and-execute PowerShell script invocation detected",
        });
    }

    if (name.contains("certutil") || cmd.contains("certutil"))
        && (cmd.contains("-urlcache") || cmd.contains("-decode"))
    {
        return Some(SuspiciousProcessMatch {
            rule_name: "CERTUTIL_LOLBIN_ABUSE",
            severity: "HIGH",
            description: "Suspicious certutil network download or payload decode activity",
        });
    }

    if (name.contains("mshta") || name.contains("rundll32"))
        && (cmd.contains("http://") || cmd.contains("https://") || cmd.contains("javascript:"))
    {
        return Some(SuspiciousProcessMatch {
            rule_name: "LOLBIN_REMOTE_SCRIPT_EXEC",
            severity: "HIGH",
            description: "Suspicious mshta/rundll32 remote or inline script execution",
        });
    }

    None
}

/// Spawns the lightweight periodic process & command-line monitor in a fault-isolated task.
pub fn spawn_process_monitor(
    runtime: Arc<EdrRuntime>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut sys = System::new();
        let mut alerted_pids: HashSet<(u32, &'static str)> = HashSet::new();
        let refresh_kind = ProcessRefreshKind::new()
            .with_cmd(UpdateKind::OnlyIfNotSet)
            .with_exe(UpdateKind::OnlyIfNotSet);

        let mut ticker = tokio::time::interval(Duration::from_secs(PROCESS_POLL_INTERVAL_SECS));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                _ = ticker.tick() => {
                    sys.refresh_processes_specifics(ProcessesToUpdate::All, refresh_kind);

                    let mut current_pids: HashSet<u32> = HashSet::new();
                    for (pid, proc_info) in sys.processes() {
                        let pid_u32 = pid.as_u32();
                        current_pids.insert(pid_u32);

                        let proc_name = proc_info.name().to_string_lossy();
                        let cmdline = proc_info
                            .cmd()
                            .iter()
                            .map(|s| s.to_string_lossy())
                            .collect::<Vec<_>>()
                            .join(" ");

                        if runtime.exclusions.is_process_trusted(pid_u32, &proc_name, &cmdline) {
                            continue;
                        }

                        if let Some(m) = evaluate_suspicious_cmdline(&proc_name, &cmdline) {
                            if alerted_pids.insert((pid_u32, m.rule_name)) {
                                let _ = runtime.db.insert_security_event(&NewSecurityEvent {
                                    timestamp: Utc::now().to_rfc3339(),
                                    event_type: "SUSPICIOUS_PROCESS".to_string(),
                                    severity: m.severity.to_string(),
                                    title: format!("Suspicious process ({}): {}", m.rule_name, proc_name),
                                    details_json: json!({
                                        "pid": pid_u32,
                                        "process_name": proc_name.as_ref(),
                                        "cmdline": cmdline,
                                        "rule": m.rule_name,
                                        "description": m.description,
                                    })
                                    .to_string(),
                                    action_taken: "ALERTED".to_string(),
                                    resolved: false,
                                });
                            }
                        }
                    }

                    // Drop exited PIDs from deduplication set
                    alerted_pids.retain(|(pid, _)| current_pids.contains(pid));
                }
            }
        }
    })
}
