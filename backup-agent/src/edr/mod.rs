pub mod av;
pub mod exclusions;
pub mod feeds;
pub mod monitor;
pub mod network;
pub mod quarantine;
pub mod vuln;

use crate::config::{Config, ResolvedSecurityDirs};
use crate::db::{Database, NewSecurityEvent, QuarantineItem};
use crate::edr::av::AvEngine;
use crate::edr::exclusions::{normalize_path_str, SharedExclusions};
use crate::edr::feeds::FeedSyncReport;
use crate::edr::vuln::VulnAuditSummary;
use crate::web::{AgentOperation, AgentStatus, SharedState};
use anyhow::Result;
use chrono::Utc;
use serde::Serialize;
use serde_json::json;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{watch, Mutex, RwLock, Semaphore};
use walkdir::WalkDir;

const RESTORE_GRACE_SECS: u64 = 15;

#[derive(Debug, Clone, Serialize)]
pub struct AvScanReport {
    pub files_scanned: usize,
    pub files_skipped_excluded: usize,
    pub detections: usize,
    pub quarantined: usize,
    pub deferred_for_backup: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct EdrScanStatus {
    pub scanning: bool,
    pub active_mode: Option<String>,
    pub last_scan_time: Option<String>,
    pub last_scan_summary: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct UnifiedScanReport {
    pub mode: String,
    pub deferred_for_backup: bool,
    pub av: Option<AvScanReport>,
    pub ports_found: Option<usize>,
    pub vuln: Option<VulnAuditSummary>,
    pub feeds: Option<FeedSyncReport>,
}

/// Central fault-isolated EDR/AV/Scanner runtime coordinator.
/// Shares SQLite DB and checks `SharedState` so heavy scans yield whenever backup is active.
pub struct EdrRuntime {
    pub config: Config,
    pub db: Database,
    pub dirs: ResolvedSecurityDirs,
    pub exclusions: SharedExclusions,
    pub av: Arc<RwLock<AvEngine>>,
    pub app_state: Option<SharedState>,
    pub heavy_scan_gate: Arc<Semaphore>,
    pub scan_status: Mutex<EdrScanStatus>,
    restore_grace: Mutex<HashMap<String, Instant>>,
}

impl EdrRuntime {
    pub fn initialize(
        config: Config,
        db: Database,
        config_path: &Path,
        db_path: &Path,
        app_state: Option<SharedState>,
    ) -> Result<Arc<Self>> {
        let dirs = config.resolve_security_dirs(config_path);
        let _ = std::fs::create_dir_all(&dirs.rules_dir);
        let _ = std::fs::create_dir_all(&dirs.quarantine_dir);
        let _ = std::fs::create_dir_all(&dirs.feeds_dir);

        let exclusions = SharedExclusions::from_config(&config, config_path, db_path, &dirs);
        let av = AvEngine::load(
            &dirs.rules_dir,
            HashSet::new(),
            config.security.max_scan_file_mb,
        )?;

        Ok(Arc::new(Self {
            config,
            db,
            dirs,
            exclusions,
            av: Arc::new(RwLock::new(av)),
            app_state,
            heavy_scan_gate: Arc::new(Semaphore::new(1)),
            scan_status: Mutex::new(EdrScanStatus {
                scanning: false,
                active_mode: None,
                last_scan_time: None,
                last_scan_summary: None,
            }),
            restore_grace: Mutex::new(HashMap::new()),
        }))
    }

    /// Spawns all background EDR workers in isolated Tokio tasks.
    /// Failures in any worker are caught locally and never affect backup/restore or web serving.
    pub fn start_workers(
        self: &Arc<Self>,
        shutdown_rx: watch::Receiver<bool>,
    ) -> Vec<tokio::task::JoinHandle<()>> {
        if !self.config.security.enabled {
            println!("[edr] Modul Security & EDR dinonaktifkan melalui config.toml.");
            return Vec::new();
        }

        println!(
            "[edr] Mengaktifkan EDR/AV/Scanner workers (rules={}, quarantine={}, feeds={})",
            self.dirs.rules_dir.display(),
            self.dirs.quarantine_dir.display(),
            self.dirs.feeds_dir.display()
        );

        let mut handles = Vec::new();
        handles.push(monitor::spawn_file_monitor(
            Arc::clone(self),
            shutdown_rx.clone(),
        ));
        handles.push(monitor::spawn_process_monitor(
            Arc::clone(self),
            shutdown_rx.clone(),
        ));
        handles.push(feeds::spawn_feed_sync_worker(
            Arc::clone(self),
            shutdown_rx.clone(),
        ));

        // Initial lightweight port & vuln audit shortly after startup (only when backup is idle)
        let rt_init = Arc::clone(self);
        let mut init_shutdown = shutdown_rx;
        handles.push(tokio::spawn(async move {
            tokio::select! {
                _ = init_shutdown.changed() => {
                    if *init_shutdown.borrow() {
                        return;
                    }
                }
                _ = tokio::time::sleep(Duration::from_secs(4)) => {}
            }
            if let Err(err) = rt_init.run_scan_mode("ports_and_vulns").await {
                eprintln!("[edr/init] Audit awal port/CVE gagal (terisolasi): {err}");
            }
        }));

        handles
    }

    /// Runs a requested EDR scan/sync mode (`"full"`, `"av"`, `"ports"`, `"vulns"`, `"ports_and_vulns"`, `"sync"`).
    /// Respects backup priority: defers gracefully if backup is actively running.
    pub async fn run_scan_mode(&self, mode: &str) -> Result<UnifiedScanReport> {
        let norm_mode = mode.trim().to_lowercase();
        let mode_label = if norm_mode.is_empty() {
            "full".to_string()
        } else {
            norm_mode
        };

        if self.is_backup_active().await {
            return Ok(UnifiedScanReport {
                mode: mode_label,
                deferred_for_backup: true,
                av: None,
                ports_found: None,
                vuln: None,
                feeds: None,
            });
        }

        {
            let mut st = self.scan_status.lock().await;
            st.scanning = true;
            st.active_mode = Some(mode_label.clone());
        }

        let res = self.execute_scan_mode(&mode_label).await;

        {
            let mut st = self.scan_status.lock().await;
            st.scanning = false;
            st.active_mode = None;
            st.last_scan_time = Some(Utc::now().to_rfc3339());
            st.last_scan_summary = match &res {
                Ok(r) if r.deferred_for_backup => {
                    Some("Deferred because official backup is currently running".to_string())
                }
                Ok(r) => Some(format!(
                    "Mode '{}' complete (ports={:?}, cve={:?}, ioc={:?}, av_detections={:?})",
                    r.mode,
                    r.ports_found,
                    r.vuln.as_ref().map(|v| v.cve_matches),
                    r.vuln.as_ref().map(|v| v.ioc_matches),
                    r.av.as_ref().map(|a| a.detections),
                )),
                Err(err) => Some(format!("Scan error: {err}")),
            };
        }

        res
    }

    async fn execute_scan_mode(&self, mode: &str) -> Result<UnifiedScanReport> {
        let mut report = UnifiedScanReport {
            mode: mode.to_string(),
            deferred_for_backup: false,
            av: None,
            ports_found: None,
            vuln: None,
            feeds: None,
        };

        if mode == "sync" || mode == "full" {
            let sync_rep = feeds::sync_threat_feeds(self).await?;
            if sync_rep.deferred_for_backup {
                report.deferred_for_backup = true;
                report.feeds = Some(sync_rep);
                return Ok(report);
            }
            report.feeds = Some(sync_rep);
        } else {
            let _ = feeds::ensure_local_feeds_loaded(self).await;
        }

        let mut listening_ports = Vec::new();
        if mode == "ports" || mode == "ports_and_vulns" || mode == "vulns" || mode == "full" {
            let db_clone = self.db.clone();
            match tokio::task::spawn_blocking(move || network::run_port_audit(&db_clone)).await {
                Ok(Ok(ports)) => {
                    report.ports_found = Some(ports.len());
                    listening_ports = ports;
                }
                Ok(Err(err)) => {
                    eprintln!("[edr/ports] Gagal audit port: {err}");
                }
                Err(err) => {
                    eprintln!("[edr/ports] Join error: {err}");
                }
            }
        }

        if mode == "vulns" || mode == "ports_and_vulns" || mode == "full" {
            let vuln_rep = vuln::run_cve_and_ioc_audit(self, &listening_ports).await?;
            if vuln_rep.deferred_for_backup {
                report.deferred_for_backup = true;
            }
            report.vuln = Some(vuln_rep);
        }

        if mode == "av" || mode == "full" {
            let roots = self.resolve_watch_paths();
            let av_rep = self.scan_directories(&roots).await?;
            if av_rep.deferred_for_backup {
                report.deferred_for_backup = true;
            }
            report.av = Some(av_rep);
        }

        Ok(report)
    }

    /// Returns `true` while an official Restic backup is actively running so heavy EDR tasks can defer/yield.
    pub async fn is_backup_active(&self) -> bool {
        let Some(state) = &self.app_state else {
            return false;
        };
        let guard = state.lock().await;
        guard.status == AgentStatus::Running
            && guard.active_operation == Some(AgentOperation::Backup)
    }

    pub fn resolve_watch_paths(&self) -> Vec<PathBuf> {
        let raw_list = if !self.config.security.watch_paths.is_empty() {
            &self.config.security.watch_paths
        } else {
            &self.config.backup.sources
        };
        raw_list
            .iter()
            .map(|s| PathBuf::from(s.trim()))
            .filter(|p| !p.as_os_str().is_empty())
            .collect()
    }

    pub async fn mark_restore_grace(&self, path: &Path) {
        let key = normalize_path_str(path);
        let mut map = self.restore_grace.lock().await;
        map.insert(key, Instant::now());
    }

    pub async fn is_in_restore_grace(&self, path: &Path) -> bool {
        let key = normalize_path_str(path);
        let mut map = self.restore_grace.lock().await;
        let now = Instant::now();
        map.retain(|_, ts| now.duration_since(*ts) < Duration::from_secs(RESTORE_GRACE_SECS));
        map.contains_key(&key)
    }

    /// Scans one file (honoring `SharedExclusions`) and quarantines or logs if a threat is found.
    /// Returns `Ok(Some(rule_name))` when a detection occurred.
    pub async fn inspect_and_handle_file(&self, path: &Path) -> Result<Option<String>> {
        if self.exclusions.is_path_excluded(path) {
            return Ok(None);
        }
        if !path.is_file() {
            return Ok(None);
        }

        let av_guard = self.av.read().await;
        let detection = av_guard.scan_file(path)?;
        drop(av_guard);

        let Some(det) = detection else {
            return Ok(None);
        };

        if self.config.security.auto_quarantine {
            quarantine::quarantine_file(
                &self.db,
                &self.dirs.quarantine_dir,
                &self.exclusions,
                path,
                &det.sha256,
                &det.rule_name,
                &det.severity,
                &det.description,
            )?;
        } else {
            let _ = self.db.insert_security_event(&NewSecurityEvent {
                timestamp: Utc::now().to_rfc3339(),
                event_type: "AV_DETECTION".to_string(),
                severity: det.severity.clone(),
                title: format!(
                    "Threat detected ({}): {}",
                    det.rule_name,
                    path.file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("unknown")
                ),
                details_json: json!({
                    "path": path.to_string_lossy(),
                    "sha256": det.sha256,
                    "source": det.source,
                    "detection_rule": det.rule_name,
                    "description": det.description,
                })
                .to_string(),
                action_taken: "LOGGED".to_string(),
                resolved: false,
            });
        }

        Ok(Some(det.rule_name))
    }

    /// Restores a quarantined file and adds it to the temporary restore grace window
    /// so the real-time watcher does not immediately re-quarantine it.
    pub async fn restore_quarantined(&self, id: i64) -> Result<QuarantineItem> {
        if let Some(item) = self.db.get_quarantine_item(id)? {
            self.mark_restore_grace(Path::new(&item.original_path)).await;
        }
        quarantine::restore_quarantined_item(&self.db, id)
    }

    /// Permanently deletes a quarantined file from disk and marks it `DELETED`.
    pub fn delete_quarantined(&self, id: i64) -> Result<QuarantineItem> {
        quarantine::delete_quarantined_item(&self.db, id)
    }

    /// Performs a throttled on-demand AV/YARA/IOC scan of target directories.
    /// Automatically defers/aborts early if an official backup job is active.
    pub async fn scan_directories(&self, roots: &[PathBuf]) -> Result<AvScanReport> {
        if self.is_backup_active().await {
            return Ok(AvScanReport {
                files_scanned: 0,
                files_skipped_excluded: 0,
                detections: 0,
                quarantined: 0,
                deferred_for_backup: true,
            });
        }

        let _permit = self.heavy_scan_gate.acquire().await?;
        let mut report = AvScanReport {
            files_scanned: 0,
            files_skipped_excluded: 0,
            detections: 0,
            quarantined: 0,
            deferred_for_backup: false,
        };

        for root in roots {
            if !root.exists() {
                continue;
            }
            if self.exclusions.is_path_excluded(root) {
                report.files_skipped_excluded += 1;
                continue;
            }

            let walker = WalkDir::new(root)
                .follow_links(false)
                .into_iter()
                .filter_entry(|entry| !self.exclusions.is_path_excluded(entry.path()));

            for entry in walker.filter_map(|e| e.ok()) {
                if self.is_backup_active().await {
                    report.deferred_for_backup = true;
                    return Ok(report);
                }

                let path = entry.path();
                if !path.is_file() {
                    continue;
                }
                if self.exclusions.is_path_excluded(path) {
                    report.files_skipped_excluded += 1;
                    continue;
                }

                report.files_scanned += 1;
                match self.inspect_and_handle_file(path).await {
                    Ok(Some(_)) => {
                        report.detections += 1;
                        if self.config.security.auto_quarantine {
                            report.quarantined += 1;
                        }
                    }
                    Ok(None) => {}
                    Err(err) => {
                        eprintln!("[edr/scan] Lewati {}: {err}", path.display());
                    }
                }

                // Gentle I/O throttling every 25 files
                if report.files_scanned % 25 == 0 {
                    tokio::task::yield_now().await;
                }
            }
        }

        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{BackupConfig, RepoConfig, ScheduleConfig, SecurityConfig};

    fn eicar_test_payload() -> String {
        // Split string literal so this test binary itself never embeds the contiguous EICAR signature
        let p1 = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$";
        let p2 = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
        format!("{p1}{p2}")
    }

    #[tokio::test]
    async fn eicar_detected_quarantined_restored_and_backup_repo_excluded() {
        let base = std::env::temp_dir().join(format!(
            "kevbean_edr_t2_{}",
            Utc::now().timestamp_nanos_opt().unwrap_or(1)
        ));
        let watch_dir = base.join("monitored");
        let backup_repo_dir = base.join("restic-repo");
        let rules_dir = base.join("rules");
        let quarantine_dir = base.join("quarantine");
        let feeds_dir = base.join("feeds");
        let config_path = base.join("config.toml");
        let db_path = base.join("backup_history.db");

        std::fs::create_dir_all(&watch_dir).unwrap();
        std::fs::create_dir_all(&backup_repo_dir).unwrap();

        let cfg = Config {
            repository: RepoConfig {
                path: backup_repo_dir.to_string_lossy().into_owned(),
                password: "test".into(),
            },
            backup: BackupConfig {
                sources: vec![watch_dir.to_string_lossy().into_owned()],
                excludes: vec!["*.tmp".into()],
                use_vss: false,
                vss_fallback: true,
                compression: "auto".into(),
                read_concurrency: 4,
                skip_dev_caches: true,
            },
            schedule: ScheduleConfig::default(),
            security: SecurityConfig {
                enabled: true,
                watch_paths: vec![watch_dir.to_string_lossy().into_owned()],
                excluded_paths: vec![],
                trusted_processes: vec![],
                rules_dir: rules_dir.to_string_lossy().into_owned(),
                quarantine_dir: quarantine_dir.to_string_lossy().into_owned(),
                feeds_dir: feeds_dir.to_string_lossy().into_owned(),
                auto_quarantine: true,
                max_scan_file_mb: 16,
                feed_sync_interval_hours: 0,
                feed_urls: Default::default(),
            },
            update: Default::default(),
            monitor: Default::default(),
            ml: Default::default(),
            retention: Default::default(),
            notifications: Default::default(),
            server: Default::default(),
        };

        let db = Database::new(&db_path).unwrap();
        let rt = EdrRuntime::initialize(cfg, db.clone(), &config_path, &db_path, None).unwrap();

        // 1. Verify exact 68-byte standard EICAR signature detection via compiled rules/eicar_test.yar
        let eicar_payload = eicar_test_payload();
        {
            let av_guard = rt.av.read().await;
            let det = av_guard
                .scan_bytes(eicar_payload.as_bytes(), "eicar_standard.com")
                .unwrap()
                .expect("Standard 68-byte EICAR payload must match EICAR_Standard_Test_File");
            assert_eq!(det.rule_name, "EICAR_Standard_Test_File");
            assert_eq!(det.source, "YARA");
            assert_eq!(det.severity, "CRITICAL");
            assert_eq!(
                det.sha256,
                "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
            );
        }

        // 2. Verify full on-disk detection, quarantine_vault, security_events, restore, delete,
        //    and backup-repository exclusion (uses harmless marker so Windows Defender won't hijack test I/O)
        let monitored_sample = watch_dir.join("kevbean_test_threat.txt");
        let excluded_sample = backup_repo_dir.join("threat_in_backup_repo.txt");
        let marker_payload = "KEVBEAN-SAFE-AV-TEST-FILE sample payload";
        std::fs::write(&monitored_sample, marker_payload).unwrap();
        std::fs::write(&excluded_sample, marker_payload).unwrap();

        let report = rt
            .scan_directories(&[watch_dir.clone(), backup_repo_dir.clone()])
            .await
            .unwrap();
        assert_eq!(report.detections, 1, "Monitored threat file should be detected");
        assert_eq!(report.quarantined, 1, "Monitored threat file should be quarantined");
        assert!(
            !monitored_sample.exists(),
            "Monitored threat file should have been moved to quarantine"
        );
        assert!(
            excluded_sample.exists(),
            "File inside excluded backup repository must remain untouched"
        );

        // Verify SQLite records in quarantine_vault & security_events
        let q_items = db.list_quarantine_items(10).unwrap();
        assert_eq!(q_items.len(), 1);
        assert_eq!(q_items[0].detection_rule, "Kevbean_Safe_AV_Test_File");
        assert_eq!(q_items[0].status, "QUARANTINED");
        assert!(Path::new(&q_items[0].quarantine_path).exists());

        let events = db.list_security_events(Some("HIGH"), 10).unwrap();
        assert!(!events.is_empty());
        assert_eq!(events[0].action_taken, "QUARANTINED");

        // 3. Test Restore from quarantine
        let restored = rt.restore_quarantined(q_items[0].id).await.unwrap();
        assert_eq!(restored.status, "RESTORED");
        assert!(monitored_sample.exists());

        // 4. Re-quarantine then test permanent Delete
        let re_det = rt.inspect_and_handle_file(&monitored_sample).await.unwrap();
        assert_eq!(re_det.as_deref(), Some("Kevbean_Safe_AV_Test_File"));
        let q_items2 = db.list_quarantine_items(10).unwrap();
        let deleted = rt.delete_quarantined(q_items2[0].id).unwrap();
        assert_eq!(deleted.status, "DELETED");
        assert!(!Path::new(&deleted.quarantine_path).exists());

        // 5. Verify IOC SHA-256 hash detection on disk
        let ioc_sample = watch_dir.join("ioc_hash_sample.bin");
        let ioc_bytes = b"simulated-malicious-ioc-payload-bytes";
        let ioc_hash = av::sha256_bytes(ioc_bytes);
        std::fs::write(&ioc_sample, ioc_bytes).unwrap();
        {
            let mut av_guard = rt.av.write().await;
            av_guard.replace_ioc_hashes([ioc_hash.clone()].into_iter().collect());
        }
        let ioc_det = rt.inspect_and_handle_file(&ioc_sample).await.unwrap();
        assert!(
            ioc_det.as_deref().unwrap_or("").starts_with("IOC_SHA256_"),
            "IOC SHA-256 hash should be detected and quarantined"
        );
        assert!(!ioc_sample.exists());

        // 6. Verify suspicious process cmdline rule & trusted restic exclusion
        assert!(monitor::evaluate_suspicious_cmdline(
            "vssadmin.exe",
            "vssadmin.exe delete shadows /all /quiet"
        )
        .is_some());
        assert!(rt
            .exclusions
            .is_process_trusted(99999, "restic.exe", "restic.exe backup --use-fs-snapshot"));

        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn port_scan_cve_matching_offline_feed_fallback_and_backup_deferral() {
        let base = std::env::temp_dir().join(format!(
            "kevbean_edr_t3_{}",
            Utc::now().timestamp_nanos_opt().unwrap_or(2)
        ));
        let rules_dir = base.join("rules");
        let quarantine_dir = base.join("quarantine");
        let feeds_dir = base.join("feeds");
        let config_path = base.join("config.toml");
        let db_path = base.join("backup_history.db");
        std::fs::create_dir_all(&base).unwrap();

        let mut cfg = Config {
            repository: RepoConfig {
                path: base.join("repo").to_string_lossy().into_owned(),
                password: "test".into(),
            },
            backup: BackupConfig {
                sources: vec![],
                excludes: vec![],
                use_vss: false,
                vss_fallback: true,
                compression: "auto".into(),
                read_concurrency: 4,
                skip_dev_caches: true,
            },
            schedule: ScheduleConfig::default(),
            security: SecurityConfig {
                enabled: true,
                watch_paths: vec![],
                excluded_paths: vec![],
                trusted_processes: vec![],
                rules_dir: rules_dir.to_string_lossy().into_owned(),
                quarantine_dir: quarantine_dir.to_string_lossy().into_owned(),
                feeds_dir: feeds_dir.to_string_lossy().into_owned(),
                auto_quarantine: true,
                max_scan_file_mb: 16,
                feed_sync_interval_hours: 0,
                feed_urls: crate::config::ThreatFeedUrls {
                    // Intentionally unreachable local port to simulate offline sync
                    cve_url: "http://127.0.0.1:1/offline-cve.json".into(),
                    ioc_url: "http://127.0.0.1:1/offline-ioc.txt".into(),
                },
            },
            update: Default::default(),
            monitor: Default::default(),
            ml: Default::default(),
            retention: Default::default(),
            notifications: Default::default(),
            server: Default::default(),
        };
        let _ = &mut cfg;

        let db = Database::new(&db_path).unwrap();
        let app_state = Arc::new(tokio::sync::Mutex::new(crate::web::AppState::new(
            cfg.clone(),
            db.clone(),
            config_path.clone(),
            db_path.clone(),
            false,
            None,
        )));

        let rt = EdrRuntime::initialize(
            cfg,
            db.clone(),
            &config_path,
            &db_path,
            Some(Arc::clone(&app_state)),
        )
        .unwrap();

        // 1. Offline Threat Feed Sync fallback -> must succeed gracefully with OFFLINE_FALLBACK
        let sync_rep = feeds::sync_threat_feeds(&rt).await.unwrap();
        assert_eq!(sync_rep.cve_status, "OFFLINE_FALLBACK");
        assert_eq!(sync_rep.ioc_status, "OFFLINE_FALLBACK");
        assert!(sync_rep.cve_records >= 10);
        assert!(sync_rep.ioc_records >= 4);
        assert_eq!(db.list_threat_feeds_meta().unwrap().len(), 2);

        // 2. Port & Network Audit -> discovers real OS listening ports & stores in SQLite
        let ports = network::run_port_audit(&db).unwrap();
        assert!(!ports.is_empty(), "Expected at least one listening OS socket");
        let saved_ports = db.list_vuln_findings(Some("PORT"), None, 50).unwrap();
        assert!(!saved_ports.is_empty());

        // 3. CVE version matcher accuracy
        let sample_apps = vec![
            vuln::InstalledApp {
                name: "7-Zip 24.08 (x64)".into(),
                version: "24.08".into(),
                publisher: "Igor Pavlov".into(),
            },
            vuln::InstalledApp {
                name: "7-Zip 24.09 (x64)".into(),
                version: "24.09".into(),
                publisher: "Igor Pavlov".into(),
            },
        ];
        let cve_rules = feeds::load_local_cve_feed(&feeds_dir);
        let cve_hits = vuln::match_apps_against_cves(&sample_apps, &cve_rules);
        assert_eq!(cve_hits.len(), 1);
        assert_eq!(cve_hits[0].identifier, "CVE-2025-0411");

        // 4. Backup-Active Deferral Guard -> heavy scan & feed sync MUST defer while backup runs
        {
            let mut st = app_state.lock().await;
            st.status = AgentStatus::Running;
            st.active_operation = Some(AgentOperation::Backup);
        }
        let deferred = rt.run_scan_mode("full").await.unwrap();
        assert!(
            deferred.deferred_for_backup,
            "Heavy EDR scan must defer while official backup is active"
        );

        let _ = std::fs::remove_dir_all(&base);
    }
}
