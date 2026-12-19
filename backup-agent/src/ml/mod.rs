pub mod backup_ml;
pub mod device_ml;
pub mod features;
pub mod security_ml;

use crate::config::MlConfig;
use crate::db::{
    Database, MlAnomalyRecord, MlFileVerdictRecord, MlForecastRecord, NewMlAnomaly,
    NewMlFileVerdict, NewSecurityEvent,
};
use crate::ml::backup_ml::{compute_smart_backup_recommendations, SmartBackupRecommendations};
use crate::ml::device_ml::{
    compute_ai_health_score, compute_forecasts, evaluate_telemetry_autoencoder_features,
    DeviceAiInsights, HourlyBaselineTracker, MemoryLeakTracker, TelemetryAutoencoder,
};
use crate::ml::security_ml::{
    BehavioralRansomwareGuard, FileAiAnalysis, MalwareStaticClassifier, RansomwareGuardStatus,
};
use crate::system_monitor::DeviceMonitorRuntime;
use anyhow::Result;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{watch, Mutex, RwLock};
use tokio::task::JoinHandle;

const EMBEDDED_AUTOENCODER_ONNX: &[u8] =
    include_bytes!("../../models/telemetry_autoencoder.onnx");
const EMBEDDED_MALWARE_MLP_ONNX: &[u8] = include_bytes!("../../models/malware_static.onnx");

const ANOMALY_LOG_COOLDOWN_SECS: i64 = 300; // 5 minutes cooldown

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MlOverview {
    pub enabled: bool,
    pub config: MlConfig,
    pub autoencoder_model: String,
    pub malware_model: String,
    pub health_score: u8,
    pub health_label: String,
    pub health_summary: String,
    pub anomaly_score: f32,
    pub anomaly_severity: String,
    pub baseline_learning_pct: u8,
    pub ransomware_risk_level: String,
    pub anomalies_24h: usize,
    pub suspicious_files_recent: usize,
    pub memory_leak_count: usize,
}

pub struct MlRuntime {
    db: Database,
    base_dir: PathBuf,
    config: Arc<RwLock<MlConfig>>,
    autoencoder: Arc<RwLock<TelemetryAutoencoder>>,
    malware_clf: Arc<RwLock<MalwareStaticClassifier>>,
    baselines: Arc<Mutex<HourlyBaselineTracker>>,
    leak_tracker: Arc<Mutex<MemoryLeakTracker>>,
    ransomware_guard: Arc<Mutex<BehavioralRansomwareGuard>>,
    latest_device_insights: Arc<RwLock<Option<DeviceAiInsights>>>,
    last_anomaly_log_epoch: Arc<Mutex<i64>>,
}

impl MlRuntime {
    pub fn initialize(
        ml_config: MlConfig,
        db: Database,
        config_path: &Path,
    ) -> Result<Arc<Self>> {
        let cfg = ml_config.normalized();
        let base_dir = config_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));

        let models_dir = resolve_models_dir(&base_dir, &cfg.models_dir);
        let ae_ext = models_dir.join("telemetry_autoencoder.onnx");
        let mal_ext = models_dir.join("malware_static.onnx");

        let autoencoder = TelemetryAutoencoder::load(Some(&ae_ext), EMBEDDED_AUTOENCODER_ONNX)?;
        let malware_clf = MalwareStaticClassifier::load(Some(&mal_ext), EMBEDDED_MALWARE_MLP_ONNX)?;

        let existing_baselines = db.list_ml_hourly_baselines().unwrap_or_default();

        Ok(Arc::new(Self {
            db,
            base_dir,
            config: Arc::new(RwLock::new(cfg)),
            autoencoder: Arc::new(RwLock::new(autoencoder)),
            malware_clf: Arc::new(RwLock::new(malware_clf)),
            baselines: Arc::new(Mutex::new(HourlyBaselineTracker::from_records(
                existing_baselines,
            ))),
            leak_tracker: Arc::new(Mutex::new(MemoryLeakTracker::new())),
            ransomware_guard: Arc::new(Mutex::new(BehavioralRansomwareGuard::new())),
            latest_device_insights: Arc::new(RwLock::new(None)),
            last_anomaly_log_epoch: Arc::new(Mutex::new(0)),
        }))
    }

    pub async fn get_config(&self) -> MlConfig {
        self.config.read().await.clone()
    }

    pub async fn update_config(&self, new_cfg: MlConfig) -> MlConfig {
        let norm = new_cfg.normalized();
        let mut guard = self.config.write().await;
        *guard = norm.clone();
        norm
    }

    pub async fn reload_models(&self) -> Result<(String, String)> {
        let cfg = self.config.read().await.clone();
        let models_dir = resolve_models_dir(&self.base_dir, &cfg.models_dir);
        let ae_ext = models_dir.join("telemetry_autoencoder.onnx");
        let mal_ext = models_dir.join("malware_static.onnx");

        let (ae, mal) = tokio::task::spawn_blocking(move || -> Result<_> {
            let ae = TelemetryAutoencoder::load(Some(&ae_ext), EMBEDDED_AUTOENCODER_ONNX)?;
            let mal = MalwareStaticClassifier::load(Some(&mal_ext), EMBEDDED_MALWARE_MLP_ONNX)?;
            Ok((ae, mal))
        })
        .await??;

        let ae_src = ae.model_source.clone();
        let mal_src = mal.model_source.clone();
        *self.autoencoder.write().await = ae;
        *self.malware_clf.write().await = mal;
        Ok((ae_src, mal_src))
    }

    pub fn start_worker(
        self: &Arc<Self>,
        monitor: Arc<DeviceMonitorRuntime>,
        mut shutdown_rx: watch::Receiver<bool>,
    ) -> JoinHandle<()> {
        let rt = Arc::clone(self);
        tokio::spawn(async move {
            // Let DeviceMonitorRuntime collect its initial sample first
            tokio::time::sleep(Duration::from_secs(4)).await;

            let mut last_forecast_ts = Instant::now() - Duration::from_secs(120);
            let mut last_prune_ts = Instant::now() - Duration::from_secs(1800);
            let mut cached_forecasts: Vec<MlForecastRecord> = rt
                .db
                .list_ml_forecasts()
                .unwrap_or_default();

            loop {
                if *shutdown_rx.borrow() {
                    break;
                }

                let cfg = rt.config.read().await.clone();
                if cfg.enabled {
                    if let Some(snap) = monitor.latest_snapshot().await {
                        // 1. Run ONNX Deep Autoencoder inference
                        let feat = evaluate_telemetry_autoencoder_features(&snap);
                        let (ae_mse, ae_src) = {
                            let ae = rt.autoencoder.read().await;
                            let mse = ae.reconstruction_mse(&feat).unwrap_or(0.0);
                            (mse, ae.model_source.clone())
                        };

                        // 2. Evaluate Hourly Adaptive Baseline & Anomaly Score
                        let (anomaly_eval, updated_baseline) = {
                            let mut tracker = rt.baselines.lock().await;
                            tracker.evaluate_and_update(&snap, ae_mse, &cfg.anomaly_sensitivity)
                        };

                        // Persist updated hourly baseline
                        {
                            let db = rt.db.clone();
                            let b = updated_baseline;
                            let _ = tokio::task::spawn_blocking(move || {
                                let _ = db.upsert_ml_hourly_baseline(&b);
                            })
                            .await;
                        }

                        // Persist anomaly event if UNUSUAL or ANOMALY (with 5-min cooldown)
                        if anomaly_eval.severity != "NORMAL" {
                            let should_log = {
                                let mut last_ep = rt.last_anomaly_log_epoch.lock().await;
                                if snap.ts_epoch - *last_ep >= ANOMALY_LOG_COOLDOWN_SECS {
                                    *last_ep = snap.ts_epoch;
                                    true
                                } else {
                                    false
                                }
                            };
                            if should_log {
                                let db = rt.db.clone();
                                let new_anom = NewMlAnomaly {
                                    timestamp: snap.timestamp.clone(),
                                    ts_epoch: snap.ts_epoch,
                                    score: anomaly_eval.score,
                                    ae_error: anomaly_eval.ae_error,
                                    stat_zscore: anomaly_eval.stat_zscore,
                                    severity: anomaly_eval.severity.clone(),
                                    primary_metric: anomaly_eval.primary_metric.clone(),
                                    explanation: anomaly_eval.explanation.clone(),
                                };
                                let _ = tokio::task::spawn_blocking(move || {
                                    let _ = db.insert_ml_anomaly(&new_anom);
                                })
                                .await;
                            }
                        }

                        // 3. Memory Leak Tracking
                        let leak_suspects = {
                            let mut lt = rt.leak_tracker.lock().await;
                            lt.update_and_detect(&snap)
                        };

                        // 4. Storage & Battery Forecasting (every 60s)
                        if last_forecast_ts.elapsed() >= Duration::from_secs(60) {
                            last_forecast_ts = Instant::now();
                            if let Ok(hist) = monitor.history_points("24h").await {
                                let forecasts = compute_forecasts(&snap, &hist);
                                cached_forecasts = forecasts.clone();
                                let db = rt.db.clone();
                                let _ = tokio::task::spawn_blocking(move || {
                                    for f in forecasts {
                                        let _ = db.upsert_ml_forecast(&f);
                                    }
                                })
                                .await;
                            }
                        }

                        // 5. Composite AI Health Score
                        let (health_score, health_label, health_summary) =
                            compute_ai_health_score(&snap, &anomaly_eval, &leak_suspects);

                        let insights = DeviceAiInsights {
                            timestamp: snap.timestamp.clone(),
                            health_score,
                            health_label,
                            health_summary,
                            anomaly: anomaly_eval,
                            forecasts: cached_forecasts.clone(),
                            memory_leak_suspects: leak_suspects,
                            autoencoder_model_source: ae_src,
                        };
                        *rt.latest_device_insights.write().await = Some(insights);

                        // 6. Periodic pruning of old ML records (>7 days)
                        if last_prune_ts.elapsed() >= Duration::from_secs(1800) {
                            last_prune_ts = Instant::now();
                            let cutoff = Utc::now().timestamp() - 7 * 86_400;
                            let db = rt.db.clone();
                            let _ = tokio::task::spawn_blocking(move || {
                                let _ = db.prune_ml_anomalies_before(cutoff);
                                let _ = db.prune_ml_verdicts_before(cutoff);
                            })
                            .await;
                        }
                    }
                }

                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(10)) => {}
                    res = shutdown_rx.changed() => {
                        if res.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                }
            }
        })
    }

    /// Analyze a file on demand using the ONNX Static Deep MLP classifier and log its verdict.
    pub async fn analyze_file_on_demand(&self, path: PathBuf) -> Result<FileAiAnalysis> {
        let clf = Arc::clone(&self.malware_clf);
        let analysis = {
            let guard = clf.read().await;
            guard.analyze_file(&path)?
        };

        let verdict_row = NewMlFileVerdict {
            timestamp: analysis.timestamp.clone(),
            ts_epoch: analysis.ts_epoch,
            file_path: analysis.file_path.clone(),
            file_size: analysis.file_size,
            entropy: analysis.entropy,
            threat_prob: analysis.threat_prob,
            verdict: analysis.verdict.clone(),
            model_source: analysis.model_source.clone(),
            action_taken: "MANUAL_ANALYZE".to_string(),
            reasons: analysis.reasons.join("; "),
        };
        let db = self.db.clone();
        let _ = tokio::task::spawn_blocking(move || {
            let _ = db.insert_ml_file_verdict(&verdict_row);
        })
        .await;

        Ok(analysis)
    }

    /// Real-time hook called by EDR file watcher for newly created/modified files.
    /// Returns `Some((analysis, should_auto_quarantine))` if the file is suspicious/malicious.
    pub async fn inspect_realtime_file(&self, path: &Path) -> Option<(FileAiAnalysis, bool)> {
        let cfg = self.config.read().await.clone();
        if !cfg.enabled {
            return None;
        }

        let analysis = {
            let guard = self.malware_clf.read().await;
            guard.analyze_file(path).ok()?
        };

        // Feed Behavioral Ransomware Guard sliding window
        let ransom_alert = {
            let mut guard = self.ransomware_guard.lock().await;
            guard.record_event(
                path,
                analysis.entropy,
                analysis.feature_summary.is_known_archive_media,
            )
        };

        if let Some(msg) = ransom_alert {
            let db = self.db.clone();
            let ev = NewSecurityEvent {
                timestamp: Utc::now().to_rfc3339(),
                event_type: "AI_RANSOMWARE_BEHAVIOR".to_string(),
                severity: "CRITICAL".to_string(),
                title: "AI Behavioral Ransomware Guard Alert".to_string(),
                details_json: json!({
                    "trigger_path": analysis.file_path,
                    "entropy": analysis.entropy,
                    "message": msg,
                })
                .to_string(),
                action_taken: "ALERTED".to_string(),
                resolved: false,
            };
            let _ = tokio::task::spawn_blocking(move || {
                let _ = db.insert_security_event(&ev);
            })
            .await;
        }

        if analysis.verdict == "BENIGN" {
            return None;
        }

        let should_quarantine = cfg.ai_edr_mode == "auto_quarantine"
            && analysis.threat_prob >= cfg.ai_quarantine_threshold
            && !analysis.feature_summary.is_known_archive_media;

        let action_taken = if should_quarantine {
            "AUTO_QUARANTINE_REQUESTED"
        } else {
            "ALERTED"
        };

        let verdict_row = NewMlFileVerdict {
            timestamp: analysis.timestamp.clone(),
            ts_epoch: analysis.ts_epoch,
            file_path: analysis.file_path.clone(),
            file_size: analysis.file_size,
            entropy: analysis.entropy,
            threat_prob: analysis.threat_prob,
            verdict: analysis.verdict.clone(),
            model_source: analysis.model_source.clone(),
            action_taken: action_taken.to_string(),
            reasons: analysis.reasons.join("; "),
        };

        let db = self.db.clone();
        let sev = if analysis.verdict == "MALICIOUS" {
            "HIGH"
        } else {
            "MEDIUM"
        };
        let ev = NewSecurityEvent {
            timestamp: analysis.timestamp.clone(),
            event_type: "AI_ZERO_DAY_STATIC".to_string(),
            severity: sev.to_string(),
            title: format!(
                "AI Threat Classifier: {} ({:.0}%)",
                analysis.verdict,
                analysis.threat_prob * 100.0
            ),
            details_json: json!({
                "file_path": analysis.file_path,
                "entropy": analysis.entropy,
                "threat_prob": analysis.threat_prob,
                "reasons": analysis.reasons,
                "model": analysis.model_source,
            })
            .to_string(),
            action_taken: action_taken.to_string(),
            resolved: false,
        };
        let _ = tokio::task::spawn_blocking(move || {
            let _ = db.insert_ml_file_verdict(&verdict_row);
            let _ = db.insert_security_event(&ev);
        })
        .await;

        Some((analysis, should_quarantine))
    }

    pub async fn device_insights(&self) -> (Option<DeviceAiInsights>, Vec<MlAnomalyRecord>) {
        let latest = self.latest_device_insights.read().await.clone();
        let since = Utc::now().timestamp() - 86_400;
        let db = self.db.clone();
        let anomalies = tokio::task::spawn_blocking(move || db.list_ml_anomalies(since, 80))
            .await
            .ok()
            .and_then(|r| r.ok())
            .unwrap_or_default();
        (latest, anomalies)
    }

    pub async fn security_verdicts(&self, limit: i64) -> (Vec<MlFileVerdictRecord>, RansomwareGuardStatus, String) {
        let db = self.db.clone();
        let verdicts = tokio::task::spawn_blocking(move || db.list_ml_file_verdicts(limit))
            .await
            .ok()
            .and_then(|r| r.ok())
            .unwrap_or_default();
        let guard_status = {
            let mut guard = self.ransomware_guard.lock().await;
            guard.status()
        };
        let model_source = self.malware_clf.read().await.model_source.clone();
        (verdicts, guard_status, model_source)
    }

    pub async fn smart_backup_recommendations(
        &self,
        monitor: Option<&DeviceMonitorRuntime>,
        repo_path: &str,
    ) -> SmartBackupRecommendations {
        let baselines = {
            let guard = self.baselines.lock().await;
            guard.all_buckets()
        };
        let cfg = self.config.read().await.clone();
        let db = self.db.clone();
        let jobs = tokio::task::spawn_blocking(move || db.list_jobs(60))
            .await
            .ok()
            .and_then(|r| r.ok())
            .unwrap_or_default();
        let snap = match monitor {
            Some(m) => m.latest_snapshot().await,
            None => None,
        };
        compute_smart_backup_recommendations(
            &baselines,
            &jobs,
            snap.as_ref(),
            repo_path,
            cfg.smart_schedule_defer,
        )
    }

    pub async fn overview(&self) -> MlOverview {
        let cfg = self.config.read().await.clone();
        let ae_model = self.autoencoder.read().await.model_source.clone();
        let mal_model = self.malware_clf.read().await.model_source.clone();
        let (insights, anomalies) = self.device_insights().await;
        let (verdicts, guard_status, _) = self.security_verdicts(50).await;

        let suspicious_recent = verdicts
            .iter()
            .filter(|v| v.verdict == "SUSPICIOUS" || v.verdict == "MALICIOUS")
            .count();

        let (health_score, health_label, health_summary, anom_score, anom_sev, learn_pct, leak_cnt) =
            match insights {
                Some(i) => (
                    i.health_score,
                    i.health_label,
                    i.health_summary,
                    i.anomaly.score,
                    i.anomaly.severity,
                    i.anomaly.learning_progress_pct,
                    i.memory_leak_suspects.len(),
                ),
                None => (
                    100,
                    "LEARNING".to_string(),
                    "Mengumpulkan sampel awal untuk baseline AI...".to_string(),
                    0.0,
                    "NORMAL".to_string(),
                    0,
                    0,
                ),
            };

        MlOverview {
            enabled: cfg.enabled,
            config: cfg,
            autoencoder_model: ae_model,
            malware_model: mal_model,
            health_score,
            health_label,
            health_summary,
            anomaly_score: anom_score,
            anomaly_severity: anom_sev,
            baseline_learning_pct: learn_pct,
            ransomware_risk_level: guard_status.risk_level,
            anomalies_24h: anomalies.len(),
            suspicious_files_recent: suspicious_recent,
            memory_leak_count: leak_cnt,
        }
    }
}

fn resolve_models_dir(base_dir: &Path, configured: &str) -> PathBuf {
    let p = PathBuf::from(configured);
    if p.is_absolute() {
        p
    } else {
        base_dir.join(p)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_onnx_models_load_and_classify_accurately() {
        let ae = TelemetryAutoencoder::load(None, EMBEDDED_AUTOENCODER_ONNX)
            .expect("Embedded telemetry_autoencoder.onnx should load");
        let mse_normal = ae
            .reconstruction_mse(&[0.20, 0.48, 0.05, 0.25, 0.20, 0.30, 0.18, 0.38])
            .unwrap();
        let mse_anomaly = ae
            .reconstruction_mse(&[0.98, 0.96, 0.92, 0.95, 0.98, 0.02, 0.98, 0.96])
            .unwrap();
        assert!(
            mse_anomaly > mse_normal * 2.5,
            "Expected anomaly MSE ({mse_anomaly}) >> normal MSE ({mse_normal})"
        );

        let clf = MalwareStaticClassifier::load(None, EMBEDDED_MALWARE_MLP_ONNX)
            .expect("Embedded malware_static.onnx should load");

        // Benign source code text
        let benign = clf
            .analyze_bytes(
                Path::new("C:/Users/demo/project/main.rs"),
                b"fn main() { println!(\"Hello world from safe Rust code!\"); }\n",
                64,
            )
            .unwrap();
        assert_eq!(benign.verdict, "BENIGN", "Benign Rust file scored {}", benign.threat_prob);

        // Suspicious obfuscated dropper script with double extension in Temp
        let suspicious_payload = b"powershell -enc SQBuAHYAbwBrAGUALQBFAHgAcAByAGUAcwBzAGkAbwBuAA==\nvssadmin delete shadows /all /quiet\nFromBase64String WScript.Shell\n";
        let mal = clf
            .analyze_bytes(
                Path::new("C:/Users/demo/AppData/Local/Temp/invoice.pdf.ps1"),
                suspicious_payload,
                suspicious_payload.len() as u64,
            )
            .unwrap();
        assert!(
            mal.threat_prob >= 0.70,
            "Expected high threat prob for obfuscated dropper, got {}",
            mal.threat_prob
        );
    }
}
