use crate::ml::device_ml::OnnxPlan;
use crate::ml::features::{build_verdict_reasons, extract_file_features, FileFeatureSummary};
use anyhow::{Context, Result};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::File;
use std::io::{Cursor, Read};
use std::path::Path;
use tract_onnx::prelude::*;

const MAX_READ_FOR_AI_BYTES: usize = 512 * 1024; // 512 KB fast static analysis cap

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileAiAnalysis {
    pub timestamp: String,
    pub ts_epoch: i64,
    pub file_path: String,
    pub file_size: u64,
    pub entropy: f32,
    pub threat_prob: f32, // 0.0 .. 1.0
    pub verdict: String,  // "BENIGN" | "SUSPICIOUS" | "MALICIOUS"
    pub model_source: String,
    pub reasons: Vec<String>,
    pub feature_summary: FileFeatureSummary,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RansomwareGuardStatus {
    pub risk_level: String, // "NORMAL" | "ELEVATED" | "CRITICAL"
    pub events_in_window_15s: usize,
    pub high_entropy_files_15s: usize,
    pub avg_entropy_15s: f32,
    pub last_alert_message: Option<String>,
    pub last_alert_timestamp: Option<String>,
}

pub struct MalwareStaticClassifier {
    plan: OnnxPlan,
    pub model_source: String,
}

impl MalwareStaticClassifier {
    pub fn load(external_path: Option<&Path>, embedded_bytes: &[u8]) -> Result<Self> {
        if let Some(p) = external_path {
            if p.exists() {
                if let Ok(plan) = Self::build_plan_from_bytes(&std::fs::read(p)?) {
                    return Ok(Self {
                        plan,
                        model_source: format!("onnx_external ({})", p.display()),
                    });
                }
            }
        }
        let plan = Self::build_plan_from_bytes(embedded_bytes)?;
        Ok(Self {
            plan,
            model_source: "onnx_embedded".to_string(),
        })
    }

    fn build_plan_from_bytes(bytes: &[u8]) -> Result<OnnxPlan> {
        let mut cursor = Cursor::new(bytes);
        let model = tract_onnx::onnx()
            .model_for_read(&mut cursor)?
            .with_input_fact(0, f32::fact([1, 16]).into())?
            .into_optimized()?
            .into_runnable()?;
        Ok(model)
    }

    pub fn predict_features(&self, features: &[f32; 16]) -> Result<f32> {
        let input = tract_ndarray::Array2::from_shape_vec((1, 16), features.to_vec())?;
        let outputs = self.plan.run(tvec!(input.into_tensor().into()))?;
        let prob = outputs[0].to_array_view::<f32>()?[[0, 0]].clamp(0.0, 1.0);
        Ok(prob)
    }

    pub fn analyze_file(&self, path: &Path) -> Result<FileAiAnalysis> {
        let meta = std::fs::metadata(path)
            .with_context(|| format!("Gagal membaca metadata file: {}", path.display()))?;
        let actual_size = meta.len();

        let mut file = File::open(path)
            .with_context(|| format!("Gagal membuka file untuk analisis AI: {}", path.display()))?;
        let to_read = (actual_size as usize).min(MAX_READ_FOR_AI_BYTES);
        let mut buf = vec![0u8; to_read];
        let n = file.read(&mut buf)?;
        buf.truncate(n);

        self.analyze_bytes(path, &buf, actual_size)
    }

    pub fn analyze_bytes(
        &self,
        path: &Path,
        bytes: &[u8],
        actual_size: u64,
    ) -> Result<FileAiAnalysis> {
        let summary = extract_file_features(path, bytes, actual_size);
        let prob = self.predict_features(&summary.features)?;
        let verdict = if prob >= 0.80 {
            "MALICIOUS"
        } else if prob >= 0.55 {
            "SUSPICIOUS"
        } else {
            "BENIGN"
        };
        let reasons = build_verdict_reasons(&summary);
        let now = Utc::now();

        Ok(FileAiAnalysis {
            timestamp: now.to_rfc3339(),
            ts_epoch: now.timestamp(),
            file_path: path.to_string_lossy().to_string(),
            file_size: actual_size,
            entropy: (summary.entropy_total * 100.0).round() / 100.0,
            threat_prob: (prob * 10000.0).round() / 10000.0,
            verdict: verdict.to_string(),
            model_source: self.model_source.clone(),
            reasons,
            feature_summary: summary,
        })
    }
}

struct WindowEvent {
    ts_epoch: i64,
    path: String,
    ext: String,
    entropy: f32,
    is_known_archive_media: bool,
}

pub struct BehavioralRansomwareGuard {
    window: VecDeque<WindowEvent>,
    last_alert_epoch: i64,
    last_alert_message: Option<String>,
    last_alert_timestamp: Option<String>,
}

impl BehavioralRansomwareGuard {
    pub fn new() -> Self {
        Self {
            window: VecDeque::with_capacity(256),
            last_alert_epoch: 0,
            last_alert_message: None,
            last_alert_timestamp: None,
        }
    }

    /// Records a real-time file modification event and returns `Some(alert_message)` if
    /// ransomware-like burst encryption behavior is detected (with 60s alert cooldown).
    pub fn record_event(
        &mut self,
        path: &Path,
        entropy: f32,
        is_known_archive_media: bool,
    ) -> Option<String> {
        let now = Utc::now();
        let ts = now.timestamp();
        let ext = path
            .extension()
            .map(|e| e.to_string_lossy().to_lowercase())
            .unwrap_or_default();

        self.window.push_back(WindowEvent {
            ts_epoch: ts,
            path: path.to_string_lossy().to_string(),
            ext,
            entropy,
            is_known_archive_media,
        });
        self.prune(ts);

        // Evaluate burst behavior over 15-second sliding window
        let mut distinct_non_archive: HashSet<&str> = HashSet::new();
        let mut high_ent_files: HashSet<&str> = HashSet::new();
        let mut ransom_ext_counts: HashMap<&str, usize> = HashMap::new();
        let mut ent_sum = 0.0_f32;
        let mut ent_cnt = 0usize;

        let suspect_ransom_exts = [
            "locked", "crypted", "encrypted", "enc", "crypt", "ransom", "lockbit", "blackcat",
            "akira", "wannacry", "wncry", "ryuk", "maze",
        ];

        for ev in &self.window {
            if !ev.is_known_archive_media {
                distinct_non_archive.insert(&ev.path);
                ent_sum += ev.entropy;
                ent_cnt += 1;
                if ev.entropy >= 7.40 {
                    high_ent_files.insert(&ev.path);
                }
            }
            if suspect_ransom_exts.contains(&ev.ext.as_str()) {
                *ransom_ext_counts.entry(&ev.ext).or_insert(0) += 1;
            }
        }

        let avg_ent = if ent_cnt > 0 { ent_sum / ent_cnt as f32 } else { 0.0 };

        let mut alert_msg = None;
        if let Some((&ext_name, &cnt)) = ransom_ext_counts.iter().find(|(_, &c)| c >= 6) {
            alert_msg = Some(format!(
                "AI Ransomware Guard: Terdeteksi {cnt} file ditulis cepat dengan ekstensi mencurigakan '.{ext_name}' dalam 15 detik!"
            ));
        } else if distinct_non_archive.len() >= 14 && high_ent_files.len() >= 10 && avg_ent >= 7.35 {
            alert_msg = Some(format!(
                "AI Ransomware Guard: Terdeteksi lonjakan enkripsi massal ({} file ber-entropi tinggi ≥7.4, rata-rata {:.2}/8.0) dalam 15 detik!",
                high_ent_files.len(),
                avg_ent
            ));
        }

        if let Some(msg) = alert_msg {
            if ts - self.last_alert_epoch >= 60 {
                self.last_alert_epoch = ts;
                self.last_alert_message = Some(msg.clone());
                self.last_alert_timestamp = Some(now.to_rfc3339());
                return Some(msg);
            }
        }

        None
    }

    pub fn status(&mut self) -> RansomwareGuardStatus {
        let now = Utc::now().timestamp();
        self.prune(now);

        let mut high_ent = 0usize;
        let mut ent_sum = 0.0_f32;
        let mut cnt = 0usize;
        for ev in &self.window {
            if !ev.is_known_archive_media {
                ent_sum += ev.entropy;
                cnt += 1;
                if ev.entropy >= 7.40 {
                    high_ent += 1;
                }
            }
        }
        let avg_ent = if cnt > 0 { ent_sum / cnt as f32 } else { 0.0 };
        let recent_alert = self.last_alert_epoch > 0 && (now - self.last_alert_epoch) < 300;

        let risk_level = if recent_alert || high_ent >= 10 {
            "CRITICAL"
        } else if high_ent >= 4 {
            "ELEVATED"
        } else {
            "NORMAL"
        };

        RansomwareGuardStatus {
            risk_level: risk_level.to_string(),
            events_in_window_15s: self.window.len(),
            high_entropy_files_15s: high_ent,
            avg_entropy_15s: (avg_ent * 100.0).round() / 100.0,
            last_alert_message: self.last_alert_message.clone(),
            last_alert_timestamp: self.last_alert_timestamp.clone(),
        }
    }

    fn prune(&mut self, now_ts: i64) {
        while let Some(front) = self.window.front() {
            if now_ts - front.ts_epoch > 15 {
                self.window.pop_front();
            } else {
                break;
            }
        }
    }
}
