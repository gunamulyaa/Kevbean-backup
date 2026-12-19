use crate::db::{DeviceMetricPoint, MlForecastRecord, MlHourlyBaselineRecord};
use crate::ml::features::extract_telemetry_features;
use crate::system_monitor::DeviceSnapshot;
use anyhow::Result;
use chrono::{Local, Timelike, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::io::Cursor;
use std::path::Path;
use tract_onnx::prelude::*;

pub type OnnxPlan = SimplePlan<TypedFact, Box<dyn TypedOp>, Graph<TypedFact, Box<dyn TypedOp>>>;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnomalyEvaluation {
    pub score: f32,        // 0..100
    pub ae_error: f32,     // Deep Autoencoder MSE
    pub stat_zscore: f32,  // Max hourly Z-score
    pub severity: String,  // "NORMAL" | "UNUSUAL" | "ANOMALY"
    pub primary_metric: String,
    pub explanation: String,
    pub learning_progress_pct: u8,
    pub baseline_ready: bool,
    pub hour: u8,
    pub expected_cpu_pct: Option<f32>,
    pub expected_ram_pct: Option<f32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryLeakSuspect {
    pub pid: u32,
    pub name: String,
    pub current_bytes: u64,
    pub growth_mb_per_hour: f32,
    pub net_growth_mb: f32,
    pub r_squared: f32,
    pub samples: usize,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceAiInsights {
    pub timestamp: String,
    pub health_score: u8,
    pub health_label: String, // "OPTIMAL" | "GOOD" | "DEGRADED" | "CRITICAL"
    pub health_summary: String,
    pub anomaly: AnomalyEvaluation,
    pub forecasts: Vec<MlForecastRecord>,
    pub memory_leak_suspects: Vec<MemoryLeakSuspect>,
    pub autoencoder_model_source: String,
}

pub struct TelemetryAutoencoder {
    plan: OnnxPlan,
    pub model_source: String,
}

impl TelemetryAutoencoder {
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
            .with_input_fact(0, f32::fact([1, 8]).into())?
            .into_optimized()?
            .into_runnable()?;
        Ok(model)
    }

    /// Runs the Deep Autoencoder and returns reconstruction MSE (`0.0 .. ~0.5`).
    pub fn reconstruction_mse(&self, features: &[f32; 8]) -> Result<f32> {
        let input = tract_ndarray::Array2::from_shape_vec((1, 8), features.to_vec())?;
        let outputs = self.plan.run(tvec!(input.into_tensor().into()))?;
        let recon = outputs[0].to_array_view::<f32>()?;
        let mut mse = 0.0_f32;
        for (i, &orig) in features.iter().enumerate() {
            let diff = orig - recon[[0, i]];
            mse += diff * diff;
        }
        Ok((mse / 8.0).max(0.0))
    }
}

pub struct HourlyBaselineTracker {
    buckets: HashMap<u8, MlHourlyBaselineRecord>,
}

impl HourlyBaselineTracker {
    pub fn from_records(records: Vec<MlHourlyBaselineRecord>) -> Self {
        let mut buckets = HashMap::new();
        for r in records {
            buckets.insert(r.hour % 24, r);
        }
        Self { buckets }
    }

    pub fn all_buckets(&self) -> Vec<MlHourlyBaselineRecord> {
        let mut out = Vec::with_capacity(24);
        for h in 0..24u8 {
            if let Some(rec) = self.buckets.get(&h) {
                out.push(rec.clone());
            } else {
                out.push(MlHourlyBaselineRecord {
                    hour: h,
                    sample_count: 0,
                    cpu_mean: 0.0,
                    cpu_var: 25.0,
                    ram_mean: 0.0,
                    ram_var: 25.0,
                    disk_io_log_mean: 0.0,
                    disk_io_log_var: 1.0,
                    net_log_mean: 0.0,
                    net_log_var: 1.0,
                    ac_plugged_ratio: 0.5,
                    updated_at: String::new(),
                });
            }
        }
        out
    }

    pub fn evaluate_and_update(
        &mut self,
        snap: &DeviceSnapshot,
        ae_mse: f32,
        sensitivity: &str,
    ) -> (AnomalyEvaluation, MlHourlyBaselineRecord) {
        let hour = Local::now().hour().min(23) as u8;
        let cpu = snap.cpu.total_usage_pct as f64;
        let ram = snap.memory.usage_pct as f64;
        let disk_io_log = (1.0 + (snap.disk_io.read_bps + snap.disk_io.write_bps) as f64).ln();
        let net_log = (1.0 + (snap.network.rx_bps + snap.network.tx_bps) as f64).ln();
        let ac_val = match snap.battery.ac_plugged {
            Some(true) => 1.0,
            Some(false) => 0.0,
            None => {
                if snap.battery.present { 0.5 } else { 1.0 }
            }
        };

        let now_str = Utc::now().to_rfc3339();
        let rec = self.buckets.entry(hour).or_insert_with(|| MlHourlyBaselineRecord {
            hour,
            sample_count: 0,
            cpu_mean: cpu,
            cpu_var: 64.0,
            ram_mean: ram,
            ram_var: 36.0,
            disk_io_log_mean: disk_io_log,
            disk_io_log_var: 2.25,
            net_log_mean: net_log,
            net_log_var: 2.25,
            ac_plugged_ratio: ac_val,
            updated_at: now_str.clone(),
        });

        // Compute statistical deviation BEFORE updating baseline with current point
        let min_warmup = 12_i64;
        let baseline_ready = rec.sample_count >= min_warmup;
        let learning_progress_pct = ((rec.sample_count.min(min_warmup) * 100) / min_warmup) as u8;

        let cpu_std = rec.cpu_var.max(25.0).sqrt();
        let ram_std = rec.ram_var.max(16.0).sqrt();
        let disk_std = rec.disk_io_log_var.max(1.0).sqrt();
        let net_std = rec.net_log_var.max(1.0).sqrt();

        let z_cpu = if baseline_ready { ((cpu - rec.cpu_mean) / cpu_std).max(0.0) } else { 0.0 };
        let z_ram = if baseline_ready { ((ram - rec.ram_mean) / ram_std).max(0.0) } else { 0.0 };
        let z_disk = if baseline_ready { ((disk_io_log - rec.disk_io_log_mean) / disk_std).max(0.0) } else { 0.0 };
        let z_net = if baseline_ready { ((net_log - rec.net_log_mean) / net_std).max(0.0) } else { 0.0 };

        let metrics_z = [
            ("CPU", z_cpu),
            ("RAM", z_ram),
            ("Disk I/O", z_disk),
            ("Network", z_net),
        ];
        let (mut primary_metric, max_z) = metrics_z
            .iter()
            .copied()
            .max_by(|a, b| a.1.partial_cmp(&b.1).unwrap_or(std::cmp::Ordering::Equal))
            .unwrap_or(("CPU", 0.0));

        // Combine Deep Autoencoder MSE (typically <0.025 normal, >0.055 anomalous) + hourly Z-score
        let ae_score = ((ae_mse - 0.015).max(0.0) / 0.075 * 100.0).clamp(0.0, 100.0);
        let stat_score = (((max_z as f32) - 1.2).max(0.0) / 3.0 * 100.0).clamp(0.0, 100.0);

        let combined_score = if baseline_ready {
            (0.55 * ae_score + 0.45 * stat_score).clamp(0.0, 100.0)
        } else {
            // During hourly cold-start, rely conservatively on the pretrained Deep Autoencoder
            (ae_score * 0.80).clamp(0.0, 100.0)
        };

        let (unusual_cut, anomaly_cut) = match sensitivity {
            "high" => (38.0_f32, 62.0_f32),
            "low" => (60.0_f32, 82.0_f32),
            _ => (48.0_f32, 72.0_f32),
        };

        let severity = if combined_score >= anomaly_cut {
            "ANOMALY"
        } else if combined_score >= unusual_cut {
            "UNUSUAL"
        } else {
            "NORMAL"
        };

        if !baseline_ready && ae_score >= unusual_cut {
            primary_metric = if snap.cpu.total_usage_pct >= 75.0 {
                "CPU"
            } else if snap.memory.usage_pct >= 80.0 {
                "RAM"
            } else if snap.disk_io.write_bps + snap.disk_io.read_bps > 80_000_000 {
                "Disk I/O"
            } else {
                "Multi-Metric"
            };
        }

        let explanation = if severity == "NORMAL" {
            if baseline_ready {
                format!(
                    "Pola sistem normal untuk jam {:02}:00 (CPU {:.1}% vs baseline {:.1}%, Autoencoder MSE {:.4}).",
                    hour, cpu, rec.cpu_mean, ae_mse
                )
            } else {
                format!(
                    "Mempelajari baseline jam {:02}:00 ({learning_progress_pct}%). Autoencoder MSE normal ({ae_mse:.4}).",
                    hour
                )
            }
        } else if baseline_ready {
            match primary_metric {
                "CPU" => format!(
                    "Lonjakan CPU tidak biasa pada jam {:02}:00 ({:.1}% vs pola normal {:.1}% ± {:.1}%, Z={:.1}, AE MSE={:.4}).",
                    hour, cpu, rec.cpu_mean, cpu_std, z_cpu, ae_mse
                ),
                "RAM" => format!(
                    "Penggunaan RAM menyimpang pada jam {:02}:00 ({:.1}% vs pola normal {:.1}% ± {:.1}%, Z={:.1}, AE MSE={:.4}).",
                    hour, ram, rec.ram_mean, ram_std, z_ram, ae_mse
                ),
                "Disk I/O" => format!(
                    "Aktivitas baca/tulis Disk I/O tidak wajar pada jam {:02}:00 (Z={:.1}, AE MSE={:.4}).",
                    hour, z_disk, ae_mse
                ),
                _ => format!(
                    "Lonjakan trafik Network tidak biasa pada jam {:02}:00 (Z={:.1}, AE MSE={:.4}).",
                    hour, z_net, ae_mse
                ),
            }
        } else {
            format!(
                "Deep Autoencoder mendeteksi kombinasi beban tidak normal pada {} (MSE={:.4}, skor {:.0}/100).",
                primary_metric, ae_mse, combined_score
            )
        };

        let expected_cpu = if rec.sample_count > 0 { Some(rec.cpu_mean as f32) } else { None };
        let expected_ram = if rec.sample_count > 0 { Some(rec.ram_mean as f32) } else { None };

        // Online EWMA update (freeze/dampen alpha during extreme anomalies to avoid polluting baseline)
        let alpha = if rec.sample_count < 20 {
            1.0 / (rec.sample_count as f64 + 1.0)
        } else if severity == "ANOMALY" {
            0.008
        } else {
            0.04
        };

        let upd = |mean: &mut f64, var: &mut f64, x: f64| {
            let diff = x - *mean;
            *mean += alpha * diff;
            *var = (1.0 - alpha) * (*var + alpha * diff * diff);
        };

        if rec.sample_count == 0 {
            rec.cpu_mean = cpu;
            rec.ram_mean = ram;
            rec.disk_io_log_mean = disk_io_log;
            rec.net_log_mean = net_log;
            rec.ac_plugged_ratio = ac_val;
        } else {
            upd(&mut rec.cpu_mean, &mut rec.cpu_var, cpu);
            upd(&mut rec.ram_mean, &mut rec.ram_var, ram);
            upd(&mut rec.disk_io_log_mean, &mut rec.disk_io_log_var, disk_io_log);
            upd(&mut rec.net_log_mean, &mut rec.net_log_var, net_log);
            rec.ac_plugged_ratio = (1.0 - alpha) * rec.ac_plugged_ratio + alpha * ac_val;
        }
        rec.sample_count += 1;
        rec.updated_at = now_str;

        let eval = AnomalyEvaluation {
            score: (combined_score * 10.0).round() / 10.0,
            ae_error: (ae_mse * 10000.0).round() / 10000.0,
            stat_zscore: (max_z as f32 * 100.0).round() / 100.0,
            severity: severity.to_string(),
            primary_metric: primary_metric.to_string(),
            explanation,
            learning_progress_pct,
            baseline_ready,
            hour,
            expected_cpu_pct: expected_cpu.map(|v| (v * 10.0).round() / 10.0),
            expected_ram_pct: expected_ram.map(|v| (v * 10.0).round() / 10.0),
        };

        (eval, rec.clone())
    }
}

pub struct MemoryLeakTracker {
    /// pid -> (name, deque of (ts_epoch, memory_bytes))
    series: HashMap<u32, (String, VecDeque<(i64, u64)>)>,
}

impl MemoryLeakTracker {
    pub fn new() -> Self {
        Self {
            series: HashMap::new(),
        }
    }

    pub fn update_and_detect(&mut self, snap: &DeviceSnapshot) -> Vec<MemoryLeakSuspect> {
        let ts = snap.ts_epoch;
        let mut active_pids = std::collections::HashSet::new();

        for proc_ in &snap.top_processes {
            active_pids.insert(proc_.pid);
            let entry = self
                .series
                .entry(proc_.pid)
                .or_insert_with(|| (proc_.name.clone(), VecDeque::with_capacity(64)));
            entry.0 = proc_.name.clone();
            if entry.1.len() >= 60 {
                entry.1.pop_front();
            }
            entry.1.push_back((ts, proc_.memory_bytes));
        }

        // Prune dead processes
        self.series.retain(|pid, _| active_pids.contains(pid));

        let mut suspects = Vec::new();
        for (&pid, (name, pts)) in &self.series {
            if pts.len() < 10 {
                continue;
            }
            let first = pts.front().unwrap();
            let last = pts.back().unwrap();
            let span_secs = (last.0 - first.0).max(1) as f64;
            if span_secs < 120.0 {
                continue;
            }

            let net_growth_bytes = last.1 as f64 - first.1 as f64;
            let net_growth_mb = net_growth_bytes / (1024.0 * 1024.0);
            if net_growth_mb < 20.0 {
                continue;
            }

            // Linear regression y (MB) vs x (hours since first sample)
            let t0 = first.0 as f64;
            let n = pts.len() as f64;
            let mut sx = 0.0;
            let mut sy = 0.0;
            for &(t, mem) in pts {
                sx += (t as f64 - t0) / 3600.0;
                sy += mem as f64 / (1024.0 * 1024.0);
            }
            let mx = sx / n;
            let my = sy / n;
            let mut sxx = 0.0;
            let mut sxy = 0.0;
            let mut syy = 0.0;
            for &(t, mem) in pts {
                let dx = ((t as f64 - t0) / 3600.0) - mx;
                let dy = (mem as f64 / (1024.0 * 1024.0)) - my;
                sxx += dx * dx;
                sxy += dx * dy;
                syy += dy * dy;
            }
            if sxx <= 1e-9 || syy <= 1e-9 {
                continue;
            }
            let slope_mb_per_hr = sxy / sxx;
            let r2 = (sxy * sxy) / (sxx * syy);

            if slope_mb_per_hr >= 30.0 && r2 >= 0.80 {
                suspects.push(MemoryLeakSuspect {
                    pid,
                    name: name.clone(),
                    current_bytes: last.1,
                    growth_mb_per_hour: (slope_mb_per_hr as f32 * 10.0).round() / 10.0,
                    net_growth_mb: (net_growth_mb as f32 * 10.0).round() / 10.0,
                    r_squared: (r2 as f32 * 100.0).round() / 100.0,
                    samples: pts.len(),
                    reason: format!(
                        "RAM naik konsisten +{:.1} MB/jam (R²={:.2}, naik +{:.1} MB dalam {:.0} mnt).",
                        slope_mb_per_hr,
                        r2,
                        net_growth_mb,
                        span_secs / 60.0
                    ),
                });
            }
        }

        suspects.sort_by(|a, b| {
            b.growth_mb_per_hour
                .partial_cmp(&a.growth_mb_per_hour)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        suspects.truncate(5);
        suspects
    }
}

/// Computes Storage & Battery Forecasts from historical time-series points + live snapshot.
pub fn compute_forecasts(
    snap: &DeviceSnapshot,
    history: &[DeviceMetricPoint],
) -> Vec<MlForecastRecord> {
    let now_str = Utc::now().to_rfc3339();
    let mut out = Vec::new();

    // 1. Storage (ROM) growth forecast based on max disk % trend
    if let Some(max_disk) = snap
        .disks
        .iter()
        .max_by(|a, b| a.usage_pct.partial_cmp(&b.usage_pct).unwrap_or(std::cmp::Ordering::Equal))
    {
        let current_pct = max_disk.usage_pct as f64;
        let slope_pct_per_day = if history.len() >= 6 {
            linear_slope_per_day(
                history
                    .iter()
                    .map(|p| (p.ts_epoch as f64, p.disk_max_pct as f64)),
            )
        } else {
            0.0
        };

        let days_to_95 = if current_pct >= 95.0 {
            Some(0.0)
        } else if slope_pct_per_day > 0.05 {
            Some(((95.0 - current_pct) / slope_pct_per_day).min(3650.0))
        } else {
            None
        };

        let gb_per_day = (slope_pct_per_day / 100.0) * (max_disk.total_bytes as f64 / 1_073_741_824.0);
        let summary = match days_to_95 {
            Some(d) if d <= 0.1 => format!(
                "Drive {} sudah melewati 95% ({:.1}%) — segera bersihkan ruang disk.",
                max_disk.mount_point, current_pct
            ),
            Some(d) => format!(
                "Drive {} ({:.1}%) diperkirakan menyentuh 95% dalam ~{:.0} hari ({:+.2} GB/hari).",
                max_disk.mount_point, current_pct, d, gb_per_day
            ),
            None => format!(
                "Drive {} stabil di {:.1}% (tidak ada lonjakan pertumbuhan penyimpanan signifikan).",
                max_disk.mount_point, current_pct
            ),
        };

        out.push(MlForecastRecord {
            id: 0,
            timestamp: now_str.clone(),
            target_key: format!("disk:{}", max_disk.mount_point),
            metric_label: format!("Storage Forecast ({})", max_disk.mount_point),
            current_value: (current_pct * 10.0).round() / 10.0,
            daily_slope: (slope_pct_per_day * 100.0).round() / 100.0,
            days_to_critical: days_to_95.map(|d| (d * 10.0).round() / 10.0),
            summary,
        });
    }

    // 2. Battery drain rate / health forecast (for laptops)
    if snap.battery.present {
        if let Some(pct) = snap.battery.charge_pct {
            // Check recent discharging points to estimate %/hour drain
            let discharge_pts: Vec<(f64, f64)> = history
                .iter()
                .rev()
                .take(40)
                .filter(|p| p.battery_charging == Some(false) && p.battery_pct.is_some())
                .map(|p| (p.ts_epoch as f64, p.battery_pct.unwrap() as f64))
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect();

            let drain_pct_per_day = if discharge_pts.len() >= 4 {
                linear_slope_per_day(discharge_pts.into_iter())
            } else {
                0.0
            };
            let drain_pct_per_hr = (-drain_pct_per_day / 24.0).max(0.0);

            let hours_left = if snap.battery.ac_plugged == Some(false) && drain_pct_per_hr > 0.5 {
                Some(((pct as f64 - 10.0).max(0.0)) / drain_pct_per_hr)
            } else {
                None
            };

            let summary = if snap.battery.ac_plugged == Some(true) {
                let health_note = snap
                    .battery
                    .health_pct
                    .map(|h| format!(" · Battery Health {:.1}%", h))
                    .unwrap_or_default();
                format!("Sedang terhubung charger ({:.0}%){health_note}.", pct)
            } else if let Some(hrs) = hours_left {
                format!(
                    "Laju baterai -{:.1}%/jam — diperkirakan mencapai 10% dalam ~{:.1} jam.",
                    drain_pct_per_hr, hrs
                )
            } else {
                format!(
                    "Baterai {:.0}% ({}). Mengumpulkan sampel pengurasan untuk proyeksi akurat.",
                    pct, snap.battery.state
                )
            };

            out.push(MlForecastRecord {
                id: 0,
                timestamp: now_str,
                target_key: "battery:drain".to_string(),
                metric_label: "Proyeksi Baterai Laptop".to_string(),
                current_value: pct as f64,
                daily_slope: (-drain_pct_per_hr * 10.0).round() / 10.0, // stored as %/hr drain indicator
                days_to_critical: hours_left.map(|h| (h / 24.0 * 100.0).round() / 100.0),
                summary,
            });
        }
    }

    out
}

fn linear_slope_per_day<I: Iterator<Item = (f64, f64)>>(iter: I) -> f64 {
    let pts: Vec<(f64, f64)> = iter.collect();
    if pts.len() < 2 {
        return 0.0;
    }
    let t0 = pts[0].0;
    let span = pts.last().unwrap().0 - t0;
    if span < 300.0 {
        // Require at least 5 minutes span to avoid noisy micro-slopes
        return 0.0;
    }
    let n = pts.len() as f64;
    let mut sx = 0.0;
    let mut sy = 0.0;
    for &(t, y) in &pts {
        sx += (t - t0) / 86_400.0;
        sy += y;
    }
    let mx = sx / n;
    let my = sy / n;
    let mut sxx = 0.0;
    let mut sxy = 0.0;
    for &(t, y) in &pts {
        let dx = ((t - t0) / 86_400.0) - mx;
        let dy = y - my;
        sxx += dx * dx;
        sxy += dx * dy;
    }
    if sxx <= 1e-12 {
        0.0
    } else {
        sxy / sxx
    }
}

pub fn compute_ai_health_score(
    snap: &DeviceSnapshot,
    anomaly: &AnomalyEvaluation,
    leak_suspects: &[MemoryLeakSuspect],
) -> (u8, String, String) {
    let mut score: f32 = 100.0;

    // 1. Penalty from threshold alerts
    let crit_cnt = snap
        .active_alerts
        .iter()
        .filter(|a| a.severity == "CRITICAL")
        .count() as f32;
    let warn_cnt = snap
        .active_alerts
        .iter()
        .filter(|a| a.severity == "WARNING")
        .count() as f32;
    score -= crit_cnt * 22.0 + warn_cnt * 10.0;

    // 2. Penalty from AI anomaly score
    if anomaly.severity == "ANOMALY" {
        score -= 18.0;
    } else if anomaly.severity == "UNUSUAL" {
        score -= 8.0;
    }

    // 3. Penalty from memory leak suspects
    score -= (leak_suspects.len() as f32) * 8.0;

    // 4. Gentle resource headroom deductions
    if snap.memory.usage_pct > 85.0 {
        score -= 6.0;
    }
    if snap.cpu.total_usage_pct > 85.0 {
        score -= 6.0;
    }

    let final_score = score.clamp(0.0, 100.0).round() as u8;
    let label = if final_score >= 85 {
        "OPTIMAL"
    } else if final_score >= 65 {
        "GOOD"
    } else if final_score >= 40 {
        "DEGRADED"
    } else {
        "CRITICAL"
    };

    let summary = if final_score >= 85 {
        "Kondisi perangkat optimal — tidak ada anomali AI, kebocoran memori, maupun beban kritis.".to_string()
    } else if !leak_suspects.is_empty() {
        format!(
            "Terdeteksi {} proses berindikasi memory leak ({}). {}",
            leak_suspects.len(),
            leak_suspects[0].name,
            anomaly.explanation
        )
    } else if anomaly.severity != "NORMAL" {
        anomaly.explanation.clone()
    } else if let Some(first_alert) = snap.active_alerts.first() {
        first_alert.message.clone()
    } else {
        "Beban perangkat agak tinggi, pantau penggunaan CPU/RAM secara berkala.".to_string()
    };

    (final_score, label.to_string(), summary)
}

pub fn evaluate_telemetry_autoencoder_features(snap: &DeviceSnapshot) -> [f32; 8] {
    extract_telemetry_features(snap)
}
