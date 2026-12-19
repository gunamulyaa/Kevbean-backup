use crate::db::{BackupJob, MlHourlyBaselineRecord};
use crate::system_monitor::DeviceSnapshot;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HourlyIdleSlot {
    pub hour: u8,
    pub label: String, // "00:00", "01:00", ...
    pub idle_score: u8, // 0..100 (higher = better time to run backup)
    pub avg_cpu_pct: f32,
    pub avg_ram_pct: f32,
    pub ac_plugged_pct: u8,
    pub sample_count: i64,
    pub observed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecommendedBackupWindow {
    pub rank: u8,
    pub time_hhmm: String, // e.g. "02:00"
    pub idle_score: u8,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupGrowthForecast {
    pub completed_jobs_analyzed: usize,
    pub predicted_next_duration_secs: Option<f64>,
    pub predicted_next_added_bytes: Option<u64>,
    pub estimated_monthly_growth_bytes: Option<u64>,
    pub repo_drive_mount: Option<String>,
    pub repo_drive_free_bytes: Option<u64>,
    pub estimated_months_until_repo_full: Option<f64>,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SmartDeferralAdvice {
    pub should_defer_now: bool,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SmartBackupRecommendations {
    pub hourly_heatmap: Vec<HourlyIdleSlot>,
    pub top_windows: Vec<RecommendedBackupWindow>,
    pub forecast: BackupGrowthForecast,
    pub deferral_now: SmartDeferralAdvice,
}

/// Computes the 24-hour Idle-Window Heatmap, Top-3 Recommended Backup Hours,
/// Backup Duration/Repo Growth Forecast, and Real-time Deferral Advice.
pub fn compute_smart_backup_recommendations(
    baselines: &[MlHourlyBaselineRecord],
    jobs: &[BackupJob],
    latest_snap: Option<&DeviceSnapshot>,
    repo_path: &str,
    smart_defer_enabled: bool,
) -> SmartBackupRecommendations {
    // 1. 24-Hour Idle Heatmap (blending observed hourly ML baselines with gentle nocturnal priors when unobserved)
    let mut slots = Vec::with_capacity(24);
    for h in 0..24u8 {
        let rec = baselines.iter().find(|b| b.hour == h);
        let (observed, sample_count, cpu_mean, ram_mean, disk_log, ac_ratio) = match rec {
            Some(r) if r.sample_count > 0 => (
                true,
                r.sample_count,
                r.cpu_mean as f32,
                r.ram_mean as f32,
                r.disk_io_log_mean as f32,
                r.ac_plugged_ratio as f32,
            ),
            _ => {
                // Sensible prior for unobserved hours (late night tends to be quieter than daytime)
                let prior_cpu = match h {
                    0..=5 => 12.0,
                    6..=8 => 28.0,
                    9..=17 => 45.0,
                    18..=21 => 35.0,
                    _ => 18.0,
                };
                let prior_ac = match h {
                    0..=6 | 21..=23 => 0.85,
                    _ => 0.65,
                };
                (false, 0, prior_cpu, 45.0, 8.0, prior_ac)
            }
        };

        // Idle score formula (0..100): rewards low CPU, low disk I/O, headroom RAM, and AC power plugged in
        let cpu_factor = (1.0 - (cpu_mean / 100.0).clamp(0.0, 1.0)) * 55.0;
        let disk_factor = (1.0 - (disk_log / 20.0).clamp(0.0, 1.0)) * 20.0;
        let ram_factor = (1.0 - (ram_mean / 100.0).clamp(0.0, 1.0)) * 10.0;
        let ac_factor = ac_ratio.clamp(0.0, 1.0) * 15.0;
        let idle_score = (cpu_factor + disk_factor + ram_factor + ac_factor)
            .clamp(0.0, 100.0)
            .round() as u8;

        slots.push(HourlyIdleSlot {
            hour: h,
            label: format!("{h:02}:00"),
            idle_score,
            avg_cpu_pct: (cpu_mean * 10.0).round() / 10.0,
            avg_ram_pct: (ram_mean * 10.0).round() / 10.0,
            ac_plugged_pct: (ac_ratio.clamp(0.0, 1.0) * 100.0).round() as u8,
            sample_count,
            observed,
        });
    }

    // 2. Top-3 non-adjacent recommended hours (at least 2 hours apart)
    let mut ranked = slots.clone();
    ranked.sort_by(|a, b| {
        b.idle_score
            .cmp(&a.idle_score)
            .then_with(|| b.observed.cmp(&a.observed))
            .then_with(|| a.hour.cmp(&b.hour))
    });

    let mut top_windows = Vec::new();
    for slot in ranked {
        if top_windows.len() >= 3 {
            break;
        }
        let too_close = top_windows.iter().any(|w: &RecommendedBackupWindow| {
            let wh: i32 = w.time_hhmm[..2].parse().unwrap_or(0);
            let diff = (wh - slot.hour as i32).abs();
            diff < 2 || diff > 22
        });
        if too_close {
            continue;
        }
        let source_note = if slot.observed {
            format!(
                "Berdasarkan {} sampel lokal (rata-rata CPU {:.0}%, AC {}%)",
                slot.sample_count, slot.avg_cpu_pct, slot.ac_plugged_pct
            )
        } else {
            "Rekomendasi awal (belum ada data historis pada jam ini)".to_string()
        };
        top_windows.push(RecommendedBackupWindow {
            rank: (top_windows.len() + 1) as u8,
            time_hhmm: format!("{:02}:00", slot.hour),
            idle_score: slot.idle_score,
            reason: source_note,
        });
    }

    // 3. Backup Duration & Repo Growth Forecast from historical `backup_jobs`
    let forecast = compute_backup_growth_forecast(jobs, latest_snap, repo_path);

    // 4. Real-time Smart Deferral Advice
    let deferral_now = evaluate_deferral_now(latest_snap, smart_defer_enabled);

    SmartBackupRecommendations {
        hourly_heatmap: slots,
        top_windows,
        forecast,
        deferral_now,
    }
}

fn compute_backup_growth_forecast(
    jobs: &[BackupJob],
    latest_snap: Option<&DeviceSnapshot>,
    repo_path: &str,
) -> BackupGrowthForecast {
    let completed: Vec<&BackupJob> = jobs
        .iter()
        .filter(|j| j.status.eq_ignore_ascii_case("SUCCESS") && j.duration_secs > 0.0)
        .collect();

    // Find matching destination disk free space from latest_snap
    let repo_norm = repo_path.replace('\\', "/").to_lowercase();
    let repo_disk = latest_snap.and_then(|snap| {
        snap.disks
            .iter()
            .filter(|d| {
                let mp = d.mount_point.replace('\\', "/").to_lowercase();
                !mp.is_empty() && repo_norm.starts_with(&mp.trim_end_matches('/'))
            })
            .max_by_key(|d| d.mount_point.len())
    });

    let repo_drive_mount = repo_disk.map(|d| d.mount_point.clone());
    let repo_drive_free_bytes = repo_disk.map(|d| d.available_bytes);

    if completed.is_empty() {
        return BackupGrowthForecast {
            completed_jobs_analyzed: 0,
            predicted_next_duration_secs: None,
            predicted_next_added_bytes: None,
            estimated_monthly_growth_bytes: None,
            repo_drive_mount,
            repo_drive_free_bytes,
            estimated_months_until_repo_full: None,
            summary: "Belum ada riwayat backup sukses. Jalankan minimal 1x backup untuk mengaktifkan prediksi durasi & pertumbuhan repo.".to_string(),
        };
    }

    // Exponentially weighted average (recent jobs carry higher weight since incremental backups stabilize)
    let mut w_sum = 0.0_f64;
    let mut dur_sum = 0.0_f64;
    let mut added_sum = 0.0_f64;
    for (idx, job) in completed.iter().take(15).enumerate() {
        let w = 0.80_f64.powi(idx as i32);
        w_sum += w;
        dur_sum += w * job.duration_secs.max(0.0);
        added_sum += w * job.data_added_bytes.max(0) as f64;
    }

    let pred_dur = (dur_sum / w_sum.max(1e-6)).max(1.0);
    let pred_added = (added_sum / w_sum.max(1e-6)).max(0.0) as u64;

    // Estimate monthly growth assuming daily cadence (or observed cadence from timestamps)
    let est_backups_per_month = estimate_monthly_frequency(&completed);
    let monthly_growth = ((pred_added as f64) * est_backups_per_month).round() as u64;

    let months_until_full = match (repo_drive_free_bytes, monthly_growth) {
        (Some(free), growth) if growth > 10 * 1024 * 1024 => {
            Some(((free as f64 / growth as f64) * 10.0).round() / 10.0)
        }
        _ => None,
    };

    let dur_str = if pred_dur < 60.0 {
        format!("{:.0} detik", pred_dur)
    } else {
        format!("{:.0}m {:.0}s", (pred_dur / 60.0).floor(), pred_dur % 60.0)
    };
    let mb_next = pred_added as f64 / (1024.0 * 1024.0);
    let gb_month = monthly_growth as f64 / (1024.0 * 1024.0 * 1024.0);

    let summary = match (&repo_drive_mount, months_until_full) {
        (Some(mp), Some(months)) if months < 24.0 => format!(
            "Estimasi backup berikutnya: ~{dur_str} (+{mb_next:.1} MB). Pertumbuhan ~{gb_month:.2} GB/bulan — drive {mp} diperkirakan cukup untuk ~{months:.1} bulan."
        ),
        (Some(mp), _) => format!(
            "Estimasi backup berikutnya: ~{dur_str} (+{mb_next:.1} MB). Pertumbuhan ~{gb_month:.2} GB/bulan — ruang drive {mp} masih sangat lega."
        ),
        (None, _) => format!(
            "Estimasi backup berikutnya: ~{dur_str} (+{mb_next:.1} MB), pertumbuhan repo ~{gb_month:.2} GB/bulan."
        ),
    };

    BackupGrowthForecast {
        completed_jobs_analyzed: completed.len(),
        predicted_next_duration_secs: Some((pred_dur * 10.0).round() / 10.0),
        predicted_next_added_bytes: Some(pred_added),
        estimated_monthly_growth_bytes: Some(monthly_growth),
        repo_drive_mount,
        repo_drive_free_bytes,
        estimated_months_until_repo_full: months_until_full,
        summary,
    }
}

fn estimate_monthly_frequency(completed: &[&BackupJob]) -> f64 {
    if completed.len() < 2 {
        return 30.0; // default daily assumption
    }
    let newest = chrono::DateTime::parse_from_rfc3339(&completed[0].start_time).ok();
    let oldest = chrono::DateTime::parse_from_rfc3339(&completed[completed.len() - 1].start_time).ok();
    match (newest, oldest) {
        (Some(n), Some(o)) => {
            let days = ((n.timestamp() - o.timestamp()).max(3600) as f64) / 86_400.0;
            if days < 1.0 {
                30.0
            } else {
                (((completed.len() as f64) / days) * 30.0).clamp(4.0, 90.0)
            }
        }
        _ => 30.0,
    }
}

fn evaluate_deferral_now(
    latest_snap: Option<&DeviceSnapshot>,
    smart_defer_enabled: bool,
) -> SmartDeferralAdvice {
    if !smart_defer_enabled {
        return SmartDeferralAdvice {
            should_defer_now: false,
            reason: "Smart Deferral dinonaktifkan di konfigurasi AI.".to_string(),
        };
    }
    let Some(snap) = latest_snap else {
        return SmartDeferralAdvice {
            should_defer_now: false,
            reason: "Menunggu data telemetri perangkat.".to_string(),
        };
    };

    if snap.battery.present && snap.battery.ac_plugged == Some(false) {
        if let Some(pct) = snap.battery.charge_pct {
            if pct < 25.0 {
                return SmartDeferralAdvice {
                    should_defer_now: true,
                    reason: format!(
                        "Disarankan tunda backup: laptop sedang memakai baterai rendah ({pct:.0}% tanpa charger)."
                    ),
                };
            }
        }
    }
    if snap.cpu.total_usage_pct >= 80.0 {
        return SmartDeferralAdvice {
            should_defer_now: true,
            reason: format!(
                "Disarankan tunda backup: CPU sedang sibuk ({:.1}%).",
                snap.cpu.total_usage_pct
            ),
        };
    }
    if snap.memory.usage_pct >= 90.0 {
        return SmartDeferralAdvice {
            should_defer_now: true,
            reason: format!(
                "Disarankan tunda backup: RAM sangat tinggi ({:.1}%).",
                snap.memory.usage_pct
            ),
        };
    }

    SmartDeferralAdvice {
        should_defer_now: false,
        reason: "Kondisi perangkat saat ini ideal untuk menjalankan backup.".to_string(),
    }
}
