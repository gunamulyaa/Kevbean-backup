use crate::backup;
use crate::config::{MultipleDailyStrategy, ScheduleConfig, ScheduleMode};
use crate::web::{AgentOperation, AgentStatus, SharedState};
use chrono::{DateTime, Datelike, Duration, Local, NaiveTime, TimeZone, Utc, Weekday};
use std::collections::BTreeSet;
use std::sync::Arc;
use tokio::sync::watch;

pub fn parse_hhmm(input: &str) -> Result<NaiveTime, String> {
    let trimmed = input.trim();
    let parts: Vec<&str> = trimmed.split(':').collect();
    if parts.len() != 2 {
        return Err(format!("Format waktu '{trimmed}' tidak valid. Gunakan HH:MM (contoh: 02:00)."));
    }
    let hour: u32 = parts[0]
        .parse()
        .map_err(|_| format!("Jam tidak valid pada '{trimmed}'."))?;
    let minute: u32 = parts[1]
        .parse()
        .map_err(|_| format!("Menit tidak valid pada '{trimmed}'."))?;
    NaiveTime::from_hms_opt(hour, minute, 0)
        .ok_or_else(|| format!("Waktu '{trimmed}' di luar rentang 00:00 - 23:59."))
}

pub fn parse_weekday(input: &str) -> Option<Weekday> {
    match input.trim().to_lowercase().as_str() {
        "mon" | "monday" | "sen" | "senin" => Some(Weekday::Mon),
        "tue" | "tuesday" | "sel" | "selasa" => Some(Weekday::Tue),
        "wed" | "wednesday" | "rab" | "rabu" => Some(Weekday::Wed),
        "thu" | "thursday" | "kam" | "kamis" => Some(Weekday::Thu),
        "fri" | "friday" | "jum" | "jumat" => Some(Weekday::Fri),
        "sat" | "saturday" | "sab" | "sabtu" => Some(Weekday::Sat),
        "sun" | "sunday" | "min" | "minggu" => Some(Weekday::Sun),
        _ => None,
    }
}

fn canonical_weekday(wd: Weekday) -> &'static str {
    match wd {
        Weekday::Mon => "mon",
        Weekday::Tue => "tue",
        Weekday::Wed => "wed",
        Weekday::Thu => "thu",
        Weekday::Fri => "fri",
        Weekday::Sat => "sat",
        Weekday::Sun => "sun",
    }
}

pub fn normalize_and_validate_schedule(cfg: &mut ScheduleConfig) -> Result<(), String> {
    if !cfg.enabled || cfg.mode == ScheduleMode::Disabled {
        return Ok(());
    }

    match cfg.mode {
        ScheduleMode::Disabled => Ok(()),
        ScheduleMode::Daily => {
            let t = parse_hhmm(&cfg.time)?;
            cfg.time = t.format("%H:%M").to_string();
            Ok(())
        }
        ScheduleMode::MultipleDaily => match cfg.multiple_strategy {
            MultipleDailyStrategy::FixedTimes => {
                if cfg.times.is_empty() {
                    return Err(
                        "Minimal harus ada 1 jam pada daftar waktu untuk mode Beberapa Kali Sehari."
                            .to_string(),
                    );
                }
                let mut parsed = BTreeSet::new();
                for raw in &cfg.times {
                    let t = parse_hhmm(raw)?;
                    parsed.insert(t);
                }
                cfg.times = parsed.into_iter().map(|t| t.format("%H:%M").to_string()).collect();
                Ok(())
            }
            MultipleDailyStrategy::IntervalHours => {
                if cfg.interval_hours < 1 || cfg.interval_hours > 12 {
                    return Err("Interval jam harus di antara 1 sampai 12 jam.".to_string());
                }
                Ok(())
            }
        },
        ScheduleMode::Weekly => {
            let t = parse_hhmm(&cfg.time)?;
            cfg.time = t.format("%H:%M").to_string();
            if cfg.weekdays.is_empty() {
                return Err("Pilih minimal 1 hari untuk mode jadwal Mingguan.".to_string());
            }
            let mut normalized_days = Vec::new();
            for raw in &cfg.weekdays {
                let wd = parse_weekday(raw)
                    .ok_or_else(|| format!("Nama hari '{raw}' tidak dikenali."))?;
                let canon = canonical_weekday(wd).to_string();
                if !normalized_days.contains(&canon) {
                    normalized_days.push(canon);
                }
            }
            cfg.weekdays = normalized_days;
            Ok(())
        }
    }
}

pub fn compute_next_run(cfg: &ScheduleConfig, now: DateTime<Local>) -> Option<DateTime<Local>> {
    if !cfg.enabled || cfg.mode == ScheduleMode::Disabled {
        return None;
    }

    let base_date = now.date_naive();
    let mut best: Option<DateTime<Local>> = None;

    let mut consider = |dt: DateTime<Local>| {
        if dt > now {
            best = match best {
                Some(cur) if cur <= dt => Some(cur),
                _ => Some(dt),
            };
        }
    };

    for offset_days in 0..=8 {
        let Some(date) = base_date.checked_add_days(chrono::Days::new(offset_days)) else {
            continue;
        };

        let times_for_day: Vec<NaiveTime> = match cfg.mode {
            ScheduleMode::Disabled => Vec::new(),
            ScheduleMode::Daily => parse_hhmm(&cfg.time).into_iter().collect(),
            ScheduleMode::MultipleDaily => match cfg.multiple_strategy {
                MultipleDailyStrategy::FixedTimes => cfg
                    .times
                    .iter()
                    .filter_map(|s| parse_hhmm(s).ok())
                    .collect(),
                MultipleDailyStrategy::IntervalHours => {
                    let step = cfg.interval_hours.clamp(1, 12);
                    let mut list = Vec::new();
                    let mut h = 0u32;
                    while h < 24 {
                        if let Some(t) = NaiveTime::from_hms_opt(h, 0, 0) {
                            list.push(t);
                        }
                        h += step;
                    }
                    list
                }
            },
            ScheduleMode::Weekly => {
                let target_days: Vec<Weekday> = cfg
                    .weekdays
                    .iter()
                    .filter_map(|s| parse_weekday(s))
                    .collect();
                if target_days.contains(&date.weekday()) {
                    parse_hhmm(&cfg.time).into_iter().collect()
                } else {
                    Vec::new()
                }
            }
        };

        for t in times_for_day {
            let naive = date.and_time(t);
            if let Some(local_dt) = Local.from_local_datetime(&naive).earliest() {
                consider(local_dt);
            }
        }
    }

    best
}

pub fn describe_schedule(cfg: &ScheduleConfig) -> String {
    if !cfg.enabled || cfg.mode == ScheduleMode::Disabled {
        return "Nonaktif (Backup Manual)".to_string();
    }
    match cfg.mode {
        ScheduleMode::Disabled => "Nonaktif (Backup Manual)".to_string(),
        ScheduleMode::Daily => format!("1x Sehari pukul {}", cfg.time),
        ScheduleMode::MultipleDaily => match cfg.multiple_strategy {
            MultipleDailyStrategy::FixedTimes => {
                format!("Beberapa kali sehari ({})", cfg.times.join(", "))
            }
            MultipleDailyStrategy::IntervalHours => {
                format!("Setiap {} jam sekali", cfg.interval_hours)
            }
        },
        ScheduleMode::Weekly => {
            let days = cfg
                .weekdays
                .iter()
                .map(|d| d.to_uppercase())
                .collect::<Vec<_>>()
                .join(", ");
            format!("Mingguan ({days}) pukul {}", cfg.time)
        }
    }
}

/// Runs the background automatic backup scheduler loop until `shutdown` signals `true`.
pub async fn run_scheduler_loop(state: SharedState, mut shutdown_rx: watch::Receiver<bool>) {
    let mut tracked_rev: u64 = u64::MAX;
    let mut next_due: Option<DateTime<Local>> = None;

    loop {
        let now = Local::now();
        let (schedule_cfg, current_rev) = {
            let guard = state.lock().await;
            (guard.config.schedule.clone(), guard.schedule_revision)
        };

        if current_rev != tracked_rev {
            tracked_rev = current_rev;
            next_due = compute_next_run(&schedule_cfg, now);
            let mut guard = state.lock().await;
            guard.next_scheduled_run = next_due.map(|dt| dt.to_rfc3339());
            if let Some(dt) = next_due {
                println!(
                    "[scheduler] Jadwal aktif ({}) -> backup berikutnya: {}",
                    describe_schedule(&schedule_cfg),
                    dt.format("%Y-%m-%d %H:%M:%S %Z")
                );
            } else {
                println!("[scheduler] Jadwal otomatis nonaktif.");
            }
        }

        if let Some(due) = next_due {
            if now >= due {
                let next_after = compute_next_run(&schedule_cfg, now + Duration::seconds(1));
                next_due = next_after;

                let maybe_job = {
                    let mut guard = state.lock().await;
                    guard.next_scheduled_run = next_due.map(|dt| dt.to_rfc3339());

                    if guard.status == AgentStatus::Running {
                        println!(
                            "[scheduler] Melewati jadwal ({}) karena operasi lain sedang berjalan.",
                            due.format("%H:%M")
                        );
                        None
                    } else {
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
                        let now_utc = Utc::now().to_rfc3339();
                        guard.started_at = Some(now_utc.clone());
                        guard.last_scheduled_run = Some(now_utc);
                        guard.last_error = None;
                        guard.cancel_requested = false;
                        guard.backup_cancel_tx = Some(cancel_tx);
                        Some((guard.config.clone(), guard.db.clone(), cancel_rx))
                    }
                };

                if let Some((config, db, cancel_rx)) = maybe_job {
                    println!(
                        "[scheduler] Memicu backup terjadwal ({})...",
                        describe_schedule(&schedule_cfg)
                    );
                    let state_clone = Arc::clone(&state);
                    tokio::spawn(async move {
                        backup::run_backup_job(config, db, state_clone, "SCHEDULED", cancel_rx)
                            .await;
                    });
                }
            }
        }

        tokio::select! {
            _ = tokio::time::sleep(std::time::Duration::from_secs(5)) => {}
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    println!("[scheduler] Scheduler berhenti dengan bersih.");
                    break;
                }
            }
        }
    }
}
