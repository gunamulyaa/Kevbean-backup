use crate::config::{MonitorConfig, MonitorThresholds};
use crate::db::{Database, DeviceMetricPoint, NewMonitorAlert};
use crate::notifications::NotificationHub;
use anyhow::Result;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};
use sysinfo::{
    Components, CpuRefreshKind, Disks, MemoryRefreshKind, Networks, ProcessRefreshKind,
    ProcessesToUpdate, System,
};
use tokio::sync::{watch, Mutex, RwLock};
use tokio::task::JoinHandle;

const LIVE_RING_CAPACITY: usize = 360; // ~12 minutes at 2s sampling
const ALERT_COOLDOWN_SECS: i64 = 300; // 5 minutes cooldown per alert key
const PRUNE_INTERVAL_SECS: u64 = 900; // prune old >24h rows every 15 minutes

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemOverview {
    pub hostname: String,
    pub os_name: String,
    pub os_version: String,
    pub kernel_version: String,
    pub arch: String,
    pub uptime_secs: u64,
    pub boot_time_epoch: u64,
    pub process_count: usize,
    pub load_avg_1m: f64,
    pub load_avg_5m: f64,
    pub load_avg_15m: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CpuMetrics {
    pub brand: String,
    pub vendor: String,
    pub physical_cores: usize,
    pub logical_cores: usize,
    pub frequency_mhz: u64,
    pub total_usage_pct: f32,
    pub per_core_pct: Vec<f32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryMetrics {
    pub total_bytes: u64,
    pub used_bytes: u64,
    pub available_bytes: u64,
    pub free_bytes: u64,
    pub usage_pct: f32,
    pub swap_total_bytes: u64,
    pub swap_used_bytes: u64,
    pub swap_usage_pct: f32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiskMetrics {
    pub name: String,
    pub mount_point: String,
    pub file_system: String,
    pub kind: String,
    pub is_removable: bool,
    pub total_bytes: u64,
    pub used_bytes: u64,
    pub available_bytes: u64,
    pub usage_pct: f32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiskIoMetrics {
    pub read_bps: u64,
    pub write_bps: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkInterfaceMetrics {
    pub name: String,
    pub mac_address: String,
    pub rx_bps: u64,
    pub tx_bps: u64,
    pub total_rx_bytes: u64,
    pub total_tx_bytes: u64,
    pub packets_rx: u64,
    pub packets_tx: u64,
    pub errors_rx: u64,
    pub errors_tx: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkMetrics {
    pub rx_bps: u64,
    pub tx_bps: u64,
    pub total_rx_bytes: u64,
    pub total_tx_bytes: u64,
    pub interfaces: Vec<NetworkInterfaceMetrics>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BatteryExtraInfo {
    pub health_pct: Option<f32>,
    pub design_capacity_mwh: Option<u64>,
    pub full_charge_capacity_mwh: Option<u64>,
    pub cycle_count: Option<u32>,
    pub voltage_mv: Option<u32>,
    pub manufacturer: Option<String>,
    pub model: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatteryMetrics {
    pub present: bool,
    pub charge_pct: Option<f32>,
    pub state: String,
    pub ac_plugged: Option<bool>,
    pub battery_saver: bool,
    pub time_remaining_secs: Option<u64>,
    pub health_pct: Option<f32>,
    pub design_capacity_mwh: Option<u64>,
    pub full_charge_capacity_mwh: Option<u64>,
    pub cycle_count: Option<u32>,
    pub voltage_mv: Option<u32>,
    pub manufacturer: Option<String>,
    pub model: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SensorMetrics {
    pub label: String,
    pub temperature_c: f32,
    pub max_c: Option<f32>,
    pub critical_c: Option<f32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessMetrics {
    pub pid: u32,
    pub name: String,
    pub cpu_pct: f32,
    pub memory_bytes: u64,
    pub disk_read_bps: u64,
    pub disk_write_bps: u64,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActiveAlert {
    pub key: String,
    pub metric: String,
    pub severity: String, // "WARNING" | "CRITICAL"
    pub value: f32,
    pub threshold: f32,
    pub unit: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceSnapshot {
    pub timestamp: String,
    pub ts_epoch: i64,
    pub health_status: String, // "HEALTHY" | "WARNING" | "CRITICAL"
    pub system: SystemOverview,
    pub cpu: CpuMetrics,
    pub memory: MemoryMetrics,
    pub disks: Vec<DiskMetrics>,
    pub disk_io: DiskIoMetrics,
    pub network: NetworkMetrics,
    pub battery: BatteryMetrics,
    pub sensors: Vec<SensorMetrics>,
    pub max_temp_c: Option<f32>,
    pub top_processes: Vec<ProcessMetrics>,
    pub active_alerts: Vec<ActiveAlert>,
    pub thresholds: MonitorThresholds,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceSummaryCard {
    pub device_id: String, // "local" or remote DB id string
    pub is_local: bool,
    pub name: String,
    pub base_url: Option<String>,
    pub notes: String,
    pub online: bool,
    pub error: Option<String>,
    pub health_status: String,
    pub hostname: String,
    pub os_name: String,
    pub uptime_secs: u64,
    pub cpu_pct: f32,
    pub ram_pct: f32,
    pub disk_max_pct: f32,
    pub max_temp_c: Option<f32>,
    pub battery_present: bool,
    pub battery_pct: Option<f32>,
    pub battery_state: Option<String>,
    pub active_alert_count: usize,
    pub critical_alert_count: usize,
    pub last_updated: Option<String>,
}

pub struct DeviceMonitorRuntime {
    db: Database,
    config: Arc<RwLock<MonitorConfig>>,
    latest: Arc<RwLock<Option<DeviceSnapshot>>>,
    live_ring: Arc<RwLock<VecDeque<DeviceMetricPoint>>>,
    alert_cooldowns: Arc<Mutex<HashMap<String, i64>>>,
    battery_extra: Arc<RwLock<BatteryExtraInfo>>,
    notifications: Option<Arc<NotificationHub>>,
}

impl DeviceMonitorRuntime {
    pub fn new(
        config: MonitorConfig,
        db: Database,
        notifications: Option<Arc<NotificationHub>>,
    ) -> Arc<Self> {
        Arc::new(Self {
            db,
            config: Arc::new(RwLock::new(config)),
            latest: Arc::new(RwLock::new(None)),
            live_ring: Arc::new(RwLock::new(VecDeque::with_capacity(LIVE_RING_CAPACITY))),
            alert_cooldowns: Arc::new(Mutex::new(HashMap::new())),
            battery_extra: Arc::new(RwLock::new(BatteryExtraInfo::default())),
            notifications,
        })
    }

    pub async fn get_config(&self) -> MonitorConfig {
        self.config.read().await.clone()
    }

    pub async fn update_thresholds(&self, thresholds: MonitorThresholds) -> MonitorThresholds {
        let normalized = thresholds.normalized();
        {
            let mut cfg = self.config.write().await;
            cfg.thresholds = normalized.clone();
        }
        // Re-evaluate active alerts on latest snapshot immediately so UI reflects new thresholds
        let mut latest_guard = self.latest.write().await;
        if let Some(snap) = latest_guard.as_mut() {
            snap.thresholds = normalized.clone();
            let alerts = evaluate_alerts(
                snap.cpu.total_usage_pct,
                snap.memory.usage_pct,
                &snap.disks,
                &snap.sensors,
                &snap.battery,
                &normalized,
            );
            snap.health_status = derive_health_status(&alerts).to_string();
            snap.active_alerts = alerts;
        }
        normalized
    }

    pub async fn latest_snapshot(&self) -> Option<DeviceSnapshot> {
        self.latest.read().await.clone()
    }

    pub async fn history_points(&self, range: &str) -> Result<Vec<DeviceMetricPoint>> {
        let now = Utc::now().timestamp();
        let range_norm = range.trim().to_lowercase();

        if range_norm == "live" || range_norm == "5m" || range_norm == "10m" {
            let window_secs = if range_norm == "5m" { 300 } else { 600 };
            let cutoff = now - window_secs;
            let ring = self.live_ring.read().await;
            let pts: Vec<DeviceMetricPoint> = ring
                .iter()
                .filter(|p| p.ts_epoch >= cutoff)
                .cloned()
                .collect();
            return Ok(pts);
        }

        let (window_secs, max_points) = match range_norm.as_str() {
            "1h" => (3600_i64, 360_usize),
            "6h" => (21_600_i64, 480_usize),
            "24h" => (86_400_i64, 600_usize),
            _ => (86_400_i64, 600_usize),
        };
        let since_epoch = now - window_secs;
        let db = self.db.clone();
        let mut pts = tokio::task::spawn_blocking(move || {
            db.list_device_metrics_since(since_epoch, max_points)
        })
        .await??;

        // If the agent was recently started and SQLite has very few samples, blend recent live_ring samples
        let ring = self.live_ring.read().await;
        if pts.len() < 10 && !ring.is_empty() {
            let last_db_epoch = pts.last().map(|p| p.ts_epoch).unwrap_or(0);
            for p in ring.iter() {
                if p.ts_epoch > last_db_epoch {
                    pts.push(p.clone());
                }
            }
        } else if let Some(latest_live) = ring.back() {
            let last_db_epoch = pts.last().map(|p| p.ts_epoch).unwrap_or(0);
            if latest_live.ts_epoch > last_db_epoch {
                pts.push(latest_live.clone());
            }
        }

        Ok(pts)
    }

    pub fn start_workers(
        self: &Arc<Self>,
        shutdown_rx: watch::Receiver<bool>,
    ) -> Vec<JoinHandle<()>> {
        let mut handles = Vec::new();

        // Worker 1: Primary device telemetry sampler + 24h SQLite persistence + threshold alerts
        let runtime = Arc::clone(self);
        let mut sampler_shutdown = shutdown_rx.clone();
        handles.push(tokio::spawn(async move {
            runtime.run_sampler_loop(&mut sampler_shutdown).await;
        }));

        // Worker 2: Best-effort extended battery hardware info (health %, cycle count, manufacturer)
        #[cfg(windows)]
        {
            let runtime_batt = Arc::clone(self);
            let mut batt_shutdown = shutdown_rx;
            handles.push(tokio::spawn(async move {
                runtime_batt.run_windows_battery_extra_loop(&mut batt_shutdown).await;
            }));
        }

        handles
    }

    #[cfg(windows)]
    async fn run_windows_battery_extra_loop(
        self: Arc<Self>,
        shutdown_rx: &mut watch::Receiver<bool>,
    ) {
        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            if let Ok(Ok(extra)) = tokio::task::spawn_blocking(query_windows_battery_extra).await {
                if extra.health_pct.is_some()
                    || extra.design_capacity_mwh.is_some()
                    || extra.cycle_count.is_some()
                    || extra.manufacturer.is_some()
                {
                    let mut guard = self.battery_extra.write().await;
                    *guard = extra;
                }
            }

            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(600)) => {}
                res = shutdown_rx.changed() => {
                    if res.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
            }
        }
    }

    async fn run_sampler_loop(self: Arc<Self>, shutdown_rx: &mut watch::Receiver<bool>) {
        // Initialize sysinfo state on a dedicated blocking closure / kept inside a Mutex
        // so refreshes happen cleanly off the async executor.
        let collector = Arc::new(std::sync::Mutex::new(SysinfoCollector::new()));

        // Short warmup so first CPU usage delta is realistic instead of 0%
        tokio::time::sleep(Duration::from_millis(250)).await;

        let mut last_persist = Instant::now() - Duration::from_secs(600);
        let mut last_prune = Instant::now() - Duration::from_secs(PRUNE_INTERVAL_SECS);

        loop {
            if *shutdown_rx.borrow() {
                break;
            }

            let cfg = self.config.read().await.clone();
            if !cfg.enabled {
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(5)) => {}
                    res = shutdown_rx.changed() => {
                        if res.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                }
                continue;
            }

            let sample_secs = cfg.sample_interval_secs.clamp(1, 30);
            let persist_secs = cfg.persist_interval_secs.clamp(10, 300);
            let retention_hours = cfg.retention_hours.clamp(1, 168);
            let thresholds = cfg.thresholds.normalized();
            let batt_extra = self.battery_extra.read().await.clone();
            let collector_clone = Arc::clone(&collector);

            let sampled = tokio::task::spawn_blocking(move || {
                let mut guard = collector_clone.lock().ok()?;
                Some(guard.sample(&thresholds, &batt_extra))
            })
            .await;

            if let Ok(Some((snapshot, metric_point))) = sampled {
                // Record alerts with cooldown
                if !snapshot.active_alerts.is_empty() {
                    self.record_alerts_with_cooldown(&snapshot.active_alerts, snapshot.ts_epoch, &snapshot.timestamp).await;
                }

                // Store latest snapshot & push to live ring buffer
                {
                    let mut latest = self.latest.write().await;
                    *latest = Some(snapshot);
                }
                {
                    let mut ring = self.live_ring.write().await;
                    if ring.len() >= LIVE_RING_CAPACITY {
                        ring.pop_front();
                    }
                    ring.push_back(metric_point.clone());
                }

                // Persist to SQLite periodically (for 24h history)
                if last_persist.elapsed() >= Duration::from_secs(persist_secs) {
                    last_persist = Instant::now();
                    let db = self.db.clone();
                    let pt = metric_point;
                    let _ = tokio::task::spawn_blocking(move || {
                        if let Err(err) = db.insert_device_metric(&pt) {
                            eprintln!("[monitor] Gagal menyimpan metrik ke SQLite: {err:#}");
                        }
                    })
                    .await;
                }

                // Periodically prune history older than retention_hours (default 24h)
                if last_prune.elapsed() >= Duration::from_secs(PRUNE_INTERVAL_SECS) {
                    last_prune = Instant::now();
                    let cutoff = Utc::now().timestamp() - (retention_hours as i64 * 3600);
                    let db = self.db.clone();
                    let _ = tokio::task::spawn_blocking(move || {
                        let _ = db.prune_device_metrics_before(cutoff);
                        let _ = db.prune_monitor_alerts_before(cutoff);
                    })
                    .await;
                }
            }

            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(sample_secs)) => {}
                res = shutdown_rx.changed() => {
                    if res.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
            }
        }
    }

    async fn record_alerts_with_cooldown(
        &self,
        alerts: &[ActiveAlert],
        ts_epoch: i64,
        timestamp: &str,
    ) {
        let mut to_insert = Vec::new();
        {
            let mut cooldowns = self.alert_cooldowns.lock().await;
            for alert in alerts {
                let cd_key = format!("{}:{}", alert.key, alert.severity);
                let last = cooldowns.get(&cd_key).copied().unwrap_or(0);
                if ts_epoch - last >= ALERT_COOLDOWN_SECS {
                    cooldowns.insert(cd_key, ts_epoch);
                    to_insert.push(NewMonitorAlert {
                        timestamp: timestamp.to_string(),
                        ts_epoch,
                        metric: alert.metric.clone(),
                        severity: alert.severity.clone(),
                        value: alert.value,
                        threshold: alert.threshold,
                        message: alert.message.clone(),
                    });
                }
            }
        }

        if !to_insert.is_empty() {
            if let Some(hub) = &self.notifications {
                for item in &to_insert {
                    if item.severity == "CRITICAL" {
                        hub.notify(
                            "CRITICAL",
                            "MONITOR",
                            &format!("Hardware Critical: {}", item.metric),
                            &item.message,
                        );
                    }
                }
            }
            let db = self.db.clone();
            let _ = tokio::task::spawn_blocking(move || {
                for item in to_insert {
                    let _ = db.insert_monitor_alert(&item);
                }
            })
            .await;
        }
    }
}

struct SysinfoCollector {
    sys: System,
    disks: Disks,
    networks: Networks,
    components: Components,
    last_sample: Instant,
    tick_counter: u64,
}

impl SysinfoCollector {
    fn new() -> Self {
        let mut sys = System::new();
        sys.refresh_cpu_specifics(CpuRefreshKind::everything());
        sys.refresh_memory_specifics(MemoryRefreshKind::everything());
        sys.refresh_processes_specifics(
            ProcessesToUpdate::All,
            ProcessRefreshKind::new()
                .with_cpu()
                .with_memory()
                .with_disk_usage(),
        );
        let disks = Disks::new_with_refreshed_list();
        let networks = Networks::new_with_refreshed_list();
        let components = Components::new_with_refreshed_list();
        Self {
            sys,
            disks,
            networks,
            components,
            last_sample: Instant::now(),
            tick_counter: 0,
        }
    }

    fn sample(
        &mut self,
        thresholds: &MonitorThresholds,
        battery_extra: &BatteryExtraInfo,
    ) -> (DeviceSnapshot, DeviceMetricPoint) {
        let now_inst = Instant::now();
        let elapsed_secs = now_inst
            .duration_since(self.last_sample)
            .as_secs_f64()
            .max(0.2);
        self.last_sample = now_inst;
        self.tick_counter = self.tick_counter.wrapping_add(1);

        self.sys.refresh_cpu_specifics(CpuRefreshKind::everything());
        self.sys
            .refresh_memory_specifics(MemoryRefreshKind::everything());
        self.sys.refresh_processes_specifics(
            ProcessesToUpdate::All,
            ProcessRefreshKind::new()
                .with_cpu()
                .with_memory()
                .with_disk_usage(),
        );

        // Refresh disk list every 3 ticks (~6s) to detect hot-plugged external drives while staying cheap
        if self.tick_counter % 3 == 1 {
            self.disks.refresh_list();
        } else {
            self.disks.refresh();
        }

        // Refresh network list occasionally to catch new VPN/Wi-Fi adapters
        if self.tick_counter % 15 == 1 {
            self.networks.refresh_list();
        } else {
            self.networks.refresh();
        }

        if self.tick_counter % 10 == 1 {
            self.components.refresh_list();
        } else {
            self.components.refresh();
        }

        let now_utc = Utc::now();
        let timestamp = now_utc.to_rfc3339();
        let ts_epoch = now_utc.timestamp();

        // System Overview
        let load = System::load_average();
        let system = SystemOverview {
            hostname: System::host_name().unwrap_or_else(|| "Unknown Host".to_string()),
            os_name: System::name().unwrap_or_else(|| std::env::consts::OS.to_string()),
            os_version: System::long_os_version()
                .or_else(System::os_version)
                .unwrap_or_else(|| "—".to_string()),
            kernel_version: System::kernel_version().unwrap_or_else(|| "—".to_string()),
            arch: System::cpu_arch().unwrap_or_else(|| std::env::consts::ARCH.to_string()),
            uptime_secs: System::uptime(),
            boot_time_epoch: System::boot_time(),
            process_count: self.sys.processes().len(),
            load_avg_1m: round2(load.one),
            load_avg_5m: round2(load.five),
            load_avg_15m: round2(load.fifteen),
        };

        // CPU Metrics
        let cpus = self.sys.cpus();
        let brand = cpus
            .first()
            .map(|c| c.brand().trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "Generic CPU".to_string());
        let vendor = cpus
            .first()
            .map(|c| c.vendor_id().trim().to_string())
            .unwrap_or_default();
        let frequency_mhz = cpus.first().map(|c| c.frequency()).unwrap_or(0);
        let logical_cores = cpus.len().max(1);
        let physical_cores = self.sys.physical_core_count().unwrap_or(logical_cores);
        let per_core_pct: Vec<f32> = cpus
            .iter()
            .map(|c| round1(c.cpu_usage().clamp(0.0, 100.0)))
            .collect();
        let total_usage_pct = round1(self.sys.global_cpu_usage().clamp(0.0, 100.0));

        let cpu = CpuMetrics {
            brand,
            vendor,
            physical_cores,
            logical_cores,
            frequency_mhz,
            total_usage_pct,
            per_core_pct,
        };

        // Memory & Swap Metrics
        let total_mem = self.sys.total_memory();
        let used_mem = self.sys.used_memory();
        let avail_mem = self.sys.available_memory();
        let free_mem = self.sys.free_memory();
        let ram_pct = if total_mem > 0 {
            round1(((used_mem as f64 / total_mem as f64) * 100.0).clamp(0.0, 100.0) as f32)
        } else {
            0.0
        };

        let swap_total = self.sys.total_swap();
        let swap_used = self.sys.used_swap();
        let swap_pct = if swap_total > 0 {
            round1(((swap_used as f64 / swap_total as f64) * 100.0).clamp(0.0, 100.0) as f32)
        } else {
            0.0
        };

        let memory = MemoryMetrics {
            total_bytes: total_mem,
            used_bytes: used_mem,
            available_bytes: avail_mem,
            free_bytes: free_mem,
            usage_pct: ram_pct,
            swap_total_bytes: swap_total,
            swap_used_bytes: swap_used,
            swap_usage_pct: swap_pct,
        };

        // Disks / Storage (ROM)
        let mut disks_vec = Vec::new();
        let mut disk_max_pct: f32 = 0.0;
        let mut seen_mounts = std::collections::HashSet::new();
        for d in self.disks.list() {
            let total = d.total_space();
            if total == 0 {
                continue;
            }
            let mount = d.mount_point().to_string_lossy().to_string();
            if !seen_mounts.insert(mount.clone()) {
                continue;
            }
            let avail = d.available_space().min(total);
            let used = total.saturating_sub(avail);
            let pct = round1(((used as f64 / total as f64) * 100.0).clamp(0.0, 100.0) as f32);
            if pct > disk_max_pct {
                disk_max_pct = pct;
            }
            let name_raw = d.name().to_string_lossy().trim().to_string();
            let name = if name_raw.is_empty() {
                mount.clone()
            } else {
                name_raw
            };
            disks_vec.push(DiskMetrics {
                name,
                mount_point: mount,
                file_system: d.file_system().to_string_lossy().to_string(),
                kind: format!("{:?}", d.kind()),
                is_removable: d.is_removable(),
                total_bytes: total,
                used_bytes: used,
                available_bytes: avail,
                usage_pct: pct,
            });
        }
        disks_vec.sort_by(|a, b| a.mount_point.cmp(&b.mount_point));

        // Processes + Aggregate Disk I/O
        let mut total_disk_read_bytes: u64 = 0;
        let mut total_disk_write_bytes: u64 = 0;
        let mut procs = Vec::with_capacity(self.sys.processes().len());
        let norm_div = logical_cores as f32;

        for (pid, proc_) in self.sys.processes() {
            let du = proc_.disk_usage();
            total_disk_read_bytes = total_disk_read_bytes.saturating_add(du.read_bytes);
            total_disk_write_bytes = total_disk_write_bytes.saturating_add(du.written_bytes);

            let cpu_pct = round1((proc_.cpu_usage() / norm_div).clamp(0.0, 100.0));
            procs.push(ProcessMetrics {
                pid: pid.as_u32(),
                name: proc_.name().to_string_lossy().to_string(),
                cpu_pct,
                memory_bytes: proc_.memory(),
                disk_read_bps: (du.read_bytes as f64 / elapsed_secs) as u64,
                disk_write_bps: (du.written_bytes as f64 / elapsed_secs) as u64,
                status: format!("{:?}", proc_.status()),
            });
        }

        // Sort top processes by combined impact (default CPU desc, tie-break memory desc);
        // keep top 20 by CPU + ensure top RAM consumers are included too (up to 25 unique)
        procs.sort_by(|a, b| {
            b.cpu_pct
                .partial_cmp(&a.cpu_pct)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| b.memory_bytes.cmp(&a.memory_bytes))
        });
        let mut top_processes: Vec<ProcessMetrics> = procs.iter().take(15).cloned().collect();
        let mut by_ram = procs;
        by_ram.sort_by(|a, b| b.memory_bytes.cmp(&a.memory_bytes));
        for p in by_ram.into_iter().take(15) {
            if !top_processes.iter().any(|existing| existing.pid == p.pid) {
                top_processes.push(p);
            }
            if top_processes.len() >= 25 {
                break;
            }
        }

        let disk_io = DiskIoMetrics {
            read_bps: (total_disk_read_bytes as f64 / elapsed_secs) as u64,
            write_bps: (total_disk_write_bytes as f64 / elapsed_secs) as u64,
        };

        // Network Metrics
        let mut net_rx_bps: u64 = 0;
        let mut net_tx_bps: u64 = 0;
        let mut total_rx_bytes: u64 = 0;
        let mut total_tx_bytes: u64 = 0;
        let mut interfaces = Vec::new();

        for (iface_name, data) in self.networks.list() {
            let rx_rate = (data.received() as f64 / elapsed_secs) as u64;
            let tx_rate = (data.transmitted() as f64 / elapsed_secs) as u64;
            let tot_rx = data.total_received();
            let tot_tx = data.total_transmitted();

            // Skip completely idle loopback interfaces from total aggregation
            let lower = iface_name.to_lowercase();
            let is_loopback = lower == "lo" || lower.contains("loopback");
            if !is_loopback {
                net_rx_bps = net_rx_bps.saturating_add(rx_rate);
                net_tx_bps = net_tx_bps.saturating_add(tx_rate);
                total_rx_bytes = total_rx_bytes.saturating_add(tot_rx);
                total_tx_bytes = total_tx_bytes.saturating_add(tot_tx);
            }

            if tot_rx > 0 || tot_tx > 0 || rx_rate > 0 || tx_rate > 0 {
                interfaces.push(NetworkInterfaceMetrics {
                    name: iface_name.clone(),
                    mac_address: data.mac_address().to_string(),
                    rx_bps: rx_rate,
                    tx_bps: tx_rate,
                    total_rx_bytes: tot_rx,
                    total_tx_bytes: tot_tx,
                    packets_rx: data.total_packets_received(),
                    packets_tx: data.total_packets_transmitted(),
                    errors_rx: data.total_errors_on_received(),
                    errors_tx: data.total_errors_on_transmitted(),
                });
            }
        }
        interfaces.sort_by(|a, b| {
            (b.rx_bps + b.tx_bps)
                .cmp(&(a.rx_bps + a.tx_bps))
                .then_with(|| (b.total_rx_bytes + b.total_tx_bytes).cmp(&(a.total_rx_bytes + a.total_tx_bytes)))
        });
        interfaces.truncate(12);

        let network = NetworkMetrics {
            rx_bps: net_rx_bps,
            tx_bps: net_tx_bps,
            total_rx_bytes,
            total_tx_bytes,
            interfaces,
        };

        // Temperature Sensors
        let mut sensors = Vec::new();
        let mut max_temp_c: Option<f32> = None;
        for comp in self.components.list() {
            let t = comp.temperature();
            if t.is_finite() && t > 0.0 && t < 150.0 {
                let rounded = round1(t);
                max_temp_c = Some(match max_temp_c {
                    Some(prev) => prev.max(rounded),
                    None => rounded,
                });
                sensors.push(SensorMetrics {
                    label: comp.label().to_string(),
                    temperature_c: rounded,
                    max_c: {
                        let m = comp.max();
                        if m.is_finite() && m > 0.0 {
                            Some(round1(m))
                        } else {
                            None
                        }
                    },
                    critical_c: comp.critical().filter(|v| v.is_finite() && *v > 0.0).map(round1),
                });
            }
        }
        sensors.sort_by(|a, b| {
            b.temperature_c
                .partial_cmp(&a.temperature_c)
                .unwrap_or(std::cmp::Ordering::Equal)
        });

        // Battery Metrics
        let battery = read_battery_metrics(battery_extra);

        // Evaluate Threshold Alerts
        let active_alerts = evaluate_alerts(
            cpu.total_usage_pct,
            memory.usage_pct,
            &disks_vec,
            &sensors,
            &battery,
            thresholds,
        );
        let health_status = derive_health_status(&active_alerts).to_string();

        let metric_point = DeviceMetricPoint {
            timestamp: timestamp.clone(),
            ts_epoch,
            cpu_pct: cpu.total_usage_pct,
            ram_pct: memory.usage_pct,
            ram_used_bytes: memory.used_bytes,
            ram_total_bytes: memory.total_bytes,
            swap_pct: memory.swap_usage_pct,
            disk_max_pct,
            disk_read_bps: disk_io.read_bps,
            disk_write_bps: disk_io.write_bps,
            net_rx_bps: network.rx_bps,
            net_tx_bps: network.tx_bps,
            max_temp_c,
            battery_pct: if battery.present {
                battery.charge_pct
            } else {
                None
            },
            battery_charging: if battery.present {
                battery.ac_plugged
            } else {
                None
            },
        };

        let snapshot = DeviceSnapshot {
            timestamp,
            ts_epoch,
            health_status,
            system,
            cpu,
            memory,
            disks: disks_vec,
            disk_io,
            network,
            battery,
            sensors,
            max_temp_c,
            top_processes,
            active_alerts,
            thresholds: thresholds.clone(),
        };

        (snapshot, metric_point)
    }
}

pub fn evaluate_alerts(
    cpu_pct: f32,
    ram_pct: f32,
    disks: &[DiskMetrics],
    sensors: &[SensorMetrics],
    battery: &BatteryMetrics,
    thresholds: &MonitorThresholds,
) -> Vec<ActiveAlert> {
    let mut alerts = Vec::new();

    // CPU
    if cpu_pct >= thresholds.cpu_crit_pct {
        alerts.push(ActiveAlert {
            key: "cpu".into(),
            metric: "CPU".into(),
            severity: "CRITICAL".into(),
            value: cpu_pct,
            threshold: thresholds.cpu_crit_pct,
            unit: "%".into(),
            message: format!(
                "Penggunaan CPU sangat tinggi ({cpu_pct:.1}% ≥ batas kritis {:.0}%)",
                thresholds.cpu_crit_pct
            ),
        });
    } else if cpu_pct >= thresholds.cpu_warn_pct {
        alerts.push(ActiveAlert {
            key: "cpu".into(),
            metric: "CPU".into(),
            severity: "WARNING".into(),
            value: cpu_pct,
            threshold: thresholds.cpu_warn_pct,
            unit: "%".into(),
            message: format!(
                "Penggunaan CPU melebihi batas wajar ({cpu_pct:.1}% ≥ {:.0}%)",
                thresholds.cpu_warn_pct
            ),
        });
    }

    // RAM
    if ram_pct >= thresholds.ram_crit_pct {
        alerts.push(ActiveAlert {
            key: "ram".into(),
            metric: "RAM".into(),
            severity: "CRITICAL".into(),
            value: ram_pct,
            threshold: thresholds.ram_crit_pct,
            unit: "%".into(),
            message: format!(
                "Penggunaan RAM kritis ({ram_pct:.1}% ≥ batas kritis {:.0}%)",
                thresholds.ram_crit_pct
            ),
        });
    } else if ram_pct >= thresholds.ram_warn_pct {
        alerts.push(ActiveAlert {
            key: "ram".into(),
            metric: "RAM".into(),
            severity: "WARNING".into(),
            value: ram_pct,
            threshold: thresholds.ram_warn_pct,
            unit: "%".into(),
            message: format!(
                "Penggunaan RAM tinggi ({ram_pct:.1}% ≥ {:.0}%)",
                thresholds.ram_warn_pct
            ),
        });
    }

    // Disks / ROM
    for d in disks {
        if d.usage_pct >= thresholds.disk_crit_pct {
            alerts.push(ActiveAlert {
                key: format!("disk:{}", d.mount_point),
                metric: format!("ROM ({})", d.mount_point),
                severity: "CRITICAL".into(),
                value: d.usage_pct,
                threshold: thresholds.disk_crit_pct,
                unit: "%".into(),
                message: format!(
                    "Storage {} hampir penuh ({:.1}% ≥ batas kritis {:.0}%)",
                    d.mount_point, d.usage_pct, thresholds.disk_crit_pct
                ),
            });
        } else if d.usage_pct >= thresholds.disk_warn_pct {
            alerts.push(ActiveAlert {
                key: format!("disk:{}", d.mount_point),
                metric: format!("ROM ({})", d.mount_point),
                severity: "WARNING".into(),
                value: d.usage_pct,
                threshold: thresholds.disk_warn_pct,
                unit: "%".into(),
                message: format!(
                    "Storage {} mulai penuh ({:.1}% ≥ {:.0}%)",
                    d.mount_point, d.usage_pct, thresholds.disk_warn_pct
                ),
            });
        }
    }

    // Temperature
    if let Some(hottest) = sensors.first() {
        if hottest.temperature_c >= thresholds.temp_crit_c {
            alerts.push(ActiveAlert {
                key: "temp".into(),
                metric: "Suhu".into(),
                severity: "CRITICAL".into(),
                value: hottest.temperature_c,
                threshold: thresholds.temp_crit_c,
                unit: "°C".into(),
                message: format!(
                    "Suhu {} sangat panas ({:.1}°C ≥ batas kritis {:.0}°C)",
                    hottest.label, hottest.temperature_c, thresholds.temp_crit_c
                ),
            });
        } else if hottest.temperature_c >= thresholds.temp_warn_c {
            alerts.push(ActiveAlert {
                key: "temp".into(),
                metric: "Suhu".into(),
                severity: "WARNING".into(),
                value: hottest.temperature_c,
                threshold: thresholds.temp_warn_c,
                unit: "°C".into(),
                message: format!(
                    "Suhu {} tinggi ({:.1}°C ≥ {:.0}°C)",
                    hottest.label, hottest.temperature_c, thresholds.temp_warn_c
                ),
            });
        }
    }

    // Battery Low (only alert when battery is present and NOT plugged in / charging)
    if battery.present {
        let on_battery = battery.ac_plugged == Some(false)
            || battery.state.eq_ignore_ascii_case("Discharging");
        if on_battery {
            if let Some(pct) = battery.charge_pct {
                if pct <= thresholds.battery_low_crit_pct {
                    alerts.push(ActiveAlert {
                        key: "battery".into(),
                        metric: "Baterai".into(),
                        severity: "CRITICAL".into(),
                        value: pct,
                        threshold: thresholds.battery_low_crit_pct,
                        unit: "%".into(),
                        message: format!(
                            "Baterai laptop kritis ({pct:.0}% ≤ {:.0}%) — segera hubungkan charger",
                            thresholds.battery_low_crit_pct
                        ),
                    });
                } else if pct <= thresholds.battery_low_warn_pct {
                    alerts.push(ActiveAlert {
                        key: "battery".into(),
                        metric: "Baterai".into(),
                        severity: "WARNING".into(),
                        value: pct,
                        threshold: thresholds.battery_low_warn_pct,
                        unit: "%".into(),
                        message: format!(
                            "Baterai laptop rendah ({pct:.0}% ≤ {:.0}%)",
                            thresholds.battery_low_warn_pct
                        ),
                    });
                }
            }
        }
    }

    alerts
}

pub fn derive_health_status(alerts: &[ActiveAlert]) -> &'static str {
    if alerts.iter().any(|a| a.severity == "CRITICAL") {
        "CRITICAL"
    } else if !alerts.is_empty() {
        "WARNING"
    } else {
        "HEALTHY"
    }
}

pub fn summary_from_local_snapshot(
    snap: &DeviceSnapshot,
) -> DeviceSummaryCard {
    let disk_max_pct = snap
        .disks
        .iter()
        .map(|d| d.usage_pct)
        .fold(0.0_f32, f32::max);
    let critical_alert_count = snap
        .active_alerts
        .iter()
        .filter(|a| a.severity == "CRITICAL")
        .count();

    DeviceSummaryCard {
        device_id: "local".to_string(),
        is_local: true,
        name: format!("{} (This Device)", snap.system.hostname),
        base_url: None,
        notes: "Local Agent".to_string(),
        online: true,
        error: None,
        health_status: snap.health_status.clone(),
        hostname: snap.system.hostname.clone(),
        os_name: snap.system.os_name.clone(),
        uptime_secs: snap.system.uptime_secs,
        cpu_pct: snap.cpu.total_usage_pct,
        ram_pct: snap.memory.usage_pct,
        disk_max_pct,
        max_temp_c: snap.max_temp_c,
        battery_present: snap.battery.present,
        battery_pct: snap.battery.charge_pct,
        battery_state: Some(snap.battery.state.clone()),
        active_alert_count: snap.active_alerts.len(),
        critical_alert_count,
        last_updated: Some(snap.timestamp.clone()),
    }
}

fn round1(v: f32) -> f32 {
    (v * 10.0).round() / 10.0
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

// ============================================================================
// Cross-Platform Battery Telemetry (Windows Native Win32 + Linux sysfs)
// ============================================================================

#[cfg(windows)]
#[repr(C)]
struct WinSystemPowerStatus {
    ac_line_status: u8,
    battery_flag: u8,
    battery_life_percent: u8,
    system_status_flag: u8,
    battery_life_time: u32,
    battery_full_life_time: u32,
}

#[cfg(windows)]
#[link(name = "kernel32")]
extern "system" {
    fn GetSystemPowerStatus(lpSystemPowerStatus: *mut WinSystemPowerStatus) -> i32;
}

#[cfg(windows)]
fn read_battery_metrics(extra: &BatteryExtraInfo) -> BatteryMetrics {
    let mut status = WinSystemPowerStatus {
        ac_line_status: 255,
        battery_flag: 255,
        battery_life_percent: 255,
        system_status_flag: 0,
        battery_life_time: u32::MAX,
        battery_full_life_time: u32::MAX,
    };

    let ok = unsafe { GetSystemPowerStatus(&mut status as *mut WinSystemPowerStatus) };
    if ok == 0 {
        return BatteryMetrics {
            present: false,
            charge_pct: None,
            state: "Unknown".to_string(),
            ac_plugged: None,
            battery_saver: false,
            time_remaining_secs: None,
            health_pct: None,
            design_capacity_mwh: None,
            full_charge_capacity_mwh: None,
            cycle_count: None,
            voltage_mv: None,
            manufacturer: None,
            model: None,
        };
    }

    // Bit 0x80 (128) indicates no system battery (desktop PC / server)
    let no_battery = status.battery_flag != 255 && (status.battery_flag & 0x80) != 0;
    let present = !no_battery && status.battery_life_percent <= 100;

    let ac_plugged = match status.ac_line_status {
        0 => Some(false),
        1 => Some(true),
        _ => None,
    };

    let charge_pct = if present && status.battery_life_percent <= 100 {
        Some(status.battery_life_percent as f32)
    } else {
        None
    };

    let is_charging = status.battery_flag != 255 && (status.battery_flag & 0x08) != 0;
    let state = if !present {
        if ac_plugged == Some(true) {
            "AC Power (Desktop)".to_string()
        } else {
            "Not Present".to_string()
        }
    } else if is_charging {
        "Charging".to_string()
    } else if ac_plugged == Some(true) {
        if status.battery_life_percent >= 99 {
            "Full".to_string()
        } else {
            "Plugged In".to_string()
        }
    } else if ac_plugged == Some(false) {
        "Discharging".to_string()
    } else {
        "Unknown".to_string()
    };

    let time_remaining_secs = if status.battery_life_time != u32::MAX && status.battery_life_time > 0 {
        Some(status.battery_life_time as u64)
    } else {
        None
    };

    BatteryMetrics {
        present,
        charge_pct,
        state,
        ac_plugged,
        battery_saver: status.system_status_flag == 1,
        time_remaining_secs,
        health_pct: if present { extra.health_pct } else { None },
        design_capacity_mwh: if present { extra.design_capacity_mwh } else { None },
        full_charge_capacity_mwh: if present { extra.full_charge_capacity_mwh } else { None },
        cycle_count: if present { extra.cycle_count } else { None },
        voltage_mv: if present { extra.voltage_mv } else { None },
        manufacturer: if present { extra.manufacturer.clone() } else { None },
        model: if present { extra.model.clone() } else { None },
    }
}

#[cfg(windows)]
fn query_windows_battery_extra() -> Result<BatteryExtraInfo> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    // Quick check via GetSystemPowerStatus: skip WMI query entirely on desktops with no battery
    let base = read_battery_metrics(&BatteryExtraInfo::default());
    if !base.present {
        return Ok(BatteryExtraInfo::default());
    }

    let ps_script = r#"
$out = [ordered]@{
  design = $null
  full = $null
  cycles = $null
  voltage = $null
  manufacturer = $null
  model = $null
}
try {
  $static = Get-CimInstance -Namespace root\wmi -ClassName BatteryStaticData -ErrorAction Stop | Select-Object -First 1
  if ($static) {
    $out.design = $static.DesignedCapacity
    $out.manufacturer = $static.ManufactureName
    $out.model = $static.DeviceName
  }
} catch {}
try {
  $full = Get-CimInstance -Namespace root\wmi -ClassName BatteryFullChargedCapacity -ErrorAction Stop | Select-Object -First 1
  if ($full) { $out.full = $full.FullChargedCapacity }
} catch {}
try {
  $cyc = Get-CimInstance -Namespace root\wmi -ClassName BatteryCycleCount -ErrorAction Stop | Select-Object -First 1
  if ($cyc -and $cyc.CycleCount -gt 0) { $out.cycles = $cyc.CycleCount }
} catch {}
try {
  $st = Get-CimInstance -Namespace root\wmi -ClassName BatteryStatus -ErrorAction Stop | Select-Object -First 1
  if ($st -and $st.Voltage -gt 0) { $out.voltage = $st.Voltage }
} catch {}
$out | ConvertTo-Json -Compress
"#;

    let output = std::process::Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", ps_script])
        .creation_flags(CREATE_NO_WINDOW)
        .output()?;

    if !output.status.success() {
        return Ok(BatteryExtraInfo::default());
    }

    let text = String::from_utf8_lossy(&output.stdout);
    let parsed: serde_json::Value = match serde_json::from_str(text.trim()) {
        Ok(v) => v,
        Err(_) => return Ok(BatteryExtraInfo::default()),
    };

    let design = parsed.get("design").and_then(|v| v.as_u64()).filter(|&v| v > 0);
    let full = parsed.get("full").and_then(|v| v.as_u64()).filter(|&v| v > 0);
    let health_pct = match (full, design) {
        (Some(f), Some(d)) if d > 0 => Some(round1(((f as f64 / d as f64) * 100.0).clamp(0.0, 100.0) as f32)),
        _ => None,
    };

    let clean_str = |k: &str| -> Option<String> {
        parsed
            .get(k)
            .and_then(|v| v.as_str())
            .map(|s| s.trim().trim_matches('\0').to_string())
            .filter(|s| !s.is_empty())
    };

    Ok(BatteryExtraInfo {
        health_pct,
        design_capacity_mwh: design,
        full_charge_capacity_mwh: full,
        cycle_count: parsed
            .get("cycles")
            .and_then(|v| v.as_u64())
            .map(|v| v as u32),
        voltage_mv: parsed
            .get("voltage")
            .and_then(|v| v.as_u64())
            .map(|v| v as u32),
        manufacturer: clean_str("manufacturer"),
        model: clean_str("model"),
    })
}

#[cfg(not(windows))]
fn read_battery_metrics(_extra: &BatteryExtraInfo) -> BatteryMetrics {
    use std::fs;
    use std::path::Path;

    let ps_dir = Path::new("/sys/class/power_supply");
    let mut ac_plugged: Option<bool> = None;

    if let Ok(entries) = fs::read_dir(ps_dir) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            let path = entry.path();
            if name.starts_with("AC") || name.starts_with("ADP") {
                if let Ok(val) = fs::read_to_string(path.join("online")) {
                    ac_plugged = Some(val.trim() == "1");
                }
            }
        }
    }

    if let Ok(entries) = fs::read_dir(ps_dir) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if !name.starts_with("BAT") {
                continue;
            }
            let path = entry.path();
            let read_trim = |f: &str| -> Option<String> {
                fs::read_to_string(path.join(f))
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            };
            let read_u64 = |f: &str| -> Option<u64> { read_trim(f)?.parse::<u64>().ok() };

            let cap = read_u64("capacity").map(|v| (v as f32).clamp(0.0, 100.0));
            let state = read_trim("status").unwrap_or_else(|| "Unknown".to_string());
            let energy_now = read_u64("energy_now").or_else(|| read_u64("charge_now"));
            let energy_full = read_u64("energy_full").or_else(|| read_u64("charge_full"));
            let energy_design =
                read_u64("energy_full_design").or_else(|| read_u64("charge_full_design"));
            let power_now = read_u64("power_now").or_else(|| read_u64("current_now"));

            let health_pct = match (energy_full, energy_design) {
                (Some(f), Some(d)) if d > 0 => {
                    Some(round1(((f as f64 / d as f64) * 100.0).clamp(0.0, 100.0) as f32))
                }
                _ => None,
            };

            let time_remaining_secs = match (energy_now, power_now) {
                (Some(e), Some(p)) if p > 0 && state.eq_ignore_ascii_case("Discharging") => {
                    Some(((e as f64 / p as f64) * 3600.0) as u64)
                }
                _ => None,
            };

            let plugged = ac_plugged.or_else(|| {
                if state.eq_ignore_ascii_case("Charging") || state.eq_ignore_ascii_case("Full") {
                    Some(true)
                } else if state.eq_ignore_ascii_case("Discharging") {
                    Some(false)
                } else {
                    None
                }
            });

            return BatteryMetrics {
                present: true,
                charge_pct: cap,
                state,
                ac_plugged: plugged,
                battery_saver: false,
                time_remaining_secs,
                health_pct,
                design_capacity_mwh: energy_design.map(|v| v / 1000),
                full_charge_capacity_mwh: energy_full.map(|v| v / 1000),
                cycle_count: read_u64("cycle_count").map(|v| v as u32),
                voltage_mv: read_u64("voltage_now").map(|v| (v / 1000) as u32),
                manufacturer: read_trim("manufacturer"),
                model: read_trim("model_name"),
            };
        }
    }

    BatteryMetrics {
        present: false,
        charge_pct: None,
        state: if ac_plugged == Some(true) {
            "AC Power (Desktop)".to_string()
        } else {
            "Not Present".to_string()
        },
        ac_plugged,
        battery_saver: false,
        time_remaining_secs: None,
        health_pct: None,
        design_capacity_mwh: None,
        full_charge_capacity_mwh: None,
        cycle_count: None,
        voltage_mv: None,
        manufacturer: None,
        model: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn threshold_alerts_trigger_warning_and_critical_correctly() {
        let th = MonitorThresholds::default();
        let disks = vec![DiskMetrics {
            name: "OS".into(),
            mount_point: "C:\\".into(),
            file_system: "NTFS".into(),
            kind: "SSD".into(),
            is_removable: false,
            total_bytes: 500_000_000_000,
            used_bytes: 480_000_000_000,
            available_bytes: 20_000_000_000,
            usage_pct: 96.0,
        }];
        let sensors = vec![SensorMetrics {
            label: "CPU Package".into(),
            temperature_c: 84.5,
            max_c: Some(90.0),
            critical_c: Some(100.0),
        }];
        let battery = BatteryMetrics {
            present: true,
            charge_pct: Some(15.0),
            state: "Discharging".into(),
            ac_plugged: Some(false),
            battery_saver: false,
            time_remaining_secs: Some(1800),
            health_pct: Some(88.0),
            design_capacity_mwh: Some(50000),
            full_charge_capacity_mwh: Some(44000),
            cycle_count: Some(120),
            voltage_mv: Some(11400),
            manufacturer: None,
            model: None,
        };

        let alerts = evaluate_alerts(85.0, 93.0, &disks, &sensors, &battery, &th);
        assert_eq!(derive_health_status(&alerts), "CRITICAL");
        assert!(alerts.iter().any(|a| a.metric == "CPU" && a.severity == "WARNING"));
        assert!(alerts.iter().any(|a| a.metric == "RAM" && a.severity == "CRITICAL"));
        assert!(alerts.iter().any(|a| a.metric.contains("C:\\") && a.severity == "CRITICAL"));
        assert!(alerts.iter().any(|a| a.metric == "Suhu" && a.severity == "WARNING"));
        assert!(alerts.iter().any(|a| a.metric == "Baterai" && a.severity == "WARNING"));

        // When battery is plugged in / charging, low battery alert must NOT trigger
        let mut plugged_battery = battery;
        plugged_battery.ac_plugged = Some(true);
        plugged_battery.state = "Charging".into();
        let alerts2 = evaluate_alerts(20.0, 30.0, &[], &[], &plugged_battery, &th);
        assert!(alerts2.is_empty());
        assert_eq!(derive_health_status(&alerts2), "HEALTHY");
    }
}
