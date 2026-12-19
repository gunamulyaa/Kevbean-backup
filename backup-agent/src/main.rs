mod backup;
mod config;
mod db;
mod edr;
mod ml;
mod notifications;
mod restore;
mod scheduler;
mod service;
mod system_monitor;
mod updater;
mod web;

use anyhow::{Context, Result};
use config::Config;
use db::Database;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::{watch, Mutex};
use web::AppState;

const DEFAULT_BIND_ADDR: &str = "127.0.0.1:8080";

struct CliOptions {
    config_override: Option<String>,
    db_override: Option<String>,
    run_as_service: bool,
    user_mode: bool,
    service_action: Option<String>,
    subcommand: Option<String>,
    repo_arg: Option<String>,
    password_arg: Option<String>,
    sources_arg: Option<String>,
    bind_arg: Option<String>,
    retention_days_arg: Option<u32>,
    force_flag: bool,
    show_help: bool,
    show_version: bool,
}

fn parse_cli() -> CliOptions {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut opts = CliOptions {
        config_override: None,
        db_override: None,
        run_as_service: false,
        user_mode: false,
        service_action: None,
        subcommand: None,
        repo_arg: None,
        password_arg: None,
        sources_arg: None,
        bind_arg: None,
        retention_days_arg: None,
        force_flag: false,
        show_help: false,
        show_version: false,
    };

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => opts.show_help = true,
            "--version" | "-V" => opts.show_version = true,
            "--service" => opts.run_as_service = true,
            "--user" => opts.user_mode = true,
            "--force" => opts.force_flag = true,
            "--config" => {
                if i + 1 < args.len() {
                    opts.config_override = Some(args[i + 1].clone());
                    i += 1;
                }
            }
            "--db" | "--db-path" => {
                if i + 1 < args.len() {
                    opts.db_override = Some(args[i + 1].clone());
                    i += 1;
                }
            }
            "--repo" => {
                if i + 1 < args.len() {
                    opts.repo_arg = Some(args[i + 1].clone());
                    i += 1;
                }
            }
            "--password" => {
                if i + 1 < args.len() {
                    opts.password_arg = Some(args[i + 1].clone());
                    i += 1;
                }
            }
            "--sources" => {
                if i + 1 < args.len() {
                    opts.sources_arg = Some(args[i + 1].clone());
                    i += 1;
                }
            }
            "--bind" => {
                if i + 1 < args.len() {
                    opts.bind_arg = Some(args[i + 1].clone());
                    i += 1;
                }
            }
            "--retention-days" => {
                if i + 1 < args.len() {
                    opts.retention_days_arg = args[i + 1].parse::<u32>().ok();
                    i += 1;
                }
            }
            "service" => {
                if i + 1 < args.len() {
                    opts.service_action = Some(args[i + 1].clone());
                    i += 1;
                } else {
                    opts.service_action = Some("status".to_string());
                }
            }
            "init-config" | "status" | "backup" | "prune" => {
                if opts.subcommand.is_none() {
                    opts.subcommand = Some(args[i].clone());
                }
            }
            _ => {}
        }
        i += 1;
    }

    opts
}

fn print_help() {
    println!("Kevbean Backup Agent v{} (kevbean-backup)", env!("CARGO_PKG_VERSION"));
    println!();
    println!("USAGE:");
    println!("  kevbean-backup [OPTIONS]                               Start agent & web dashboard");
    println!("  kevbean-backup init-config [INIT OPTIONS]              Generate config.toml via CLI");
    println!("  kevbean-backup status [OPTIONS]                        Show live agent & last backup status");
    println!("  kevbean-backup backup [OPTIONS]                        Run an immediate backup from CLI");
    println!("  kevbean-backup prune [OPTIONS]                         Run retention policy (restic forget --prune)");
    println!("  kevbean-backup service <install|uninstall|start|stop|status> [OPTIONS]");
    println!();
    println!("OPTIONS:");
    println!("  --config <PATH>           Path to config.toml");
    println!("  --db-path <PATH>          Path to SQLite database (alias: --db)");
    println!("  --service                 Run as native Windows Service (called by Windows SCM)");
    println!("  --user                    Use systemd --user mode (Linux)");
    println!("  -V, --version             Print version");
    println!("  -h, --help                Show this help");
    println!();
    println!("INIT-CONFIG OPTIONS:");
    println!("  --repo <PATH>             Restic repository path (e.g. /mnt/backup/restic-repo or F:/restic-repo)");
    println!("  --password <PASS>         Restic repository encryption password");
    println!("  --sources <CSV>           Comma-separated source directories (e.g. /etc,/home,/var/www)");
    println!("  --retention-days <N>      Daily snapshots to keep (default: 7)");
    println!("  --bind <ADDR>             HTTP bind address (default: 127.0.0.1:8080, server: 0.0.0.0:8080)");
    println!("  --force                   Overwrite existing config.toml");
}

fn main() -> Result<()> {
    let opts = parse_cli();
    if opts.show_version {
        println!("kevbean-backup {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    if opts.show_help {
        print_help();
        return Ok(());
    }

    let config_path =
        config::resolve_config_path(opts.config_override.as_deref(), opts.run_as_service);
    let db_path = config::resolve_db_path(opts.db_override.as_deref(), &config_path);

    if let Some(sub) = opts.subcommand.as_deref() {
        return handle_cli_subcommand(sub, &opts, &config_path, &db_path);
    }

    if let Some(action) = opts.service_action {
        return service::handle_service_cli(&action, &config_path, &db_path, opts.user_mode);
    }

    #[cfg(windows)]
    if opts.run_as_service {
        return service::run_as_windows_service(config_path, db_path);
    }

    let rt = tokio::runtime::Runtime::new().context("Gagal membuat Tokio runtime")?;
    rt.block_on(async move {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let shutdown_tx = Arc::new(shutdown_tx);
        let ctrl_c_tx = Arc::clone(&shutdown_tx);
        tokio::spawn(async move {
            if let Err(err) = tokio::signal::ctrl_c().await {
                eprintln!("Gagal mendengarkan sinyal Ctrl+C: {err}");
                return;
            }
            println!("\nMenerima sinyal Ctrl+C, menghentikan Local Backup Agent...");
            let _ = ctrl_c_tx.send(true);
        });

        run_agent_runtime(
            config_path,
            db_path,
            opts.run_as_service,
            shutdown_rx,
            Some(shutdown_tx),
        )
        .await
    })
}

pub async fn run_agent_runtime(
    config_path: PathBuf,
    db_path: PathBuf,
    running_as_service: bool,
    mut shutdown_rx: watch::Receiver<bool>,
    shutdown_tx: Option<Arc<watch::Sender<bool>>>,
) -> Result<()> {
    let config = Config::load(&config_path)?;
    let db = Database::new(&db_path)?;
    let bind_addr = std::env::var("BACKUP_AGENT_BIND")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| {
            if config.server.bind_addr.trim().is_empty() {
                DEFAULT_BIND_ADDR.to_string()
            } else {
                config.server.bind_addr.trim().to_string()
            }
        });

    println!("==============================================");
    println!("  Kevbean Backup Agent v{}", env!("CARGO_PKG_VERSION"));
    println!("==============================================");
    println!(
        "Mode        : {}",
        if running_as_service {
            "OS Service (Background)"
        } else {
            "Interactive"
        }
    );
    println!("Config      : {}", config_path.display());
    println!("Repository  : {}", config.repository.path);
    println!("Sources     : {:?}", config.backup.sources);
    println!(
        "Retention   : enabled={}, keep_daily={}d, auto_prune={}",
        config.retention.enabled, config.retention.keep_daily, config.retention.auto_prune
    );
    println!("Compression : {}", config.normalized_compression());
    println!(
        "VSS         : {} (fallback={})",
        config.backup.use_vss, config.backup.vss_fallback
    );
    println!("Schedule    : {}", scheduler::describe_schedule(&config.schedule));
    println!("Database    : {}", db_path.display());
    println!("Dashboard   : http://{bind_addr}");
    if !running_as_service {
        println!("Press Ctrl+C to stop the agent.");
    }

    let notification_hub =
        notifications::NotificationHub::new(config.notifications.clone(), running_as_service);

    let shared_state = Arc::new(Mutex::new(AppState::new(
        config.clone(),
        db.clone(),
        config_path.clone(),
        db_path.clone(),
        running_as_service,
        shutdown_tx,
    )));
    {
        let mut guard = shared_state.lock().await;
        guard.notifications = Some(Arc::clone(&notification_hub));
    }

    // Start Device Monitor (CPU, RAM, ROM, Network, Battery, Temp & 24h SQLite history)
    let monitor_runtime = system_monitor::DeviceMonitorRuntime::new(
        config.monitor.clone(),
        db.clone(),
        Some(Arc::clone(&notification_hub)),
    );
    {
        let mut guard = shared_state.lock().await;
        guard.monitor = Some(Arc::clone(&monitor_runtime));
    }
    let monitor_handles = monitor_runtime.start_workers(shutdown_rx.clone());

    // Jalankan modul Machine Learning & Deep Learning (ONNX) secara fault-isolated
    let mut ml_handle = None;
    match ml::MlRuntime::initialize(config.ml.clone(), db.clone(), &config_path) {
        Ok(ml_rt) => {
            {
                let mut guard = shared_state.lock().await;
                guard.ml = Some(Arc::clone(&ml_rt));
            }
            ml_handle = Some(ml_rt.start_worker(Arc::clone(&monitor_runtime), shutdown_rx.clone()));
            println!("[ml] Modul AI/ML & Deep Learning (ONNX) aktif.");
        }
        Err(err) => {
            eprintln!(
                "[ml] Peringatan: modul AI/ML gagal diinisialisasi (backup & monitoring tetap aktif): {err:#}"
            );
        }
    }

    // Jalankan modul EDR / Antivirus / Vulnerability Scanner secara terisolasi (fault-isolated):
    // jika terjadi error saat inisialisasi EDR, backup dan web dashboard tetap berjalan normal.
    let mut edr_handles = Vec::new();
    match edr::EdrRuntime::initialize(
        config,
        db,
        &config_path,
        &db_path,
        Some(Arc::clone(&shared_state)),
    ) {
        Ok(edr_runtime) => {
            {
                let mut guard = shared_state.lock().await;
                guard.edr = Some(Arc::clone(&edr_runtime));
            }
            edr_handles = edr_runtime.start_workers(shutdown_rx.clone());
        }
        Err(err) => {
            eprintln!("[edr] Peringatan: gagal menginisialisasi modul EDR (backup tetap berjalan normal): {err:#}");
        }
    }

    // Jalankan automatic backup scheduler di background
    let scheduler_state = Arc::clone(&shared_state);
    let scheduler_shutdown = shutdown_rx.clone();
    let scheduler_handle = tokio::spawn(async move {
        scheduler::run_scheduler_loop(scheduler_state, scheduler_shutdown).await;
    });

    let app = web::create_router(shared_state);

    let listener = tokio::net::TcpListener::bind(&bind_addr)
        .await
        .with_context(|| format!("Gagal bind server HTTP pada {bind_addr}"))?;

    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            loop {
                if *shutdown_rx.borrow() {
                    break;
                }
                if shutdown_rx.changed().await.is_err() {
                    break;
                }
            }
        })
        .await
        .context("Server Axum berhenti karena error")?;

    let _ = scheduler_handle.await;
    for handle in monitor_handles {
        let _ = handle.await;
    }
    if let Some(h) = ml_handle {
        let _ = h.await;
    }
    for handle in edr_handles {
        let _ = handle.await;
    }
    println!("Server berhenti dengan bersih.");
    Ok(())
}

fn handle_cli_subcommand(
    sub: &str,
    opts: &CliOptions,
    config_path: &PathBuf,
    db_path: &PathBuf,
) -> Result<()> {
    match sub {
        "init-config" => {
            if config_path.exists() && !opts.force_flag {
                println!(
                    "Config already exists at {} (use --force to overwrite).",
                    config_path.display()
                );
                return Ok(());
            }
            let default_repo = if cfg!(windows) {
                "F:/restic-repo".to_string()
            } else {
                "/var/backups/kevbean-restic".to_string()
            };
            let repo = opts.repo_arg.clone().unwrap_or(default_repo);
            let password = opts
                .password_arg
                .clone()
                .unwrap_or_else(|| "CHANGE_ME_STRONG_PASSWORD".to_string());
            let sources: Vec<String> = match &opts.sources_arg {
                Some(csv) => csv
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect(),
                None => {
                    if cfg!(windows) {
                        vec![std::env::var("USERPROFILE")
                            .unwrap_or_else(|_| "C:/Users/Public".to_string())
                            .replace('\\', "/")]
                    } else {
                        vec!["/etc".to_string(), "/home".to_string()]
                    }
                }
            };
            let retention_days = opts.retention_days_arg.unwrap_or(7).clamp(1, 365);
            let bind_addr = opts
                .bind_arg
                .clone()
                .unwrap_or_else(|| DEFAULT_BIND_ADDR.to_string());

            let cfg = Config {
                repository: config::RepoConfig {
                    path: repo,
                    password,
                },
                backup: config::BackupConfig {
                    sources,
                    excludes: vec![
                        "**/node_modules/**".into(),
                        "**/target/**".into(),
                        "**/.venv/**".into(),
                        "**/.cache/**".into(),
                        "*.tmp".into(),
                    ],
                    use_vss: cfg!(windows),
                    vss_fallback: true,
                    compression: "auto".into(),
                    read_concurrency: 4,
                    skip_dev_caches: true,
                },
                retention: config::RetentionConfig {
                    enabled: true,
                    keep_daily: retention_days,
                    keep_weekly: 0,
                    keep_monthly: 0,
                    auto_prune: true,
                },
                schedule: config::ScheduleConfig::default(),
                notifications: config::NotificationConfig::default(),
                security: config::SecurityConfig::default(),
                update: config::UpdateConfig::default(),
                monitor: config::MonitorConfig::default(),
                ml: config::MlConfig::default(),
                server: config::ServerConfig { bind_addr },
            };
            if let Some(parent) = config_path.parent() {
                if !parent.as_os_str().is_empty() {
                    let _ = std::fs::create_dir_all(parent);
                }
            }
            cfg.save(config_path)?;
            println!("Generated config.toml at {}", config_path.display());
            println!("  Repository    : {}", cfg.repository.path);
            println!("  Sources       : {:?}", cfg.backup.sources);
            println!("  Retention     : {} daily snapshots (auto_prune=true)", cfg.retention.keep_daily);
            println!("  Bind address  : {}", cfg.server.bind_addr);
            Ok(())
        }
        "status" => {
            let rt = tokio::runtime::Runtime::new()?;
            rt.block_on(async {
                let bind = Config::load(config_path)
                    .map(|c| c.server.bind_addr)
                    .unwrap_or_else(|_| DEFAULT_BIND_ADDR.to_string());
                let url = format!("http://{}/api/status", bind.replace("0.0.0.0", "127.0.0.1"));
                let client = reqwest::Client::builder()
                    .timeout(std::time::Duration::from_secs(2))
                    .build()?;
                match client.get(&url).send().await {
                    Ok(resp) if resp.status().is_success() => {
                        let v: serde_json::Value = resp.json().await?;
                        println!("Kevbean Backup Agent: ONLINE ({url})");
                        println!("  Version     : v{}", v["app_version"].as_str().unwrap_or("?"));
                        println!("  Status      : {}", v["status"].as_str().unwrap_or("?"));
                        println!("  Last Backup : {}", v["last_status"].as_str().unwrap_or("NONE"));
                        println!("  Repository  : {}", v["repository_path"].as_str().unwrap_or("?"));
                        println!("  Schedule    : {}", v["schedule_summary"].as_str().unwrap_or("?"));
                    }
                    _ => {
                        println!("Kevbean Backup Agent: OFFLINE (not reachable at {url})");
                        if db_path.exists() {
                            if let Ok(db) = Database::new(db_path) {
                                if let Ok(jobs) = db.list_jobs(1) {
                                    if let Some(last) = jobs.first() {
                                        println!(
                                            "  Last SQLite Job: {} ({}, {:.1}s)",
                                            last.status, last.end_time, last.duration_secs
                                        );
                                    }
                                }
                            }
                        }
                    }
                }
                Ok(())
            })
        }
        "prune" => {
            let cfg = Config::load(config_path)?;
            let rt = tokio::runtime::Runtime::new()?;
            rt.block_on(async {
                println!(
                    "Running retention prune (keep-daily={}, keep-weekly={}, keep-monthly={})...",
                    cfg.retention.keep_daily, cfg.retention.keep_weekly, cfg.retention.keep_monthly
                );
                match backup::run_retention_prune(&cfg).await {
                    Ok(rep) => {
                        println!("{}", rep.summary);
                        if !rep.output.is_empty() {
                            println!("{}", rep.output);
                        }
                        Ok(())
                    }
                    Err(err) => anyhow::bail!("{err}"),
                }
            })
        }
        "backup" => {
            let cfg = Config::load(config_path)?;
            let db = Database::new(db_path)?;
            let rt = tokio::runtime::Runtime::new()?;
            rt.block_on(async {
                let state = Arc::new(Mutex::new(AppState::new(
                    cfg.clone(),
                    db.clone(),
                    config_path.clone(),
                    db_path.clone(),
                    false,
                    None,
                )));
                let (_tx, rx) = watch::channel(false);
                backup::run_backup_job(cfg, db, state, "CLI", rx).await;
                Ok(())
            })
        }
        _ => anyhow::bail!("Unknown subcommand: {sub}"),
    }
}
