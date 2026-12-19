mod backup;
mod config;
mod db;
mod edr;
mod ml;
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
    show_help: bool,
}

fn parse_cli() -> CliOptions {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut opts = CliOptions {
        config_override: None,
        db_override: None,
        run_as_service: false,
        user_mode: false,
        service_action: None,
        show_help: false,
    };

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => opts.show_help = true,
            "--service" => opts.run_as_service = true,
            "--user" => opts.user_mode = true,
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
            "service" => {
                if i + 1 < args.len() {
                    opts.service_action = Some(args[i + 1].clone());
                    i += 1;
                } else {
                    opts.service_action = Some("status".to_string());
                }
            }
            _ => {}
        }
        i += 1;
    }

    opts
}

fn print_help() {
    println!("Kevbean Local Backup Agent (kevbean-backup)");
    println!();
    println!("USAGE:");
    println!("  kevbean-backup [OPTIONS]");
    println!("  kevbean-backup service <install|uninstall|start|stop|status> [OPTIONS]");
    println!();
    println!("OPTIONS:");
    println!("  --config <PATH>   Path ke file config.toml (default: C:\\ProgramData\\KevbeanBackupAgent\\config.toml untuk service, atau ./config.toml)");
    println!("  --db-path <PATH>  Path ke database SQLite (alias: --db; default: backup_history.db di folder config)");
    println!("  --service         Jalankan dalam mode Windows Service (dipanggil otomatis oleh Windows SCM)");
    println!("  --user            Mode systemd --user (khusus Linux)");
    println!("  -h, --help        Tampilkan bantuan ini");
}

fn main() -> Result<()> {
    let opts = parse_cli();
    if opts.show_help {
        print_help();
        return Ok(());
    }

    let config_path =
        config::resolve_config_path(opts.config_override.as_deref(), opts.run_as_service);
    let db_path = config::resolve_db_path(opts.db_override.as_deref(), &config_path);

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
    let bind_addr =
        std::env::var("BACKUP_AGENT_BIND").unwrap_or_else(|_| DEFAULT_BIND_ADDR.to_string());

    println!("==============================================");
    println!("  Kevbean Local Backup Agent & Dashboard");
    println!("==============================================");
    println!(
        "Mode        : {}",
        if running_as_service {
            "OS Service (LocalSystem)"
        } else {
            "Interactive"
        }
    );
    println!("Config      : {}", config_path.display());
    println!("Repository  : {}", config.repository.path);
    println!("Sources     : {:?}", config.backup.sources);
    println!("Compression : {}", config.normalized_compression());
    println!(
        "VSS         : {} (fallback={})",
        config.backup.use_vss, config.backup.vss_fallback
    );
    println!("Schedule    : {}", scheduler::describe_schedule(&config.schedule));
    println!("Database    : {}", db_path.display());
    println!("Dashboard   : http://{bind_addr}");
    if !running_as_service {
        println!("Tekan Ctrl+C untuk menghentikan agent.");
    }

    let shared_state = Arc::new(Mutex::new(AppState::new(
        config.clone(),
        db.clone(),
        config_path.clone(),
        db_path.clone(),
        running_as_service,
        shutdown_tx,
    )));

    // Jalankan modul Device Monitor (CPU, RAM, ROM, Network, Battery, Suhu & 24h SQLite history)
    let monitor_runtime = system_monitor::DeviceMonitorRuntime::new(
        config.monitor.clone(),
        db.clone(),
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
