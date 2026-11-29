mod backup;
mod config;
mod db;
mod web;

use anyhow::{Context, Result};
use config::Config;
use db::{Database, DEFAULT_DB_PATH};
use std::sync::Arc;
use tokio::sync::Mutex;
use web::AppState;

const CONFIG_PATH: &str = "config.toml";
const BIND_ADDR: &str = "127.0.0.1:8080";

#[tokio::main]
async fn main() -> Result<()> {
    let config = Config::load(CONFIG_PATH)?;
    let db = Database::new(DEFAULT_DB_PATH)?;

    println!("==============================================");
    println!("  Local Backup Agent & Monitoring Dashboard");
    println!("==============================================");
    println!("Config     : {CONFIG_PATH}");
    println!("Repository : {}", config.repository.path);
    println!("Sources    : {:?}", config.backup.sources);
    println!("Database   : {DEFAULT_DB_PATH}");
    println!("Dashboard  : http://localhost:8080");
    println!("Tekan Ctrl+C untuk menghentikan agent.");

    let shared_state = Arc::new(Mutex::new(AppState::new(config, db)));
    let app = web::create_router(shared_state);

    let listener = tokio::net::TcpListener::bind(BIND_ADDR)
        .await
        .with_context(|| format!("Gagal bind server HTTP pada {BIND_ADDR}"))?;

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .context("Server Axum berhenti karena error")?;

    println!("Server berhenti dengan bersih.");
    Ok(())
    
}

async fn shutdown_signal() {
    if let Err(err) = tokio::signal::ctrl_c().await {
        eprintln!("Gagal mendengarkan sinyal Ctrl+C: {err}");
        return;
    }
    println!("\nMenerima sinyal Ctrl+C, menghentikan Local Backup Agent...");
}
