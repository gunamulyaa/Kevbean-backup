use crate::db::ThreatFeedMeta;
use crate::edr::EdrRuntime;
use anyhow::Result;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;

pub const CVE_FEED_FILE: &str = "cve_feed.json";
pub const IOC_FEED_FILE: &str = "ioc_feed.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CveRule {
    pub cve_id: String,
    pub product_keyword: String,
    #[serde(default)]
    pub vendor: String,
    /// Optional version threshold; installed versions strictly below this are flagged.
    #[serde(default)]
    pub fixed_version: Option<String>,
    pub severity: String,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IocEntry {
    /// "sha256" | "process" | "port"
    pub indicator_type: String,
    pub value: String,
    pub severity: String,
    pub description: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct FeedSyncReport {
    pub cve_status: String,
    pub cve_records: usize,
    pub ioc_status: String,
    pub ioc_records: usize,
    pub deferred_for_backup: bool,
}

/// Curated baseline CVE rules bundled so offline CVE scanning works cleanly out of the box.
pub fn baseline_cve_rules() -> Vec<CveRule> {
    vec![
        CveRule {
            cve_id: "CVE-2025-0411".into(),
            product_keyword: "7-zip".into(),
            vendor: "7-Zip".into(),
            fixed_version: Some("24.09".into()),
            severity: "HIGH".into(),
            description: "7-Zip Mark-of-the-Web (MotW) protection bypass vulnerability (fixed in 24.09).".into(),
        },
        CveRule {
            cve_id: "CVE-2023-38831".into(),
            product_keyword: "winrar".into(),
            vendor: "RARLAB".into(),
            fixed_version: Some("6.23".into()),
            severity: "CRITICAL".into(),
            description: "WinRAR arbitrary code execution when opening crafted archives (fixed in 6.23).".into(),
        },
        CveRule {
            cve_id: "CVE-2024-32002".into(),
            product_keyword: "git".into(),
            vendor: "Git".into(),
            fixed_version: Some("2.45.1".into()),
            severity: "CRITICAL".into(),
            description: "Git recursive clone RCE via crafted submodule symlinks (fixed in 2.45.1).".into(),
        },
        CveRule {
            cve_id: "CVE-2024-31497".into(),
            product_keyword: "putty".into(),
            vendor: "PuTTY".into(),
            fixed_version: Some("0.81".into()),
            severity: "CRITICAL".into(),
            description: "PuTTY NIST P-521 private key recovery vulnerability (fixed in 0.81).".into(),
        },
        CveRule {
            cve_id: "CVE-2024-4577".into(),
            product_keyword: "php".into(),
            vendor: "PHP".into(),
            fixed_version: Some("8.3.8".into()),
            severity: "CRITICAL".into(),
            description: "PHP-CGI argument injection on Windows (fixed in 8.3.8 / 8.2.20 / 8.1.29).".into(),
        },
        CveRule {
            cve_id: "CVE-2024-6387".into(),
            product_keyword: "openssh".into(),
            vendor: "OpenBSD".into(),
            fixed_version: Some("9.8".into()),
            severity: "HIGH".into(),
            description: "OpenSSH regreSSHion signal handler race condition (fixed in 9.8).".into(),
        },
        CveRule {
            cve_id: "CVE-2023-38545".into(),
            product_keyword: "curl".into(),
            vendor: "curl".into(),
            fixed_version: Some("8.4.0".into()),
            severity: "HIGH".into(),
            description: "curl SOCKS5 heap buffer overflow (fixed in 8.4.0).".into(),
        },
        CveRule {
            cve_id: "CVE-2024-7971".into(),
            product_keyword: "google chrome".into(),
            vendor: "Google".into(),
            fixed_version: Some("128.0.6613.84".into()),
            severity: "HIGH".into(),
            description: "Chrome V8 type confusion exploited in the wild (fixed in 128.0.6613.84).".into(),
        },
        CveRule {
            cve_id: "CVE-2024-9680".into(),
            product_keyword: "mozilla firefox".into(),
            vendor: "Mozilla".into(),
            fixed_version: Some("131.0.2".into()),
            severity: "CRITICAL".into(),
            description: "Firefox Animation timeline use-after-free vulnerability (fixed in 131.0.2).".into(),
        },
        CveRule {
            cve_id: "CVE-2024-3094".into(),
            product_keyword: "xz-utils".into(),
            vendor: "Tukaani".into(),
            fixed_version: Some("5.6.2".into()),
            severity: "CRITICAL".into(),
            description: "XZ Utils compromised release supply-chain backdoor (5.6.0-5.6.1).".into(),
        },
        CveRule {
            cve_id: "CVE-2023-4966".into(),
            product_keyword: "openssl".into(),
            vendor: "OpenSSL".into(),
            fixed_version: Some("3.0.12".into()),
            severity: "MEDIUM".into(),
            description: "Outdated OpenSSL 3.0.x branch detected; verify security patches.".into(),
        },
        CveRule {
            cve_id: "CVE-2024-46982".into(),
            product_keyword: "vlc media player".into(),
            vendor: "VideoLAN".into(),
            fixed_version: Some("3.0.21".into()),
            severity: "MEDIUM".into(),
            description: "VLC Media Player memory corruption in older 3.0.x releases (fixed in 3.0.21).".into(),
        },
    ]
}

/// Curated baseline IOC entries bundled for offline verification & safety checks.
pub fn baseline_ioc_entries() -> Vec<IocEntry> {
    vec![
        IocEntry {
            indicator_type: "sha256".into(),
            // Standard EICAR 68-byte test file SHA-256
            value: "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f".into(),
            severity: "CRITICAL".into(),
            description: "Standard EICAR antivirus test file SHA-256 hash".into(),
        },
        IocEntry {
            indicator_type: "process".into(),
            value: "mimikatz".into(),
            severity: "CRITICAL".into(),
            description: "Known credential dumping tool process name (Mimikatz)".into(),
        },
        IocEntry {
            indicator_type: "process".into(),
            value: "xmrig".into(),
            severity: "HIGH".into(),
            description: "Known unauthorized cryptominer binary name (XMRig)".into(),
        },
        IocEntry {
            indicator_type: "port".into(),
            value: "4444".into(),
            severity: "HIGH".into(),
            description: "Common Metasploit / reverse-shell default listener port (4444)".into(),
        },
        IocEntry {
            indicator_type: "port".into(),
            value: "31337".into(),
            severity: "HIGH".into(),
            description: "Common backdoor listener port (31337)".into(),
        },
    ]
}

/// Ensures baseline `feeds/cve_feed.json` and `feeds/ioc_feed.json` exist on disk and loads
/// IOC SHA-256 hashes into `AvEngine` so local/offline operation works immediately on boot.
pub async fn ensure_local_feeds_loaded(runtime: &EdrRuntime) -> Result<()> {
    fs::create_dir_all(&runtime.dirs.feeds_dir)?;
    let cve_path = runtime.dirs.feeds_dir.join(CVE_FEED_FILE);
    let ioc_path = runtime.dirs.feeds_dir.join(IOC_FEED_FILE);
    let now = Utc::now().to_rfc3339();

    if !cve_path.exists() {
        let baseline = baseline_cve_rules();
        fs::write(&cve_path, serde_json::to_string_pretty(&baseline)?)?;
        let _ = runtime.db.upsert_threat_feed_meta(&ThreatFeedMeta {
            feed_name: "cve_catalog".into(),
            last_updated: now.clone(),
            record_count: baseline.len() as i64,
            status: "LOCAL_CACHE".into(),
        });
    }

    if !ioc_path.exists() {
        let baseline = baseline_ioc_entries();
        fs::write(&ioc_path, serde_json::to_string_pretty(&baseline)?)?;
        let _ = runtime.db.upsert_threat_feed_meta(&ThreatFeedMeta {
            feed_name: "ioc_hashes".into(),
            last_updated: now,
            record_count: baseline.len() as i64,
            status: "LOCAL_CACHE".into(),
        });
    }

    // Load SHA-256 IOC hashes into AvEngine
    let iocs = load_local_ioc_feed(&runtime.dirs.feeds_dir);
    let hashes: HashSet<String> = iocs
        .into_iter()
        .filter(|e| e.indicator_type.eq_ignore_ascii_case("sha256"))
        .map(|e| e.value.to_lowercase())
        .collect();
    let mut av_guard = runtime.av.write().await;
    av_guard.replace_ioc_hashes(hashes);

    Ok(())
}

pub fn load_local_cve_feed(feeds_dir: &Path) -> Vec<CveRule> {
    let path = feeds_dir.join(CVE_FEED_FILE);
    match fs::read_to_string(&path)
        .ok()
        .and_then(|s| serde_json::from_str::<Vec<CveRule>>(&s).ok())
    {
        Some(list) if !list.is_empty() => list,
        _ => baseline_cve_rules(),
    }
}

pub fn load_local_ioc_feed(feeds_dir: &Path) -> Vec<IocEntry> {
    let path = feeds_dir.join(IOC_FEED_FILE);
    match fs::read_to_string(&path)
        .ok()
        .and_then(|s| serde_json::from_str::<Vec<IocEntry>>(&s).ok())
    {
        Some(list) if !list.is_empty() => list,
        _ => baseline_ioc_entries(),
    }
}

#[derive(Debug, Deserialize)]
struct CisaKevCatalog {
    #[serde(default)]
    vulnerabilities: Vec<CisaKevEntry>,
}

#[derive(Debug, Deserialize)]
struct CisaKevEntry {
    #[serde(rename = "cveID", default)]
    cve_id: String,
    #[serde(rename = "vendorProject", default)]
    vendor_project: String,
    #[serde(default)]
    product: String,
    #[serde(rename = "shortDescription", default)]
    short_description: String,
}

/// Downloads fresh Threat Intelligence feeds (CVE + IOC) into `feeds/` when online,
/// with graceful offline fallback to the local cache without fatal errors.
/// Automatically defers if an official backup job is actively running.
pub async fn sync_threat_feeds(runtime: &EdrRuntime) -> Result<FeedSyncReport> {
    ensure_local_feeds_loaded(runtime).await?;

    if runtime.is_backup_active().await {
        let cve_count = load_local_cve_feed(&runtime.dirs.feeds_dir).len();
        let ioc_count = load_local_ioc_feed(&runtime.dirs.feeds_dir).len();
        let now = Utc::now().to_rfc3339();
        let _ = runtime.db.upsert_threat_feed_meta(&ThreatFeedMeta {
            feed_name: "cve_catalog".into(),
            last_updated: now.clone(),
            record_count: cve_count as i64,
            status: "DEFERRED_BACKUP_ACTIVE".into(),
        });
        let _ = runtime.db.upsert_threat_feed_meta(&ThreatFeedMeta {
            feed_name: "ioc_hashes".into(),
            last_updated: now,
            record_count: ioc_count as i64,
            status: "DEFERRED_BACKUP_ACTIVE".into(),
        });
        return Ok(FeedSyncReport {
            cve_status: "DEFERRED_BACKUP_ACTIVE".into(),
            cve_records: cve_count,
            ioc_status: "DEFERRED_BACKUP_ACTIVE".into(),
            ioc_records: ioc_count,
            deferred_for_backup: true,
        });
    }

    let client = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(8))
        .timeout(Duration::from_secs(20))
        .user_agent("Kevbean-Backup-EDR/0.1")
        .build()?;

    let now = Utc::now().to_rfc3339();

    // 1. Sync CVE catalog (CISA KEV or compatible JSON)
    let (cve_status, cve_records) =
        sync_cve_feed(&client, &runtime.config.security.feed_urls.cve_url, &runtime.dirs.feeds_dir).await;
    let _ = runtime.db.upsert_threat_feed_meta(&ThreatFeedMeta {
        feed_name: "cve_catalog".into(),
        last_updated: now.clone(),
        record_count: cve_records as i64,
        status: cve_status.clone(),
    });

    // 2. Sync IOC hashes (MalwareBazaar text list or JSON)
    let (ioc_status, ioc_records) =
        sync_ioc_feed(&client, &runtime.config.security.feed_urls.ioc_url, &runtime.dirs.feeds_dir).await;
    let _ = runtime.db.upsert_threat_feed_meta(&ThreatFeedMeta {
        feed_name: "ioc_hashes".into(),
        last_updated: now,
        record_count: ioc_records as i64,
        status: ioc_status.clone(),
    });

    // Hot-reload updated IOC SHA-256 hashes into AvEngine
    let iocs = load_local_ioc_feed(&runtime.dirs.feeds_dir);
    let hashes: HashSet<String> = iocs
        .into_iter()
        .filter(|e| e.indicator_type.eq_ignore_ascii_case("sha256"))
        .map(|e| e.value.to_lowercase())
        .collect();
    {
        let mut av_guard = runtime.av.write().await;
        av_guard.replace_ioc_hashes(hashes);
    }

    Ok(FeedSyncReport {
        cve_status,
        cve_records,
        ioc_status,
        ioc_records,
        deferred_for_backup: false,
    })
}

async fn sync_cve_feed(client: &reqwest::Client, url: &str, feeds_dir: &Path) -> (String, usize) {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        let local = load_local_cve_feed(feeds_dir);
        return ("LOCAL_CACHE".into(), local.len());
    }

    match client.get(trimmed).send().await {
        Ok(resp) if resp.status().is_success() => {
            if let Ok(text) = resp.text().await {
                let mut merged = baseline_cve_rules();
                let mut seen: HashSet<String> =
                    merged.iter().map(|r| r.cve_id.to_uppercase()).collect();

                if let Ok(kev) = serde_json::from_str::<CisaKevCatalog>(&text) {
                    for entry in kev.vulnerabilities.into_iter().take(1500) {
                        let id = entry.cve_id.trim().to_uppercase();
                        if id.is_empty() || !seen.insert(id.clone()) {
                            continue;
                        }
                        merged.push(CveRule {
                            cve_id: id,
                            product_keyword: entry.product.trim().to_lowercase(),
                            vendor: entry.vendor_project.trim().to_string(),
                            fixed_version: None,
                            severity: "HIGH".into(),
                            description: entry.short_description.trim().to_string(),
                        });
                    }
                } else if let Ok(direct) = serde_json::from_str::<Vec<CveRule>>(&text) {
                    for rule in direct.into_iter().take(2000) {
                        if seen.insert(rule.cve_id.to_uppercase()) {
                            merged.push(rule);
                        }
                    }
                }

                if let Ok(serialized) = serde_json::to_string_pretty(&merged) {
                    let _ = fs::write(feeds_dir.join(CVE_FEED_FILE), serialized);
                }
                return ("ONLINE_SYNCED".into(), merged.len());
            }
            let local = load_local_cve_feed(feeds_dir);
            ("OFFLINE_FALLBACK".into(), local.len())
        }
        Ok(resp) => {
            eprintln!(
                "[edr/feeds] CVE feed HTTP {} ({}), menggunakan cache lokal.",
                resp.status(),
                trimmed
            );
            let local = load_local_cve_feed(feeds_dir);
            ("OFFLINE_FALLBACK".into(), local.len())
        }
        Err(err) => {
            eprintln!("[edr/feeds] CVE feed offline/unreachable ({err}), menggunakan cache lokal.");
            let local = load_local_cve_feed(feeds_dir);
            ("OFFLINE_FALLBACK".into(), local.len())
        }
    }
}

async fn sync_ioc_feed(client: &reqwest::Client, url: &str, feeds_dir: &Path) -> (String, usize) {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        let local = load_local_ioc_feed(feeds_dir);
        return ("LOCAL_CACHE".into(), local.len());
    }

    match client.get(trimmed).send().await {
        Ok(resp) if resp.status().is_success() => {
            if let Ok(text) = resp.text().await {
                let mut merged = baseline_ioc_entries();
                let mut seen: HashSet<String> = merged
                    .iter()
                    .map(|e| format!("{}:{}", e.indicator_type, e.value.to_lowercase()))
                    .collect();

                if let Ok(direct) = serde_json::from_str::<Vec<IocEntry>>(&text) {
                    for entry in direct.into_iter().take(5000) {
                        let key = format!(
                            "{}:{}",
                            entry.indicator_type.to_lowercase(),
                            entry.value.to_lowercase()
                        );
                        if seen.insert(key) {
                            merged.push(entry);
                        }
                    }
                } else {
                    // Parse newline-separated SHA-256 text feed (e.g. abuse.ch MalwareBazaar)
                    for line in text.lines().take(5000) {
                        let clean = line.trim().to_lowercase();
                        if clean.is_empty() || clean.starts_with('#') {
                            continue;
                        }
                        if clean.len() == 64 && clean.chars().all(|c| c.is_ascii_hexdigit()) {
                            let key = format!("sha256:{clean}");
                            if seen.insert(key) {
                                merged.push(IocEntry {
                                    indicator_type: "sha256".into(),
                                    value: clean,
                                    severity: "CRITICAL".into(),
                                    description: "Synced malicious SHA-256 hash from threat feed".into(),
                                });
                            }
                        }
                    }
                }

                if let Ok(serialized) = serde_json::to_string_pretty(&merged) {
                    let _ = fs::write(feeds_dir.join(IOC_FEED_FILE), serialized);
                }
                return ("ONLINE_SYNCED".into(), merged.len());
            }
            let local = load_local_ioc_feed(feeds_dir);
            ("OFFLINE_FALLBACK".into(), local.len())
        }
        Ok(resp) => {
            eprintln!(
                "[edr/feeds] IOC feed HTTP {} ({}), menggunakan cache lokal.",
                resp.status(),
                trimmed
            );
            let local = load_local_ioc_feed(feeds_dir);
            ("OFFLINE_FALLBACK".into(), local.len())
        }
        Err(err) => {
            eprintln!("[edr/feeds] IOC feed offline/unreachable ({err}), menggunakan cache lokal.");
            let local = load_local_ioc_feed(feeds_dir);
            ("OFFLINE_FALLBACK".into(), local.len())
        }
    }
}

/// Spawns the scheduled Threat Intelligence sync worker in a fault-isolated task.
pub fn spawn_feed_sync_worker(
    runtime: Arc<EdrRuntime>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        if let Err(err) = ensure_local_feeds_loaded(&runtime).await {
            eprintln!("[edr/feeds] Gagal inisialisasi cache feed lokal: {err}");
        }

        let interval_hours = runtime.config.security.feed_sync_interval_hours;
        if interval_hours == 0 {
            return;
        }

        // Wait 20 seconds after boot before attempting first background online sync
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    return;
                }
            }
            _ = tokio::time::sleep(Duration::from_secs(20)) => {}
        }

        let _ = sync_threat_feeds(&runtime).await;

        let mut ticker = tokio::time::interval(Duration::from_secs(interval_hours * 3600));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        ticker.tick().await; // consume immediate first tick

        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                _ = ticker.tick() => {
                    if let Err(err) = sync_threat_feeds(&runtime).await {
                        eprintln!("[edr/feeds] Sinkronisasi terjadwal gagal (fallback lokal tetap aktif): {err}");
                    }
                }
            }
        }
    })
}
