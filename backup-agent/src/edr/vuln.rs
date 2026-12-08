use crate::db::{Database, NewVulnFinding};
use crate::edr::feeds::{load_local_cve_feed, load_local_ioc_feed, CveRule};
use crate::edr::network::ListeningPortInfo;
use crate::edr::EdrRuntime;
use anyhow::Result;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::Path;
use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};
use tokio::process::Command;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstalledApp {
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub publisher: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct VulnAuditSummary {
    pub apps_inventoried: usize,
    pub cve_matches: usize,
    pub ioc_matches: usize,
    pub deferred_for_backup: bool,
}

/// Collects installed software inventory (Windows Registry Uninstall keys or Linux dpkg/rpm).
pub async fn collect_installed_apps() -> Vec<InstalledApp> {
    #[cfg(windows)]
    {
        let script = r#"
$paths = @(
  'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*',
  'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
  'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*'
)
$apps = foreach ($p in $paths) {
  Get-ItemProperty -Path $p -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName } | ForEach-Object {
    [PSCustomObject]@{
      name = [string]$_.DisplayName
      version = [string]($_.DisplayVersion)
      publisher = [string]($_.Publisher)
    }
  }
}
$apps | Sort-Object name -Unique | ConvertTo-Json -Compress
"#;
        let out = Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", script])
            .output()
            .await;

        if let Ok(output) = out {
            if output.status.success() {
                let stdout = String::from_utf8_lossy(&output.stdout);
                let trimmed = stdout.trim();
                if let Ok(list) = serde_json::from_str::<Vec<InstalledApp>>(trimmed) {
                    return list;
                }
                if let Ok(single) = serde_json::from_str::<InstalledApp>(trimmed) {
                    return vec![single];
                }
            }
        }
        Vec::new()
    }

    #[cfg(not(windows))]
    {
        if let Ok(output) = Command::new("dpkg-query")
            .args(["-W", "-f=${Package}\t${Version}\n"])
            .output()
            .await
        {
            if output.status.success() {
                let stdout = String::from_utf8_lossy(&output.stdout);
                return stdout
                    .lines()
                    .filter_map(|line| {
                        let mut parts = line.split('\t');
                        let name = parts.next()?.trim();
                        let version = parts.next().unwrap_or("").trim();
                        if name.is_empty() {
                            return None;
                        }
                        Some(InstalledApp {
                            name: name.to_string(),
                            version: version.to_string(),
                            publisher: "dpkg".to_string(),
                        })
                    })
                    .collect();
            }
        }

        if let Ok(output) = Command::new("rpm")
            .args(["-qa", "--qf", "%{NAME}\t%{VERSION}\n"])
            .output()
            .await
        {
            if output.status.success() {
                let stdout = String::from_utf8_lossy(&output.stdout);
                return stdout
                    .lines()
                    .filter_map(|line| {
                        let mut parts = line.split('\t');
                        let name = parts.next()?.trim();
                        let version = parts.next().unwrap_or("").trim();
                        if name.is_empty() {
                            return None;
                        }
                        Some(InstalledApp {
                            name: name.to_string(),
                            version: version.to_string(),
                            publisher: "rpm".to_string(),
                        })
                    })
                    .collect();
            }
        }

        Vec::new()
    }
}

/// Runs Application Inventory + local CVE matching and IOC matching (processes, ports, quarantined hashes),
/// saving findings into `vuln_findings` (`category = "CVE"` and `category = "IOC"`).
/// Automatically defers if an official backup job is actively running.
pub async fn run_cve_and_ioc_audit(
    runtime: &EdrRuntime,
    listening_ports: &[ListeningPortInfo],
) -> Result<VulnAuditSummary> {
    if runtime.is_backup_active().await {
        return Ok(VulnAuditSummary {
            apps_inventoried: 0,
            cve_matches: 0,
            ioc_matches: 0,
            deferred_for_backup: true,
        });
    }

    let _permit = runtime.heavy_scan_gate.acquire().await?;
    let apps = collect_installed_apps().await;
    let cve_rules = load_local_cve_feed(&runtime.dirs.feeds_dir);
    let cve_findings = match_apps_against_cves(&apps, &cve_rules);
    let cve_count = runtime
        .db
        .replace_vuln_findings_for_category("CVE", &cve_findings)?;

    let ioc_findings = run_ioc_matching(&runtime.db, &runtime.dirs.feeds_dir, listening_ports);
    let ioc_count = runtime
        .db
        .replace_vuln_findings_for_category("IOC", &ioc_findings)?;

    Ok(VulnAuditSummary {
        apps_inventoried: apps.len(),
        cve_matches: cve_count,
        ioc_matches: ioc_count,
        deferred_for_backup: false,
    })
}

pub fn match_apps_against_cves(apps: &[InstalledApp], rules: &[CveRule]) -> Vec<NewVulnFinding> {
    let ts = Utc::now().to_rfc3339();
    let mut findings = Vec::new();
    let mut seen: HashSet<(String, String)> = HashSet::new();

    for app in apps {
        let app_name_lower = app.name.trim().to_lowercase();
        if app_name_lower.is_empty() {
            continue;
        }
        let app_ver = app.version.trim();

        for rule in rules {
            let kw = rule.product_keyword.trim().to_lowercase();
            if kw.len() < 3 {
                continue;
            }
            if !product_name_matches(&app_name_lower, &kw) {
                continue;
            }

            // If rule has a fixed_version threshold, only flag when installed version is strictly older
            if let Some(fixed) = &rule.fixed_version {
                if app_ver.is_empty() || !version_is_less_than(app_ver, fixed) {
                    continue;
                }
            } else {
                // For generic KEV entries without fixed_version, require exact product match to avoid noise
                if app_name_lower != kw {
                    continue;
                }
            }

            let dedup_key = (app.name.clone(), rule.cve_id.clone());
            if !seen.insert(dedup_key) {
                continue;
            }

            let target = if app_ver.is_empty() {
                app.name.clone()
            } else {
                format!("{} ({app_ver})", app.name)
            };
            let desc = match &rule.fixed_version {
                Some(fixed) => format!("{} Installed: {app_ver}, fixed in: {fixed}.", rule.description),
                None => rule.description.clone(),
            };

            findings.push(NewVulnFinding {
                scan_timestamp: ts.clone(),
                category: "CVE".to_string(),
                target_name: target,
                identifier: rule.cve_id.clone(),
                severity: rule.severity.to_uppercase(),
                description: desc,
                status: "OPEN".to_string(),
            });
        }
    }

    findings
}

fn run_ioc_matching(
    db: &Database,
    feeds_dir: &Path,
    listening_ports: &[ListeningPortInfo],
) -> Vec<NewVulnFinding> {
    let ts = Utc::now().to_rfc3339();
    let iocs = load_local_ioc_feed(feeds_dir);
    let mut findings = Vec::new();
    let mut seen: HashSet<(String, String)> = HashSet::new();

    // 1. Check running processes against IOC process indicators
    let mut sys = System::new();
    let refresh_kind = ProcessRefreshKind::new().with_cmd(UpdateKind::OnlyIfNotSet);
    sys.refresh_processes_specifics(ProcessesToUpdate::All, refresh_kind);

    let proc_iocs: Vec<_> = iocs
        .iter()
        .filter(|i| i.indicator_type.eq_ignore_ascii_case("process"))
        .collect();

    for (pid, proc_info) in sys.processes() {
        let name_lower = proc_info.name().to_string_lossy().to_lowercase();
        for ioc in &proc_iocs {
            let needle = ioc.value.trim().to_lowercase();
            if !needle.is_empty() && name_lower.contains(&needle) {
                let target = format!("{} (PID {})", proc_info.name().to_string_lossy(), pid.as_u32());
                if seen.insert((target.clone(), ioc.value.clone())) {
                    findings.push(NewVulnFinding {
                        scan_timestamp: ts.clone(),
                        category: "IOC".to_string(),
                        target_name: target,
                        identifier: format!("IOC-PROC:{}", ioc.value),
                        severity: ioc.severity.to_uppercase(),
                        description: ioc.description.clone(),
                        status: "OPEN".to_string(),
                    });
                }
            }
        }
    }

    // 2. Check listening ports against IOC port indicators
    let port_iocs: Vec<_> = iocs
        .iter()
        .filter(|i| i.indicator_type.eq_ignore_ascii_case("port"))
        .collect();

    for p in listening_ports {
        let port_str = p.local_port.to_string();
        for ioc in &port_iocs {
            if ioc.value.trim() == port_str {
                let target = format!("{}:{} ({})", p.local_addr, p.local_port, p.process_name);
                if seen.insert((target.clone(), port_str.clone())) {
                    findings.push(NewVulnFinding {
                        scan_timestamp: ts.clone(),
                        category: "IOC".to_string(),
                        target_name: target,
                        identifier: format!("IOC-PORT:{port_str}"),
                        severity: ioc.severity.to_uppercase(),
                        description: ioc.description.clone(),
                        status: "OPEN".to_string(),
                    });
                }
            }
        }
    }

    // 3. Cross-check active quarantined file SHA-256 hashes against IOC hash feed
    let hash_iocs: std::collections::HashMap<String, &crate::edr::feeds::IocEntry> = iocs
        .iter()
        .filter(|i| i.indicator_type.eq_ignore_ascii_case("sha256"))
        .map(|i| (i.value.trim().to_lowercase(), i))
        .collect();

    if let Ok(q_items) = db.list_quarantine_items(200) {
        for item in q_items {
            if !item.status.eq_ignore_ascii_case("QUARANTINED") {
                continue;
            }
            if let Some(ioc) = hash_iocs.get(&item.sha256.to_lowercase()) {
                if seen.insert((item.original_path.clone(), item.sha256.clone())) {
                    findings.push(NewVulnFinding {
                        scan_timestamp: ts.clone(),
                        category: "IOC".to_string(),
                        target_name: item.original_path,
                        identifier: format!("SHA256:{}", &item.sha256[..item.sha256.len().min(16)]),
                        severity: ioc.severity.to_uppercase(),
                        description: format!("{} (quarantined #{})", ioc.description, item.id),
                        status: "QUARANTINED".to_string(),
                    });
                }
            }
        }
    }

    findings
}

fn product_name_matches(app_name_lower: &str, keyword: &str) -> bool {
    if app_name_lower == keyword {
        return true;
    }
    // Match on token boundaries so e.g. "git" matches "git" or "git 2.44" or "git for windows",
    // not "digital" or "github desktop"
    if keyword == "git" {
        return app_name_lower == "git"
            || app_name_lower.starts_with("git ")
            || app_name_lower.starts_with("git for windows");
    }
    if keyword == "php" {
        return app_name_lower == "php" || app_name_lower.starts_with("php ");
    }
    app_name_lower.contains(keyword)
}

/// Compares dotted numeric version prefixes (e.g. `"24.08"` < `"24.09"`, `"2.45.0.windows.1"` < `"2.45.1"`).
pub fn version_is_less_than(installed: &str, fixed: &str) -> bool {
    let parse_nums = |v: &str| -> Vec<u64> {
        v.trim()
            .trim_start_matches(['v', 'V'])
            .split(|c: char| !c.is_ascii_digit())
            .filter(|s| !s.is_empty())
            .take(4)
            .filter_map(|s| s.parse::<u64>().ok())
            .collect()
    };

    let inst_parts = parse_nums(installed);
    let fixed_parts = parse_nums(fixed);
    if inst_parts.is_empty() || fixed_parts.is_empty() {
        return false;
    }

    let max_len = inst_parts.len().max(fixed_parts.len());
    for i in 0..max_len {
        let a = *inst_parts.get(i).unwrap_or(&0);
        let b = *fixed_parts.get(i).unwrap_or(&0);
        if a < b {
            return true;
        }
        if a > b {
            return false;
        }
    }
    false
}
