use crate::db::{Database, NewVulnFinding};
use anyhow::{Context, Result};
use chrono::Utc;
use netstat2::{
    get_sockets_info, AddressFamilyFlags, ProtocolFlags, ProtocolSocketInfo, TcpState,
};
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System};

#[derive(Debug, Clone, Serialize)]
pub struct ListeningPortInfo {
    pub protocol: String,
    pub local_addr: String,
    pub local_port: u16,
    pub pid: Option<u32>,
    pub process_name: String,
    pub severity: String,
    pub description: String,
}

/// Audits currently listening TCP/UDP sockets along with owning PID & process name,
/// classifies exposure risk, and persists findings into SQLite `vuln_findings` (`category = "PORT"`).
pub fn run_port_audit(db: &Database) -> Result<Vec<ListeningPortInfo>> {
    let af_flags = AddressFamilyFlags::IPV4 | AddressFamilyFlags::IPV6;
    let proto_flags = ProtocolFlags::TCP | ProtocolFlags::UDP;
    let sockets = get_sockets_info(af_flags, proto_flags)
        .context("Gagal membaca daftar socket TCP/UDP dari OS")?;

    // Map PID -> process name once
    let mut sys = System::new();
    sys.refresh_processes_specifics(ProcessesToUpdate::All, ProcessRefreshKind::new());
    let pid_map: HashMap<u32, String> = sys
        .processes()
        .iter()
        .map(|(pid, proc_info)| (pid.as_u32(), proc_info.name().to_string_lossy().into_owned()))
        .collect();

    let mut seen: HashSet<(String, String, u16, Option<u32>)> = HashSet::new();
    let mut results = Vec::new();

    for si in sockets {
        let (protocol, local_addr, local_port) = match &si.protocol_socket_info {
            ProtocolSocketInfo::Tcp(tcp) => {
                if tcp.state != TcpState::Listen {
                    continue;
                }
                ("TCP", tcp.local_addr.to_string(), tcp.local_port)
            }
            ProtocolSocketInfo::Udp(udp) => {
                if udp.local_port == 0 {
                    continue;
                }
                ("UDP", udp.local_addr.to_string(), udp.local_port)
            }
        };

        let pid = si.associated_pids.first().copied();
        let key = (protocol.to_string(), local_addr.clone(), local_port, pid);
        if !seen.insert(key) {
            continue;
        }

        let process_name = pid
            .and_then(|p| pid_map.get(&p).cloned())
            .unwrap_or_else(|| "System/Unknown".to_string());

        let (severity, risk_note) = classify_port_risk(protocol, &local_addr, local_port);
        let description = format!(
            "{protocol} listening on {local_addr}:{local_port} by {process_name} (PID {}). {risk_note}",
            pid.map(|p| p.to_string()).unwrap_or_else(|| "-".to_string())
        );

        results.push(ListeningPortInfo {
            protocol: protocol.to_string(),
            local_addr,
            local_port,
            pid,
            process_name,
            severity: severity.to_string(),
            description,
        });
    }

    // Sort highest severity first, then port number
    results.sort_by(|a, b| {
        severity_rank(&a.severity)
            .cmp(&severity_rank(&b.severity))
            .then_with(|| a.local_port.cmp(&b.local_port))
    });

    let ts = Utc::now().to_rfc3339();
    let findings: Vec<NewVulnFinding> = results
        .iter()
        .take(150)
        .map(|p| NewVulnFinding {
            scan_timestamp: ts.clone(),
            category: "PORT".to_string(),
            target_name: match p.pid {
                Some(pid) => format!("{} (PID {pid})", p.process_name),
                None => p.process_name.clone(),
            },
            identifier: format!("{}:{}:{}", p.protocol, p.local_addr, p.local_port),
            severity: p.severity.clone(),
            description: p.description.clone(),
            status: "OPEN".to_string(),
        })
        .collect();

    db.replace_vuln_findings_for_category("PORT", &findings)?;
    Ok(results)
}

fn classify_port_risk(protocol: &str, local_addr: &str, port: u16) -> (&'static str, &'static str) {
    let is_loopback = local_addr == "127.0.0.1" || local_addr == "::1";
    let is_wildcard = local_addr == "0.0.0.0" || local_addr == "::";

    const HIGH_RISK_PORTS: &[u16] = &[
        21, 23, 135, 139, 445, 1433, 3306, 3389, 4444, 5432, 5900, 5985, 5986, 6379, 27017,
    ];

    if HIGH_RISK_PORTS.contains(&port) && !is_loopback {
        return (
            "HIGH",
            "High-risk remote/admin/database port exposed beyond loopback. Verify firewall rules.",
        );
    }

    if protocol == "TCP" && is_wildcard && port < 49152 {
        return (
            "MEDIUM",
            "TCP service listening on all network interfaces (0.0.0.0 / ::).",
        );
    }

    if is_loopback {
        return ("LOW", "Bound to loopback interface only (local access).");
    }

    ("LOW", "Standard listening socket.")
}

fn severity_rank(sev: &str) -> u8 {
    match sev {
        "CRITICAL" => 1,
        "HIGH" => 2,
        "MEDIUM" => 3,
        "LOW" => 4,
        _ => 5,
    }
}
