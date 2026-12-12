# Kevbean Backup & Endpoint Security (EDR) Agent

A lightweight, cross-platform **Rust** backup, restore, and **Endpoint Detection & Response (EDR)** agent with a single-binary local Web Dashboard (`http://127.0.0.1:8080`), built on top of **[Restic](https://restic.net/)**, **[YARA-X](https://virustotal.github.io/yara-x/)**, and **SQLite**.

It combines encrypted Restic backups (File/Folder, Volume, and BMR restores) with fault-isolated real-time antivirus/YARA protection, quarantine management, listening port auditing, local CVE & IOC vulnerability scanning, and automatic Threat Intelligence syncing—all running safely alongside backup workloads with zero interference.

---

## Dashboard Screenshots

### Backup & History Dashboard
![Kevbean Backup Dashboard](docs/screenshots/dashboard-backup.png)

### Security & EDR Console (Real-Time Monitor, Threat Feeds & Alerts)
![Security and EDR Console](docs/screenshots/dashboard-edr.png)

### Vulnerabilities (CVE), IOC & Listening Ports Audit
![Vulnerabilities IOC and Open Ports](docs/screenshots/dashboard-edr-vulns.png)

---

## Features

### Backup & Restore
- **Smart Restic Backups**:
  - Uses fast Restic compression (`auto` by default, or `fastest` / `off` / `max`), 32 MiB pack sizes (`--pack-size 32`), configurable parallel file readers (`--read-concurrency`, default `4`), cache exclusions (`--exclude-caches`), optional dev/toolchain cache skipping (`.cargo`, `.rustup`, `.ollama`, `.vscode/extensions`, pip/npm/gradle caches), and Windows cloud-file skipping (`--exclude-cloud-files` for OneDrive placeholders).
  - Checks external target drives (e.g. `F:/restic-repo`) before running and automatically runs `restic init` if the drive is mounted but uninitialized.
  - Handles partial and cancelled backups cleanly (`SUCCESS`, `PARTIAL`, `CANCELLED`, or `FAILED`) with concise logs in SQLite.
- **Cancel Running Backup**: Stop an active manual or scheduled backup directly from the dashboard header or live progress panel, with automatic `restic unlock` to clear stale repository locks.
- **Dynamic Backup Destination**: Change the target Restic repository path directly in the **Backup** tab (with quick-pick buttons for detected drives) and save straight to `config.toml` without restarting the agent.
- **Windows VSS (`--use-fs-snapshot`)**: Backs up open/in-use files consistently when running as Administrator or `LocalSystem`, with optional non-admin fallback.
- **Restore Center (3 Modes)**:
  - **File / Folder Restore**: Browse or search snapshots and restore selected files/folders.
  - **Volume Restore**: Restore a snapshot volume to a target drive/mountpoint with live OS-drive protection.
  - **BMR (Bare-Metal Recovery)**: Capture host OS/disk layout (`bmr_profile.json`) and generate downloadable WinPE PowerShell or Linux Live Bash recovery scripts.
- **Automatic Scheduler**: Supports **Daily**, **Multiple Times / Day** (fixed times or interval hours), and **Weekly** schedules with live hot-reload from the UI.
- **1-Click Self-Update (No Reinstall Needed)**: Update `kevbean-backup.exe` directly from the Web Dashboard (**Update** button in the top bar or **Schedule & App → App Update**) via **GitHub Releases**, **Direct `.exe` Upload**, or a configured **Local Build Path**—automatically backing up the old binary (`.bak` with auto-rollback on startup failure), swapping the executable, and restarting the Windows Service.
- **Native Background Service**: Runs natively as a **Windows Service** (`KevbeanBackupAgent` under `LocalSystem` with auto-restart) or **Linux `systemd`** service, with dynamic `--config` and `--db-path` support.

### Security & EDR (Fault-Isolated)
- **Real-Time File & Process Monitor**:
  - Watches configured directories (`notify`) for mass file-modification bursts (ransomware heuristics) and scans created/modified files in real time.
  - Monitors running processes & command lines (`sysinfo`) for suspicious shadow-copy/backup tampering (`vssadmin delete shadows`, `wmic shadowcopy delete`, `wbadmin`, `bcdedit`) and encoded LOLBin executions.
- **Antivirus Engine (`yara-x` + SHA-256)**:
  - Compiles all `.yar` / `.yara` rules from `rules/` using pure-Rust `yara-x` (includes a safe `rules/eicar_test.yar` test rule) and cross-checks file SHA-256 hashes against synced IOC feeds.
- **Quarantine Manager**:
  - Automatically isolates detected threats into `quarantine/*.qvault`, records metadata in SQLite `quarantine_vault`, and supports **Restore** (with temporary watcher grace window) or **Permanent Delete** from the dashboard.
- **Port & Network Audit**:
  - Inspects active listening TCP/UDP sockets (`netstat2`) mapped to owning PID & process name, flagging exposed high-risk ports (`445`, `135`, `3389`, etc.).
- **Local CVE & IOC Scanner**:
  - Inventories installed applications (Windows Uninstall Registry / Linux `dpkg` & `rpm`) and matches against cached CVE catalogs and IOC indicators.
- **Threat Intelligence Feeds (with Offline Fallback)**:
  - Periodically syncs CVE (CISA KEV) and IOC hash feeds into `feeds/` (`reqwest`), falling back gracefully to bundled local cache whenever offline.
- **Shared Exclusions & Concurrency Guard**:
  - Automatically excludes the Restic backup repository, `quarantine/`, `rules/`, `feeds/`, SQLite database, `config.toml`, and official backup processes (`restic.exe`, `kevbean-backup.exe`, `vssvc.exe`) so EDR never interferes with backups.
  - Heavy EDR scans and feed syncs automatically defer while a backup job is actively running.

---

## Quick Start

### 1. Prerequisites

- **Rust** (`rustup`, `cargo`)
- **Restic CLI** in `PATH` (or placed next to `kevbean-backup.exe`)
- **Windows only**: Visual Studio Build Tools (MSVC + Windows SDK for icon embedding)

### 2. Configure

Copy the example config and edit your repository path, password, source folders, and optional `[security]` settings:

```powershell
cd backup-agent
copy config.example.toml config.toml
```

Minimal example (`config.toml`):

```toml
[repository]
path = "F:/restic-repo"
password = "CHANGE_ME_STRONG_PASSWORD"

[backup]
sources = ["C:/Users/YourUsername"]
excludes = ["**/AppData/Local/Temp/**", "**/node_modules/**", "**/target/**", "*.tmp"]
use_vss = true
vss_fallback = true
compression = "auto"      # "auto" (recommended) | "fastest" | "off" | "max"
read_concurrency = 4      # Parallel file readers (1..16)
skip_dev_caches = true    # Auto-skip .cargo, .rustup, .ollama, .vscode/extensions, etc.

[schedule]
enabled = false
mode = "daily"
time = "02:00"

[security]
enabled = true
watch_paths = []                 # Defaults to [backup].sources when empty
excluded_paths = []              # Backup repo, quarantine, rules, feeds & DB are always auto-excluded
trusted_processes = []           # restic & kevbean-backup are always trusted
rules_dir = "rules"
quarantine_dir = "quarantine"
feeds_dir = "feeds"
auto_quarantine = true
max_scan_file_mb = 32
feed_sync_interval_hours = 6

[update]
github_repo = "gunamulyaa/Kevbean-backup"  # Used for 1-click GitHub Release updates
local_binary_path = ""                     # Optional local kevbean-backup.exe path for offline/dev sync
```

> **Security Note:** Never commit your real `config.toml`, passwords, `backup_history.db*`, `quarantine/`, `feeds/`, or `update-staging/` to Git (all are excluded by `backup-agent/.gitignore`).

### 3. Build & Run

```powershell
cd backup-agent
cargo build --release
.\target\release\kevbean-backup.exe
```

Open **`http://127.0.0.1:8080`** in your browser.

Optional CLI flags:

```powershell
.\kevbean-backup.exe --config "C:\ProgramData\KevbeanBackupAgent\config.toml" --db-path "C:\ProgramData\KevbeanBackupAgent\backup_history.db"
```

### 4. Safe Antivirus & Quarantine Test

You can safely verify real-time YARA detection and quarantine inside any watched folder using PowerShell string concatenation:

```powershell
# Safe local test marker (works even when Windows Defender is enabled)
Set-Content -Path "$env:USERPROFILE\edr_safe_test.txt" -Value ("KEVBEAN-SAFE" + "-AV-TEST-FILE")

# Standard EICAR test string (may also be intercepted by host OS antivirus)
Set-Content -Path "$env:USERPROFILE\eicar_test.txt" -Value ("X5O!P%@AP[4\PZX54(P^)7CC)7}$" + "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")
```

Open the **Security & EDR** tab to view the alert under **Security Events** and restore or permanently delete the isolated file under **Quarantine Manager**.

### 5. Install as Background Service (Portable)

- **Windows (PowerShell as Administrator)**:
  ```powershell
  powershell -ExecutionPolicy Bypass -File .\backup-agent\installer\install-kevbean-service.ps1
  ```
  Installs binaries to `C:\Program Files\KevbeanBackupAgent\`, config & database to `C:\ProgramData\KevbeanBackupAgent\`, adds the install directory to System `PATH`, and registers + starts the `KevbeanBackupAgent` service (`LocalSystem`, auto-restart on failure).
- **Windows Setup `.exe` (Inno Setup 6)**: Run `backup-agent\build-installer.bat` to generate `dist/KevbeanBackupAgent-Setup.exe` and portable `dist/` bundle.
- **Linux (`systemd`)**:
  ```bash
  sudo bash backup-agent/installer/install-linux.sh
  ```

---

## HTTP API Overview

| Endpoint | Method | Description |
| --- | --- | --- |
| `/api/status` | `GET` | Agent backup/restore live status, app version, repository path & configuration flags |
| `/api/backup/now` | `POST` | Trigger manual Restic backup |
| `/api/backup/cancel` | `POST` | Cancel an active backup and automatically run `restic unlock` |
| `/api/backup/destination` | `POST` | Update the backup repository path in memory and persist to `config.toml` |
| `/api/history` | `GET` | Recent backup job history (SQLite) |
| `/api/snapshots` | `GET` | List Restic snapshots |
| `/api/restore/*` | `GET/POST` | File/Folder, Volume, and BMR restore endpoints |
| `/api/update/check` | `GET` | Check running version against GitHub Releases and optional local binary path |
| `/api/update/config` | `POST` | Save `[update]` settings (`github_repo`, `local_binary_path`) to `config.toml` |
| `/api/update/apply` | `POST` | Apply 1-click self-update from GitHub, URL, or local path and auto-restart |
| `/api/update/upload` | `POST` | Upload a new `kevbean-backup.exe` directly from the browser to hot-swap & restart |
| `/api/edr/summary` | `GET` | EDR status, alert counts, threat feeds metadata, shared exclusions |
| `/api/edr/events` | `GET` | Security events timeline (`?severity=CRITICAL\|HIGH\|MEDIUM\|LOW\|INFO&limit=N`) |
| `/api/edr/quarantine` | `GET` | List quarantined items |
| `/api/edr/quarantine/:id/restore` | `POST` | Restore quarantined item to original path |
| `/api/edr/quarantine/:id` | `DELETE` | Permanently delete quarantined `.qvault` file |
| `/api/edr/vulns` | `GET` | Vulnerability, IOC & listening port findings (`?category=CVE\|IOC\|PORT&severity=...`) |
| `/api/edr/scan` | `POST` | Trigger manual EDR scan (`mode`: `full`, `av`, `ports`, `vulns`, `ports_and_vulns`, `sync`) |

---

## Project Structure

```text
Kevbean-backup/
├── README.md
├── docs/
│   └── screenshots/                     # Dashboard & Security EDR screenshots
└── backup-agent/
    ├── assets/
    │   ├── index.html                   # Embedded Web Dashboard UI (Backup, Restore, Schedule, Security & EDR)
    │   ├── favicon.png                  # Browser tab icon
    │   ├── kevbean.ico                  # Embedded Windows .exe & installer icon
    │   └── kevbean.png                  # App brand logo
    ├── rules/
    │   └── eicar_test.yar               # Safe YARA verification rules (EICAR + local test marker)
    ├── installer/
    │   ├── install-kevbean-service.ps1  # Portable Windows Service installer ($PSScriptRoot)
    │   ├── KevbeanBackupAgent.iss       # Inno Setup 6 Windows installer script
    │   └── install-linux.sh             # Linux systemd installer script
    ├── src/
    │   ├── main.rs                      # CLI flags, service/interactive runtime & fault-isolated EDR startup
    │   ├── config.rs                    # config.toml loader, saver & [security] path resolution
    │   ├── backup.rs                    # Async Restic runner, VSS, compression & auto-init
    │   ├── restore.rs                   # Snapshot browser, File/Volume/BMR restore engine
    │   ├── scheduler.rs                 # Automatic local-time backup scheduler
    │   ├── service.rs                   # Native Windows Service & Linux systemd manager
    │   ├── updater.rs                   # 1-click self-update (GitHub, local path, upload) + .bak rollback
    │   ├── db.rs                        # SQLite schema (backup/restore + EDR/quarantine/vuln/feeds tables)
    │   ├── web.rs                       # Axum HTTP API (Backup, Restore & /api/edr/*) + embedded assets
    │   └── edr/
    │       ├── mod.rs                   # EdrRuntime coordinator, concurrency guard & scan runner
    │       ├── exclusions.rs            # SharedExclusions (backup repo, vault, DB, trusted processes)
    │       ├── av.rs                    # YARA-X & SHA-256 antivirus scanner
    │       ├── quarantine.rs            # .qvault isolation, restore & permanent delete manager
    │       ├── monitor.rs               # Real-time file watcher, ransomware burst & process monitor
    │       ├── network.rs               # Listening TCP/UDP port & owning PID audit
    │       ├── vuln.rs                  # Installed software inventory + CVE & IOC matcher
    │       └── feeds.rs                 # Online Threat Intelligence sync worker + offline local cache
    ├── build.rs                         # Embeds assets/kevbean.ico on Windows
    ├── build-installer.ps1 / .bat       # Release build + dist/ & Setup .exe packager
    ├── config.example.toml              # Safe sample configuration (F:/restic-repo + [security])
    └── Cargo.toml
```
