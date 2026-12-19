<img width="936" height="434" alt="image" src="https://github.com/user-attachments/assets/69ba4689-c715-48e2-9e4d-7b6444f99dff" /># Kevbean Backup — All-in-One Backup, Device Monitor, EDR & Embedded AI Agent

**Kevbean Backup** (`kevbean-backup`) is a lightweight, single-binary **Rust** desktop and server agent that unifies five essential capabilities behind a modern, beginner-friendly Web Dashboard (`http://127.0.0.1:8080`, **Light & Dark Mode**):

1. **Encrypted Backup, Retention & Restore** — Powered by **Restic** with Windows VSS, fast compression, automatic scheduling, **7-day default retention auto-prune** (`restic forget --prune`), clear **Success / Warning / Failed** status indicators, and 3-mode recovery (File/Folder, Volume, Bare-Metal).
2. **Real-Time & 24-Hour Device Monitoring** — Interactive charts for **CPU (total & per-core)**, **RAM & Swap**, **ROM/Storage**, **Disk I/O**, **Network RX/TX**, **Laptop Battery & Health**, **Temperature Sensors**, **Top Processes**, threshold alerts, and **multi-device LAN/VPN monitoring**.
3. **Fault-Isolated Security & EDR** — Real-time **YARA-X** & SHA-256 antivirus, quarantine vault, open port audit, local CVE/IOC scanning, and threat intelligence feed sync.
4. **Embedded Machine Learning & Deep Learning (ONNX)** — 100% pure-Rust ONNX inference (`tract-onnx`) + online adaptive ML with **zero Python or GPU required at runtime** for anomaly detection, storage/battery forecasting, memory leak tracking, zero-day static malware classification, behavioral ransomware detection, and smart backup scheduling.
5. **Windows System Tray, Native Toast & Server CLI** — Companion **`kevbean-tray.exe`** desktop tray app with live color-coded status icon & **Windows Native Toast Notifications**, plus full **CLI subcommands** and **Linux/Windows Server CLI installers**.

---

## How the System Works

### 1. System Architecture

Everything runs inside a single compiled binary (`kevbean-backup.exe` on Windows or `kevbean-backup` on Linux) with isolated background workers so security or AI tasks never block active backups.

```mermaid
flowchart TD
    User["User Browser\nhttp://127.0.0.1:8080\n(Sidebar UI · Light & Dark Mode)"] <--> Web["Axum Web Server + Embedded UI\n(src/web.rs & assets/index.html)"]
    Tray["Windows System Tray App\n(kevbean-tray.exe · Session 1)\n• Live Status Icon & Quick Menu\n• Windows Native Toast Pop-ups"] <-->|"Poll Status & Notifications"| Web

    subgraph Core["Kevbean Single-Binary Rust Agent (kevbean-backup)"]
        Web <--> Backup["Backup, Retention & Restore Engine\n• Restic CLI + Windows VSS\n• 7-Day Default Auto-Prune\n• Scheduler & 1-Click Updater"]
        Web <--> Monitor["Device Monitor Runtime\n• 2s Live Sampler + 24h SQLite\n• Win32/WMI & Linux Battery\n• Threshold Alerts & Multi-Device Proxy"]
        Web <--> EDR["Fault-Isolated Security & EDR\n• Real-Time FS Watcher (notify)\n• YARA-X + SHA-256 + Quarantine\n• Port Audit & CVE/IOC Feeds"]
        Web <--> ML["Embedded AI / ML Engine (src/ml/)\n• tract-onnx Deep Learning\n• Hourly Adaptive Anomaly & Forecast\n• Memory Leak & Idle-Window ML"]
    end

    Monitor -->|"Live Telemetry"| ML
    EDR -->|"Real-Time File Events"| ML
    Backup -->|"Encrypted Snapshots"| Repo["Restic Repository\n(External Drive / Local / NAS)"]
    Backup <--> DB[("Local SQLite DB\nbackup_history.db")]
    Monitor <--> DB
    EDR <--> DB
    ML <--> DB
```

### 2. AI/ML & Multi-Device Data Flow

```mermaid
flowchart LR
    subgraph Fleet["Multi-Device Fleet (LAN / VPN / Tailscale)"]
        D1["Local Device\n(127.0.0.1:8080)"]
        D2["Device 2 (Laptop/PC)\nhttp://192.168.1.50:8080"]
        D3["Device 3 (Server)\nhttp://192.168.1.60:8080"]
    end

    D2 -->|"HTTP Proxy"| D1
    D3 -->|"HTTP Proxy"| D1

    subgraph AI["Hybrid AI Engine (Zero Python at Runtime)"]
        AE["ONNX Deep Autoencoder\n(8→12→4→12→8)\nTelemetry Anomaly MSE"]
        MLP["ONNX Deep MLP\n(16→24→12→1)\nZero-Day File Risk"]
        STAT["Pure-Rust Online ML\n• Hourly EWMA Baseline\n• Storage/Battery Forecast\n• OLS Memory Leak\n• 24h Idle Heatmap"]
    end

    D1 --> AE
    D1 --> MLP
    D1 --> STAT
    AE --> Dash["Unified Web Dashboard\nCharts, Health Score & Alerts"]
    MLP --> Dash
    STAT --> Dash
```

---

## Tools & Technology Stack

Every component was chosen for **low overhead, reliability, offline-first operation, and zero runtime dependencies**:

| Category | Tool / Library | Role in Kevbean Backup |
| :--- | :--- | :--- |
| **Core Language & Async Runtime** | **Rust** (`edition 2021`), **Tokio** | Memory-safe, fast single-binary agent with concurrent fault-isolated background tasks. |
| **Web Backend & Embedded UI** | **Axum 0.7**, **rust-embed**, **Tailwind CSS**, **HTML5 Canvas** | Serves the REST API and embeds the entire web UI (with zero-dependency High-DPI Canvas charts & hover tooltips) directly inside the executable. |
| **Backup & Snapshot Engine** | **Restic CLI**, **Windows VSS** (`--use-fs-snapshot`) | Deduplicated, AES-256 encrypted incremental backups with open/locked file snapshots and fast multi-threaded reading. |
| **Database** | **SQLite** (`rusqlite` bundled) | Zero-setup embedded database storing backup/restore history, 24h device metrics, threshold alerts, fleet registry, EDR events, quarantine vault, and AI baselines/verdicts. |
| **Device & Hardware Telemetry** | **sysinfo**, **Win32 `GetSystemPowerStatus` + WMI** (Windows), **`/sys/class/power_supply`** (Linux) | Collects CPU (total & per-core), RAM/Swap, per-drive ROM/Storage, Disk I/O, Network RX/TX, temperature sensors, top processes, and laptop battery status/health/cycle count. |
| **Security & EDR** | **YARA-X** (pure Rust), **notify**, **sha2**, **netstat2**, **reqwest** | Real-time filesystem monitoring, pure-Rust YARA rule scanning, SHA-256 IOC matching, `.qvault` quarantine isolation, open TCP/UDP port auditing, and CISA KEV/IOC feed syncing with offline fallback. |
| **Embedded Deep Learning** | **tract-onnx** (pure Rust), **ONNX Opset-13** | Runs embedded `.onnx` neural networks (`telemetry_autoencoder.onnx` & `malware_static.onnx`) directly inside the Rust binary in `< 2 ms` — no Python, CUDA, or external DLLs required. |
| **Offline Model Training** | **PyTorch** (`ml-training/*.py`) & Rust Trainer (`examples/train_onnx_models.rs`) | Reproducible training pipelines to re-train and export custom `.onnx` models and hot-reload them from `models/`. |
| **Desktop Tray & Notifications** | **`tray-icon`**, **`winrt-notification`**, **`windows-sys`** | Lightweight Windows System Tray companion (`kevbean-tray.exe`) with dynamic green/blue/amber/red status icon, right-click actions, and real Windows Native Toast Notifications even when the agent runs as a Session-0 Windows Service. |
| **Packaging & OS Services** | **windows-service**, **PowerShell**, **Inno Setup 6**, **Linux `systemd`** | Installs cleanly via GUI Installer (`KevbeanBackupAgent-Setup.exe`), Windows CLI/Server installer (`install-cli.ps1`), or Linux/Server CLI installer (`install.sh`). |

---

## Dashboard Preview

### Backup & History Dashboard
<img width="931" height="432" alt="image" src="https://github.com/user-attachments/assets/8fc52c69-b3aa-4241-bde5-669e62ee7742" />

### Security & EDR Console (Real-Time Monitor, Threat Feeds & Alerts)
<img width="936" height="434" alt="image" src="https://github.com/user-attachments/assets/8e2f87f3-8274-4a0a-b0f1-23b88d91e015" />

### Device Monitor
<img width="935" height="433" alt="image" src="https://github.com/user-attachments/assets/7cd694ae-e190-41dd-9963-ac00dce23857" />


### Settings
<img width="936" height="437" alt="image" src="https://github.com/user-attachments/assets/d2c95e4f-5a25-4e64-8a27-c9e709511aeb" />


---

## Quick Start

### Option A — Windows GUI Installer (Easiest for Desktop)
1. Build or download `KevbeanBackupAgent-Setup.exe` (built via `backup-agent\build-installer.bat` using Inno Setup 6).
2. Run **`KevbeanBackupAgent-Setup.exe`** as Administrator.
   - Installs `kevbean-backup.exe`, `kevbean-tray.exe`, and `restic.exe` to `C:\Program Files\KevbeanBackupAgent\`.
   - Stores configuration & SQLite database safely in `C:\ProgramData\KevbeanBackupAgent\`.
   - Registers and starts the **`KevbeanBackupAgent`** Windows Service (`LocalSystem` + VSS) and enables **`kevbean-tray.exe`** System Tray & Native Toast Notifications at Windows sign-in.
3. Open **`http://127.0.0.1:8080`** (or double-click the **KB** System Tray icon).

### Option B — CLI & Server Installers (Headless / Automation)

**Linux & Server (`systemd`):**
```bash
# Headless server mode (binds 0.0.0.0:8080, auto-installs restic, 7-day retention)
sudo bash backup-agent/installer/install.sh --server \
  --repo /mnt/backup/restic-repo \
  --password "CHANGE_ME_STRONG_PASSWORD" \
  --sources "/etc,/home,/var/www" \
  --retention-days 7
```

**Windows Desktop or Windows Server (PowerShell as Administrator):**
```powershell
# Desktop mode (Windows Service + System Tray + Native Toast)
powershell -ExecutionPolicy Bypass -File .\backup-agent\installer\install-cli.ps1 -Mode desktop

# Headless Windows Server mode (binds 0.0.0.0:8080, opens LAN firewall, 7-day retention, no tray)
powershell -ExecutionPolicy Bypass -File .\backup-agent\installer\install-cli.ps1 -Mode server `
  -RepoPath "D:/Backups/restic-repo" `
  -Password "CHANGE_ME_STRONG_PASSWORD" `
  -Sources "C:/Data,D:/WebApps" `
  -RetentionDays 7
```

**Built-in CLI Commands (SSH / Terminal):**
```bash
kevbean-backup init-config --repo /mnt/backup/restic-repo --sources "/etc,/home" --retention-days 7 --bind 0.0.0.0:8080
kevbean-backup status      # Check live agent & last backup status
kevbean-backup backup      # Run an immediate backup from terminal
kevbean-backup prune       # Apply retention policy (restic forget --prune) immediately
kevbean-backup service status
```

### Option C — Build from Source (Windows & Linux)

**Prerequisites:**
- [Rust toolchain](https://rustup.rs/) (`cargo`, `rustc`)
- [Restic CLI](https://restic.net/) in your `PATH` (or placed next to `kevbean-backup`)
- *(Windows only)* Visual Studio Build Tools (MSVC + Windows SDK)

**1. Create your local config file:**
```powershell
cd backup-agent
copy config.example.toml config.toml
```
Edit `config.toml` and set your backup destination (`repository.path`), a strong `repository.password`, and your `backup.sources` folders.

> **Security Note:** Never commit `config.toml`, passwords, `*.db`, `quarantine/`, `feeds/`, or `dist/` to Git. All are excluded via `.gitignore`.

**2. Compile and run:**
```powershell
cargo build --release
.\target\release\kevbean-backup.exe
```

Open **`http://127.0.0.1:8080`** in your browser.

*(Linux background service installation: `sudo bash backup-agent/installer/install-linux.sh`)*

---

## How to Use Each Feature

### 1. Backup Page
- **Backup Status Hero & Action**: Displays a clear visual outcome indicator (**✓ Green = Success**, **⚠ Amber = Completed with Warnings / Skipped Files**, **✕ Red = Failed**, **↻ Blue = Running**) alongside the **Run Backup Now** / **Cancel Backup** controls (kept cleanly on the Backup page, not cluttering the global header).
- **Destination & Speed**: Change the destination repository path (with 1-click detected drive buttons), pick compression (`auto` recommended, `fastest`, `off`, or `max`), set parallel file readers, and toggle automatic dev-cache skipping (`.cargo`, `node_modules`, `target`, `.ollama`, etc.).
- **AI Backup Forecast**: Displays estimated duration of the next backup, monthly repository growth, destination drive capacity runway, and whether current CPU/RAM/battery conditions are ideal to back up now.

### 2. Restore Page
- **File / Folder Restore**: Browse or search any historical Restic snapshot and restore selected items to any target folder.
- **Volume Restore**: Restore a snapshot directly to a mounted volume (with built-in protection against overwriting the live OS drive).
- **Bare-Metal Recovery (BMR)**: Captures host OS/partition layout and generates downloadable WinPE PowerShell or Linux Live Bash recovery scripts.

### 3. Settings Page (Retention, Notifications, Schedule, Updates & Service)
- **Snapshot Retention Policy (Default: 7 Days)**: Automatically keeps the last 7 daily snapshots (customizable daily/weekly/monthly) and runs `restic forget --prune` after backups — plus a **Run Prune Now** button.
- **Windows Native Toast Notifications**: Enable/disable native desktop toasts and choose which events notify you (Backup Success/Warning/Failed, Hardware Critical, Security/AI Alerts), plus a **Send Test Toast** button.
- **Automatic Schedule & AI 24-Hour Idle Heatmap**: Choose Manual, Daily, Multiple/Day, or Weekly schedules, or click **Apply** on AI's top-3 quietest hours.
- **1-Click Self-Update**: Update `kevbean-backup.exe` cleanly from Settings via **GitHub Releases**, **Direct `.exe` Upload**, or local build path (with automatic `.bak` rollback safety).

### 4. Security & EDR Tab
- **Real-Time Protection**: Watches your folders with `yara-x` + SHA-256 IOC hashes and monitors processes for shadow-copy/backup tampering. Heavy scans automatically defer whenever a backup is running.
- **Quarantine Manager**: Isolate threats safely into `.qvault` files, then **Restore** (with watcher grace period) or **Delete** from the UI.
- **Ports, CVE & IOC Audit**: Click **Scan Now** or **Ports & CVE** to audit listening TCP/UDP sockets and match installed software against synced CISA KEV/CVE feeds.
- **AI Zero-Day & Ransomware Shield**:
  - Uses the embedded ONNX Deep MLP (`malware_static.onnx`) + Behavioral Ransomware Guard (15-second high-entropy write burst detector).
  - Defaults to **`Alert Only (Safe)`** to prevent false-positive quarantines (switchable to `Auto-Quarantine ≥ 92%` in the UI).
  - Use **Analyze with AI** to test any file on demand and inspect its Shannon Entropy, Threat Probability, and top risk factors.

### 5. Device Monitor Tab (Single & Multi-Device)
- **Live & 24-Hour Interactive Charts**: Switch between **`Live (5m)`**, **`1 Jam`**, **`6 Jam`**, and **`24 Jam`** views across 4 charts:
  - CPU, RAM & Swap (%) with warning/critical reference lines
  - Network Throughput (Download RX / Upload TX)
  - Disk I/O Activity (Read / Write)
  - Laptop Battery (%) & Max Temperature (°C)
- **Hardware Breakdown**: Per-drive ROM donut/usage cards, laptop battery details (charge %, charging state, estimated time remaining, battery health %, cycle count, voltage), CPU per-core load bars, thermal sensors, network interfaces, and Top Processes (sort by CPU or RAM).
- **Threshold Alerts (Warning & Critical)**: Customize limits via **⚙ Atur Batas Wajar** (saved to `config.toml`) and inspect the 24-hour alert log.
- **AI Device Intelligence**: Shows your **AI Health Score (0–100)**, **ONNX Autoencoder Anomaly Score**, **Storage & Battery Forecasts**, and **Memory Leak Suspects**.

#### Monitoring Multiple Devices (2+ PCs / Laptops / Servers)
1. **On each target device** (running `kevbean-backup` v2.0+):
   - Expose the agent on your LAN/VPN by setting the environment variable `BACKUP_AGENT_BIND=0.0.0.0:8080` (and allowing TCP port `8080` on your Private/LAN firewall):
     ```powershell
     $env:BACKUP_AGENT_BIND = "0.0.0.0:8080"
     .\kevbean-backup.exe
     ```
   - Note the target device's LAN or Tailscale IP address (e.g., `192.168.1.50`).
2. **On your primary dashboard** (`http://127.0.0.1:8080`):
   - Open **Device Monitor** → click **`+ Add Device`**.
   - Enter a name (e.g., `Office Laptop`), URL (`http://192.168.1.50:8080`), and optional notes → click **Simpan Device**.
   - Click any device card in the fleet grid to switch all charts, hardware details, alerts, and AI insights to that device in real time.

---

## Re-Training Custom Deep Learning Models (Optional)

The agent ships with pre-trained ONNX models embedded in the binary, so **Python is not required to run Kevbean Backup**. If you want to train on your own datasets:

```bash
cd ml-training
pip install -r requirements.txt

# Re-train Telemetry Autoencoder -> ONNX
python train_autoencoder.py --out ../backup-agent/models/telemetry_autoencoder.onnx

# Re-train Static File Threat MLP -> ONNX
python train_malware_mlp.py --out ../backup-agent/models/malware_static.onnx
```

Drop the generated `.onnx` files into the `models/` folder next to `config.toml` and click **Reload .onnx** in the **Security & EDR** tab — no recompilation required.

---

## Configuration Template (`config.example.toml`)

```toml
[repository]
path = "F:/restic-repo"
password = "CHANGE_ME_STRONG_PASSWORD"

[backup]
sources = ["C:/Users/YourUsername"]
excludes = ["**/AppData/Local/Temp/**", "**/node_modules/**", "**/target/**", "*.tmp"]
use_vss = true
vss_fallback = true
compression = "auto"      # "auto" | "fastest" | "off" | "max"
read_concurrency = 4
skip_dev_caches = true

[retention]
enabled = true
keep_daily = 7             # Default: keep last 7 daily snapshots
keep_weekly = 0
keep_monthly = 0
auto_prune = true

[notifications]
toast_enabled = true
notify_backup_success = true
notify_backup_warning = true
notify_backup_failed = true
notify_hardware_critical = true
notify_security_alerts = true

[server]
bind_addr = "127.0.0.1:8080"   # Use "0.0.0.0:8080" for LAN / headless server

[schedule]
enabled = false
mode = "daily"            # "disabled" | "daily" | "multiple_daily" | "weekly"
time = "02:00"

[security]
enabled = true
auto_quarantine = true
max_scan_file_mb = 32
feed_sync_interval_hours = 6

[monitor]
enabled = true
sample_interval_secs = 2
persist_interval_secs = 30
retention_hours = 24

[monitor.thresholds]
cpu_warn_pct = 80.0
cpu_crit_pct = 95.0
ram_warn_pct = 80.0
ram_crit_pct = 92.0
disk_warn_pct = 85.0
disk_crit_pct = 95.0
temp_warn_c = 80.0
temp_crit_c = 92.0
battery_low_warn_pct = 20.0
battery_low_crit_pct = 10.0

[ml]
enabled = true
models_dir = "models"
anomaly_sensitivity = "medium"   # "low" | "medium" | "high"
ai_edr_mode = "alert_only"       # "alert_only" | "auto_quarantine"
ai_quarantine_threshold = 0.92
smart_schedule_defer = true
```

---

## HTTP API Quick Reference

| Group | Endpoints |
| :--- | :--- |
| **Backup & Restore** | `GET /api/status`, `POST /api/backup/now`, `POST /api/backup/cancel`, `POST /api/backup/destination`, `GET /api/history`, `GET /api/snapshots`, `GET/POST /api/restore/*` |
| **Retention & Toasts** | `GET/POST /api/retention`, `POST /api/retention/prune`, `GET/POST /api/notifications/config`, `GET /api/notifications/poll`, `POST /api/notifications/test` |
| **Schedule & Update** | `GET/POST /api/schedule`, `GET /api/update/check`, `POST /api/update/apply`, `POST /api/update/upload` |
| **Security & EDR** | `GET /api/edr/summary`, `GET /api/edr/events`, `GET /api/edr/quarantine`, `POST /api/edr/quarantine/:id/restore`, `DELETE /api/edr/quarantine/:id`, `GET /api/edr/vulns`, `POST /api/edr/scan` |
| **Device Monitor & Fleet** | `GET /api/monitor/snapshot`, `GET /api/monitor/history?range=live\|1h\|6h\|24h`, `GET/DELETE /api/monitor/alerts`, `GET/POST /api/monitor/thresholds`, `GET/POST /api/monitor/devices`, `DELETE /api/monitor/devices/:id`, `GET /api/monitor/devices/:id/{snapshot,history,alerts,ml/insights}` |
| **AI / ML & ONNX** | `GET /api/ml/overview`, `GET /api/ml/device/insights`, `GET /api/ml/security/verdicts`, `POST /api/ml/security/analyze-file`, `GET /api/ml/backup/recommendations`, `POST /api/ml/config`, `POST /api/ml/reload-models` |

---

## Project Structure

```text
Kevbean-backup/
├── README.md
├── .gitignore
├── docs/screenshots/                    # Dashboard screenshots
├── ml-training/                         # Optional PyTorch training & ONNX export scripts
│   ├── train_autoencoder.py
│   ├── train_malware_mlp.py
│   ├── requirements.txt
│   └── README.md
└── backup-agent/
    ├── Cargo.toml                       # Rust dependencies (Axum, Tokio, SQLite, YARA-X, tract-onnx)
    ├── config.example.toml              # Safe configuration template
    ├── build-installer.ps1 / .bat       # Release build + portable dist/ & Inno Setup packager
    ├── models/                          # Embedded pre-trained ONNX models (< 6 KB total)
    │   ├── telemetry_autoencoder.onnx
    │   └── malware_static.onnx
    ├── examples/
    │   └── train_onnx_models.rs         # Pure-Rust trainer & tract-onnx verification tool
    ├── assets/
    │   ├── index.html                   # Embedded single-page Web Dashboard UI (5 tabs)
    │   └── kevbean.{ico,png}, favicon.png
    ├── rules/eicar_test.yar             # Safe YARA verification rules
    ├── installer/                       # GUI Inno Setup, Windows CLI (install-cli.ps1) & Linux/Server CLI (install.sh)
    └── src/
        ├── main.rs                      # CLI subcommands (init-config/status/backup/prune/service) & runtime
        ├── bin/kevbean-tray.rs          # Windows System Tray companion app + Native Toast delivery
        ├── notifications.rs             # NotificationHub queue & WinRT Native Toast helper
        ├── config.rs                    # config.toml schema ([backup], [retention], [notifications], [schedule], [security], [monitor], [ml], [server])
        ├── db.rs                        # SQLite schema & CRUD (backup, EDR, 24h monitor, fleet & ML tables)
        ├── web.rs                       # Axum HTTP routes, multi-device proxy & embedded static assets
        ├── backup.rs, restore.rs, scheduler.rs, service.rs, updater.rs
        ├── system_monitor.rs            # Real-time hardware, Win32/Linux battery, 24h history & threshold alerts
        ├── edr/                         # AV (YARA-X + SHA-256), watcher, quarantine, ports, CVE & feeds
        └── ml/                          # Embedded AI engine (features, device_ml, security_ml, backup_ml)
```
