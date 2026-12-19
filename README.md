# Kevbean Backup — All-in-One Backup, Device Monitor, EDR & Embedded AI Agent

**Kevbean Backup** (`kevbean-backup`) is a lightweight, single-binary **Rust** desktop and server agent that unifies four essential capabilities behind one clean local Web Dashboard (`http://127.0.0.1:8080`):

1. **Encrypted Backup & Restore** — Powered by **Restic** with Windows VSS, fast compression, automatic scheduling, and 3-mode recovery (File/Folder, Volume, Bare-Metal).
2. **Real-Time & 24-Hour Device Monitoring** — Interactive charts for **CPU (total & per-core)**, **RAM & Swap**, **ROM/Storage**, **Disk I/O**, **Network RX/TX**, **Laptop Battery & Health**, **Temperature Sensors**, **Top Processes**, threshold alerts, and **multi-device LAN/VPN monitoring**.
3. **Fault-Isolated Security & EDR** — Real-time **YARA-X** & SHA-256 antivirus, quarantine vault, open port audit, local CVE/IOC scanning, and threat intelligence feed sync.
4. **Embedded Machine Learning & Deep Learning (ONNX)** — 100% pure-Rust ONNX inference (`tract-onnx`) + online adaptive ML with **zero Python or GPU required at runtime** for anomaly detection, storage/battery forecasting, memory leak tracking, zero-day static malware classification, behavioral ransomware detection, and smart backup scheduling.

---

## How the System Works

### 1. System Architecture

Everything runs inside a single compiled binary (`kevbean-backup.exe` on Windows or `kevbean-backup` on Linux) with isolated background workers so security or AI tasks never block active backups.

```mermaid
flowchart TD
    User["User Browser\nhttp://127.0.0.1:8080"] <--> Web["Axum Web Server + Embedded UI\n(src/web.rs & assets/index.html)"]

    subgraph Core["Kevbean Single-Binary Rust Agent"]
        Web <--> Backup["Backup & Restore Engine\n• Restic CLI + Windows VSS\n• Automatic Scheduler\n• 1-Click Self-Updater"]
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
| **Packaging & OS Services** | **windows-service**, **PowerShell**, **Inno Setup 6**, **Linux `systemd`** | Installs and runs cleanly as a native Windows Service (`LocalSystem` with auto-restart) or Linux `systemd` daemon, plus a 1-click GUI installer (`KevbeanBackupAgent-Setup.exe`). |

---

## Dashboard Preview

### Backup & History Dashboard
![Kevbean Backup Dashboard](docs/screenshots/dashboard-backup.png)

### Security & EDR Console (Real-Time Monitor, Threat Feeds & Alerts)
![Security and EDR Console](docs/screenshots/dashboard-edr.png)

### Vulnerabilities (CVE), IOC & Listening Ports Audit
![Vulnerabilities IOC and Open Ports](docs/screenshots/dashboard-edr-vulns.png)

---

## Quick Start

### Option A — Windows Installer (Easiest)
1. Build or obtain `KevbeanBackupAgent-Setup.exe` (generated via `backup-agent\build-installer.bat` using Inno Setup 6).
2. Run **`KevbeanBackupAgent-Setup.exe`** as Administrator.
   - Installs binaries to `C:\Program Files\KevbeanBackupAgent\` (including `restic.exe`).
   - Stores configuration & SQLite database safely in `C:\ProgramData\KevbeanBackupAgent\`.
   - Registers and starts the **`KevbeanBackupAgent`** Windows Service automatically.
3. Open **`http://127.0.0.1:8080`** in your browser.

### Option B — Build from Source (Windows & Linux)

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

### 1. Backup Tab
- **Run / Cancel Backup**: Click **Run Backup Now** to start an encrypted Restic snapshot. You can cancel safely at any time (auto-runs `restic unlock`).
- **Destination & Speed**: Change the destination repository path (with 1-click detected drive buttons), pick compression (`auto` recommended, `fastest`, `off`, or `max`), set parallel file readers, and toggle automatic dev-cache skipping (`.cargo`, `node_modules`, `target`, `.ollama`, etc.).
- **AI Backup Forecast**: Displays estimated duration of the next backup, monthly repository growth, destination drive capacity runway, and whether current CPU/RAM/battery conditions are ideal to back up now.

### 2. Restore Tab
- **File / Folder Restore**: Browse or search any historical Restic snapshot and restore selected items to any target folder.
- **Volume Restore**: Restore a snapshot directly to a mounted volume (with built-in protection against overwriting the live OS drive).
- **Bare-Metal Recovery (BMR)**: Captures host OS/partition layout and generates downloadable WinPE PowerShell or Linux Live Bash recovery scripts.

### 3. Schedule & App Tab
- **Automatic Schedule**: Choose **Manual**, **Once a Day**, **Multiple / Day** (fixed times or interval hours), or **Weekly** — hot-reloads without restarting.
- **AI 24-Hour Optimal Backup Window**: View the hourly idle heatmap learned from your device's real CPU, Disk I/O, and AC charger usage, then click **Apply** on any recommended hour to schedule backups when your PC is quietest.
- **1-Click Self-Update**: Update `kevbean-backup.exe` directly via **GitHub Releases**, **Direct `.exe` Upload**, or a local build path — with automatic `.bak` backup and rollback safety.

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
    ├── installer/                       # Windows Service, Inno Setup & Linux systemd scripts
    └── src/
        ├── main.rs                      # CLI flags, service lifecycle & fault-isolated workers
        ├── config.rs                    # config.toml schema ([backup], [schedule], [security], [monitor], [ml])
        ├── db.rs                        # SQLite schema & CRUD (backup, EDR, 24h monitor, fleet & ML tables)
        ├── web.rs                       # Axum HTTP routes, multi-device proxy & embedded static assets
        ├── backup.rs, restore.rs, scheduler.rs, service.rs, updater.rs
        ├── system_monitor.rs            # Real-time hardware, Win32/Linux battery, 24h history & threshold alerts
        ├── edr/                         # AV (YARA-X + SHA-256), watcher, quarantine, ports, CVE & feeds
        └── ml/                          # Embedded AI engine (features, device_ml, security_ml, backup_ml)
```
