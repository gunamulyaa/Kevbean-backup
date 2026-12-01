# Local Backup Agent (`Dummy project`)

A lightweight, cross-platform **Rust** backup & restore agent and local monitoring dashboard built on top of **[Restic](https://restic.net/)**.

It wraps the `restic` CLI to run encrypted, deduplicated backups and multi-mode restores (**File/Folder Restore**, **Volume Restore**, and **BMR / Bare-Metal Recovery**), parses Restic's real-time JSON progress streams, records every backup and restore run into a local **SQLite** database, and serves a single-binary **Web Monitoring & Restore Dashboard** at `http://localhost:8080`.

<img width="497" height="369" alt="image" src="https://github.com/user-attachments/assets/f250214e-90f1-406b-8376-0c1393ea8162" />
<img width="495" height="305" alt="image" src="https://github.com/user-attachments/assets/52d4b397-7439-4ac9-8c57-a9ee08bebc7a" />
<img width="494" height="468" alt="image" src="https://github.com/user-attachments/assets/eead9cbe-4ba1-4f66-9829-51e53741071d" />




---

## Features

- **Automatic Backup Scheduler**: Built-in local-time scheduler supporting:
  - **1x / Day (Daily)** at a chosen `HH:MM`
  - **Multiple Times / Day** (custom list of `HH:MM` slots like `08:00, 14:00, 20:00` **or** every `N` hours `1..12`)
  - **Weekly** on selected days (`mon`–`sun`) at a chosen `HH:MM`
  - Hot-reloads immediately when updated from the Dashboard without restarting the service.
- **Windows VSS Support (`--use-fs-snapshot`)**: Uses Windows Volume Shadow Copy Service to back up open/in-use files (Office documents, databases, Outlook files) consistently, with optional automatic fallback if run manually without Administrator privileges.
- **Native OS Background Service**: Built-in CLI and dashboard installer scripts for **Windows Service** (`KevbeanBackupAgent`, running as `LocalSystem` with full VSS privileges and `AutoStart`) and **Linux `systemd`** (`kevbean-backup-agent.service`).
- **Restic CLI Orchestration**: Executes `restic backup --json` and `restic restore --json` asynchronously with configurable sources, excludes, overwrite policies, `--verify`, `--delete`, and `--dry-run`.
- **Three Restore Modes**:
  - **File / Folder Restore**: Interactive snapshot browser with search, breadcrumbs, and multi-select restore to any target directory.
  - **Volume Restore**: Restores an entire snapshot volume root directly to a target drive/mountpoint with host drive detection, free-space overview, optional mirror mode (`--delete`), and live OS-drive protection.
  - **BMR (Bare-Metal Recovery)**: Captures host hardware, OS, UEFI/BIOS firmware, disk, and partition metadata (`bmr_profile.json` + Restic `bmr-profile` snapshot), generates ready-to-use **WinPE PowerShell** / **Linux Live USB Bash** recovery scripts, and supports offline target-disk BMR restores.
- **Real-Time Progress Tracking**: Streams Restic JSON progress for both Backup and Restore operations (percentage, processed files/bytes, elapsed time, ETA, active file/target).
- **Embedded Web Dashboard**: Dark-themed monitoring, restore, and schedule UI served directly from the compiled Rust binary via `rust-embed` and `axum` (no Node.js or separate frontend build required).
- **Persistent SQLite History**: Stores `backup_jobs` and `restore_jobs` in `backup_history.db` with WAL mode enabled.
- **Concurrency & Safety Guards**: Prevents overlapping backup/restore jobs (`409 Conflict`), blocks destructive live OS-root overwrites (`C:\` / `/`), and requires explicit confirmation for mirror `--delete` or BMR operations.
- **Cross-Platform Ready**: Built with standard Rust abstractions for Windows and Linux, with automatic Windows executable icon embedding (`kevbean.ico`) via `build.rs` and `winresource`.
- **Graceful Shutdown**: Cleanly handles `Ctrl+C` and OS Service stop/shutdown signals.

---

## Project Structure

```text
Kevbean-backup/
├── README.md
├── Roadmap
├── Install Tools Sistem-Powershell
├── Install Tools Sistem-Linux Ubuntu
└── backup-agent/
    ├── assets/
    │   └── index.html        # Single-page Backup, Restore & Schedule dashboard (embedded into binary)
    ├── src/
    │   ├── main.rs           # Entry point, CLI args, interactive & OS service runtime
    │   ├── config.rs         # TOML configuration loader/saver (config.toml) + service path resolution
    │   ├── backup.rs         # Async Restic backup runner with Windows VSS & fallback
    │   ├── restore.rs        # Snapshot browser, File/Volume/BMR restore engine, BMR profile & kit generator
    │   ├── scheduler.rs      # Automatic local-time scheduler (daily, multiple_daily, weekly)
    │   ├── service.rs        # Native Windows Service (windows-service) & Linux systemd manager
    │   ├── db.rs             # SQLite manager for backup_jobs and restore_jobs
    │   └── web.rs            # Axum HTTP router, shared state, and REST API handlers
    ├── build.rs              # Windows build script to embed kevbean.ico into the .exe
    ├── Cargo.toml            # Crate metadata and dependencies
    ├── Config.toml           # Configuration file (use lowercase config.toml on Linux)
    ├── kevbean.ico           # Application icon embedded into Windows builds
    ├── bmr_profile.json      # Generated host disk/partition BMR profile (after BMR Capture)
    └── backup_history.db     # SQLite database (auto-created on first run)
```

---

## How It Works

### Architecture Overview

```mermaid
flowchart LR
    UI["Web Dashboard<br/>(http://localhost:8080)"]
    API["Axum HTTP Server<br/>(web.rs)"]
    SCHED["Auto Scheduler<br/>(scheduler.rs)"]
    STATE["Shared State<br/>Arc&lt;Mutex&lt;AppState&gt;&gt;"]
    BACKUP["Backup Runner + VSS<br/>(backup.rs)"]
    RESTORE["Restore &amp; BMR Engine<br/>(restore.rs)"]
    RESTIC["Restic CLI<br/>backup / snapshots / ls / restore"]
    DB["SQLite Database<br/>(backup_history.db)"]
    CFG["Config File<br/>(config.toml)"]

    CFG <-->|Load &amp; live save| API
    UI -->|Polling &amp; API calls| API
    SCHED -->|Triggers scheduled jobs| STATE
    SCHED -->|Spawns backup| BACKUP
    API <--> STATE
    API -->|Manual backup| BACKUP
    API -->|Restore / Browse / BMR| RESTORE
    BACKUP -->|JSON stdout/stderr + VSS| RESTIC
    RESTORE -->|JSON stdout/stderr| RESTIC
    BACKUP -->|Live progress| STATE
    RESTORE -->|Live progress| STATE
    BACKUP -->|backup_jobs| DB
    RESTORE -->|restore_jobs| DB
```

### Execution Flow

1. **Startup (`src/main.rs`)**: Resolves `config.toml` and `backup_history.db` (from `--config`/`--db`, current working directory, or executable directory so OS services always find them), initializes SQLite (`backup_jobs` + `restore_jobs`), spawns the background `scheduler`, and starts the Axum HTTP server on `127.0.0.1:8080`.
2. **Backup & Windows VSS (`src/backup.rs`, `src/scheduler.rs`)**: Triggered manually via **Backup Now** or automatically by the scheduler (`daily`, `multiple_daily`, or `weekly`). On Windows with `use_vss = true`, passes `--use-fs-snapshot` so open/locked files are backed up cleanly (with optional fallback if run non-elevated). Records results with `trigger_source` (`MANUAL`/`SCHEDULED`) and `used_vss` in SQLite.
3. **Restore (`src/restore.rs`)**:
   - **Snapshot & Tree Browser**: Calls `restic snapshots --json` and `restic ls <id> --json` to list snapshots, navigate folders, search files, and auto-detect backed-up volume roots (e.g., `/C`, `/D`).
   - **File / Folder Restore**: Runs `restic restore <id> --target <dir> --overwrite <policy> [--include ...] [--verify] [--dry-run] --json`.
   - **Volume Restore**: Uses `restic restore <id>:<source_volume> --target <drive_or_mount> [--delete] [--verify] [--dry-run] --json` so volume contents extract directly to the target drive/mountpoint. Protects the active OS drive/root against accidental overwrite.
   - **BMR (Bare-Metal Recovery)**:
     - Inspects OS version, UEFI/BIOS firmware, physical disks, and partition tables (PowerShell CIM/Storage on Windows; `lsblk` / `/etc/os-release` / `/sys/firmware/efi` on Linux).
     - Captures `bmr_profile.json` and backs it up into Restic tagged `bmr-profile`.
     - Generates a downloadable **WinPE PowerShell** (`bmr-recover-windows.ps1`) or **Linux Live USB Bash** (`bmr-recover-linux.sh`) recovery kit (disk partitioning, Restic restore, and `bcdboot` / `grub-install` bootloader repair—without embedding plaintext passwords).
     - Supports **Offline Target-Disk BMR Restore** when running the agent from a recovery environment against a mounted secondary disk.
   - Every restore run is logged into SQLite `restore_jobs`.

---

## Database Schema

`backup_history.db` uses SQLite in WAL mode (`PRAGMA journal_mode = WAL; PRAGMA busy_timeout = 5000;`) with two tables:

### `backup_jobs`

| Column | Type | Description |
| --- | --- | --- |
| `id` | `INTEGER PRIMARY KEY AUTOINCREMENT` | Unique backup job ID |
| `start_time` / `end_time` | `TEXT NOT NULL` | UTC timestamps (RFC 3339) |
| `status` | `TEXT NOT NULL` | `SUCCESS` or `FAILED` |
| `files_new` / `files_changed` | `INTEGER NOT NULL` | New and modified file counts |
| `data_added_bytes` | `INTEGER NOT NULL` | Deduplicated bytes added to repo |
| `duration_secs` | `REAL NOT NULL` | Execution duration in seconds |
| `error_message` | `TEXT` | Error output or VSS fallback note (`NULL` when clean) |
| `trigger_source` | `TEXT NOT NULL` | `MANUAL` or `SCHEDULED` |
| `used_vss` | `INTEGER NOT NULL` | `1` if Windows VSS was used, `0` otherwise |

### `restore_jobs`

| Column | Type | Description |
| --- | --- | --- |
| `id` | `INTEGER PRIMARY KEY AUTOINCREMENT` | Unique restore job ID |
| `start_time` / `end_time` | `TEXT NOT NULL` | UTC timestamps (RFC 3339) |
| `restore_type` | `TEXT NOT NULL` | `FILE_FOLDER`, `VOLUME`, or `BMR` |
| `snapshot_id` | `TEXT NOT NULL` | Restored snapshot ID (`latest` or short/full ID) |
| `target_path` | `TEXT NOT NULL` | Destination folder, drive, or mountpoint |
| `include_paths` | `TEXT` | JSON array of selected paths/source volume (nullable) |
| `overwrite_policy` | `TEXT NOT NULL` | `always`, `if-changed`, `if-newer`, or `never` |
| `verify` / `dry_run` | `INTEGER NOT NULL` | `1` if enabled, `0` otherwise |
| `status` | `TEXT NOT NULL` | `SUCCESS` or `FAILED` |
| `files_restored` / `bytes_restored` | `INTEGER NOT NULL` | Restored file count and byte total |
| `duration_secs` | `REAL NOT NULL` | Execution duration in seconds |
| `error_message` | `TEXT` | Error output on failure (`NULL` on success) |

---

## HTTP API Reference

All endpoints are served locally at `http://127.0.0.1:8080` by default (override via `BACKUP_AGENT_BIND`, e.g. `BACKUP_AGENT_BIND=127.0.0.1:8081`).

| Method | Endpoint | Description |
| --- | --- | --- |
| `GET` | `/` | Embedded Backup, Restore & Schedule web dashboard |
| `GET` | `/api/status` | Live agent status (`IDLE`/`RUNNING`), active operation (`BACKUP`/`RESTORE`), schedule summary, VSS state, and progress metrics |
| `GET` | `/api/history` | Last 100 backup jobs from SQLite `backup_jobs` (`trigger_source` & `used_vss` included) |
| `POST` | `/api/backup/now` | Triggers a manual backup in the background |
| `GET` / `POST` | `/api/schedule` | Read or update automatic backup schedule (`daily`, `multiple_daily`, `weekly`, `disabled`) and VSS settings (`use_vss`, `vss_fallback`), persisted to `config.toml` |
| `GET` | `/api/service/status` | Inspect OS service state (`installed`, `running`, `is_elevated`, `vss_ready`) |
| `GET` | `/api/download/info` | Returns available installer filenames and sizes (`.exe` / `.msi` / `.sh`) |
| `GET` | `/api/download/installer` | Downloads the built Windows installer (`KevbeanBackupAgent-Setup.exe` or `.msi`) |
| `GET` | `/api/download/exe` | Downloads the standalone portable `backup-agent.exe` |
| `GET` | `/api/download/linux` | Downloads the 1-step Linux `systemd` installer script (`install-kevbean-linux.sh`) |
| `GET` | `/api/snapshots` | Lists all snapshots in the configured Restic repository |
| `GET` | `/api/snapshots/:id/files?dir=<path>&q=<search>` | Browses/searches files inside a snapshot and detects volume roots |
| `GET` | `/api/system/volumes` | Lists mounted host drives/volumes with free space & OS system-drive indicator |
| `GET` | `/api/restore/history` | Last 100 restore jobs from SQLite `restore_jobs` |
| `POST` | `/api/restore/start` | Starts a `FILE_FOLDER`, `VOLUME`, or `BMR` restore job in the background |
| `GET` | `/api/bmr/profile` | Inspects current host OS, UEFI/BIOS firmware, disks, and partitions |
| `POST` | `/api/bmr/capture` | Saves `bmr_profile.json` and backs it up into Restic (`--tag bmr-profile`) |
| `POST` | `/api/bmr/recovery-kit` | Generates a downloadable WinPE PowerShell or Linux Live Bash BMR recovery script |

---

## Prerequisites

### Windows (PowerShell)

1. **Rust Toolchain** (`rustup`, `rustc`, `cargo`)
2. **Restic CLI** (available in `PATH`)
3. **Visual Studio 2022 Build Tools** (C++ workload + Windows SDK for MSVC and `rc.exe` icon embedding)

```powershell
winget install --id Rustlang.Rustup -e
winget install --id restic.restic -e
winget install --id Microsoft.VisualStudio.2022.BuildTools --override "--wait --passive --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended"
```

### Linux (Ubuntu / Debian)

```bash
sudo apt update && sudo apt install -y build-essential curl pkg-config libssl-dev restic
curl --proto '=https' --tlsv1.2 -sSf https://rustup.rs | sh -s -- -y
source "$HOME/.cargo/env"
```

---

## How to Use

### 1. Initialize a Restic Repository

**Windows (PowerShell):**
```powershell
mkdir C:\test_source, C:\test_repo
"contoh isi file" | Out-File C:\test_source\dokumen.txt
$env:RESTIC_PASSWORD = "CHANGE_ME_STRONG_PASSWORD"
restic init -r C:\test_repo
```

**Linux / macOS:**
```bash
mkdir -p /tmp/test_source /tmp/test_repo
echo "contoh isi file" > /tmp/test_source/dokumen.txt
RESTIC_PASSWORD="CHANGE_ME_STRONG_PASSWORD" restic init -r /tmp/test_repo
```

### 2. Configure `config.toml`

Copy `backup-agent/config.example.toml` to `backup-agent/config.toml` and update your repository path, password, and source folders:

```toml
[repository]
path = "C:/test_repo"
password = "CHANGE_ME_STRONG_PASSWORD"

[backup]
sources = [
    "C:/test_source"
]
excludes = [
    "node_modules",
    ".git",
    "*.tmp"
]
use_vss = true
vss_fallback = true

[schedule]
enabled = false
mode = "daily"                  # "disabled" | "daily" | "multiple_daily" | "weekly"
time = "02:00"                  # HH:MM (24-hour local time)
multiple_strategy = "fixed_times" # "fixed_times" | "interval_hours"
times = ["08:00", "14:00", "20:00"]
interval_hours = 6
weekdays = ["mon", "wed", "fri"]
```

> **Note:** Avoid committing real repository passwords to public Git repositories.

### 3. Build and Run

```bash
cd backup-agent

# Development
cargo run

# Optimized release binary (embeds kevbean.ico on Windows)
cargo build --release
```

Run the standalone binary:

```powershell
cd backup-agent
.\target\release\backup-agent.exe
```

### 4. Use the Dashboard (`http://localhost:8080`)

1. **Backup & Monitoring**: Trigger manual backups (`Backup Now`), monitor real-time progress, and review SQLite backup history (`AUTO` / `VSS` badges included).
2. **Restore Center (File / Volume / BMR)**:
   - **File / Folder Restore**: Browse or search a snapshot, check files/folders, set target path, and restore.
   - **Volume Restore**: Pick a snapshot volume root and non-system target drive/mountpoint (with optional `--delete` mirror mode).
   - **BMR (Bare-Metal Recovery)**: Capture `bmr_profile.json` into Restic, generate WinPE PowerShell / Linux Live Bash recovery scripts, or run offline target-disk restore.
3. **Schedule, VSS & Service**:
   - Configure automatic backups (**1x/day**, **Multiple times/day** via custom times or every N hours, or **Weekly**).
   - Toggle **Windows VSS (`--use-fs-snapshot`)** for open/in-use files.
   - Check OS service status or download 1-click Windows/Linux service installer scripts.

### 5. Simple 1-Click Installer (Windows & Linux)

#### For End Users (No Technical Commands Needed)
- **Windows**: Download **`KevbeanBackupAgent-Setup.exe`** directly from the **Schedule, VSS & Service** tab in the dashboard (or from `backup-agent/dist/KevbeanBackupAgent-Setup.exe`), double-click, and click **Next → Install**.
  - Automatically bundles `backup-agent.exe` + `restic.exe` + `config.toml` + `kevbean.ico`.
  - Automatically registers and starts the `KevbeanBackupAgent` Windows Service (`LocalSystem`, auto-start on boot, full **Windows VSS** privileges for open files).
  - Adds a Desktop & Start Menu shortcut and opens `http://localhost:8080` automatically.
  - Cleanly uninstalls and removes the service from **Windows Settings → Installed Apps**.
- **Linux**: Run one command:
  ```bash
  sudo bash backup-agent/installer/install-linux.sh
  ```

#### For Developers (Rebuilding the Installer)
- **Windows Setup `.exe` (Inno Setup 6)**: Double-click `backup-agent/build-installer.bat` (or run `powershell -ExecutionPolicy Bypass -File .\backup-agent\build-installer.ps1`) → creates `backup-agent/dist/KevbeanBackupAgent-Setup.exe`.

---

## Development Roadmap

- [x] **Phase 1**: Core Restic async runner, real-time JSON stream parser, and external `config.toml`
- [x] **Phase 2**: Local SQLite persistence (`backup_history.db`) for backup & restore job history
- [x] **Phase 3**: Embedded Local Web Dashboard (`localhost:8080`) with Backup & Restore Center (File/Folder, Volume, BMR)
- [x] **Phase 4**: Built-in automatic backup scheduler (daily, multiple times/day, weekly) & Windows VSS (`--use-fs-snapshot`)
- [x] **Phase 5**: Native Windows Service (`windows-service`) & Linux `systemd` background service support
