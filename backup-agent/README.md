# Local Backup Agent (`backup-agent`)

A lightweight, cross-platform **Rust** backup & restore agent and local monitoring dashboard built on top of **[Restic](https://restic.net/)**.

It wraps the `restic` CLI to run encrypted, deduplicated backups and multi-mode restores (**File/Folder Restore**, **Volume Restore**, and **BMR / Bare-Metal Recovery**), parses Restic's real-time JSON progress streams, records every backup and restore run into a local **SQLite** database, and serves a single-binary **Web Monitoring & Restore Dashboard** at `http://localhost:8080`.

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
- **Embedded Web Dashboard**: Dark-themed monitoring & restore UI served directly from the compiled Rust binary via `rust-embed` and `axum` (no Node.js or separate frontend build required).
- **Persistent SQLite History**: Stores `backup_jobs` and `restore_jobs` in `backup_history.db` with WAL mode enabled.
- **Concurrency & Safety Guards**: Prevents overlapping backup/restore jobs (`409 Conflict`), blocks destructive live OS-root overwrites (`C:\` / `/`), and requires explicit confirmation for mirror `--delete` or BMR operations.
- **Cross-Platform Ready**: Built with standard Rust abstractions for Windows and Linux, with automatic Windows executable icon embedding (`kevbean.ico`) via `build.rs` and `winresource`.
- **Graceful Shutdown**: Cleanly handles `Ctrl+C` signals.

---

## Project Structure

```text
backup-agent/
├── assets/
│   └── index.html        # Single-page Backup & Restore dashboard (embedded into binary)
├── src/
│   ├── main.rs           # Entry point: loads config, initializes SQLite, runs Axum server
│   ├── config.rs         # TOML configuration loader (config.toml)
│   ├── backup.rs         # Async Restic backup runner, JSON progress parser, job recorder
│   ├── restore.rs        # Snapshot browser, File/Volume/BMR restore engine, BMR profile & kit generator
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
    STATE["Shared State<br/>Arc&lt;Mutex&lt;AppState&gt;&gt;"]
    BACKUP["Backup Runner<br/>(backup.rs)"]
    RESTORE["Restore &amp; BMR Engine<br/>(restore.rs)"]
    RESTIC["Restic CLI<br/>backup / snapshots / ls / restore"]
    DB["SQLite Database<br/>(backup_history.db)"]
    CFG["Config File<br/>(config.toml)"]

    CFG -->|Loaded at startup| API
    UI -->|Polling &amp; API calls| API
    API <--> STATE
    API -->|Backup task| BACKUP
    API -->|Restore / Browse / BMR| RESTORE
    BACKUP -->|JSON stdout/stderr| RESTIC
    RESTORE -->|JSON stdout/stderr| RESTIC
    BACKUP -->|Live progress| STATE
    RESTORE -->|Live progress| STATE
    BACKUP -->|backup_jobs| DB
    RESTORE -->|restore_jobs| DB
```

### Execution Flow

1. **Startup (`src/main.rs`)**: Loads `config.toml`, initializes `backup_history.db` (`backup_jobs` + `restore_jobs`), sets up shared state (`Arc<Mutex<AppState>>`), and starts the Axum HTTP server on `127.0.0.1:8080`.
2. **Backup (`src/backup.rs`)**: Triggered via **Backup Now** (`POST /api/backup/now`). Spawns `restic -r <repo> backup --json <sources...> [--exclude ...]`, streams real-time progress to `AppState`, and records the summary into `backup_jobs`.
3. **Restore (`src/restore.rs`)**:
   - **Snapshot & Tree Browser**: Calls `restic snapshots --json` and `restic ls <id> --json` to list snapshots, navigate folders, search files, and auto-detect backed-up volume roots (e.g., `/C`, `/D`).
   - **File / Folder Restore**: Runs `restic restore <id> --target <dir> --overwrite <policy> [--include ...] [--verify] [--dry-run] --json`.
   - **Volume Restore**: Uses `restic restore <id>:<source_volume> --target <drive_or_mount> [--delete] [--verify] [--dry-run] --json` so volume contents extract directly to the target drive/mountpoint. Protects the active OS drive/root against accidental overwrite.
   - **BMR (Bare-Metal Recovery)**:
     - Inspects OS version, UEFI/BIOS firmware, physical disks, and partition tables (PowerShell CIM/Storage on Windows; `lsblk` / `/etc/os-release` / `/sys/firmware/efi` on Linux).
     - Captures `bmr_profile.json` and backs it up into Restic tagged `bmr-profile`.
     - Generates a downloadable **WinPE PowerShell** (`bmr-recover-windows.ps1`) or **Linux Live USB Bash** (`bmr-recover-linux.sh`) recovery kit (disk partitioning, Restic restore, and `bcdboot` / `grub-install` bootloader repair—without embedding plaintext passwords).
     - Supports **Offline Target-Disk BMR Restore** when running the agent from a recovery environment against a mounted secondary disk.
   - Every restore run is logged into SQLite `restore_jobs` with mode, snapshot, target path, files/bytes restored, duration, and error details.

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
| `error_message` | `TEXT` | Error output on failure (`NULL` on success) |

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

All endpoints are served locally at `http://127.0.0.1:8080` by default (you can override the bind address via the `BACKUP_AGENT_BIND` environment variable, e.g., `BACKUP_AGENT_BIND=127.0.0.1:8081`).

| Method | Endpoint | Description |
| --- | --- | --- |
| `GET` | `/` | Embedded Backup & Restore web dashboard |
| `GET` | `/api/status` | Live agent status (`IDLE`/`RUNNING`), active operation (`BACKUP`/`RESTORE`), and progress metrics |
| `GET` | `/api/history` | Last 100 backup jobs from SQLite `backup_jobs` (includes `trigger_source` & `used_vss`) |
| `POST` | `/api/backup/now` | Triggers a manual backup in the background |
| `GET` / `POST` | `/api/schedule` | Read or update automatic backup schedule (`daily`, `multiple_daily`, `weekly`, `disabled`) and VSS settings (`use_vss`, `vss_fallback`), persisted to `config.toml` |
| `GET` | `/api/service/status` | Inspect OS service state (`installed`, `running`, `is_elevated`, `vss_ready`, paths) |
| `GET` | `/api/service/script?os=windows\|linux` | Generate downloadable Windows PowerShell or Linux `systemd` service installer script |
| `POST` | `/api/service/action` | Run `install`, `uninstall`, `start`, or `stop` on the OS service (requires Admin/root) |
| `GET` | `/api/snapshots` | Lists all snapshots in the configured Restic repository |
| `GET` | `/api/snapshots/:id/files?dir=<path>&q=<search>` | Browses/searches files inside a snapshot and detects volume roots |
| `GET` | `/api/system/volumes` | Lists mounted host drives/volumes with free space & OS system-drive indicator |
| `GET` | `/api/restore/history` | Last 100 restore jobs from SQLite `restore_jobs` |
| `POST` | `/api/restore/start` | Starts a `FILE_FOLDER`, `VOLUME`, or `BMR` restore job in the background |
| `GET` | `/api/bmr/profile` | Inspects current host OS, UEFI/BIOS firmware, disks, and partitions |
| `POST` | `/api/bmr/capture` | Saves `bmr_profile.json` and backs it up into Restic (`--tag bmr-profile`) |
| `POST` | `/api/bmr/recovery-kit` | Generates a downloadable WinPE PowerShell or Linux Live Bash BMR recovery script |

### Example `POST /api/restore/start` Payload

```json
{
  "mode": "FILE_FOLDER",
  "snapshot_id": "latest",
  "target_path": "C:/restore_output",
  "include_paths": ["/C/test_source/dokumen.txt"],
  "overwrite": "if-changed",
  "verify": true,
  "dry_run": false
}
```

For `VOLUME` or `BMR` mode, include `"source_volume": "/D"` (or `"/"`), optional `"mirror_delete": true`, and `"confirm_destructive": true`.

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
$env:RESTIC_PASSWORD = "password_rahasia_123"
restic init -r C:\test_repo
```

**Linux / macOS:**
```bash
mkdir -p /tmp/test_source /tmp/test_repo
echo "contoh isi file" > /tmp/test_source/dokumen.txt
RESTIC_PASSWORD="password_rahasia_123" restic init -r /tmp/test_repo
```

### 2. Configure `config.toml`

Create or edit `config.toml` in the directory where you run `backup-agent`:

```toml
[repository]
path = "C:/test_repo"
password = "password_rahasia_123"

[backup]
sources = [
    "C:/test_source"
]
excludes = [
    "node_modules",
    ".git",
    "*.tmp"
]
```

> **Note:** On Linux/macOS, the filename is case-sensitive and must be lowercase (`config.toml`). Avoid committing real repository passwords to public Git repos.

### 3. Build and Run

```bash
# Development
cargo run

# Optimized release binary (embeds kevbean.ico on Windows)
cargo build --release
```

Run the standalone release binary from a folder containing `config.toml`:

```powershell
Copy-Item .\Config.toml .\target\release\config.toml
Set-Location .\target\release
.\backup-agent.exe
```

### 4. Use Backup & Restore in the Dashboard

1. Open **[http://localhost:8080](http://localhost:8080)** in your browser.
2. **Backup & Monitoring tab**: Click **Backup Now** to create a snapshot and monitor live progress & SQLite backup history.
3. **Restore Center tab**:
   - Choose a snapshot from the repository dropdown.
   - **File / Folder Restore**: Browse or search inside the snapshot, check the files/folders you want, enter a target directory, choose overwrite/verify/dry-run options, and click **Mulai File/Folder Restore**.
   - **Volume Restore**: Pick the source volume root from the snapshot, select a non-system target drive/mountpoint, optionally enable Mirror (`--delete`), and start restore.
   - **BMR (Bare-Metal Recovery)**:
     1. Click **Capture & Backup BMR Profile** to save your disk/partition layout (`bmr_profile.json`) into Restic.
     2. Configure target OS (**Windows WinPE** or **Linux Live USB**), firmware (**UEFI/BIOS**), and target disk/mountpoint, then click **Generate Recovery Script** and download it onto your recovery USB.
     3. When booted from WinPE / Linux Live USB (or restoring to a mounted offline disk), use **Offline Target-Disk BMR Restore** to extract the OS snapshot directly to the mounted disk.

Press **`Ctrl+C`** in the terminal to stop the agent gracefully.

### 5. Run Automatically as a Windows Service or Linux `systemd` Service

#### Windows Service (Recommended — Enables Windows VSS Automatically)
Running as a Windows Service under `LocalSystem` gives `restic --use-fs-snapshot` full Volume Shadow Copy permissions automatically so open/locked files are backed up cleanly.

Open **PowerShell as Administrator** and run:
```powershell
.\target\release\backup-agent.exe service install --config "C:\path\to\config.toml"
.\target\release\backup-agent.exe service start
.\target\release\backup-agent.exe service status
```
To stop or remove later:
```powershell
.\target\release\backup-agent.exe service stop
.\target\release\backup-agent.exe service uninstall
```

#### Linux `systemd` Service
```bash
sudo ./target/release/backup-agent service install --config /etc/kevbean-backup/config.toml
sudo ./target/release/backup-agent service start
sudo ./target/release/backup-agent service status
```
(Add `--user` to install as a per-user `systemd --user` service instead of system-wide.)

You can also download ready-to-run installer scripts (`install-kevbean-service.ps1` / `install-kevbean-service.sh`) and configure **Daily / Multiple-Daily / Weekly** schedules + **VSS** directly from the **Schedule, VSS & Service** tab at `http://localhost:8080`.

---

## Development Roadmap

- [x] **Phase 1**: Core Restic async runner, real-time JSON stream parser, and external `config.toml`
- [x] **Phase 2**: Local SQLite persistence (`backup_history.db`) for backup & restore job history
- [x] **Phase 3**: Embedded Local Web Dashboard (`localhost:8080`) with Backup & Restore Center (File/Folder, Volume, BMR)
- [x] **Phase 4**: Built-in automatic backup scheduler (daily, multiple times/day, weekly) & Windows VSS (`--use-fs-snapshot`)
- [x] **Phase 5**: Native Windows Service (`windows-service`) & Linux `systemd` background service support
