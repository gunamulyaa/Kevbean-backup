# Local Backup Agent (`Dummy project`)

A lightweight, cross-platform **Rust** backup agent and local monitoring dashboard built on top of **[Restic](https://restic.net/)**.

It wraps the `restic` CLI to run encrypted, deduplicated backups, parses Restic's real-time JSON progress stream, records every backup run into a local **SQLite** database, and serves a single-binary **Web Monitoring Dashboard** at `http://localhost:8080`.

<img width="945" height="433" alt="image" src="https://github.com/user-attachments/assets/618b9392-fa49-494a-8e92-dd795f1d60f7" />

---

## Features

- **Restic CLI Orchestration**: Executes `restic backup --json` asynchronously with configurable source directories and exclusion patterns.
- **Real-Time Progress Tracking**: Streams and parses Restic JSON output (`status`, `summary`, `error`) to track percentage complete, processed files/bytes, elapsed time, ETA, and the file currently being backed up.
- **Embedded Web Dashboard**: Dark-themed monitoring UI served directly from the compiled Rust binary via `rust-embed` and `axum` (no Node.js or separate frontend build required).
- **Persistent SQLite History**: Automatically stores every `SUCCESS` and `FAILED` backup job (timestamps, new/changed files, bytes added, duration, and error logs) in `backup_history.db` with WAL mode enabled.
- **Overlap Protection**: Prevents concurrent backup runs—triggering a backup while one is already running returns HTTP `409 Conflict`.
- **Cross-Platform Ready**: Built with standard Rust abstractions for Windows and Linux, with automatic Windows executable icon embedding (`kevbean.ico`) via `build.rs` and `winresource`.
- **Graceful Shutdown**: Cleanly handles `Ctrl+C` signals.

---

## Project Structure

```text
backup-agent/
├── assets/
│   └── index.html        # Single-page monitoring dashboard (embedded into binary)
├── src/
│   ├── main.rs           # Entry point: loads config, initializes SQLite, runs Axum server
│   ├── config.rs         # TOML configuration loader (config.toml)
│   ├── backup.rs         # Async Restic runner, JSON stdout/stderr parser, job recorder
│   ├── db.rs             # SQLite connection manager and backup_jobs CRUD queries
│   └── web.rs            # Axum HTTP router, shared state, and REST API handlers
├── build.rs              # Windows build script to embed kevbean.ico into the .exe
├── Cargo.toml            # Crate metadata and dependencies
├── Config.toml           # Configuration file (use lowercase config.toml on Linux)
├── kevbean.ico           # Application icon embedded into Windows builds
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
    RUNNER["Async Backup Runner<br/>(backup.rs)"]
    RESTIC["Restic CLI<br/>restic backup --json"]
    DB["SQLite Database<br/>(backup_history.db)"]
    CFG["Config File<br/>(config.toml)"]

    CFG -->|Loaded at startup| API
    UI -->|GET /api/status every 1s| API
    UI -->|GET /api/history| API
    UI -->|POST /api/backup/now| API
    API <--> STATE
    API -->|Spawns background task| RUNNER
    RUNNER -->|Streams JSON stdout/stderr| RESTIC
    RUNNER -->|Updates live progress| STATE
    RUNNER -->|Saves job summary| DB
    API -->|Reads last 100 jobs| DB
```

### Execution Flow

1. **Startup (`src/main.rs`)**
   - Loads repository and backup settings from `config.toml` via `config::Config::load`.
   - Opens/initializes `backup_history.db` and ensures the `backup_jobs` table exists.
   - Initializes shared in-memory state (`Arc<Mutex<AppState>>`) with status `IDLE`.
   - Starts the Axum HTTP server bound to `127.0.0.1:8080`.

2. **Triggering a Backup (`src/web.rs`)**
   - Clicking **Backup Now** on the dashboard (or calling `POST /api/backup/now`) locks `AppState`.
   - If the agent is already `RUNNING`, it immediately responds with `409 Conflict`.
   - Otherwise, it resets progress metrics, sets the status to `RUNNING`, spawns `backup::run_backup_job` on a background Tokio task, and immediately returns `202 Accepted`.

3. **Running Restic & Parsing Output (`src/backup.rs`)**
   - Builds and spawns:
     ```bash
     restic -r <repository.path> backup --json <sources...> [--exclude <pattern>...]
     ```
     with the repository password passed via the `RESTIC_PASSWORD` environment variable.
   - Reads `stderr` in a separate concurrent Tokio task to prevent pipe buffer deadlocks and capture diagnostic errors.
   - Reads `stdout` line by line as JSON:
     - `message_type: "status"` → Updates live progress percentage, files/bytes processed, elapsed time, ETA, and current file in `AppState`.
     - `message_type: "summary"` → Captures final `files_new`, `files_changed`, `data_added`, and `total_duration`.
     - `message_type: "error"` / `"exit_error"` → Collects structured error messages.

4. **Saving Results (`src/db.rs`)**
   - Once `restic` exits, the agent inserts a record into `backup_jobs` (`SUCCESS` or `FAILED`) using `tokio::task::spawn_blocking` so SQLite I/O does not block the async runtime.
   - Resets `AppState` back to `IDLE` and records `last_status` / `last_error`.

5. **Live Monitoring (`assets/index.html`)**
   - Served at `/` directly from memory (`rust-embed`).
   - Polls `GET /api/status` every 1 second to update the status badge, progress bar, KPI cards, current file indicator, and error banner.
   - Automatically refreshes the history table (`GET /api/history`) whenever a backup transitions from `RUNNING` back to `IDLE`.

---

## Database Schema

`backup_history.db` uses SQLite in WAL mode (`PRAGMA journal_mode = WAL; PRAGMA busy_timeout = 5000;`) with the following table:

| Column | Type | Description |
| --- | --- | --- |
| `id` | `INTEGER PRIMARY KEY AUTOINCREMENT` | Unique job ID |
| `start_time` | `TEXT NOT NULL` | UTC start timestamp (RFC 3339) |
| `end_time` | `TEXT NOT NULL` | UTC completion timestamp (RFC 3339) |
| `status` | `TEXT NOT NULL` | `SUCCESS` or `FAILED` |
| `files_new` | `INTEGER NOT NULL` | Number of new files added |
| `files_changed` | `INTEGER NOT NULL` | Number of modified files backed up |
| `data_added_bytes` | `INTEGER NOT NULL` | Deduplicated data added to repo (bytes) |
| `duration_secs` | `REAL NOT NULL` | Total execution duration in seconds |
| `error_message` | `TEXT` | Error output if the job failed (`NULL` on success) |

---

## HTTP API Reference

All endpoints are served locally at `http://127.0.0.1:8080`.

| Method | Endpoint | Description |
| --- | --- | --- |
| `GET` | `/` | Serves the embedded HTML monitoring dashboard |
| `GET` | `/api/status` | Returns real-time agent status and current backup progress |
| `GET` | `/api/history` | Returns up to the 100 most recent backup jobs from SQLite |
| `POST` | `/api/backup/now` | Triggers a manual backup job in the background |

### Example `GET /api/status` Response

```json
{
  "status": "IDLE",
  "progress_percent": 100.0,
  "files_done": 12,
  "total_files": 12,
  "bytes_done": 482910,
  "total_bytes": 482910,
  "seconds_elapsed": 1,
  "seconds_remaining": null,
  "current_file": null,
  "started_at": "2026-11-30T00:05:00Z",
  "last_status": "SUCCESS",
  "last_error": null
}
```

### Example `POST /api/backup/now` Responses

- **`202 Accepted`**:
  ```json
  {
    "status": "STARTED",
    "message": "Backup manual berhasil dipicu di background."
  }
  ```
- **`409 Conflict`** (if a backup is already running):
  ```json
  {
    "status": "CONFLICT",
    "message": "Backup sedang berjalan. Tunggu hingga selesai sebelum memulai backup baru."
  }
  ```

---

## Prerequisites

### Windows (PowerShell)

1. **Rust Toolchain** (`rustup`, `rustc`, `cargo`)
2. **Restic CLI** (must be available in `PATH`)
3. **Visual Studio 2022 Build Tools** (C++ workload + Windows SDK, required by MSVC and `rc.exe` for embedding `kevbean.ico`)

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

Verify installation:

```bash
rustc --version
cargo --version
restic version
```

---

## How to Use

### 1. Initialize a Restic Repository

Before running your first backup, initialize the target Restic repository (use a test folder first before backing up critical data):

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

Create or edit `config.toml` in the same directory where you run `backup-agent`:

```toml
[repository]
# Destination Restic repository path
path = "C:/test_repo"
password = "password_rahasia_123"

[backup]
# List of folders/files to back up
sources = [
    "C:/test_source"
]

# Patterns to exclude from backup (optional)
excludes = [
    "node_modules",
    ".git",
    "*.tmp"
]
```

> **Important Notes:**
> - On **Linux/macOS**, the filename is case-sensitive and must be lowercase: `config.toml`.
> - Use forward slashes (`/`) or escaped backslashes (`\\`) for Windows paths in TOML.
> - Avoid committing real repository passwords to public Git repositories.

### 3. Build and Run

#### Development Mode
```bash
cargo run
```

#### Release Build (Recommended for Daily Use)
```bash
cargo build --release
```

This compiles an optimized standalone executable:
- **Windows:** `target\release\backup-agent.exe` (with `kevbean.ico` embedded as the app icon)
- **Linux:** `target/release/backup-agent`

When running the release binary directly, make sure `config.toml` is located in your **current working directory** (next to the binary if launched from there):

```powershell
# Example on Windows
Copy-Item .\Config.toml .\target\release\config.toml
Set-Location .\target\release
.\backup-agent.exe
```

You should see startup output in the terminal:
```text
==============================================
  Local Backup Agent & Monitoring Dashboard
==============================================
Config     : config.toml
Repository : C:/test_repo
Sources    : ["C:/test_source"]
Database   : backup_history.db
Dashboard  : http://localhost:8080
Tekan Ctrl+C untuk menghentikan agent.
```

### 4. Use the Monitoring Dashboard

1. Open your browser and navigate to **[http://localhost:8080](http://localhost:8080)**.
2. Click **Backup Now** to start a manual backup.
3. Watch real-time progress (percentage, files/bytes processed, elapsed time, ETA, and active file).
4. Review past runs in the **Riwayat Eksekusi Backup (SQLite)** table. For failed jobs, click the error button to inspect the full `restic` error log in a modal.

You can also trigger or inspect the agent via CLI:

```bash
# Check live status
curl http://127.0.0.1:8080/api/status

# Trigger a backup
curl -X POST http://127.0.0.1:8080/api/backup/now

# View backup history
curl http://127.0.0.1:8080/api/history
```

Press **`Ctrl+C`** in the terminal to stop the agent gracefully.

---

## Development Roadmap

- [x] **Phase 1**: Core Restic async runner, real-time JSON stream parser, and external `config.toml`
- [x] **Phase 2**: Local SQLite persistence (`backup_history.db`) for job history
- [x] **Phase 3**: Embedded Local Web Monitoring Dashboard (`localhost:8080`) with REST API
- [ ] **Phase 4**: Automation & smart triggers (scheduled cron backups, external drive auto-detect, desktop notifications, battery check)
- [ ] **Phase 5**: OS background service integration (`systemd` user service on Linux / Windows Service via NSSM)
