# Local Backup Agent (`Dummy project`)

A lightweight, cross-platform **Rust** backup & restore agent and local monitoring dashboard built on top of **[Restic](https://restic.net/)**.

It runs encrypted, compressed backups with real-time progress, supports **File/Folder**, **Volume**, and **BMR (Bare-Metal Recovery)** restores, stores job history in **SQLite**, runs automatically on a schedule or as a native OS background service, and serves a single-binary **Web Dashboard** at `http://127.0.0.1:8080`.

<img width="497" height="369" alt="image" src="https://github.com/user-attachments/assets/f250214e-90f1-406b-8376-0c1393ea8162" />
<img width="495" height="305" alt="image" src="https://github.com/user-attachments/assets/52d4b397-7439-4ac9-8c57-a9ee08bebc7a" />
<img width="494" height="468" alt="image" src="https://github.com/user-attachments/assets/eead9cbe-4ba1-4f66-9829-51e53741071d" />

---

## Features

- **Smart Restic Backups**:
  - Uses Restic compression (`--compression max` / `auto` / `off`), cache exclusions (`--exclude-caches`), and Windows cloud-file skipping (`--exclude-cloud-files` for OneDrive placeholders).
  - Checks external target drives (e.g. `F:/restic-repo`) before running and automatically runs `restic init` if the drive is mounted but uninitialized.
  - Handles partial backups cleanly (`SUCCESS`, `PARTIAL`, or `FAILED`) with concise logs in SQLite.
- **Windows VSS (`--use-fs-snapshot`)**: Backs up open/in-use files consistently when running as Administrator or `LocalSystem`, with optional non-admin fallback.
- **Restore Center (3 Modes)**:
  - **File / Folder Restore**: Browse or search snapshots and restore selected files/folders.
  - **Volume Restore**: Restore a snapshot volume to a target drive/mountpoint with live OS-drive protection.
  - **BMR (Bare-Metal Recovery)**: Capture host OS/disk layout (`bmr_profile.json`) and generate downloadable WinPE PowerShell or Linux Live Bash recovery scripts.
- **Automatic Scheduler**: Supports **Daily**, **Multiple Times / Day** (fixed times or interval hours), and **Weekly** schedules with live hot-reload from the UI.
- **Native Background Service**: Runs natively as a **Windows Service** (`KevbeanBackupAgent` under `LocalSystem` with auto-restart) or **Linux `systemd`** service, with dynamic `--config` and `--db-path` support.
- **Single-Binary Web Dashboard**: Embedded clean green UI (`rust-embed` + `axum`) with custom `kevbean` icon & favicon—no Node.js required.

---

## Quick Start

### 1. Prerequisites

- **Rust** (`rustup`, `cargo`)
- **Restic CLI** in `PATH` (or placed next to `kevbean-backup.exe`)
- **Windows only**: Visual Studio Build Tools (MSVC + Windows SDK for icon embedding)

### 2. Configure

Copy the example config and edit your repository path, password, and source folders:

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
compression = "max"

[schedule]
enabled = false
mode = "daily"
time = "02:00"
```

> Never commit your real `config.toml`, passwords, or `backup_history.db` to Git (they are ignored by `.gitignore`).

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

### 4. Install as Background Service (Portable)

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

## Project Structure

```text
Kevbean-backup/
├── README.md
└── backup-agent/
    ├── assets/
    │   ├── index.html                   # Embedded Web Dashboard UI
    │   ├── favicon.png                  # Browser tab icon
    │   ├── kevbean.ico                  # Embedded Windows .exe & installer icon
    │   └── kevbean.png                  # App brand logo
    ├── installer/
    │   ├── install-kevbean-service.ps1  # Portable Windows Service installer ($PSScriptRoot)
    │   ├── KevbeanBackupAgent.iss       # Inno Setup 6 Windows installer script
    │   └── install-linux.sh             # Linux systemd installer script
    ├── src/
    │   ├── main.rs                      # CLI flags, service/interactive runtime
    │   ├── config.rs                    # config.toml loader, saver & path resolution
    │   ├── backup.rs                    # Async Restic runner, VSS, compression & auto-init
    │   ├── restore.rs                   # Snapshot browser, File/Volume/BMR restore engine
    │   ├── scheduler.rs                 # Automatic local-time backup scheduler
    │   ├── service.rs                   # Native Windows Service & Linux systemd manager
    │   ├── db.rs                        # SQLite history (backup_jobs & restore_jobs)
    │   └── web.rs                       # Axum HTTP API & embedded assets
    ├── build.rs                         # Embeds assets/kevbean.ico on Windows
    ├── build-installer.ps1 / .bat       # Release build + dist/ & Setup .exe packager
    ├── config.example.toml              # Safe sample configuration (F:/restic-repo)
    └── Cargo.toml
```
