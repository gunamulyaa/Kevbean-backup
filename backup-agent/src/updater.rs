use crate::config::Config;
use crate::service::WINDOWS_SERVICE_NAME;
use anyhow::{anyhow, Context, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone, Serialize)]
pub struct UpdateCheckResponse {
    pub current_version: String,
    pub current_exe: String,
    pub current_exe_sha256: String,
    pub current_exe_modified: Option<String>,
    pub running_as_service: bool,
    pub github_repo: String,
    pub local_binary_path: String,
    pub github_update_available: bool,
    pub github_latest_version: Option<String>,
    pub github_release_name: Option<String>,
    pub github_release_notes: Option<String>,
    pub github_release_url: Option<String>,
    pub github_download_url: Option<String>,
    pub github_error: Option<String>,
    pub local_update_available: bool,
    pub local_binary_exists: bool,
    pub local_binary_sha256: Option<String>,
    pub local_binary_modified: Option<String>,
    pub local_binary_size: Option<u64>,
    pub any_update_available: bool,
    pub last_update_log: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GithubRelease {
    tag_name: String,
    name: Option<String>,
    body: Option<String>,
    html_url: Option<String>,
    assets: Vec<GithubAsset>,
}

#[derive(Debug, Deserialize)]
struct GithubAsset {
    name: String,
    browser_download_url: String,
}

pub fn staging_dir_for_config(config_path: &Path) -> PathBuf {
    let base = config_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    base.join("update-staging")
}

pub fn sha256_file(path: &Path) -> Result<String> {
    let mut file = File::open(path)
        .with_context(|| format!("Gagal membuka file untuk hash SHA-256: {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn file_modified_rfc3339(path: &Path) -> Option<String> {
    let meta = fs::metadata(path).ok()?;
    let modified = meta.modified().ok()?;
    let dt: DateTime<Utc> = modified.into();
    Some(dt.to_rfc3339())
}

fn parse_semver_tuple(raw: &str) -> Option<(u64, u64, u64)> {
    let cleaned = raw.trim().trim_start_matches(|c: char| !c.is_ascii_digit());
    let main_part = cleaned.split('-').next().unwrap_or(cleaned);
    let mut parts = main_part.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next().unwrap_or("0").parse::<u64>().ok()?;
    let patch = parts.next().unwrap_or("0").parse::<u64>().ok()?;
    Some((major, minor, patch))
}

pub fn is_newer_version(current: &str, candidate: &str) -> bool {
    match (parse_semver_tuple(current), parse_semver_tuple(candidate)) {
        (Some(cur), Some(cand)) => cand > cur,
        _ => {
            let c1 = current.trim().trim_start_matches('v');
            let c2 = candidate.trim().trim_start_matches('v');
            !c2.is_empty() && c2 != c1
        }
    }
}

pub fn validate_windows_pe(path: &Path) -> Result<()> {
    let meta = fs::metadata(path)
        .with_context(|| format!("File update tidak ditemukan: {}", path.display()))?;
    if meta.len() < 1_000_000 {
        return Err(anyhow!(
            "Ukuran file update terlalu kecil ({} bytes). Pastikan file adalah binary kevbean-backup.exe yang valid.",
            meta.len()
        ));
    }
    let mut f = File::open(path)?;
    let mut magic = [0u8; 2];
    f.read_exact(&mut magic)?;
    #[cfg(windows)]
    if &magic != b"MZ" {
        return Err(anyhow!(
            "File bukan executable Windows (.exe) yang valid (header bukan MZ)."
        ));
    }
    Ok(())
}

pub async fn check_for_updates(
    config: &Config,
    config_path: &Path,
    running_as_service: bool,
) -> UpdateCheckResponse {
    let current_exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("kevbean-backup.exe"));
    let current_exe_str = crate::service::abs_path_string(&current_exe);
    let current_sha = sha256_file(&current_exe).unwrap_or_default();
    let current_mod = file_modified_rfc3339(&current_exe);

    let github_repo = config.update.github_repo.trim().to_string();
    let local_path_str = config.update.local_binary_path.trim().to_string();

    // 1. Check local binary path if configured
    let mut local_binary_exists = false;
    let mut local_binary_sha256 = None;
    let mut local_binary_modified = None;
    let mut local_binary_size = None;
    let mut local_update_available = false;

    if !local_path_str.is_empty() {
        let lp = PathBuf::from(&local_path_str);
        if lp.is_file() {
            local_binary_exists = true;
            local_binary_size = fs::metadata(&lp).ok().map(|m| m.len());
            local_binary_modified = file_modified_rfc3339(&lp);
            if let Ok(sha) = sha256_file(&lp) {
                if !current_sha.is_empty() && sha != current_sha {
                    local_update_available = true;
                }
                local_binary_sha256 = Some(sha);
            }
        }
    }

    // 2. Check GitHub Releases if repo is configured
    let mut github_update_available = false;
    let mut github_latest_version = None;
    let mut github_release_name = None;
    let mut github_release_notes = None;
    let mut github_release_url = None;
    let mut github_download_url = None;
    let mut github_error = None;

    if !github_repo.is_empty() && github_repo.contains('/') {
        let api_url = format!("https://api.github.com/repos/{github_repo}/releases/latest");
        match reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .user_agent(format!("KevbeanBackupAgent/{CURRENT_VERSION}"))
            .build()
        {
            Ok(client) => match client.get(&api_url).send().await {
                Ok(resp) => {
                    if resp.status().is_success() {
                        match resp.json::<GithubRelease>().await {
                            Ok(rel) => {
                                let asset = rel.assets.iter().find(|a| {
                                    let n = a.name.to_lowercase();
                                    n == "kevbean-backup.exe"
                                        || (n.contains("kevbean") && n.ends_with(".exe") && !n.contains("setup"))
                                });
                                github_latest_version = Some(rel.tag_name.clone());
                                github_release_name = rel.name;
                                github_release_notes = rel.body.map(|b| {
                                    if b.len() > 1500 {
                                        format!("{}...", &b[..1500])
                                    } else {
                                        b
                                    }
                                });
                                github_release_url = rel.html_url;
                                github_download_url =
                                    asset.map(|a| a.browser_download_url.clone());
                                github_update_available =
                                    is_newer_version(CURRENT_VERSION, &rel.tag_name)
                                        && github_download_url.is_some();
                            }
                            Err(err) => {
                                github_error =
                                    Some(format!("Gagal parsing response GitHub Release: {err}"));
                            }
                        }
                    } else if resp.status().as_u16() == 404 {
                        github_error = Some(
                            "Belum ada GitHub Release yang dipublikasikan pada repository ini."
                                .to_string(),
                        );
                    } else {
                        github_error = Some(format!(
                            "GitHub API merespons HTTP {}.",
                            resp.status().as_u16()
                        ));
                    }
                }
                Err(err) => {
                    github_error = Some(format!(
                        "Tidak dapat menghubungi GitHub (offline/timeout): {err}"
                    ));
                }
            },
            Err(err) => {
                github_error = Some(format!("Gagal membuat HTTP client: {err}"));
            }
        }
    }

    let last_update_log = fs::read_to_string(staging_dir_for_config(config_path).join("last-update.log"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    UpdateCheckResponse {
        current_version: CURRENT_VERSION.to_string(),
        current_exe: current_exe_str,
        current_exe_sha256: current_sha,
        current_exe_modified: current_mod,
        running_as_service,
        github_repo,
        local_binary_path: local_path_str,
        github_update_available,
        github_latest_version,
        github_release_name,
        github_release_notes,
        github_release_url,
        github_download_url,
        github_error,
        local_update_available,
        local_binary_exists,
        local_binary_sha256,
        local_binary_modified,
        local_binary_size,
        any_update_available: github_update_available || local_update_available,
        last_update_log,
    }
}

/// Downloads an executable from a URL to `<staging>/kevbean-backup.new.exe` and validates it.
pub async fn stage_from_url(download_url: &str, config_path: &Path) -> Result<PathBuf> {
    let staging_dir = staging_dir_for_config(config_path);
    fs::create_dir_all(&staging_dir)?;
    let staged_exe = staging_dir.join("kevbean-backup.new.exe");

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(180))
        .user_agent(format!("KevbeanBackupAgent/{CURRENT_VERSION}"))
        .build()?;

    let resp = client
        .get(download_url)
        .send()
        .await
        .with_context(|| format!("Gagal mengunduh update dari {download_url}"))?;
    if !resp.status().is_success() {
        return Err(anyhow!(
            "Gagal mengunduh file update (HTTP {}).",
            resp.status().as_u16()
        ));
    }

    let bytes = resp.bytes().await.context("Gagal membaca body download update")?;
    fs::write(&staged_exe, &bytes)
        .with_context(|| format!("Gagal menulis file staging {}", staged_exe.display()))?;

    validate_windows_pe(&staged_exe)?;
    Ok(staged_exe)
}

/// Copies a local executable to `<staging>/kevbean-backup.new.exe` and validates it.
pub fn stage_from_local_path(local_path: &Path, config_path: &Path) -> Result<PathBuf> {
    if !local_path.is_file() {
        return Err(anyhow!(
            "File lokal tidak ditemukan: {}",
            local_path.display()
        ));
    }
    validate_windows_pe(local_path)?;

    let staging_dir = staging_dir_for_config(config_path);
    fs::create_dir_all(&staging_dir)?;
    let staged_exe = staging_dir.join("kevbean-backup.new.exe");
    fs::copy(local_path, &staged_exe).with_context(|| {
        format!(
            "Gagal menyalin {} ke staging {}",
            local_path.display(),
            staged_exe.display()
        )
    })?;
    validate_windows_pe(&staged_exe)?;
    Ok(staged_exe)
}

/// Writes uploaded binary bytes directly to `<staging>/kevbean-backup.new.exe` and validates it.
pub fn stage_from_bytes(bytes: &[u8], config_path: &Path) -> Result<PathBuf> {
    let staging_dir = staging_dir_for_config(config_path);
    fs::create_dir_all(&staging_dir)?;
    let staged_exe = staging_dir.join("kevbean-backup.new.exe");
    fs::write(&staged_exe, bytes)
        .with_context(|| format!("Gagal menyimpan file upload ke {}", staged_exe.display()))?;
    validate_windows_pe(&staged_exe)?;
    Ok(staged_exe)
}

/// Spawns a detached updater script that swaps the running `kevbean-backup.exe` with `staged_exe`,
/// keeps a `.bak` rollback copy, and restarts either the Windows Service or the interactive process.
pub fn launch_detached_self_update(
    staged_exe: &Path,
    config_path: &Path,
    db_path: &Path,
    running_as_service: bool,
) -> Result<()> {
    #[cfg(not(windows))]
    {
        let _ = (staged_exe, config_path, db_path, running_as_service);
        return Err(anyhow!(
            "Self-update otomatis saat ini baru didukung pada Windows."
        ));
    }

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        use std::process::Stdio;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;

        let current_exe = std::env::current_exe().context("Gagal membaca path executable saat ini")?;
        let target_exe = crate::service::abs_path_string(&current_exe);
        let staged_str = crate::service::abs_path_string(staged_exe);
        let cfg_str = crate::service::abs_path_string(config_path);
        let db_str = crate::service::abs_path_string(db_path);
        let staging_dir = staging_dir_for_config(config_path);
        fs::create_dir_all(&staging_dir)?;

        let script_path = staging_dir.join("apply-update.ps1");
        let log_path = staging_dir.join("last-update.log");
        let log_str = crate::service::abs_path_string(&log_path);
        let current_pid = std::process::id();

        let ps_escape = |s: &str| s.replace('\'', "''");
        let script = format!(
            r#"$ErrorActionPreference = 'Stop'
$ServiceName = '{svc}'
$TargetExe   = '{target}'
$StagedExe   = '{staged}'
$BackupExe   = "$TargetExe.bak"
$LogFile     = '{log}'
$OldPid      = {pid}
$IsService   = ${is_svc}
$ConfigPath  = '{cfg}'
$DbPath      = '{db}'

function Write-Log($msg) {{
    $ts = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
    Add-Content -Path $LogFile -Value "[$ts] $msg" -ErrorAction SilentlyContinue
}}

Set-Content -Path $LogFile -Value "" -ErrorAction SilentlyContinue
Write-Log "Memulai self-update Kevbean Backup Agent (PID lama=$OldPid, Service=$IsService)..."
Start-Sleep -Seconds 1

try {{
    if (-not (Test-Path $StagedExe)) {{
        throw "File staging tidak ditemukan: $StagedExe"
    }}

    if ($IsService) {{
        Write-Log "Menghentikan Windows Service $ServiceName..."
        Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
        for ($i = 0; $i -lt 30; $i++) {{
            $svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
            if (-not $svc -or $svc.Status -eq 'Stopped') {{ break }}
            Start-Sleep -Milliseconds 500
        }}
    }}

    # Pastikan proses lama benar-benar keluar agar file .exe tidak terkunci
    for ($i = 0; $i -lt 20; $i++) {{
        $p = Get-Process -Id $OldPid -ErrorAction SilentlyContinue
        if (-not $p) {{ break }}
        if ($i -eq 10) {{
            Write-Log "Memaksa berhenti proses lama PID=$OldPid..."
            Stop-Process -Id $OldPid -Force -ErrorAction SilentlyContinue
        }}
        Start-Sleep -Milliseconds 500
    }}

    if (Test-Path $TargetExe) {{
        Copy-Item -Path $TargetExe -Destination $BackupExe -Force
        Write-Log "Backup binary lama dibuat di $BackupExe"
    }}

    $copied = $false
    for ($attempt = 1; $attempt -le 12; $attempt++) {{
        try {{
            Copy-Item -Path $StagedExe -Destination $TargetExe -Force
            $copied = $true
            break
        }} catch {{
            Write-Log "Percobaan ganti binary #$attempt gagal: $($_.Exception.Message)"
            Start-Sleep -Milliseconds 700
        }}
    }}
    if (-not $copied) {{
        throw "Gagal mengganti $TargetExe setelah 12 percobaan (kemungkinan izin akses atau file terkunci)."
    }}

    Write-Log "Binary berhasil diperbarui ke versi baru."

    if ($IsService) {{
        Write-Log "Menyalakan kembali Windows Service $ServiceName..."
        try {{
            Start-Service -Name $ServiceName
            Start-Sleep -Seconds 2
            $svc = Get-Service -Name $ServiceName
            if ($svc.Status -ne 'Running') {{
                throw "Service status setelah start: $($svc.Status)"
            }}
            Write-Log "SUCCESS: Service $ServiceName kembali berjalan dengan binary baru."
        }} catch {{
            Write-Log "ERROR start service: $($_.Exception.Message). Melakukan rollback ke $BackupExe..."
            if (Test-Path $BackupExe) {{
                Copy-Item -Path $BackupExe -Destination $TargetExe -Force -ErrorAction SilentlyContinue
                Start-Service -Name $ServiceName -ErrorAction SilentlyContinue
            }}
            throw
        }}
    }} else {{
        Write-Log "Menyalakan kembali kevbean-backup.exe (mode interaktif)..."
        Start-Process -FilePath $TargetExe -ArgumentList @('--config', $ConfigPath, '--db-path', $DbPath) -WindowStyle Hidden
        Write-Log "SUCCESS: Proses interaktif baru dijalankan."
    }}

    Remove-Item -Path $StagedExe -Force -ErrorAction SilentlyContinue
}} catch {{
    Write-Log "FAILED: $($_.Exception.Message)"
    exit 1
}}
"#,
            svc = ps_escape(WINDOWS_SERVICE_NAME),
            target = ps_escape(&target_exe),
            staged = ps_escape(&staged_str),
            log = ps_escape(&log_str),
            pid = current_pid,
            is_svc = if running_as_service { "true" } else { "false" },
            cfg = ps_escape(&cfg_str),
            db = ps_escape(&db_str),
        );

        fs::write(&script_path, script)
            .with_context(|| format!("Gagal menulis script updater {}", script_path.display()))?;

        let ps_exe = if Path::new(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe").exists() {
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
        } else {
            "powershell.exe"
        };

        std::process::Command::new(ps_exe)
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                &crate::service::abs_path_string(&script_path),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP)
            .spawn()
            .context("Gagal menjalankan proses updater PowerShell di background")?;

        Ok(())
    }
}
