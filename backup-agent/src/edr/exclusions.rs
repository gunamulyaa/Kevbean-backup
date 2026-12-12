use crate::config::{Config, ResolvedSecurityDirs};
use std::collections::HashSet;
use std::path::Path;

/// Centralized exclusion policy shared by real-time file monitoring, AV/YARA scans,
/// quarantine safety checks, and process monitoring.
///
/// Guarantees that:
/// 1. The backup repository (`config.repository.path`), quarantine vault, rules dir,
///    feeds dir, SQLite database, and `config.toml` are NEVER scanned or quarantined.
/// 2. Official backup processes (`restic`, `kevbean-backup`, current PID) are NEVER flagged
///    by the process/behavior monitor.
#[derive(Debug, Clone)]
pub struct SharedExclusions {
    excluded_dir_prefixes: Vec<String>,
    excluded_exact_files: HashSet<String>,
    excluded_patterns: Vec<String>,
    trusted_process_names: HashSet<String>,
    own_pid: u32,
}

impl SharedExclusions {
    pub fn from_config(
        config: &Config,
        config_path: &Path,
        db_path: &Path,
        dirs: &ResolvedSecurityDirs,
    ) -> Self {
        let mut excluded_dir_prefixes = Vec::new();
        let mut excluded_exact_files = HashSet::new();
        let mut excluded_patterns = Vec::new();

        // Always exclude core infrastructure directories
        Self::push_dir_prefix(&mut excluded_dir_prefixes, Path::new(&config.repository.path));
        Self::push_dir_prefix(&mut excluded_dir_prefixes, &dirs.quarantine_dir);
        Self::push_dir_prefix(&mut excluded_dir_prefixes, &dirs.rules_dir);
        Self::push_dir_prefix(&mut excluded_dir_prefixes, &dirs.feeds_dir);

        // Always exclude config.toml and SQLite DB (+ WAL/SHM)
        Self::push_exact_file(&mut excluded_exact_files, config_path);
        Self::push_exact_file(&mut excluded_exact_files, db_path);
        let staging_dir = crate::updater::staging_dir_for_config(config_path);
        Self::push_dir_prefix(&mut excluded_dir_prefixes, &staging_dir);
        let db_str = db_path.to_string_lossy();
        Self::push_exact_file(&mut excluded_exact_files, Path::new(&format!("{db_str}-wal")));
        Self::push_exact_file(&mut excluded_exact_files, Path::new(&format!("{db_str}-shm")));

        // Merge backup excludes + security excluded_paths
        for raw in config
            .backup
            .excludes
            .iter()
            .chain(config.security.excluded_paths.iter())
        {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            let p = Path::new(trimmed);
            if !trimmed.contains('*') && (p.is_absolute() || p.exists()) {
                Self::push_dir_prefix(&mut excluded_dir_prefixes, p);
            } else {
                excluded_patterns.push(normalize_pattern(trimmed));
            }
        }

        let mut trusted_process_names: HashSet<String> = [
            "restic",
            "restic.exe",
            "kevbean-backup",
            "kevbean-backup.exe",
            "vssvc.exe",
        ]
        .into_iter()
        .map(str::to_string)
        .collect();

        for extra in &config.security.trusted_processes {
            let clean = extra.trim().to_lowercase();
            if !clean.is_empty() {
                trusted_process_names.insert(clean);
            }
        }

        Self {
            excluded_dir_prefixes,
            excluded_exact_files,
            excluded_patterns,
            trusted_process_names,
            own_pid: std::process::id(),
        }
    }

    fn push_dir_prefix(target: &mut Vec<String>, path: &Path) {
        if path.as_os_str().is_empty() {
            return;
        }
        let norm_raw = normalize_path_str(path);
        if !norm_raw.is_empty() && !target.contains(&norm_raw) {
            target.push(norm_raw);
        }
        if let Ok(canon) = std::fs::canonicalize(path) {
            let norm_canon = normalize_path_str(&canon);
            if !norm_canon.is_empty() && !target.contains(&norm_canon) {
                target.push(norm_canon);
            }
        }
    }

    fn push_exact_file(target: &mut HashSet<String>, path: &Path) {
        if path.as_os_str().is_empty() {
            return;
        }
        let norm_raw = normalize_path_str(path);
        if !norm_raw.is_empty() {
            target.insert(norm_raw);
        }
        if let Ok(canon) = std::fs::canonicalize(path) {
            let norm_canon = normalize_path_str(&canon);
            if !norm_canon.is_empty() {
                target.insert(norm_canon);
            }
        }
    }

    /// Returns `true` if the path belongs to an excluded directory, protected runtime file,
    /// or matches any shared glob/pattern exclusion.
    pub fn is_path_excluded(&self, path: &Path) -> bool {
        let mut candidates = Vec::with_capacity(2);
        let raw_norm = normalize_path_str(path);
        if raw_norm.is_empty() {
            return true;
        }
        candidates.push(raw_norm);

        if let Ok(canon) = std::fs::canonicalize(path) {
            let canon_norm = normalize_path_str(&canon);
            if !canon_norm.is_empty() && !candidates.contains(&canon_norm) {
                candidates.push(canon_norm);
            }
        }

        for norm in &candidates {
            if self.excluded_exact_files.contains(norm) {
                return true;
            }
            if norm.ends_with(".qvault") {
                return true;
            }
            for prefix in &self.excluded_dir_prefixes {
                if path_starts_with_dir(norm, prefix) {
                    return true;
                }
            }
            for pat in &self.excluded_patterns {
                if matches_simple_glob(norm, pat) {
                    return true;
                }
            }
        }

        false
    }

    /// Returns `true` for the agent itself, official `restic` processes, or configured trusted processes.
    pub fn is_process_trusted(&self, pid: u32, proc_name: &str, cmdline: &str) -> bool {
        if pid == self.own_pid {
            return true;
        }
        let name_lower = proc_name.trim().to_lowercase();
        if self.trusted_process_names.contains(&name_lower) {
            return true;
        }
        let cmd_lower = cmdline.to_lowercase();
        if (name_lower == "restic.exe" || name_lower == "restic")
            || cmd_lower.contains("kevbean-backup")
        {
            return true;
        }
        false
    }

    /// Exposes normalized excluded prefixes for diagnostic/summary views.
    pub fn excluded_directories(&self) -> &[String] {
        &self.excluded_dir_prefixes
    }
}

pub fn normalize_path_str(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let stripped = raw
        .strip_prefix(r"\\?\UNC\")
        .map(|s| format!("//{s}"))
        .or_else(|| raw.strip_prefix(r"\\?\").map(str::to_string))
        .unwrap_or_else(|| raw.into_owned());
    let forward = stripped.replace('\\', "/");
    let trimmed = forward.trim_end_matches('/');
    if cfg!(windows) {
        trimmed.to_lowercase()
    } else {
        trimmed.to_string()
    }
}

fn normalize_pattern(pattern: &str) -> String {
    let forward = pattern.replace('\\', "/");
    if cfg!(windows) {
        forward.to_lowercase()
    } else {
        forward
    }
}

fn path_starts_with_dir(path_norm: &str, dir_prefix: &str) -> bool {
    if path_norm == dir_prefix {
        return true;
    }
    if let Some(rest) = path_norm.strip_prefix(dir_prefix) {
        return rest.starts_with('/');
    }
    false
}

/// Lightweight glob matcher supporting `**`, `*`, and segment matching for exclusion rules.
fn matches_simple_glob(path_norm: &str, pattern: &str) -> bool {
    // Handle common `**/segment/**` or `**/a/b/**`
    if let Some(inner) = pattern.strip_prefix("**/").and_then(|s| s.strip_suffix("/**")) {
        if !inner.contains('*') {
            let needle_mid = format!("/{inner}/");
            let needle_end = format!("/{inner}");
            return path_norm.contains(&needle_mid)
                || path_norm.ends_with(&needle_end)
                || path_norm == inner;
        }
    }

    // Handle `*.ext` suffix patterns
    if let Some(ext) = pattern.strip_prefix("*.") {
        if !ext.contains('*') && !ext.contains('/') {
            return path_norm.ends_with(&format!(".{ext}"));
        }
    }

    // Handle `**/filename_prefix*`
    if let Some(tail) = pattern.strip_prefix("**/") {
        let filename = path_norm.rsplit('/').next().unwrap_or(path_norm);
        if !tail.contains('/') {
            return wildcard_match(filename, tail);
        }
    }

    // Handle bare directory/file name without slashes or wildcards (e.g. `node_modules`, `.git`)
    if !pattern.contains('*') && !pattern.contains('/') {
        return path_norm.split('/').any(|seg| seg == pattern);
    }

    wildcard_match(path_norm, pattern)
}

fn wildcard_match(text: &str, pattern: &str) -> bool {
    let t: Vec<char> = text.chars().collect();
    let p: Vec<char> = pattern.chars().collect();
    let (mut ti, mut pi) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_idx: usize = 0;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            ti += 1;
            pi += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(s_idx) = star_idx {
            pi = s_idx + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }

    pi == p.len()
}
