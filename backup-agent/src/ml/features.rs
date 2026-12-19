use crate::system_monitor::DeviceSnapshot;
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileFeatureSummary {
    pub features: [f32; 16],
    pub entropy_total: f32,
    pub entropy_head: f32,
    pub entropy_tail: f32,
    pub printable_ratio: f32,
    pub is_pe_or_elf: bool,
    pub is_known_archive_media: bool,
    pub has_double_extension: bool,
    pub suspicious_hits: Vec<String>,
}

/// Normalizes a live `DeviceSnapshot` into the 8-dimensional `[0.0, 1.0]` vector
/// expected by `telemetry_autoencoder.onnx`.
pub fn extract_telemetry_features(snap: &DeviceSnapshot) -> [f32; 8] {
    let cpu_norm = (snap.cpu.total_usage_pct / 100.0).clamp(0.0, 1.0);
    let ram_norm = (snap.memory.usage_pct / 100.0).clamp(0.0, 1.0);
    let swap_norm = (snap.memory.swap_usage_pct / 100.0).clamp(0.0, 1.0);
    let disk_read_norm = (((1.0 + snap.disk_io.read_bps as f64).ln()) / 22.0).clamp(0.0, 1.0) as f32;
    let disk_write_norm =
        (((1.0 + snap.disk_io.write_bps as f64).ln()) / 22.0).clamp(0.0, 1.0) as f32;
    let net_rx_norm = (((1.0 + snap.network.rx_bps as f64).ln()) / 21.0).clamp(0.0, 1.0) as f32;
    let net_tx_norm = (((1.0 + snap.network.tx_bps as f64).ln()) / 21.0).clamp(0.0, 1.0) as f32;
    let temp_norm = snap
        .max_temp_c
        .map(|t| ((t - 20.0) / 85.0).clamp(0.0, 1.0))
        .unwrap_or(0.35);

    [
        cpu_norm,
        ram_norm,
        swap_norm,
        disk_read_norm,
        disk_write_norm,
        net_rx_norm,
        net_tx_norm,
        temp_norm,
    ]
}

/// Computes Shannon entropy (0.0 .. 8.0 bits/byte) of a byte slice.
pub fn shannon_entropy(data: &[u8]) -> f32 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f64;
    let mut entropy = 0.0_f64;
    for &c in &counts {
        if c > 0 {
            let p = c as f64 / len;
            entropy -= p * p.log2();
        }
    }
    entropy.clamp(0.0, 8.0) as f32
}

/// Computes normalized uniformity score derived from byte-frequency Chi-Square statistic.
/// Values near 1.0 indicate highly uniform (encrypted/random) byte distributions.
fn chi_square_uniformity(data: &[u8]) -> f32 {
    if data.len() < 64 {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let expected = data.len() as f64 / 256.0;
    let mut chi_sq = 0.0_f64;
    for &c in &counts {
        let diff = c as f64 - expected;
        chi_sq += (diff * diff) / expected;
    }
    (1.0 / (1.0 + chi_sq / 500.0)).clamp(0.0, 1.0) as f32
}

/// Extracts the 16-dimensional static feature vector expected by `malware_static.onnx`.
pub fn extract_file_features(path: &Path, bytes: &[u8], actual_file_size: u64) -> FileFeatureSummary {
    // Sample up to 256 KB (first 128 KB + last 128 KB if larger) for fast <5ms feature extraction
    let sample_slice: Vec<u8> = if bytes.len() <= 262_144 {
        bytes.to_vec()
    } else {
        let mut buf = Vec::with_capacity(262_144);
        buf.extend_from_slice(&bytes[..131_072]);
        buf.extend_from_slice(&bytes[bytes.len() - 131_072..]);
        buf
    };

    let head_len = sample_slice.len().min(4096);
    let tail_start = sample_slice.len().saturating_sub(4096);

    let entropy_total = shannon_entropy(&sample_slice);
    let entropy_head = shannon_entropy(&sample_slice[..head_len]);
    let entropy_tail = shannon_entropy(&sample_slice[tail_start..]);
    let entropy_delta = (entropy_head - entropy_tail).abs();

    let total_len = sample_slice.len().max(1) as f32;
    let mut printable = 0usize;
    let mut nulls = 0usize;
    let mut high_bytes = 0usize;
    for &b in &sample_slice {
        if (0x20..=0x7E).contains(&b) || b == b'\t' || b == b'\r' || b == b'\n' {
            printable += 1;
        }
        if b == 0 {
            nulls += 1;
        }
        if b >= 0x80 {
            high_bytes += 1;
        }
    }
    let printable_ratio = (printable as f32 / total_len).clamp(0.0, 1.0);
    let null_ratio = (nulls as f32 / total_len).clamp(0.0, 1.0);
    let high_byte_ratio = (high_bytes as f32 / total_len).clamp(0.0, 1.0);
    let chi_uniform = chi_square_uniformity(&sample_slice);
    let log_size = (((1.0 + actual_file_size as f64).ln()) / 20.0).clamp(0.0, 1.0) as f32;

    let is_pe = bytes.len() >= 2 && bytes[0] == b'M' && bytes[1] == b'Z';
    let is_elf = bytes.len() >= 4 && &bytes[..4] == b"\x7FELF";
    let is_pe_or_elf = is_pe || is_elf;
    let pe_high_entropy = is_pe_or_elf && entropy_total >= 7.15;

    let file_name_lower = path
        .file_name()
        .map(|s| s.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    let ext_lower = path
        .extension()
        .map(|s| s.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    let full_path_lower = path.to_string_lossy().to_lowercase().replace('\\', "/");

    let is_script_ext = matches!(
        ext_lower.as_str(),
        "ps1" | "bat" | "cmd" | "vbs" | "vbe" | "js" | "jse" | "hta" | "scr" | "pif" | "com" | "wsf"
    );

    let is_known_archive_media = matches!(
        ext_lower.as_str(),
        "zip"
            | "7z"
            | "rar"
            | "gz"
            | "tgz"
            | "xz"
            | "bz2"
            | "zst"
            | "jpg"
            | "jpeg"
            | "png"
            | "gif"
            | "webp"
            | "avif"
            | "ico"
            | "mp4"
            | "mkv"
            | "avi"
            | "mov"
            | "webm"
            | "mp3"
            | "wav"
            | "flac"
            | "ogg"
            | "m4a"
            | "pdf"
            | "docx"
            | "xlsx"
            | "pptx"
            | "odt"
            | "epub"
            | "woff"
            | "woff2"
            | "ttf"
            | "otf"
            | "onnx"
            | "rlib"
            | "rmeta"
            | "pack"
            | "idx"
            | "qvault"
            | "db"
            | "sqlite"
            | "msi"
            | "cab"
            | "whl"
            | "jar"
            | "apk"
    );

    let has_double_extension = detect_double_extension(&file_name_lower);

    let in_sensitive_dir = full_path_lower.contains("/temp/")
        || full_path_lower.contains("/tmp/")
        || full_path_lower.contains("/downloads/")
        || full_path_lower.contains("/appdata/roaming/")
        || full_path_lower.contains("/users/public/");

    let suspicious_hits = scan_suspicious_indicators(&sample_slice);
    let suspicious_score = (suspicious_hits.len() as f32 / 3.0).clamp(0.0, 1.0);

    let features = [
        (entropy_total / 8.0).clamp(0.0, 1.0),
        (entropy_head / 8.0).clamp(0.0, 1.0),
        (entropy_tail / 8.0).clamp(0.0, 1.0),
        (entropy_delta / 8.0).clamp(0.0, 1.0),
        printable_ratio,
        null_ratio,
        high_byte_ratio,
        chi_uniform,
        log_size,
        if is_pe_or_elf { 1.0 } else { 0.0 },
        if pe_high_entropy { 1.0 } else { 0.0 },
        if is_script_ext { 1.0 } else { 0.0 },
        if is_known_archive_media { 1.0 } else { 0.0 },
        if has_double_extension { 1.0 } else { 0.0 },
        if in_sensitive_dir { 1.0 } else { 0.0 },
        suspicious_score,
    ];

    FileFeatureSummary {
        features,
        entropy_total,
        entropy_head,
        entropy_tail,
        printable_ratio,
        is_pe_or_elf,
        is_known_archive_media,
        has_double_extension,
        suspicious_hits,
    }
}

fn detect_double_extension(file_name_lower: &str) -> bool {
    let parts: Vec<&str> = file_name_lower.split('.').collect();
    if parts.len() < 3 {
        return false;
    }
    let last = *parts.last().unwrap_or(&"");
    let prev = parts[parts.len() - 2];
    let exec_exts = ["exe", "scr", "bat", "cmd", "ps1", "vbs", "js", "hta", "pif", "com", "dll"];
    let decoy_exts = [
        "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "jpg", "jpeg", "png", "mp3",
        "mp4", "zip", "rar",
    ];
    exec_exts.contains(&last) && decoy_exts.contains(&prev)
}

fn scan_suspicious_indicators(bytes: &[u8]) -> Vec<String> {
    let text = String::from_utf8_lossy(bytes).to_lowercase();
    let patterns: &[(&str, &str)] = &[
        ("vssadmin delete shadows", "Shadow copy deletion"),
        ("wbadmin delete catalog", "Backup catalog deletion"),
        ("bcdedit /set", "Boot recovery tampering"),
        ("powershell -enc", "Encoded PowerShell"),
        ("-encodedcommand", "Encoded PowerShell"),
        ("frombase64string", "Base64 payload decoding"),
        ("invoke-expression", "Dynamic PowerShell execution"),
        ("wscript.shell", "WScript shell execution"),
        ("createremotethread", "Process injection API"),
        ("virtualallocex", "Remote memory allocation API"),
        ("certutil -urlcache", "LOLBin download (certutil)"),
        ("bitsadmin /transfer", "LOLBin download (bitsadmin)"),
        ("your files have been encrypted", "Ransom note pattern"),
        ("all your files are encrypted", "Ransom note pattern"),
    ];

    let mut hits = Vec::new();
    for &(needle, label) in patterns {
        if text.contains(needle) && !hits.iter().any(|h: &String| h == label) {
            hits.push(label.to_string());
        }
    }
    hits
}

pub fn build_verdict_reasons(summary: &FileFeatureSummary) -> Vec<String> {
    let mut reasons = Vec::new();
    if summary.entropy_total >= 7.4 && !summary.is_known_archive_media {
        reasons.push(format!("High Shannon entropy ({:.2}/8.0)", summary.entropy_total));
    }
    if summary.is_pe_or_elf && summary.entropy_total >= 7.15 {
        reasons.push("Packed/obfuscated executable (PE/ELF)".to_string());
    }
    if summary.has_double_extension {
        reasons.push("Masqueraded double extension".to_string());
    }
    for hit in &summary.suspicious_hits {
        reasons.push(hit.clone());
    }
    if reasons.is_empty() {
        if summary.is_known_archive_media {
            reasons.push("Known archive/media format (whitelisted)".to_string());
        } else {
            reasons.push(format!("Normal static profile (entropy {:.2})", summary.entropy_total));
        }
    }
    reasons
}
