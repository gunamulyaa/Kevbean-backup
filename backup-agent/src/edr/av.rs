use anyhow::{Context, Result};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{BufReader, Read};
use std::path::Path;
use walkdir::WalkDir;

/// Built-in default EICAR YARA rule content (escaped backslash so this binary/source file
/// does not contain the raw 68-byte EICAR signature itself).
pub const DEFAULT_EICAR_YARA_RULE: &str = r#"rule EICAR_Standard_Test_File {
    meta:
        description = "Detects the standard EICAR antivirus test string (safe verification rule)"
        severity = "CRITICAL"
        author = "Kevbean EDR"
        reference = "https://www.eicar.org/download-anti-malware-testfile/"
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*" ascii
    condition:
        $eicar
}

rule Kevbean_Safe_AV_Test_File {
    meta:
        description = "Harmless local test marker for testing Kevbean EDR quarantine alongside Windows Defender"
        severity = "HIGH"
        author = "Kevbean EDR"
    strings:
        $marker = "KEVBEAN-SAFE-AV-TEST-FILE" ascii
    condition:
        $marker
}
"#;

#[derive(Debug, Clone)]
pub struct AvDetection {
    pub rule_name: String,
    pub source: String, // "YARA" | "IOC_HASH"
    pub severity: String,
    pub sha256: String,
    pub description: String,
}

pub struct AvEngine {
    rules: Option<yara_x::Rules>,
    loaded_rule_files: usize,
    malicious_hashes: HashSet<String>,
    max_scan_bytes: u64,
}

impl AvEngine {
    /// Ensures `rules_dir` exists (seeding `eicar_test.yar` if no `.yar` rule exists yet)
    /// and compiles all `.yar` / `.yara` rules via `yara-x`.
    pub fn load(
        rules_dir: &Path,
        malicious_hashes: HashSet<String>,
        max_scan_file_mb: u64,
    ) -> Result<Self> {
        fs::create_dir_all(rules_dir).with_context(|| {
            format!(
                "Gagal membuat direktori YARA rules: {}",
                rules_dir.display()
            )
        })?;

        let has_any_yar = fs::read_dir(rules_dir)
            .ok()
            .into_iter()
            .flatten()
            .flatten()
            .any(|entry| is_yara_file(&entry.path()));

        if !has_any_yar {
            let eicar_path = rules_dir.join("eicar_test.yar");
            let _ = fs::write(&eicar_path, DEFAULT_EICAR_YARA_RULE);
        }

        let mut compiler = yara_x::Compiler::new();
        let mut loaded_rule_files = 0usize;

        for entry in WalkDir::new(rules_dir)
            .max_depth(3)
            .into_iter()
            .filter_map(|e| e.ok())
        {
            let path = entry.path();
            if !path.is_file() || !is_yara_file(path) {
                continue;
            }
            match fs::read_to_string(path) {
                Ok(src) => match compiler.add_source(src.as_str()) {
                    Ok(_) => loaded_rule_files += 1,
                    Err(err) => {
                        eprintln!(
                            "[edr/av] Peringatan: gagal kompilasi rule YARA {}: {err}",
                            path.display()
                        );
                    }
                },
                Err(err) => {
                    eprintln!(
                        "[edr/av] Peringatan: gagal membaca rule YARA {}: {err}",
                        path.display()
                    );
                }
            }
        }

        let rules = if loaded_rule_files > 0 {
            Some(compiler.build())
        } else {
            None
        };

        let normalized_hashes = malicious_hashes
            .into_iter()
            .map(|h| h.trim().to_lowercase())
            .filter(|h| h.len() == 64)
            .collect();

        Ok(Self {
            rules,
            loaded_rule_files,
            malicious_hashes: normalized_hashes,
            max_scan_bytes: max_scan_file_mb.max(1) * 1024 * 1024,
        })
    }

    pub fn loaded_rule_files(&self) -> usize {
        self.loaded_rule_files
    }

    pub fn ioc_hash_count(&self) -> usize {
        self.malicious_hashes.len()
    }

    pub fn replace_ioc_hashes(&mut self, hashes: HashSet<String>) {
        self.malicious_hashes = hashes
            .into_iter()
            .map(|h| h.trim().to_lowercase())
            .filter(|h| h.len() == 64)
            .collect();
    }

    /// Scans a single file using SHA-256 IOC hash matching and compiled `yara-x` rules.
    /// Returns `Ok(None)` for directories, missing files, empty files, or files exceeding `max_scan_bytes`.
    pub fn scan_file(&self, path: &Path) -> Result<Option<AvDetection>> {
        let meta = match fs::metadata(path) {
            Ok(m) => m,
            Err(_) => return Ok(None),
        };
        if !meta.is_file() || meta.len() == 0 || meta.len() > self.max_scan_bytes {
            return Ok(None);
        }

        let data = match read_file_bounded(path, self.max_scan_bytes) {
            Ok(bytes) => bytes,
            Err(err) => {
                eprintln!("[edr/av] Gagal membaca {}: {err}", path.display());
                return Ok(None);
            }
        };
        if data.is_empty() {
            return Ok(None);
        }

        self.scan_bytes(&data, &path.display().to_string())
    }

    /// Scans an in-memory byte buffer using SHA-256 IOC hash matching and compiled `yara-x` rules.
    pub fn scan_bytes(&self, data: &[u8], label: &str) -> Result<Option<AvDetection>> {
        if data.is_empty() {
            return Ok(None);
        }

        let sha256 = sha256_bytes(data);

        // 1. Check known malicious SHA-256 IOC hashes first (O(1))
        if self.malicious_hashes.contains(&sha256) {
            return Ok(Some(AvDetection {
                rule_name: format!("IOC_SHA256_{}", &sha256[..12]),
                source: "IOC_HASH".to_string(),
                severity: "CRITICAL".to_string(),
                sha256,
                description: "File SHA-256 matches known malicious IOC hash feed".to_string(),
            }));
        }

        // 2. Scan with compiled YARA-X rules
        if let Some(rules) = &self.rules {
            let mut scanner = yara_x::Scanner::new(rules);
            let scan_results = scanner
                .scan(data)
                .with_context(|| format!("Gagal memindai YARA pada {label}"))?;

            if let Some(first_match) = scan_results.matching_rules().next() {
                let rule_id = first_match.identifier().to_string();
                let mut severity = "HIGH".to_string();
                let mut description = format!("Matched YARA rule '{rule_id}'");

                for (k, v) in first_match.metadata() {
                    if k.eq_ignore_ascii_case("severity") {
                        if let yara_x::MetaValue::String(s) = v {
                            severity = s.to_uppercase();
                        }
                    } else if k.eq_ignore_ascii_case("description") {
                        if let yara_x::MetaValue::String(s) = v {
                            description = s.to_string();
                        }
                    }
                }

                return Ok(Some(AvDetection {
                    rule_name: rule_id,
                    source: "YARA".to_string(),
                    severity,
                    sha256,
                    description,
                }));
            }
        }

        Ok(None)
    }
}

pub fn sha256_bytes(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

#[allow(dead_code)]
pub fn sha256_file(path: &Path) -> Result<String> {
    let file = File::open(path)
        .with_context(|| format!("Gagal membuka file untuk hashing: {}", path.display()))?;
    let mut reader = BufReader::new(file);
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn read_file_bounded(path: &Path, max_bytes: u64) -> Result<Vec<u8>> {
    let file = File::open(path)?;
    let mut limited = file.take(max_bytes + 1);
    let mut buf = Vec::new();
    limited.read_to_end(&mut buf)?;
    if (buf.len() as u64) > max_bytes {
        return Ok(Vec::new());
    }
    Ok(buf)
}

fn is_yara_file(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|ext| ext.eq_ignore_ascii_case("yar") || ext.eq_ignore_ascii_case("yara"))
        .unwrap_or(false)
}
