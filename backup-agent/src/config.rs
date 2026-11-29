use anyhow::{Context, Result};
use serde::Deserialize;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Deserialize)]
pub struct Config {
    pub repository: RepoConfig,
    pub backup: BackupConfig,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RepoConfig {
    pub path: String,
    pub password: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct BackupConfig {
    pub sources: Vec<String>,
    #[serde(default)]
    pub excludes: Vec<String>,
}

impl Config {
    pub fn load<P: AsRef<Path>>(path: P) -> Result<Self> {
        let path_ref = path.as_ref();
        let content = fs::read_to_string(path_ref).with_context(|| {
            format!(
                "Gagal membaca file {}. Pastikan file ada di folder proyek.",
                path_ref.display()
            )
        })?;
        let config: Config = toml::from_str(&content)
            .with_context(|| format!("Format {} tidak valid.", path_ref.display()))?;
        Ok(config)
    }
}
