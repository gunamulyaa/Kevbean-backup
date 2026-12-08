use crate::db::{Database, NewQuarantineItem, NewSecurityEvent, QuarantineItem};
use crate::edr::exclusions::SharedExclusions;
use anyhow::{bail, Context, Result};
use chrono::Utc;
use serde_json::json;
use std::fs;
use std::path::{Path, PathBuf};

/// Moves a detected file into the isolated quarantine directory with `.qvault` extension,
/// records metadata in `quarantine_vault`, and logs a corresponding `security_events` alert.
///
/// Hard safety guarantee: refuses to quarantine any file matched by `SharedExclusions`.
pub fn quarantine_file(
    db: &Database,
    quarantine_dir: &Path,
    exclusions: &SharedExclusions,
    original_path: &Path,
    sha256: &str,
    detection_rule: &str,
    severity: &str,
    description: &str,
) -> Result<QuarantineItem> {
    if exclusions.is_path_excluded(original_path) {
        bail!(
            "Refusing to quarantine excluded/protected path: {}",
            original_path.display()
        );
    }

    if !original_path.exists() {
        bail!(
            "File target karantina tidak ditemukan: {}",
            original_path.display()
        );
    }

    fs::create_dir_all(quarantine_dir).with_context(|| {
        format!(
            "Gagal membuat folder karantina: {}",
            quarantine_dir.display()
        )
    })?;

    let now = Utc::now();
    let ts_rfc = now.to_rfc3339();
    let ts_ms = now.timestamp_millis();
    let short_hash = if sha256.len() >= 12 {
        &sha256[..12]
    } else {
        sha256
    };
    let orig_name = original_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("unknown");
    let safe_name: String = orig_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .take(64)
        .collect();

    let vault_filename = format!("{ts_ms}_{short_hash}_{safe_name}.qvault");
    let quarantine_path = quarantine_dir.join(vault_filename);

    move_file_safe(original_path, &quarantine_path).with_context(|| {
        format!(
            "Gagal memindahkan {} ke karantina {}",
            original_path.display(),
            quarantine_path.display()
        )
    })?;

    let original_str = original_path.to_string_lossy().into_owned();
    let quarantine_str = quarantine_path.to_string_lossy().into_owned();

    let new_item = NewQuarantineItem {
        timestamp: ts_rfc.clone(),
        original_path: original_str.clone(),
        quarantine_path: quarantine_str.clone(),
        sha256: sha256.to_string(),
        detection_rule: detection_rule.to_string(),
        status: "QUARANTINED".to_string(),
    };
    let id = db.insert_quarantine_item(&new_item)?;

    let details = json!({
        "quarantine_id": id,
        "original_path": original_str,
        "quarantine_path": quarantine_str,
        "sha256": sha256,
        "detection_rule": detection_rule,
        "description": description,
    });
    let _ = db.insert_security_event(&NewSecurityEvent {
        timestamp: ts_rfc.clone(),
        event_type: "AV_DETECTION".to_string(),
        severity: severity.to_uppercase(),
        title: format!("Threat quarantined ({detection_rule}): {orig_name}"),
        details_json: details.to_string(),
        action_taken: "QUARANTINED".to_string(),
        resolved: false,
    });

    Ok(QuarantineItem {
        id,
        timestamp: ts_rfc,
        original_path: new_item.original_path,
        quarantine_path: new_item.quarantine_path,
        sha256: new_item.sha256,
        detection_rule: new_item.detection_rule,
        status: new_item.status,
    })
}

/// Restores a quarantined file back to its `original_path` and marks status as `RESTORED`.
pub fn restore_quarantined_item(db: &Database, id: i64) -> Result<QuarantineItem> {
    let item = db
        .get_quarantine_item(id)?
        .ok_or_else(|| anyhow::anyhow!("Item karantina #{id} tidak ditemukan"))?;

    if !item.status.eq_ignore_ascii_case("QUARANTINED") {
        bail!(
            "Item karantina #{id} tidak dalam status QUARANTINED (status saat ini: {})",
            item.status
        );
    }

    let q_path = PathBuf::from(&item.quarantine_path);
    let orig_path = PathBuf::from(&item.original_path);

    if !q_path.exists() {
        bail!(
            "File karantina tidak ditemukan di disk: {}",
            q_path.display()
        );
    }
    if orig_path.exists() {
        bail!(
            "Tidak dapat restore karena file sudah ada di lokasi asal: {}",
            orig_path.display()
        );
    }

    if let Some(parent) = orig_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).with_context(|| {
                format!(
                    "Gagal membuat folder tujuan restore: {}",
                    parent.display()
                )
            })?;
        }
    }

    move_file_safe(&q_path, &orig_path).with_context(|| {
        format!(
            "Gagal mengembalikan file dari {} ke {}",
            q_path.display(),
            orig_path.display()
        )
    })?;

    db.update_quarantine_status(id, "RESTORED")?;

    let ts = Utc::now().to_rfc3339();
    let _ = db.insert_security_event(&NewSecurityEvent {
        timestamp: ts,
        event_type: "QUARANTINE_RESTORE".to_string(),
        severity: "INFO".to_string(),
        title: format!("Quarantined file restored (#{id})"),
        details_json: json!({
            "quarantine_id": id,
            "original_path": item.original_path,
            "detection_rule": item.detection_rule,
            "sha256": item.sha256,
        })
        .to_string(),
        action_taken: "RESTORED".to_string(),
        resolved: true,
    });

    Ok(QuarantineItem {
        status: "RESTORED".to_string(),
        ..item
    })
}

/// Permanently deletes a quarantined `.qvault` file from disk and marks status as `DELETED`.
pub fn delete_quarantined_item(db: &Database, id: i64) -> Result<QuarantineItem> {
    let item = db
        .get_quarantine_item(id)?
        .ok_or_else(|| anyhow::anyhow!("Item karantina #{id} tidak ditemukan"))?;

    let q_path = PathBuf::from(&item.quarantine_path);
    if q_path.exists() {
        fs::remove_file(&q_path).with_context(|| {
            format!(
                "Gagal menghapus permanen file karantina: {}",
                q_path.display()
            )
        })?;
    }

    db.update_quarantine_status(id, "DELETED")?;

    let ts = Utc::now().to_rfc3339();
    let _ = db.insert_security_event(&NewSecurityEvent {
        timestamp: ts,
        event_type: "QUARANTINE_DELETE".to_string(),
        severity: "INFO".to_string(),
        title: format!("Quarantined file permanently deleted (#{id})"),
        details_json: json!({
            "quarantine_id": id,
            "original_path": item.original_path,
            "detection_rule": item.detection_rule,
            "sha256": item.sha256,
        })
        .to_string(),
        action_taken: "DELETED".to_string(),
        resolved: true,
    });

    Ok(QuarantineItem {
        status: "DELETED".to_string(),
        ..item
    })
}

/// Moves a file safely across same or different filesystems (rename, fallback copy+remove).
fn move_file_safe(src: &Path, dst: &Path) -> Result<()> {
    match fs::rename(src, dst) {
        Ok(()) => Ok(()),
        Err(_) => {
            fs::copy(src, dst)?;
            fs::remove_file(src)?;
            Ok(())
        }
    }
}
