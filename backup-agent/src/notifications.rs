use crate::config::NotificationConfig;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

const MAX_NOTIFICATION_HISTORY: usize = 100;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DesktopNotification {
    pub id: u64,
    pub timestamp: String,
    pub level: String,    // "INFO" | "SUCCESS" | "WARNING" | "CRITICAL"
    pub category: String, // "BACKUP" | "MONITOR" | "SECURITY" | "AI" | "SYSTEM"
    pub title: String,
    pub body: String,
}

pub struct NotificationHub {
    next_id: AtomicU64,
    service_mode: bool,
    config: RwLock<NotificationConfig>,
    events: RwLock<VecDeque<DesktopNotification>>,
}

impl NotificationHub {
    pub fn new(config: NotificationConfig, service_mode: bool) -> Arc<Self> {
        Arc::new(Self {
            next_id: AtomicU64::new(1),
            service_mode,
            config: RwLock::new(config),
            events: RwLock::new(VecDeque::with_capacity(MAX_NOTIFICATION_HISTORY)),
        })
    }

    pub fn get_config(&self) -> NotificationConfig {
        self.config
            .read()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    pub fn update_config(&self, cfg: NotificationConfig) {
        if let Ok(mut g) = self.config.write() {
            *g = cfg;
        }
    }

    /// Enqueues a desktop notification for `kevbean-tray.exe` to deliver via Windows Native Toast,
    /// and if running interactively on Windows (Session 1), immediately triggers a Native Toast.
    pub fn notify(&self, level: &str, category: &str, title: &str, body: &str) -> Option<DesktopNotification> {
        let cfg = self.get_config();
        if !cfg.toast_enabled && category != "TEST" {
            return None;
        }

        let allowed = match (category, level) {
            ("BACKUP", "SUCCESS") => cfg.notify_backup_success,
            ("BACKUP", "WARNING") => cfg.notify_backup_warning,
            ("BACKUP", "CRITICAL") => cfg.notify_backup_failed,
            ("MONITOR", _) => cfg.notify_hardware_critical,
            ("SECURITY", _) | ("AI", _) => cfg.notify_security_alerts,
            _ => true,
        };
        if !allowed {
            return None;
        }

        let item = DesktopNotification {
            id: self.next_id.fetch_add(1, Ordering::Relaxed),
            timestamp: Utc::now().to_rfc3339(),
            level: level.to_uppercase(),
            category: category.to_uppercase(),
            title: title.to_string(),
            body: body.to_string(),
        };

        if let Ok(mut queue) = self.events.write() {
            if queue.len() >= MAX_NOTIFICATION_HISTORY {
                queue.pop_front();
            }
            queue.push_back(item.clone());
        }

        // If running interactively (not in Session 0 Windows Service), fire native toast immediately too!
        if !self.service_mode {
            let t = item.title.clone();
            let b = item.body.clone();
            let lvl = item.level.clone();
            std::thread::spawn(move || {
                send_windows_native_toast(&t, &b, &lvl);
            });
        }

        Some(item)
    }

    pub fn poll_since(&self, since_id: u64) -> (u64, Vec<DesktopNotification>) {
        let latest_id = self.next_id.load(Ordering::Relaxed).saturating_sub(1);
        let items = self
            .events
            .read()
            .map(|q| {
                q.iter()
                    .filter(|ev| ev.id > since_id)
                    .cloned()
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        (latest_id, items)
    }

    pub fn recent(&self, limit: usize) -> Vec<DesktopNotification> {
        self.events
            .read()
            .map(|q| q.iter().rev().take(limit).cloned().collect())
            .unwrap_or_default()
    }
}

/// Sends a real Windows Native Toast Notification via WinRT (zero console window flash).
/// On non-Windows platforms this is a safe no-op.
#[cfg(windows)]
pub fn send_windows_native_toast(title: &str, body: &str, level: &str) {
    use winrt_notification::{Duration, Sound, Toast};

    let sound = match level {
        "CRITICAL" => Some(Sound::Reminder),
        "WARNING" => Some(Sound::Default),
        _ => Some(Sound::Default),
    };

    let _ = Toast::new(Toast::POWERSHELL_APP_ID)
        .title(&format!("Kevbean Backup — {title}"))
        .text1(body)
        .sound(sound)
        .duration(if level == "CRITICAL" {
            Duration::Long
        } else {
            Duration::Short
        })
        .show();
}

#[cfg(not(windows))]
pub fn send_windows_native_toast(_title: &str, _body: &str, _level: &str) {}
