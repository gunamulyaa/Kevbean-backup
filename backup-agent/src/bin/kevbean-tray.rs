#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(not(windows))]
fn main() {
    eprintln!("kevbean-tray is only supported on Windows desktops.");
}

#[cfg(windows)]
fn main() {
    win_tray::run();
}

#[cfg(windows)]
mod win_tray {
    use serde::Deserialize;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;
    use tray_icon::menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem};
    use tray_icon::{Icon, TrayIconBuilder, TrayIconEvent};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        DispatchMessageW, PeekMessageW, TranslateMessage, MSG, PM_REMOVE,
    };
    use winrt_notification::{Duration as ToastDuration, Sound, Toast};

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum TrayColor {
        Green,
        Blue,
        Amber,
        Red,
    }

    #[derive(Clone)]
    struct SharedTrayStatus {
        color: TrayColor,
        tooltip: String,
        menu_label: String,
        dirty: bool,
    }

    #[derive(Debug, Deserialize)]
    struct AgentStatusResp {
        #[serde(default)]
        status: String,
        #[serde(default)]
        last_status: Option<String>,
        #[serde(default)]
        app_version: Option<String>,
    }

    #[derive(Debug, Deserialize)]
    struct PollResp {
        #[serde(default)]
        latest_id: u64,
        #[serde(default)]
        events: Vec<NotifEvent>,
    }

    #[derive(Debug, Deserialize)]
    struct NotifEvent {
        #[serde(default)]
        level: String,
        #[serde(default)]
        title: String,
        #[serde(default)]
        body: String,
    }

    pub fn run() {
        let base_url = std::env::var("KEVBEAN_AGENT_URL")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "http://127.0.0.1:8080".to_string());
        let base_url = base_url.trim_end_matches('/').to_string();

        let status_item = MenuItem::new("Kevbean Backup — Connecting...", false, None);
        let open_item = MenuItem::new("Open Web Dashboard", true, None);
        let backup_item = MenuItem::new("Run Backup Now", true, None);
        let scan_item = MenuItem::new("Quick Security Scan", true, None);
        let toast_item = MenuItem::new("Test Toast Notification", true, None);
        let quit_item = MenuItem::new("Exit Tray (Service Keeps Running)", true, None);

        let menu = Menu::new();
        let _ = menu.append(&status_item);
        let _ = menu.append(&PredefinedMenuItem::separator());
        let _ = menu.append(&open_item);
        let _ = menu.append(&backup_item);
        let _ = menu.append(&scan_item);
        let _ = menu.append(&toast_item);
        let _ = menu.append(&PredefinedMenuItem::separator());
        let _ = menu.append(&quit_item);

        let icon_green = build_status_icon(45, 106, 79);   // Forest Green
        let icon_blue = build_status_icon(2, 132, 199);    // Active Blue
        let icon_amber = build_status_icon(217, 119, 6);   // Warning Amber
        let icon_red = build_status_icon(220, 38, 38);     // Critical Red

        let tray_icon = match TrayIconBuilder::new()
            .with_menu(Box::new(menu))
            .with_tooltip("Kevbean Backup Agent — Connecting...")
            .with_icon(icon_green.clone())
            .build()
        {
            Ok(t) => t,
            Err(_) => return,
        };

        let shared = Arc::new(Mutex::new(SharedTrayStatus {
            color: TrayColor::Green,
            tooltip: "Kevbean Backup Agent — Connecting...".to_string(),
            menu_label: "Kevbean Backup — Connecting...".to_string(),
            dirty: false,
        }));

        // Background poller thread: syncs live status + delivers Windows Native Toast Notifications
        let poll_url = base_url.clone();
        let poll_shared = Arc::clone(&shared);
        std::thread::spawn(move || {
            let rt = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(r) => r,
                Err(_) => return,
            };
            let client = match reqwest::Client::builder()
                .timeout(Duration::from_secs(3))
                .build()
            {
                Ok(c) => c,
                Err(_) => return,
            };

            let mut last_notif_id: u64 = 0;
            let mut initialized_poll = false;

            loop {
                rt.block_on(async {
                    let status_res = client
                        .get(format!("{poll_url}/api/status"))
                        .send()
                        .await;
                    let snap_res = client
                        .get(format!("{poll_url}/api/monitor/snapshot"))
                        .send()
                        .await;

                    match status_res {
                        Ok(resp) if resp.status().is_success() => {
                            let st: AgentStatusResp = resp.json().await.unwrap_or(AgentStatusResp {
                                status: "IDLE".into(),
                                last_status: None,
                                app_version: None,
                            });
                            let snap_val: Option<serde_json::Value> = match snap_res {
                                Ok(r) if r.status().is_success() => r.json().await.ok(),
                                _ => None,
                            };

                            let ver = st.app_version.as_deref().unwrap_or("2.1");
                            let is_running = st.status.eq_ignore_ascii_case("RUNNING");
                            let last_st = st.last_status.as_deref().unwrap_or("NONE");
                            let health = snap_val
                                .as_ref()
                                .and_then(|v| v["health_status"].as_str())
                                .unwrap_or("HEALTHY");
                            let cpu = snap_val
                                .as_ref()
                                .and_then(|v| v["cpu"]["total_usage_pct"].as_f64())
                                .unwrap_or(0.0);
                            let ram = snap_val
                                .as_ref()
                                .and_then(|v| v["memory"]["usage_pct"].as_f64())
                                .unwrap_or(0.0);

                            let color = if is_running {
                                TrayColor::Blue
                            } else if last_st == "FAILED" || health == "CRITICAL" {
                                TrayColor::Red
                            } else if last_st == "PARTIAL" || health == "WARNING" {
                                TrayColor::Amber
                            } else {
                                TrayColor::Green
                            };

                            let tooltip = format!(
                                "Kevbean Backup v{ver} | {} | CPU {:.0}% | RAM {:.0}% | Last: {}",
                                st.status, cpu, ram, last_st
                            );
                            let menu_label = format!(
                                "Kevbean v{ver} — {} (CPU {:.0}% · RAM {:.0}%)",
                                st.status, cpu, ram
                            );

                            if let Ok(mut g) = poll_shared.lock() {
                                if g.color != color || g.tooltip != tooltip {
                                    g.color = color;
                                    g.tooltip = tooltip;
                                    g.menu_label = menu_label;
                                    g.dirty = true;
                                }
                            }

                            // Poll desktop notification queue
                            let poll_ep = format!("{poll_url}/api/notifications/poll?since_id={last_notif_id}");
                            if let Ok(r) = client.get(&poll_ep).send().await {
                                if let Ok(p) = r.json::<PollResp>().await {
                                    if !initialized_poll {
                                        // On startup, sync cursor to latest without replaying old toasts
                                        last_notif_id = p.latest_id;
                                        initialized_poll = true;
                                    } else {
                                        for ev in p.events {
                                            fire_native_toast(&ev.title, &ev.body, &ev.level);
                                        }
                                        if p.latest_id > last_notif_id {
                                            last_notif_id = p.latest_id;
                                        }
                                    }
                                }
                            }
                        }
                        _ => {
                            if let Ok(mut g) = poll_shared.lock() {
                                if g.color != TrayColor::Red {
                                    g.color = TrayColor::Red;
                                    g.tooltip = "Kevbean Backup Agent — Offline".to_string();
                                    g.menu_label = "Kevbean Backup — Agent Offline".to_string();
                                    g.dirty = true;
                                }
                            }
                        }
                    }
                });

                std::thread::sleep(Duration::from_secs(3));
            }
        });

        let open_id = open_item.id().clone();
        let backup_id = backup_item.id().clone();
        let scan_id = scan_item.id().clone();
        let toast_id = toast_item.id().clone();
        let quit_id = quit_item.id().clone();

        let menu_rx = MenuEvent::receiver();
        let tray_rx = TrayIconEvent::receiver();
        let mut msg: MSG = unsafe { std::mem::zeroed() };
        let mut current_color = TrayColor::Green;

        loop {
            // Drain Win32 window messages for tray icon
            unsafe {
                while PeekMessageW(&mut msg, std::ptr::null_mut(), 0, 0, PM_REMOVE) != 0 {
                    TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
            }

            // Apply status updates from poller
            if let Ok(mut g) = shared.lock() {
                if g.dirty {
                    g.dirty = false;
                    let _ = tray_icon.set_tooltip(Some(&g.tooltip));
                    status_item.set_text(&g.menu_label);
                    if g.color != current_color {
                        current_color = g.color;
                        let ic = match current_color {
                            TrayColor::Green => icon_green.clone(),
                            TrayColor::Blue => icon_blue.clone(),
                            TrayColor::Amber => icon_amber.clone(),
                            TrayColor::Red => icon_red.clone(),
                        };
                        let _ = tray_icon.set_icon(Some(ic));
                    }
                }
            }

            // Handle double-click on tray icon -> open dashboard
            while let Ok(ev) = tray_rx.try_recv() {
                if matches!(ev, TrayIconEvent::DoubleClick { .. }) {
                    open_browser(&base_url);
                }
            }

            // Handle menu actions
            while let Ok(ev) = menu_rx.try_recv() {
                if ev.id == open_id {
                    open_browser(&base_url);
                } else if ev.id == backup_id {
                    let u = format!("{base_url}/api/backup/now");
                    spawn_post_action(u, "Backup Started", "Manual backup triggered from System Tray.");
                } else if ev.id == scan_id {
                    let u = format!("{base_url}/api/edr/scan");
                    spawn_post_action(u, "Security Scan Started", "Background EDR scan triggered from System Tray.");
                } else if ev.id == toast_id {
                    fire_native_toast(
                        "Test Notification",
                        "Kevbean Backup System Tray & Windows Native Toasts are working!",
                        "INFO",
                    );
                } else if ev.id == quit_id {
                    return;
                }
            }

            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn open_browser(url: &str) {
        let _ = std::process::Command::new("cmd")
            .args(["/C", "start", "", url])
            .spawn();
    }

    fn spawn_post_action(url: String, ok_title: &'static str, ok_body: &'static str) {
        std::thread::spawn(move || {
            let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                return;
            };
            rt.block_on(async move {
                if let Ok(c) = reqwest::Client::builder()
                    .timeout(Duration::from_secs(5))
                    .build()
                {
                    match c.post(&url).send().await {
                        Ok(r) if r.status().is_success() => {
                            fire_native_toast(ok_title, ok_body, "INFO");
                        }
                        Ok(r) => {
                            fire_native_toast(
                                "Action Notice",
                                &format!("Agent responded HTTP {} (a task may already be running).", r.status().as_u16()),
                                "WARNING",
                            );
                        }
                        Err(_) => {
                            fire_native_toast(
                                "Agent Offline",
                                "Could not connect to Kevbean Backup Agent on 127.0.0.1:8080.",
                                "CRITICAL",
                            );
                        }
                    }
                }
            });
        });
    }

    fn fire_native_toast(title: &str, body: &str, level: &str) {
        let duration = if level == "CRITICAL" {
            ToastDuration::Long
        } else {
            ToastDuration::Short
        };
        let _ = Toast::new(Toast::POWERSHELL_APP_ID)
            .title(&format!("Kevbean Backup — {title}"))
            .text1(body)
            .sound(Some(if level == "CRITICAL" {
                Sound::Reminder
            } else {
                Sound::Default
            }))
            .duration(duration)
            .show();
    }

    /// Generates a crisp 32x32 RGBA rounded badge icon with a bold white "K" monogram.
    fn build_status_icon(r: u8, g: u8, b: u8) -> Icon {
        let size = 32usize;
        let mut rgba = vec![0u8; size * size * 4];
        for y in 0..size {
            for x in 0..size {
                let idx = (y * size + x) * 4;
                // Rounded square badge (radius 7)
                let dx = (x as i32 - 15).abs().max(0) as f32;
                let dy = (y as i32 - 15).abs().max(0) as f32;
                let inside = if dx > 9.0 && dy > 9.0 {
                    let cx = dx - 9.0;
                    let cy = dy - 9.0;
                    (cx * cx + cy * cy).sqrt() <= 6.5
                } else {
                    dx <= 15.0 && dy <= 15.0
                };
                if !inside {
                    continue;
                }

                // Crisp white "K" glyph centered in the badge
                let is_k_stem = (9..=12).contains(&x) && (7..=24).contains(&y);
                let is_k_upper = (13..=23).contains(&x)
                    && (7..=16).contains(&y)
                    && ((x as i32 + y as i32 - 28).abs() <= 2);
                let is_k_lower = (13..=23).contains(&x)
                    && (15..=24).contains(&y)
                    && (((x as i32 - y as i32) + 2).abs() <= 2);

                if is_k_stem || is_k_upper || is_k_lower {
                    rgba[idx] = 255;
                    rgba[idx + 1] = 255;
                    rgba[idx + 2] = 255;
                    rgba[idx + 3] = 255;
                } else {
                    rgba[idx] = r;
                    rgba[idx + 1] = g;
                    rgba[idx + 2] = b;
                    rgba[idx + 3] = 255;
                }
            }
        }
        Icon::from_rgba(rgba, size as u32, size as u32).expect("Valid 32x32 RGBA icon")
    }
}
