// Keep a bounded, in-memory event list. Never retain engine text or profile identifiers.
use super::*;
use std::collections::VecDeque;
use std::fmt::Write as _;

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Cause {
    Stopped,
    Cancelled,
    Restart,
    Auth,
    Dns,
    Network,
    Helper,
    Profile,
    Other,
}
impl Cause {
    fn label(self) -> &'static str {
        match self {
            Self::Stopped => "Stopped",
            Self::Cancelled => "Cancelled",
            Self::Restart => "Automatic restart",
            Self::Auth => "Sign-in failed",
            Self::Dns => "DNS setup failed",
            Self::Network => "Tunnel interrupted",
            Self::Helper => "Helper unavailable",
            Self::Profile => "Configuration error",
            Self::Other => "Connection failed",
        }
    }
    fn hint(self) -> &'static str {
        match self {
            Self::Auth => {
                "Check your login and MFA. If necessary, forget the saved sign-in in Settings."
            }
            Self::Dns => "Check DNS addresses and split domains in the profile.",
            Self::Network => "Check Wi-Fi and server reachability before reconnecting.",
            Self::Helper => "Check VPN helper approval in Settings or reinstall the app.",
            Self::Profile => "Review your server, protocol, keys and certificates.",
            Self::Other => {
                "Check the profile and try again. Copy diagnostics if the error returns."
            }
            _ => "",
        }
    }
}
pub fn diagnose(error: Option<&str>, stopped: bool, restarting: bool) -> Cause {
    let Some(error) = error else {
        return if restarting {
            Cause::Restart
        } else if stopped {
            Cause::Stopped
        } else {
            Cause::Cancelled
        };
    };
    let msg = error.to_ascii_lowercase();
    let has = |words: &[&str]| words.iter().any(|w| msg.contains(w));
    if has(&["dns"]) {
        Cause::Dns
    } else if has(&[
        "sign-in",
        "login",
        "password",
        "authenticat",
        "passphrase",
        "sso",
        "credential",
    ]) {
        Cause::Auth
    } else if has(&[
        "helper",
        "administrator",
        "authorization",
        "cleanup",
        "shutdown",
    ]) {
        Cause::Helper
    } else if has(&[
        "tunnel ended",
        "tunnel was lost",
        "network",
        "timed out",
        "unreachable",
    ]) {
        Cause::Network
    } else if has(&[
        "profile",
        "configuration",
        "certificate",
        "proposal",
        "subnet",
    ]) {
        Cause::Profile
    } else {
        Cause::Other
    }
}
fn time() -> String {
    unsafe {
        let now = libc::time(std::ptr::null_mut());
        let mut tm: libc::tm = std::mem::zeroed();
        libc::localtime_r(&now, &mut tm);
        format!("{:02}:{:02}:{:02}", tm.tm_hour, tm.tm_min, tm.tm_sec)
    }
}
#[derive(Default)]
pub struct History {
    entries: VecDeque<(String, Cause)>,
    events: VecDeque<String>,
    copied: bool,
}
impl History {
    pub fn event(&mut self, phase: &'static str) {
        self.events.push_front(format!("{}  {phase}", time()));
        self.events.truncate(80);
        self.copied = false;
    }
    pub fn record(
        &mut self,
        target: &Target,
        cause: Cause,
        seconds: Option<u64>,
        bytes: Option<(u64, u64)>,
    ) {
        let engine = match target {
            Target::OpenConnect(_) => "OpenConnect",
            Target::Imported(k, _) => match k {
                Kind::Ipsec => "IPsec",
                Kind::WireGuard => "WireGuard",
                Kind::OpenVpn => "OpenVPN",
            },
        };
        let mut row = format!("{}  {engine}", time());
        if let Some(t) = seconds {
            let _ = write!(row, " · {:02}:{:02}:{:02}", t / 3600, t / 60 % 60, t % 60);
        }
        if let Some((rx, tx)) = bytes {
            let _ = write!(
                row,
                " · ↓ {}  ↑ {}",
                desktop::amount(rx),
                desktop::amount(tx)
            );
        }
        self.entries.push_front((row, cause));
        self.entries.truncate(25);
        self.event(cause.label());
    }
    fn export(&self) -> String {
        let mut out = format!(
            "Tunrook {} · {}\n",
            env!("CARGO_PKG_VERSION"),
            std::env::consts::ARCH
        );
        for (row, cause) in &self.entries {
            let _ = writeln!(out, "{row} · {}", cause.label());
        }
        for event in &self.events {
            let _ = writeln!(out, "{event}");
        }
        out
    }
}
#[derive(Default)]
pub enum Updates {
    #[default]
    Idle,
    Checking,
    Current,
    Available(String),
    Failed,
}
fn version(tag: &str) -> Option<[u32; 3]> {
    let parts = tag.strip_prefix('v')?.split('.').collect::<Vec<_>>();
    if parts.len() != 3 || parts.iter().any(|s| !s.bytes().all(|b| b.is_ascii_digit())) {
        return None;
    }
    Some([
        parts[0].parse().ok()?,
        parts[1].parse().ok()?,
        parts[2].parse().ok()?,
    ])
}
fn releases(bytes: &[u8]) -> Option<Updates> {
    let json: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    let latest = json
        .as_array()?
        .iter()
        .filter(|v| v["draft"] == false)
        .filter_map(|v| version(v["tag_name"].as_str()?))
        .max()?;
    let current = version(concat!("v", env!("CARGO_PKG_VERSION")))?;
    Some(if latest > current {
        Updates::Available(format!("v{}.{}.{}", latest[0], latest[1], latest[2]))
    } else {
        Updates::Current
    })
}
fn check() -> Option<Updates> {
    let result = std::process::Command::new("/usr/bin/curl")
        .args([
            "-q",
            "--fail",
            "--silent",
            "--max-time",
            "12",
            "--max-filesize",
            "1048576",
            "--proto",
            "=https",
            "https://api.github.com/repos/mikolajjucha/tunrook/releases?per_page=20",
        ])
        .output()
        .ok()?;
    if result.status.success() {
        releases(&result.stdout)
    } else {
        None
    }
}
impl Dashboard {
    pub fn update_row(&self, cx: &mut Context<Self>) -> Div {
        let (text, button) = match &self.updates {
            Updates::Idle => (
                format!("Tunrook {}", env!("CARGO_PKG_VERSION")),
                "Check for updates",
            ),
            Updates::Checking => ("Checking GitHub…".into(), ""),
            Updates::Failed => ("Could not check GitHub".into(), "Try again"),
            Updates::Current => ("Up to date".into(), "Check again"),
            Updates::Available(tag) => (format!("{tag} available"), "View release ↗"),
        };
        div()
            .flex()
            .px_3()
            .py_1()
            .items_center()
            .justify_between()
            .text_size(px(12.))
            .child(text)
            .child(
                action("updates", button, ACCENT).on_click(cx.listener(|v, _, _, cx| {
                    match &v.updates {
                        Updates::Checking => return,
                        Updates::Available(tag) => {
                            cx.open_url(&format!(
                                "https://github.com/mikolajjucha/tunrook/releases/tag/{tag}"
                            ));
                            return;
                        }
                        _ => {}
                    }
                    v.updates = Updates::Checking;
                    cx.notify();
                    cx.spawn(async move |this, cx| {
                        let result = cx
                            .background_executor()
                            .spawn(async { check().unwrap_or(Updates::Failed) })
                            .await;
                        let _ = this.update(cx, |v, cx| {
                            v.updates = result;
                            cx.notify();
                        });
                    })
                    .detach();
                })),
            )
    }
    pub fn activity_page(&self, cx: &mut Context<Self>) -> AnyElement {
        let h = &self.desktop.history;
        let mut page = div()
            .id("activity-scroll")
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .text_size(px(12.))
            .child(
                heading("Activity").child(
                    div()
                        .flex()
                        .child(
                            action(
                                "copy",
                                if h.copied {
                                    "Copied"
                                } else {
                                    "Copy diagnostics"
                                },
                                ACCENT,
                            )
                            .on_click(cx.listener(|v, _, _, cx| {
                                cx.write_to_clipboard(ClipboardItem::new_string(
                                    v.desktop.history.export(),
                                ));
                                v.desktop.history.copied = true;
                                cx.notify();
                            })),
                        )
                        .child(action("clear", "Clear", MUTED).on_click(cx.listener(
                            |v, _, _, cx| {
                                v.desktop.history = History::default();
                                cx.notify();
                            },
                        )))
                        .child(
                            action("close-activity", "Done", ACCENT).on_click(cx.listener(
                                |v, _, _, cx| {
                                    v.activity = false;
                                    cx.notify();
                                },
                            )),
                        ),
                ),
            )
            .child(
                div()
                    .px_3()
                    .py_2()
                    .text_color(rgb(MUTED))
                    .child("This run only · No names, addresses or credentials."),
            );
        page = page.child(section_label("Connection timeline"));
        if h.events.is_empty() {
            page = page.child(
                div()
                    .p_3()
                    .text_color(rgb(MUTED))
                    .child("No connection attempts yet."),
            );
        }
        for (i, event) in h.events.iter().enumerate() {
            let (time, label) = event.split_once("  ").unwrap_or(("", event));
            let color = if label.starts_with("Connected") || label == "Service reachable again" {
                GREEN
            } else if label.contains("failed")
                || label.contains("unreachable")
                || label.contains("interrupted")
            {
                AMBER
            } else if i == 0 {
                ACCENT
            } else {
                MUTED
            };
            page = page.child(
                div()
                    .px_3()
                    .flex()
                    .gap_2()
                    .items_center()
                    .child(
                        div()
                            .text_size(px(11.))
                            .text_color(rgb(MUTED))
                            .font_family("Menlo")
                            .w(px(56.))
                            .flex_none()
                            .child(time.to_owned()),
                    )
                    .child(
                        div()
                            .flex_none()
                            .w(px(6.))
                            .h(px(6.))
                            .rounded_full()
                            .bg(rgb(color)),
                    )
                    .child(
                        div()
                            .flex_1()
                            .py_1()
                            .text_size(px(12.))
                            .child(label.to_owned()),
                    ),
            );
        }
        if !h.entries.is_empty() {
            page = page.child(section_label("Session summaries"));
        }
        for (row, cause) in &h.entries {
            page = page.child(
                div()
                    .px_3()
                    .py_2()
                    .border_t_1()
                    .border_color(rgb(LINE))
                    .child(div().child(row.clone()))
                    .child(
                        div()
                            .text_color(rgb(if cause.hint().is_empty() {
                                MUTED
                            } else {
                                AMBER
                            }))
                            .child(cause.label()),
                    )
                    .when(!cause.hint().is_empty(), |r| {
                        r.child(div().text_color(rgb(MUTED)).child(cause.hint()))
                    }),
            );
        }
        page.into_any_element()
    }
}
#[cfg(test)]
mod tests {
    use super::{History, Kind, Target, Updates, diagnose, releases, version};
    #[test]
    fn preview_versions_are_numeric_and_links_are_fixed() {
        assert!(
            matches!(releases(br#"[{"draft":false,"tag_name":"v0.10.1"},{"draft":true,"tag_name":"v9.0.0"},{"draft":false,"tag_name":"v0.9.9"}]"#),Some(Updates::Available(v)) if v=="v0.10.1")
        );
        assert!(version("v1.0.0/../../other").is_none());
        assert!(releases(b"[]").is_none());
    }
    #[test]
    fn diagnostic_output_uses_only_allowlisted_fields() {
        let mut history = History::default();
        for _ in 0..30 {
            history.record(
                &Target::Imported(Kind::OpenVpn, "secret company".into()),
                diagnose(
                    Some("login rejected alice@test 10.1.2.3 token"),
                    false,
                    false,
                ),
                Some(90),
                Some((20, 30)),
            );
        }
        let report = history.export();
        assert_eq!(history.entries.len(), 25);
        assert!(report.contains("Sign-in failed") && report.contains("00:01:30"));
        for bad in ["company", "alice", "10.1.2.3", "token"] {
            assert!(!report.contains(bad));
        }
        assert_eq!(
            diagnose(Some("Authentication failed"), false, true),
            super::Cause::Auth
        );
    }
}
