use crate::{Dashboard, Kind, Target, macos::Profile, openvpn};
use gpui::Context;
use serde::Serialize;

unsafe extern "C" {
    fn system_menu_enabled() -> i32;
    pub(super) fn set_system_menu(enabled: i32);
    fn tunrook_install(view: *mut std::ffi::c_void, bytes: *const u8, len: usize);
    fn quick_present(bytes: *const u8, len: usize);
    fn quick_poll() -> isize;
    fn tunrook_poll() -> isize;
    fn tunrook_update(bytes: *const u8, len: usize, state: i32) -> bool;
    fn cancel_login();
    fn tunrook_hide();
    fn tunrook_show();
}
pub fn system_enabled() -> bool {
    unsafe { system_menu_enabled() != 0 }
}
pub fn install(window: &gpui::Window) {
    use raw_window_handle::{HasWindowHandle, RawWindowHandle};
    let RawWindowHandle::AppKit(handle) = HasWindowHandle::window_handle(window)
        .expect("native window")
        .as_raw()
    else {
        unreachable!()
    };
    // Synchronous on the main thread. AppKit retains ownership of the view.
    let icon = include_bytes!("../assets/Tunrook.icns");
    unsafe { tunrook_install(handle.ns_view.as_ptr(), icon.as_ptr(), icon.len()) }
}
pub fn cancel_prompt() {
    unsafe { cancel_login() }
}
pub fn hide() {
    unsafe { tunrook_hide() }
}
pub fn show() {
    unsafe { tunrook_show() }
}

#[derive(Clone, PartialEq)]
enum Command {
    Quick,
    Pause(Target, u64),
    Resume,
    Cancel,
    Tunnel(Target),
    System(Profile),
}
#[derive(PartialEq, Serialize)]
struct Row {
    title: String,
    enabled: bool,
    profile: bool,
    active: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    bars: Vec<u8>,
    #[serde(skip)]
    command: Option<Command>,
}
impl Row {
    fn action(label: &str, command: Command) -> Self {
        Self {
            enabled: true,
            command: Some(command),
            ..Self::label(label)
        }
    }
    fn label(title: impl Into<String>) -> Self {
        Self {
            title: title.into(),
            enabled: false,
            profile: false,
            active: false,
            bars: vec![],
            command: None,
        }
    }
}
#[derive(Default, PartialEq)]
pub struct Menu {
    rows: Vec<Row>,
    state: i32,
}

impl Dashboard {
    fn pending_menu(&self, index: isize) -> Option<Menu> {
        // Always validate a clicked row against the current profiles, even during menu tracking.
        let transient = (self.editing, self.waiting(), self.recovery.health);
        (self.menu_dirty || self.menu_transient != transient || index != -1)
            .then(|| self.menu_model())
    }
    fn menu_model(&self) -> Menu {
        let system = if self.system_menu {
            self.profiles.as_deref().unwrap_or_default()
        } else {
            &[]
        };
        let online = system.iter().any(|p| p.state == "Connected");
        let status = self
            .session
            .as_ref()
            .map(|s| s.status)
            .unwrap_or(if online { "Connected" } else { "Disconnected" });
        let state = if online
            || matches!(
                status,
                "Connected" | openvpn::CONNECTED_DNS | openvpn::SPLIT_DNS | "Recent handshake"
            ) {
            2
        } else if self.session.is_some() {
            1
        } else {
            0
        };
        let mut rows = vec![Row::label(status)];
        if let Some(session) = &self.session {
            rows.push(Row::label(session.gateway.title()));
            if let Some(detail) = &self.desktop.detail {
                rows.push(Row::label(detail.to_string()));
                if let Some((rate, bars)) = self.desktop.chart() {
                    rows.push(Row {
                        bars,
                        ..Row::label(rate)
                    });
                }
            }
            if let Some(health) = self.recovery.health {
                rows.push(Row::label(health));
            }
            if !self.editing && session.status != "Stopping…" {
                rows.push(Row::action(
                    "Disconnect",
                    Command::Tunnel(session.gateway.clone()),
                ));
            }
            if !self.editing && self.desktop.confirmed() && session.status != "Stopping…" {
                for (minutes, label) in [
                    (0, "Reconnect"),
                    (5, "Pause for 5 minutes"),
                    (15, "Pause for 15 minutes"),
                    (60, "Pause for 1 hour"),
                ] {
                    rows.push(Row::action(
                        label,
                        Command::Pause(session.gateway.clone(), minutes),
                    ));
                }
            }
        } else if !self.editing {
            if let Some(label) = self.recovery_label() {
                rows[0] = Row::label(label);
                rows.push(Row::action("Resume now", Command::Resume));
            }
            if self.waiting() {
                rows.push(Row::action("Cancel automatic connection", Command::Cancel));
            }
            if self.count() > 0 {
                rows.push(Row::action(
                    if self.desktop.settings & 64 != 0 {
                        "Quick Connect…     ⌃⌥V"
                    } else {
                        "Quick Connect…"
                    },
                    Command::Quick,
                ));
            }
        }
        if let Some(error) = self
            .error
            .as_ref()
            .or(self.read_error.as_ref().filter(|_| self.system_menu))
        {
            rows.push(Row::label(error));
        }
        if self.session.is_none() {
            let mut add = |section: &str, items: Vec<(String, Target)>| {
                if items.is_empty() {
                    return;
                }
                rows.push(Row::label(""));
                rows.push(Row::label(section));
                for (name, target) in items {
                    let active = self.session.as_ref().is_some_and(|s| s.gateway == target);
                    let action = if active { "Stop" } else { "Connect" };
                    rows.push(Row {
                        title: format!("{action}  {name}"),
                        active,
                        enabled: !self.editing
                            && (self.session.is_none() || (active && status != "Stopping…")),
                        profile: true,
                        bars: vec![],
                        command: Some(Command::Tunnel(target)),
                    });
                }
            };
            let ranked = self
                .targets()
                .into_iter()
                .filter(|t| self.desktop.rank(t) & 3 != 0)
                .map(|t| {
                    let name = t.title();
                    (name, t)
                })
                .collect();
            add("Favorites & recent", ranked);
            for (section, kind, names) in [
                ("WireGuard", Kind::WireGuard, &self.wg),
                ("OpenVPN", Kind::OpenVpn, &self.ovpn),
                ("IPsec · IKEv2", Kind::Ipsec, &self.ipsec),
            ] {
                add(
                    section,
                    names
                        .iter()
                        .map(|n| (n.clone(), Target::Imported(kind, n.clone())))
                        .filter(|(_, t)| self.desktop.rank(t) & 3 == 0)
                        .collect(),
                );
            }
            add(
                "OpenConnect",
                self.gateways
                    .iter()
                    .filter(|g| self.desktop.rank(&Target::OpenConnect((*g).clone())) & 3 == 0)
                    .map(|g| {
                        (
                            format!("{} · {}", g.display_name(), g.label()),
                            Target::OpenConnect(g.clone()),
                        )
                    })
                    .collect(),
            );
        }
        if !system.is_empty() {
            rows.push(Row::label(""));
            rows.push(Row::label("macOS VPN"));
            for p in system {
                let action = p.action().map_or(p.state.as_str(), |v| v.0);
                rows.push(Row {
                    title: format!("{action}  {}", p.name),
                    enabled: p.action().is_some() && !self.editing,
                    active: p.state == "Connected",
                    profile: true,
                    bars: vec![],
                    command: Some(Command::System(p.clone())),
                });
            }
        }
        if self.session.is_none() && !rows.iter().any(|r| r.profile) {
            rows.push(Row::label("Open Tunrook to add a profile"));
        }
        Menu { rows, state }
    }

    fn quick_connect(&mut self, cx: &mut Context<Self>) {
        if self.editing || self.session.is_some() || self.count() == 0 {
            show();
            return;
        }
        let targets = self.targets();
        let data =
            serde_json::to_vec(&targets.iter().map(Target::title).collect::<Vec<_>>()).unwrap();
        self.editing = true;
        unsafe {
            quick_present(data.as_ptr(), data.len());
        }
        cx.spawn(async move |this, cx| {
            loop {
                cx.background_executor()
                    .timer(std::time::Duration::from_millis(60))
                    .await;
                let index = unsafe { quick_poll() };
                if index == -1 {
                    continue;
                }
                let _ = this.update(cx, |v, cx| {
                    v.editing = false;
                    if let Some(target) = targets.get(index as usize)
                        && v.session.is_none()
                        && v.targets().contains(target)
                    {
                        v.toggle(target.clone(), cx);
                    }
                    cx.notify();
                });
                break;
            }
        })
        .detach();
    }
    pub fn sync_menu(&mut self, cx: &mut Context<Self>) {
        let index = unsafe { tunrook_poll() };
        if index == -2 {
            self.quick_connect(cx);
        }
        let Some(mut model) = self.pending_menu(index) else {
            return;
        };
        if let Some(row) = self.menu.rows.get(index as usize)
            && row.enabled
            && model.rows.contains(row)
        {
            match row.command.clone() {
                Some(Command::Quick) => self.quick_connect(cx),
                Some(Command::Pause(_, minutes)) => self.pause_for(minutes, cx),
                Some(Command::Resume) => self.resume_now(cx),
                Some(Command::Cancel) => {
                    self.cancel_pending();
                    cx.notify();
                }
                Some(Command::Tunnel(target)) => self.toggle(target, cx),
                Some(Command::System(profile)) => self.refresh(Some(profile), cx),
                None => {}
            }
            model = self.menu_model();
        }
        self.menu_transient = (self.editing, self.waiting(), self.recovery.health);
        self.menu_dirty = model != self.menu;
        if self.menu_dirty
            && let Ok(json) = serde_json::to_vec(&model.rows)
            && unsafe { tunrook_update(json.as_ptr(), json.len(), model.state) }
        {
            self.menu = model;
            self.menu_dirty = false;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn system_profiles_are_opt_in_and_never_counted_as_managed() {
        let system=Profile::parse(r#"* (Connected) 12345678-ABCD-1234-ABCD-123456789012 VPN (provider) "Demo" [VPN:provider]"#).unwrap();
        let mut view = Dashboard {
            profiles: Some(vec![system]),
            ..Default::default()
        };
        assert_eq!(view.count(), 0);
        assert!(!view.menu_model().rows.iter().any(|r| r.profile));
        assert_eq!(view.menu_model().state, 0);
        view.system_menu = true;
        assert!(view.menu_model().rows.iter().any(|r| r.profile && r.active));
        assert_eq!(view.menu_model().state, 2);
        assert_eq!(view.count(), 0);
    }
    #[test]
    fn same_name_targets_remain_distinct() {
        let mut view = Dashboard {
            ipsec: vec!["Office".into()],
            wg: vec!["Office".into()],
            ovpn: vec!["Office".into()],
            gateways: vec![
                crate::openconnect::parse_form("0\nvpn.test")
                    .unwrap()
                    .unwrap(),
            ],
            ..Default::default()
        };
        let menu = view.menu_model();
        let profiles = menu
            .rows
            .iter()
            .filter(|row| row.profile)
            .collect::<Vec<_>>();
        assert_eq!(profiles.len(), 4);
        assert!(profiles[1].command != profiles[2].command);
        assert!(profiles.iter().all(|r| r.enabled));
        assert!(profiles[0].command != profiles[1].command);
        view.wg.clear();
        assert!(!view.menu_model().rows.contains(profiles[0]));
        view.editing = true;
        assert!(view.menu_model().rows.iter().all(|r| !r.enabled));
    }

    #[test]
    fn idle_ticks_skip_work_but_actions_always_revalidate() {
        let v = Dashboard::default();
        assert!(v.pending_menu(-1).is_none());
        assert!(v.pending_menu(0).is_some());
        assert!(v.pending_menu(-2).is_some());
        let mut dirty = Dashboard { editing: true, ..v };
        assert!(dirty.pending_menu(-1).is_some());
        dirty.editing = false;
        dirty.menu_dirty = true;
        assert!(dirty.pending_menu(-1).is_some());
    }
}
