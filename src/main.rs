mod activity;
mod credentials;
mod desktop;
mod recovery;
mod transfer;
mod wifi;
unsafe extern "C" {
    fn broker_status() -> i32;
    fn broker_change(enable: i32) -> i32;
}
mod editor;
mod inspect;
mod ipsec;
mod ipsec_config;
mod runtime;
mod setup;
use setup::Setup;
mod menu;
mod openvpn;
mod ovpn_config;
mod ovpn_import;
mod profiles;
use profiles::Kind;
mod session;
mod wireguard;
use session::Target;
mod macos;
mod openconnect;
mod wg_config;
use gpui::{prelude::*, *};
use macos::Profile;
use std::time::Duration;

#[derive(Default)]
struct Dashboard {
    menu: menu::Menu,
    menu_dirty: bool,
    menu_transient: (bool, bool, Option<&'static str>),
    recovery: recovery::Recovery,
    wifi: wifi::Wifi,
    inspector: inspect::Inspector,
    options: Option<Target>,
    activity: bool,
    updates: activity::Updates,
    desktop: desktop::Desktop,
    wg: Vec<String>,
    ipsec: Vec<String>,
    ovpn: Vec<String>,
    setup: Setup,
    show_system: bool,
    broker: i32,
    saved: Vec<Target>,
    saved_generation: u64,
    reading_saved: bool,
    system_menu: bool,
    gateways: Vec<openconnect::Gateway>,
    session: Option<session::Session>,
    editing: bool,
    unreadable: bool,
    profiles: Option<Vec<Profile>>,
    error: Option<String>,
    read_error: Option<String>,
    loading: bool,
    queued_system: Option<Profile>,
}

async fn page_result(cx: &AsyncApp) -> String {
    unsafe extern "C" {
        fn poll_form() -> *const std::ffi::c_char;
    }
    loop {
        cx.background_executor()
            .timer(Duration::from_millis(60))
            .await;
        let ptr = unsafe { poll_form() };
        if !ptr.is_null() {
            return unsafe { std::ffi::CStr::from_ptr(ptr) }
                .to_string_lossy()
                .into_owned();
        }
    }
}

impl Dashboard {
    fn edit(&mut self, kind: Option<Kind>, cx: &mut Context<Self>) {
        if self.session.is_some() || self.editing {
            return;
        }
        if kind.is_none() && self.unreadable {
            self.error = Some("Cannot read saved gateways.".into());
            cx.notify();
            return;
        }
        let fortinet = self.setup == Setup::Fortinet;
        self.editing = true;
        cx.spawn(async move |this, cx| {
            let result = editor::edit(kind, fortinet, cx).await;
            let _ = this.update(cx, |view, cx| {
                view.editing = false;
                if let Some(target) = result {
                    view.setup = Setup::Connections;
                    view.error = None;
                    match target {
                        Target::Imported(kind, name) => {
                            let names = view.imported(kind);
                            names.push(name);
                            names.sort();
                        }
                        Target::OpenConnect(g) => view.gateways.push(g),
                    }
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }
    fn edit_existing(&mut self, old: Target, cx: &mut Context<Self>) {
        if self.session.is_some() || self.editing || self.waiting() {
            return;
        }
        self.editing = true;
        self.error = None;
        cx.spawn(async move |this, cx| {
            let result = editor::existing(old.clone(), cx).await;
            let _ = this.update(cx, |v, cx| {
                v.editing = false;
                match result {
                    Ok(Some(revision)) => {
                        v.error = revision.warning;
                        let new = revision.target;
                        if old != new {
                            v.recovery.migrate(&old, Some(&new));
                            v.wifi.migrate(&old, Some(&new));
                            let rank = v.desktop.rank(&old);
                            v.desktop.update(&old, 3);
                            if rank & 4 != 0 {
                                v.desktop.update(&new, 4);
                            }
                            if rank & 2 != 0 {
                                v.desktop.update(&new, 1);
                            }
                            if rank & 1 != 0 {
                                v.desktop.update(&new, 2);
                            }
                        }
                        match (&old, new) {
                            (Target::Imported(_, previous), Target::Imported(kind, name)) => {
                                let names = v.imported(kind);
                                names.retain(|n| n != previous);
                                names.push(name);
                                names.sort();
                            }
                            (Target::OpenConnect(previous), Target::OpenConnect(g)) => {
                                if let Some(slot) =
                                    v.gateways.iter_mut().find(|row| *row == previous)
                                {
                                    *slot = g;
                                }
                            }
                            _ => unreachable!(),
                        }
                    }
                    Ok(None) => {}
                    Err(e) => v.error = Some(e),
                }
                cx.notify();
            });
        })
        .detach();
    }
    fn persist(&mut self, rows: Vec<openconnect::Gateway>) {
        match openconnect::save(&rows) {
            Ok(()) => {
                self.gateways = rows;
                self.error = None;
            }
            Err(e) => self.error = Some(e.to_string()),
        }
    }

    fn imported(&mut self, kind: Kind) -> &mut Vec<String> {
        match kind {
            Kind::WireGuard => &mut self.wg,
            Kind::Ipsec => &mut self.ipsec,
            Kind::OpenVpn => &mut self.ovpn,
        }
    }
    fn count(&self) -> usize {
        self.ipsec.len() + self.ovpn.len() + self.wg.len() + self.gateways.len()
    }
    fn import(&mut self, dropped: Option<std::path::PathBuf>, cx: &mut Context<Self>) {
        if self.editing {
            return;
        }
        self.cancel_pending();
        self.wifi.importing();
        let picker = dropped.is_none().then(|| {
            cx.prompt_for_paths(PathPromptOptions {
                files: true,
                directories: false,
                multiple: false,
                prompt: Some("Import VPN".into()),
            })
        });
        self.editing = true;
        self.error = None;
        cx.spawn(async move |this, cx| {
            let selected = match picker {
                None => Ok(dropped),
                Some(picker) => match picker.await {
                    Ok(Ok(files)) => Ok(files.and_then(|mut paths| paths.pop())),
                    _ => Err("Could not open the file picker.".to_owned()),
                },
            };
            let result = match selected {
                Ok(Some(path)) if transfer::matches(&path) => transfer::import(path, cx).await,
                Ok(Some(path)) => editor::import(path, cx)
                    .await
                    .map(|r| r.map(|(k, n)| Target::Imported(k, n))),
                Ok(None) => Ok(None),
                Err(e) => Err(e),
            };
            let _ = this.update(cx, |v, cx| {
                v.editing = false;
                match result {
                    Ok(Some(Target::OpenConnect(g))) => {
                        v.activity = false;
                        v.show_system = false;
                        v.setup = Setup::Connections;
                        v.gateways.push(g);
                        v.error = None;
                    }
                    Ok(Some(Target::Imported(kind, name))) => {
                        v.activity = false;
                        v.show_system = false;
                        v.options = None;
                        v.setup = Setup::Connections;
                        v.imported(kind).push(name);
                        v.imported(kind).sort();
                        v.error = None;
                    }
                    Ok(None) => {}
                    Err(e) => v.error = Some(e),
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn remove(&mut self, target: Target, cx: &mut Context<Self>) {
        if self.editing || self.session.as_ref().is_some_and(|s| s.gateway == target) {
            return;
        }
        let (name, imported) = match &target {
            Target::Imported(_, name) => (name.as_str(), true),
            Target::OpenConnect(g) => (g.display_name(), false),
        };
        let Ok(name) = std::ffi::CString::new(name) else {
            return;
        };
        self.editing = true;
        cx.spawn(async move |this, cx| {
            unsafe extern "C" {
                fn show_remove(name: *const std::ffi::c_char, imported: i32);
            }
            unsafe { show_remove(name.as_ptr(), imported.into()) };
            let remove = page_result(cx).await == "yes";
            let _ = this.update(cx, |v, cx| {
                v.editing = false;
                if remove && !v.session.as_ref().is_some_and(|s| s.gateway == target) {
                    if let Err(e) = target.forget_login() {
                        v.error = Some(e);
                        cx.notify();
                        return;
                    }
                    v.recovery.migrate(&target, None);
                    v.wifi.migrate(&target, None);
                    v.desktop.update(&target, 3);
                    match target {
                        Target::OpenConnect(g) => {
                            let mut rows = v.gateways.clone();
                            rows.retain(|p| p != &g);
                            v.persist(rows);
                        }
                        Target::Imported(kind, name) => match kind.remove(&name) {
                            Ok(()) => {
                                v.imported(kind).retain(|p| p != &name);
                                v.error = None;
                            }
                            Err(e) => v.error = Some(e),
                        },
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn refresh_saved(&mut self, cx: &mut Context<Self>) {
        self.saved_generation += 1;
        let generation = self.saved_generation;
        self.reading_saved = true;
        self.saved.clear();
        let candidates: Vec<_> = self
            .ovpn
            .iter()
            .map(|n| Target::Imported(Kind::OpenVpn, n.clone()))
            .chain(
                self.ipsec
                    .iter()
                    .map(|n| Target::Imported(Kind::Ipsec, n.clone())),
            )
            .chain(self.gateways.iter().cloned().map(Target::OpenConnect))
            .collect();
        let scan = cx.background_executor().spawn(async move {
            candidates
                .into_iter()
                .filter(Target::has_login)
                .collect::<Vec<_>>()
        });
        cx.spawn(async move |this, cx| {
            let saved = scan.await;
            let _ = this.update(cx, |view, cx| {
                if view.finish_saved(generation, saved) {
                    cx.notify();
                }
            });
        })
        .detach();
    }
    fn finish_saved(&mut self, generation: u64, saved: Vec<Target>) -> bool {
        if generation != self.saved_generation {
            return false;
        }
        self.saved = saved;
        self.reading_saved = false;
        true
    }
    fn tunnel(&self, idx: usize, target: Target, cx: &mut Context<Self>) -> Div {
        let active = self.session.as_ref().filter(|s| s.gateway == target);
        let (name, protocol) = match &target {
            Target::Imported(kind, name) => (
                name.clone(),
                match kind {
                    Kind::WireGuard => "WireGuard",
                    Kind::OpenVpn => "OpenVPN",
                    Kind::Ipsec => "IPsec · IKEv2",
                },
            ),
            Target::OpenConnect(g) => (g.display_name().to_owned(), g.label()),
        };
        let dot = match active.map(|s| s.status) {
            Some(
                "Connected" | openvpn::CONNECTED_DNS | openvpn::SPLIT_DNS | "Recent handshake",
            ) => GREEN,
            Some(_) => AMBER,
            None => IDLE,
        };
        let busy = active.is_some_and(|s| s.status != "Interface up · no recent handshake");
        let detail = if self.desktop.rank(&target) & 4 != 0 {
            format!("{protocol} · Auto")
        } else {
            protocol.into()
        };
        let mut line =
            row(name, detail, dot, idx, busy).when(self.session.is_none(), |s| s.h(px(32.)));
        let star = target.clone();
        if self.options.as_ref() == Some(&target) {
            line = line.bg(rgb(PANEL));
        }
        let favorite = self.desktop.rank(&target) & 2 != 0;
        line = line.child(
            action(
                ("favorite", idx),
                if favorite { "★" } else { "☆" },
                if favorite { AMBER } else { IDLE },
            )
            .w(px(TOOL))
            .px_0()
            .text_size(px(16.))
            .on_click(cx.listener(move |v, _, _, cx| {
                v.desktop.update(&star, 1);
                cx.notify();
            })),
        );
        if self.session.is_none() && !self.waiting() {
            let item = target.clone();
            line = line.child(
                action(
                    ("options", idx),
                    "•••",
                    if self.options.as_ref() == Some(&target) {
                        ACCENT
                    } else {
                        MUTED
                    },
                )
                .w(px(TOOL))
                .px_0()
                .on_click(cx.listener(move |v, _, _, cx| {
                    v.show_options(item.clone(), cx);
                })),
            );
        }
        if self.session.is_none() || active.is_some() {
            let state = TunnelAction::for_status(active.map(|s| s.status));
            let (label, color) = state.display();
            let control = button(("connect", idx), label, color, ButtonRole::Tunnel)
                .when(state != TunnelAction::Stopping, |s| {
                    s.on_click(cx.listener(move |view, event: &ClickEvent, _, cx| {
                        let current = view.session.as_ref();
                        if event.click_count() == 1
                            && current.is_none_or(|s| s.gateway == target)
                            && state == TunnelAction::for_status(current.map(|s| s.status))
                        {
                            view.toggle(target.clone(), cx);
                        }
                    }))
                })
                .when(state == TunnelAction::Stopping, |s| {
                    s.cursor_default().opacity(0.7)
                });
            line = if active.is_some() && !reduced_motion() {
                line.child(control.with_animation(
                    (label, idx),
                    Animation::new(Duration::from_millis(140)),
                    |s, t| s.opacity(0.7 + 0.3 * t),
                ))
            } else {
                line.child(control)
            };
        }
        line
    }
    fn export_template(&mut self, target: Target, cx: &mut Context<Self>) {
        let Some(home) = std::env::home_dir() else {
            return;
        };
        let picker = cx.prompt_for_new_path(&home, Some("Profile.tunrook"));
        self.editing = true;
        cx.spawn(async move |this, cx| {
            let result = match picker.await {
                Ok(Ok(Some(mut path))) => {
                    if !transfer::matches(&path) {
                        path.as_mut_os_string().push(".tunrook");
                    }
                    cx.background_executor()
                        .spawn(async move { transfer::write(&target, &path) })
                        .await
                }
                Ok(Ok(None)) => Ok(()),
                _ => Err("Could not open save dialog.".into()),
            };
            let _ = this.update(cx, |v, cx| {
                v.editing = false;
                v.error = result.err();
                cx.notify();
            });
        })
        .detach();
    }
    fn show_options(&mut self, target: Target, cx: &mut Context<Self>) {
        if self.editing || self.session.is_some() || self.waiting() {
            return;
        }
        self.options = if self.options.as_ref() == Some(&target) {
            None
        } else {
            Some(target)
        };
        cx.notify();
    }
    fn profile_controls(&self, item: Target, i: usize, cx: &mut Context<Self>) -> AnyElement {
        let auto = self.desktop.rank(&item) & 4 != 0;
        let edit = item.clone();
        let wifi = item.clone();
        let recovery = item.clone();
        let export = item.clone();
        let startup = item.clone();
        let policies = div()
            .flex()
            .flex_none()
            .child(
                action(
                    ("auto", i),
                    if auto { "At launch ✓" } else { "At launch" },
                    if auto { GREEN } else { ACCENT },
                )
                .on_click(cx.listener(move |v, _, _, cx| {
                    v.desktop.update(&startup, 4);
                    v.options = None;
                    cx.notify();
                })),
            )
            .child(
                action(
                    ("wifi", i),
                    if self.wifi.has(&item) {
                        "Wi-Fi ✓"
                    } else {
                        "Wi-Fi"
                    },
                    if self.wifi.has(&item) { GREEN } else { ACCENT },
                )
                .on_click(cx.listener(move |v, _, _, cx| {
                    v.options = None;
                    v.wifi_editor(wifi.clone(), cx);
                })),
            )
            .child(
                action(
                    ("recovery", i),
                    if self.recovery.has(&item) {
                        "Recovery ✓"
                    } else {
                        "Recovery"
                    },
                    if self.recovery.has(&item) {
                        GREEN
                    } else {
                        ACCENT
                    },
                )
                .on_click(cx.listener(move |v, _, _, cx| {
                    v.options = None;
                    v.recovery_editor(recovery.clone(), cx);
                })),
            );
        let actions = div()
            .flex()
            .flex_none()
            .child(
                action(("edit", i), "Edit", ACCENT).on_click(cx.listener(move |v, _, _, cx| {
                    v.options = None;
                    v.edit_existing(edit.clone(), cx);
                })),
            )
            .child(
                action(("export", i), "Export", ACCENT).on_click(cx.listener(
                    move |v, _, _, cx| {
                        v.options = None;
                        v.export_template(export.clone(), cx);
                    },
                )),
            )
            .child(remove_button(i).on_click(cx.listener(move |v, _, _, cx| {
                v.options = None;
                v.remove(item.clone(), cx);
            })));

        let controls = div()
            .flex()
            .flex_wrap()
            .justify_between()
            .px(px(6.))
            .pb_1()
            .bg(rgb(PANEL))
            .child(actions)
            .child(policies);
        if reduced_motion() {
            return controls.into_any_element();
        }
        controls
            .with_animation(
                ("open-options", i),
                Animation::new(Duration::from_millis(130)),
                |el, t| el.opacity(t),
            )
            .into_any_element()
    }
    fn toggle(&mut self, target: Target, cx: &mut Context<Self>) {
        if self.editing {
            return;
        }
        self.cancel_pending();
        self.options = None;
        self.error = None;
        if let Some(session) = self.session.as_mut() {
            if session.gateway == target {
                self.desktop.cancel();
                self.desktop.history.event("Stop requested");
                menu::cancel_prompt();
                if let Err(e) = session.stop() {
                    self.error = Some(e.to_string());
                }
            }
        } else {
            self.start_tunnel(target, cx);
        }
        cx.notify();
    }
    fn start_tunnel(&mut self, target: Target, cx: &mut Context<Self>) {
        self.error = None;
        self.desktop.history.event("Starting connection");
        self.desktop.starting();
        match session::Session::start(target) {
            Ok(s) => self.session = Some(s),
            Err(e) => {
                self.desktop.history.event("Could not start worker");
                self.error = Some(e.to_string());
            }
        }
        cx.notify();
    }
    fn refresh(&mut self, action: Option<Profile>, cx: &mut Context<Self>) {
        if self.loading {
            if action.is_some() {
                self.queued_system = action;
            }
            return;
        }
        self.loading = true;

        let task = cx.background_executor().spawn(async move {
            let result = action.map(|p| p.toggle());
            (result, macos::list())
        });
        cx.spawn(async move |this, cx| {
            let (result, list) = task.await;
            let _ = this.update(cx, |view, cx| {
                view.loading = false;
                let (profiles, error) = match list {
                    Ok(rows) => (rows, None),
                    Err(error) => (vec![], Some(error)),
                };
                let changed = result.is_some()
                    || view.profiles.as_ref() != Some(&profiles)
                    || view.read_error != error;
                view.read_error = error;
                if let Some(result) = result {
                    view.error = result.err();
                }
                view.profiles = Some(profiles);
                if let Some(profile) = view.queued_system.take()
                    && view
                        .profiles
                        .as_ref()
                        .is_some_and(|profiles| profiles.contains(&profile))
                {
                    view.refresh(Some(profile), cx);
                }
                if changed {
                    cx.notify();
                }
            });
        })
        .detach();
    }

    fn new(cx: &mut Context<Self>) -> Self {
        let mut view = Self {
            menu_dirty: true,
            system_menu: menu::system_enabled(),
            ..Self::default()
        };
        cx.observe_self(|view, _| view.menu_dirty = true).detach();
        for kind in [Kind::WireGuard, Kind::OpenVpn, Kind::Ipsec] {
            match kind.list() {
                Ok(names) => *view.imported(kind) = names,
                Err(e) => view.error = Some(e),
            }
        }
        match openconnect::load() {
            Ok(rows) => view.gateways = rows,
            Err(_) => view.unreadable = true,
        }
        view.desktop.init();
        for target in view.targets() {
            view.wifi.load(&target);
            view.recovery.load(&target);
            view.desktop.update(&target, 0);
        }
        if view.error.is_none() && !view.unreadable {
            view.desktop.launch(view.targets());
        }
        if view.count() == 0 && !view.unreadable {
            view.setup = Setup::Choose;
        }
        if view.system_menu {
            view.refresh(None, cx);
        }
        cx.spawn(async move |this, cx| {
            let mut tick = 0;
            loop {
                cx.background_executor()
                    .timer(Duration::from_millis(250))
                    .await;
                tick = (tick + 1) % 12;
                if this
                    .update(cx, |view, cx| {
                        view.desktop_tick(tick, cx);
                        if let Some(session) = view.session.as_mut() {
                            let old = session.status;
                            let result = session.poll();
                            for sample in session.samples.try_iter() {
                                view.desktop.sample(sample);
                            }
                            if result.as_ref().ok() != Some(&true) || session.status == "Stopping…"
                            {
                                view.inspector.close();
                            }
                            if old != session.status {
                                view.desktop.history.event(session.status);
                                view.desktop
                                    .observed(session.status, session.gateway.clone());
                            }
                            if let Some(warning) = session.warning.take() {
                                view.error = Some(warning.into());
                                cx.notify();
                            }
                            let refresh = view.show_system
                                && (!matches!(result, Ok(true)) || old != session.status);
                            match result {
                                Ok(true) if session.status == old => {}
                                Ok(true) => cx.notify(),
                                Ok(false) => {
                                    view.desktop.finished(
                                        &session.gateway,
                                        None,
                                        session.status == "Stopping…",
                                    );
                                    let target = session.gateway.clone();
                                    let stopped = session.status == "Stopping…";
                                    view.session = None;
                                    view.recovery_finished(&target, None, stopped);
                                    cx.notify();
                                }
                                Err(e) => {
                                    view.desktop.finished(
                                        &session.gateway,
                                        Some(&e),
                                        session.status == "Stopping…",
                                    );
                                    view.error = Some(e.to_string());
                                    let target = session.gateway.clone();
                                    let stopped = session.status == "Stopping…";
                                    view.session = None;
                                    view.recovery_finished(&target, Some(&e), stopped);
                                    cx.notify();
                                }
                            }
                            if refresh {
                                view.refresh_saved(cx);
                            }
                        }
                        view.recovery_tick(cx);
                        if tick.is_multiple_of(4) && view.recovery.waiting() {
                            cx.notify();
                        }
                        view.sync_menu(cx);
                        if tick == 0 && (view.show_system || view.system_menu) {
                            if view.show_system {
                                let status = unsafe { broker_status() };
                                if status != view.broker {
                                    view.broker = status;
                                    cx.notify();
                                }
                            }
                            view.refresh(None, cx);
                        }
                    })
                    .is_err()
                {
                    break;
                }
            }
        })
        .detach();
        view
    }
}

fn logo() -> std::sync::Arc<Image> {
    static ICON: std::sync::OnceLock<std::sync::Arc<Image>> = std::sync::OnceLock::new();
    ICON.get_or_init(|| {
        std::sync::Arc::new(Image::from_bytes(
            ImageFormat::Png,
            include_bytes!("../assets/rook.png").to_vec(),
        ))
    })
    .clone()
}

const BG: u32 = 0x202126;
const PANEL: u32 = 0x26282e;
const LINE: u32 = 0x373a42;
const MUTED: u32 = 0xadb3bf;
const IDLE: u32 = 0x818896;
const ACCENT: u32 = 0x8ddacb;
const GREEN: u32 = 0x84dfbc;
const AMBER: u32 = 0xeac084;
const RED: u32 = 0xffaaa6;
const EDGE: f32 = 12.;
const TOOL: f32 = 24.;
const ACTIVE: u32 = 0x23312f;

#[derive(Clone, Copy, Debug, PartialEq)]
enum TunnelAction {
    Connect,
    Cancel,
    Stop,
    Stopping,
}
impl TunnelAction {
    fn for_status(status: Option<&str>) -> Self {
        match status {
            None => Self::Connect,
            Some("Stopping…") => Self::Stopping,
            Some(
                "Connected"
                | openvpn::CONNECTED_DNS
                | openvpn::SPLIT_DNS
                | "Recent handshake"
                | "Interface up · no recent handshake",
            ) => Self::Stop,
            Some(_) => Self::Cancel,
        }
    }
    fn display(self) -> (&'static str, u32) {
        match self {
            Self::Connect => ("Connect", ACCENT),
            Self::Stop => ("Stop", RED),
            Self::Cancel => ("Cancel", AMBER),
            Self::Stopping => ("Stopping…", MUTED),
        }
    }
}
fn reduced_motion() -> bool {
    unsafe extern "C" {
        fn reduce_motion() -> i32;
    }
    unsafe { reduce_motion() != 0 }
}
fn action(id: impl Into<ElementId>, label: &'static str, color: u32) -> Stateful<Div> {
    button(id, label, color, ButtonRole::Text)
}

#[derive(Clone, Copy, PartialEq)]
enum ButtonRole {
    Text,
    Primary,
    Tunnel,
}

fn button(
    id: impl Into<ElementId>,
    label: &'static str,
    color: u32,
    role: ButtonRole,
) -> Stateful<Div> {
    let primary = role == ButtonRole::Primary;
    div()
        .id(id)
        .flex_none()
        .flex()
        .items_center()
        .justify_center()
        .h(px(TOOL))
        .px(px(6.))
        .rounded(px(5.))
        .cursor_pointer()
        .text_size(px(12.))
        .font_weight(FontWeight::NORMAL)
        .text_color(rgb(color))
        .when(role == ButtonRole::Tunnel, |s| {
            s.w(px(66.)).px_0().bg(rgb(color).opacity(0.10))
        })
        .when(primary, |s| {
            s.px_2()
                .bg(rgb(ACCENT))
                .text_color(rgb(0x102c27))
                .font_weight(FontWeight::MEDIUM)
        })
        .hover(move |s| {
            s.bg(if primary {
                rgb(0xa6e8db).opacity(1.)
            } else {
                rgb(color).opacity(0.16)
            })
        })
        .active(move |s| {
            s.bg(if primary {
                rgb(0x78bdb2).opacity(1.)
            } else {
                rgb(color).opacity(0.24)
            })
        })
        .child(label)
}
fn metrics(info: &desktop::Detail) -> Div {
    let cell = |label: &'static str, value: &str| {
        div()
            .flex_1()
            .min_w_0()
            .flex()
            .flex_col()
            .child(div().text_size(px(11.)).text_color(rgb(MUTED)).child(label))
            .child(
                div()
                    .truncate()
                    .font_family("Menlo")
                    .text_size(px(13.))
                    .font_weight(FontWeight::MEDIUM)
                    .child(value.to_string()),
            )
    };
    div()
        .flex()
        .items_center()
        .px(px(EDGE))
        .gap_2()
        .h(px(44.))
        .child(cell("Duration", &info.clock))
        .when_some(info.traffic.as_ref(), |s, (rx, tx)| {
            s.child(cell("Received", rx)).child(cell("Sent", tx))
        })
}
fn switch(id: usize, on: bool) -> Stateful<Div> {
    div()
        .id(("switch", id))
        .cursor_pointer()
        .flex()
        .items_center()
        .w(px(30.))
        .h(px(17.))
        .px(px(2.))
        .rounded_full()
        .bg(rgb(if on { GREEN } else { 0x525563 }))
        .when(on, |s| s.justify_end())
        .hover(|s| s.opacity(0.82))
        .child(
            div()
                .size(px(13.))
                .rounded_full()
                .bg(rgb(if on { BG } else { 0xe2e4ed })),
        )
}
fn section_label(title: &'static str) -> Div {
    div()
        .px(px(EDGE))
        .pt_2()
        .pb_1()
        .text_size(px(12.))
        .text_color(rgb(MUTED))
        .font_weight(FontWeight::SEMIBOLD)
        .child(title)
}
fn heading(title: &'static str) -> Div {
    div()
        .flex()
        .items_center()
        .justify_between()
        .h(px(36.))
        .px(px(EDGE))
        .text_size(px(14.))
        .bg(rgb(PANEL))
        .border_b_1()
        .border_color(rgb(LINE))
        .font_weight(FontWeight::SEMIBOLD)
        .child(title)
}
fn indicator(color: u32, id: usize, busy: bool) -> AnyElement {
    let base = div()
        .relative()
        .flex_none()
        .size(px(12.))
        .flex()
        .items_center()
        .justify_center();
    if busy && color == AMBER && !reduced_motion() {
        return base
            .with_animation(
                ("progress", id),
                Animation::new(Duration::from_millis(900)).repeat(),
                |ring, t| {
                    let head = (t * 12.) as usize;
                    ring.children((0..12).map(move |i| {
                        let a = std::f32::consts::TAU * i as f32 / 12.;
                        div()
                            .absolute()
                            .left(px(5. + 4.8 * a.sin()))
                            .top(px(5. - 4.8 * a.cos()))
                            .size(px(2.))
                            .rounded_full()
                            .bg(rgb(AMBER))
                            .opacity(1. - ((head + 12 - i) % 12) as f32 * 0.073)
                    }))
                },
            )
            .into_any_element();
    }
    base.rounded_full()
        .when(color != IDLE, |s| s.bg(rgb(color).opacity(0.16)))
        .child(div().size(px(6.)).rounded_full().bg(rgb(color)))
        .into_any_element()
}
fn row(name: String, detail: String, color: u32, id: usize, busy: bool) -> Div {
    div()
        .flex()
        .items_center()
        .gap_1()
        .h(px(36.))
        .px(px(EDGE))
        .when(color != GREEN, |s| s.hover(|s| s.bg(rgb(0x2a2c33))))
        .when(color == GREEN, |s| s.bg(rgb(ACTIVE)))
        .when(color != IDLE && color != MUTED, |s| {
            s.child(indicator(color, id, busy)).gap_2()
        })
        .child(
            div()
                .flex_1()
                .min_w_0()
                .truncate()
                .when(color == GREEN, |s| s.font_weight(FontWeight::SEMIBOLD))
                .child(name),
        )
        .child(
            div()
                .text_size(px(11.))
                .text_color(rgb(MUTED))
                .child(detail),
        )
}
impl Render for Dashboard {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        const SETTINGS: &str =
            "x-apple.systempreferences:com.apple.NetworkExtensionSettingsUI.NESettingsUIExtension";
        let mut list = div()
            .id("profiles")
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .child(
                heading("Connections")
                    .when(self.session.is_none(), |bar| {
                        bar.child(
                            button("new", "+ New VPN", ACCENT, ButtonRole::Primary).on_click(
                                cx.listener(|v, _, _, cx| {
                                    v.options = None;
                                    v.cancel_pending();
                                    v.setup = Setup::Choose;
                                    v.error = None;
                                    cx.notify();
                                }),
                            ),
                        )
                    })
                    .when_some(self.desktop.detail.as_ref(), |bar, info| {
                        bar.child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .px_2()
                                .truncate()
                                .text_size(px(11.))
                                .font_weight(FontWeight::NORMAL)
                                .text_color(rgb(MUTED))
                                .child(info.address.clone()),
                        )
                        .child(
                            action("inspect", "Inspect", ACCENT)
                                .on_click(cx.listener(|v, _, _, cx| v.inspect(cx))),
                        )
                    }),
            );
        if self.count() == 0 {
            list = list.child(
                div()
                    .px_3()
                    .py_2()
                    .text_color(rgb(MUTED))
                    .text_size(px(12.))
                    .child("Choose New VPN to add a server or import a file."),
            );
        }
        if self.wifi.unavailable {
            list = list.child(
                div()
                    .px_3()
                    .py_1()
                    .text_size(px(11.))
                    .text_color(rgb(AMBER))
                    .child("Wi-Fi rules paused. Check Wi-Fi and Location access."),
            );
        }
        if self.waiting() {
            list = list.child(
                heading(self.desktop.pending_label())
                    .when_some(self.recovery_label(), |_, label| {
                        div()
                            .flex()
                            .px_3()
                            .py_1()
                            .gap_2()
                            .items_center()
                            .text_size(px(12.))
                            .text_color(rgb(AMBER))
                            .child(div().flex_1().child(label))
                            .child(
                                action("resume", "Resume now", ACCENT)
                                    .on_click(cx.listener(|v, _, _, cx| v.resume_now(cx))),
                            )
                    })
                    .child(action("cancel-wake", "Cancel", RED).on_click(cx.listener(
                        |v, _, _, cx| {
                            v.cancel_pending();
                            cx.notify();
                        },
                    ))),
            );
        }
        let mut targets = self.targets();
        if let Some(session) = &self.session {
            targets.sort_by_key(|t| t != &session.gateway);
        }
        for (i, t) in targets.into_iter().enumerate() {
            let active = self.session.as_ref().is_some_and(|s| s.gateway == t);
            let context = t.clone();
            list = list.child(self.tunnel(i, t.clone(), cx).on_mouse_down(
                MouseButton::Right,
                cx.listener(move |v, _, _, cx| v.show_options(context.clone(), cx)),
            ));
            if self.options.as_ref() == Some(&t) && self.session.is_none() && !self.waiting() {
                list = list.child(self.profile_controls(t, i, cx));
            }
            if active && let Some(health) = self.recovery.health {
                list = list.child(
                    div()
                        .px_3()
                        .pb_1()
                        .bg(rgb(ACTIVE))
                        .text_size(px(11.))
                        .text_color(rgb(if health == "Service reachable" {
                            GREEN
                        } else {
                            AMBER
                        }))
                        .child(health),
                );
            }
            if active && let Some(info) = &self.desktop.detail {
                list = list.child(
                    metrics(info)
                        .bg(rgb(ACTIVE))
                        .border_b_1()
                        .border_color(rgb(LINE)),
                );
            }
        }
        if self.unreadable {
            list = list.child(
                div()
                    .p_2()
                    .text_color(rgb(RED))
                    .child("Cannot read saved gateways."),
            );
        }
        if openconnect::binary().is_none() {
            list = list.child(
                div()
                    .p_2()
                    .child("OpenConnect is missing. Reinstall Tunrook."),
            );
        }
        let profiles = self.profiles.as_deref().unwrap_or_default();
        if self.show_system {
            list = div()
                .id("system-profiles")
                .flex_1()
                .min_h_0()
                .overflow_y_scroll()
                .child(
                    heading("Settings").child(action("done", "Done", ACCENT).on_click(
                        cx.listener(|v, _, _, cx| {
                            v.show_system = false;
                            cx.notify();
                        }),
                    )),
                );
            list = list.child(section_label("Startup & recovery"));
            for (bit, label) in [
                (1, "Launch at login"),
                (2, "Reconnect after wake"),
                (32, "Reconnect on network change"),
                (4, "Connection notifications"),
                (64, "Quick Connect · ⌃⌥V"),
                (8, "Hide Dock icon"),
            ] {
                if bit == 4 {
                    list = list.child(section_label("Menu bar & notifications"));
                }
                let on = self.desktop.settings & bit != 0;
                let pending = bit == 1 && self.desktop.settings & 16 != 0;
                let control = if pending {
                    action(("pref", bit as usize), "Approve…", ACCENT)
                } else {
                    switch(bit as usize, on)
                }
                .on_click(cx.listener(move |v, _, _, cx| {
                    v.error = (!v.desktop.change(bit)).then(|| {
                        if bit == 64 {
                            "Could not register ⌃⌥V. Check for shortcut conflicts.".into()
                        } else {
                            "Open the installed Tunrook app and check macOS System Settings.".into()
                        }
                    });
                    cx.notify();
                }));
                list = list.child(
                    div()
                        .h(px(32.))
                        .flex_none()
                        .px_3()
                        .flex()
                        .items_center()
                        .justify_between()
                        .text_size(px(12.))
                        .child(label)
                        .child(control),
                );
            }
            list = list
                .child(self.update_row(cx))
                .child(section_label("Saved sign-ins"));
            if self.saved.is_empty() {
                list = list.child(
                    div()
                        .px_3()
                        .py_2()
                        .text_size(px(12.))
                        .text_color(rgb(MUTED))
                        .child(if self.reading_saved {
                            "Checking Keychain…"
                        } else {
                            "Select Remember in Keychain when you sign in."
                        }),
                );
            }
            for (i, t) in self.saved.iter().cloned().enumerate() {
                let (name, kind) = match &t {
                    Target::Imported(Kind::OpenVpn, name) => (name.clone(), "OpenVPN"),
                    Target::Imported(_, name) => (name.clone(), "IPsec"),
                    Target::OpenConnect(g) => (g.display_name().to_owned(), g.label()),
                };
                let mut line = row(name, kind.into(), MUTED, i, false);
                if self.session.as_ref().is_some_and(|s| s.gateway == t) {
                    line = line.child(
                        div()
                            .text_size(px(11.))
                            .text_color(rgb(MUTED))
                            .child("In use"),
                    );
                } else {
                    line = line.child(action(("forget", i), "Forget", RED).on_click(cx.listener(
                        move |v, _, _, cx| {
                            if !v.session.as_ref().is_some_and(|s| s.gateway == t) {
                                v.error = t.forget_login().err();
                                v.refresh_saved(cx);
                                cx.notify();
                            }
                        },
                    )));
                }
                list = list.child(line);
            }
            let (hint, label) = match self.broker {
                1 => ("Enabled · no prompt per tunnel", "Disable"),
                2 => ("Approve in Login Items & Extensions", "Cancel"),
                3 => ("Install the optional PKG to enable the helper.", ""),
                _ => ("Approve once for future connections", "Enable"),
            };
            let mut section = section_label("VPN helper")
                .flex()
                .items_center()
                .justify_between();
            if self.session.is_none() && !label.is_empty() {
                section = section.child(action("helper", label, ACCENT).on_click(cx.listener(
                    |v, _, _, cx| {
                        if v.session.is_some() {
                            return;
                        }
                        let enable = v.broker == 0;
                        let ok = unsafe { broker_change(enable.into()) } != 0;
                        v.broker = unsafe { broker_status() };
                        v.error = (!ok).then(|| {
                            "Could not change helper settings. Check Login Items & Extensions."
                                .into()
                        });
                        cx.notify();
                    },
                )));
            }
            list = list.child(section).child(
                div()
                    .px_3()
                    .py_2()
                    .text_size(px(12.))
                    .text_color(rgb(MUTED))
                    .child(hint),
            );
            list = list.child(section_label("macOS VPN")).child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .h(px(36.))
                    .px_3()
                    .text_size(px(12.))
                    .child("Show system profiles in menu bar")
                    .child(
                        action(
                            "system-menu",
                            if self.system_menu { "On" } else { "Off" },
                            if self.system_menu { GREEN } else { MUTED },
                        )
                        .on_click(cx.listener(|v, _, _, cx| {
                            v.system_menu = !v.system_menu;
                            unsafe { menu::set_system_menu(v.system_menu.into()) };
                            cx.notify();
                        })),
                    ),
            );
            if profiles.is_empty() && self.read_error.is_none() {
                list = list.child(div().p_3().text_color(rgb(MUTED)).text_size(px(12.)).child(
                    if self.profiles.is_none() {
                        "Loading…"
                    } else {
                        "No system profiles."
                    },
                ));
            }
            for (i, p) in profiles.iter().enumerate() {
                let dot = match p.state.as_str() {
                    "Connected" => GREEN,
                    "Disconnected" => IDLE,
                    _ => AMBER,
                };
                let mut line = row(
                    p.name.clone(),
                    p.state.clone(),
                    dot,
                    i + self.ipsec.len() + self.wg.len() + self.ovpn.len() + self.gateways.len(),
                    true,
                );
                if let Some((label, _)) = p.action() {
                    let profile = p.clone();
                    line = line.child(
                        action(
                            ("system", i),
                            label,
                            if dot == GREEN { RED } else { ACCENT },
                        )
                        .on_click(
                            cx.listener(move |v, _, _, cx| v.refresh(Some(profile.clone()), cx)),
                        ),
                    );
                }
                list = list.child(line);
            }
            if let Some(error) = self.read_error.clone() {
                list = list.child(div().p_2().text_color(rgb(RED)).child(error));
            }
            list = list.child(
                div().p_2().flex().child(
                    action("open-settings", "Open System Settings ↗", ACCENT)
                        .on_click(|_, _, cx| cx.open_url(SETTINGS)),
                ),
            );
        }
        let n = if self.show_system && !self.activity {
            profiles.len()
        } else {
            self.count()
        };
        let status = if self.show_system && !self.activity {
            "Settings".to_owned()
        } else {
            self.session
                .as_ref()
                .map(|s| s.status.to_owned())
                .unwrap_or_else(|| {
                    if n == 0 {
                        "No profiles yet".into()
                    } else {
                        "Disconnected".into()
                    }
                })
        };
        let show_count = status.chars().count() <= 22;
        let mut panel = div()
            .size_full()
            .flex()
            .flex_col()
            .bg(rgb(BG))
            .text_color(rgb(0xdcdfe6))
            .text_size(px(13.))
            .child(if self.inspector.open {
                self.inspect_page(cx)
            } else if self.activity {
                self.activity_page(cx)
            } else if !self.show_system
                && self.setup != Setup::Connections
                && self.session.is_none()
            {
                self.setup_page(cx).into_any_element()
            } else {
                list.into_any_element()
            });
        if let Some(error) = self.error.clone() {
            panel = panel.child(
                div()
                    .flex()
                    .items_center()
                    .px_3()
                    .py_1()
                    .gap_1()
                    .text_size(px(12.))
                    .text_color(rgb(RED))
                    .child(div().flex_1().child(error))
                    .child(action("dismiss", "Dismiss", MUTED).on_click(cx.listener(
                        |v, _, _, cx| {
                            v.error = None;
                            cx.notify();
                        },
                    ))),
            );
        }
        panel.child(
            div()
                .flex()
                .flex_none()
                .items_center()
                .px(px(EDGE))
                .gap_1()
                .py(px(4.))
                .min_h(px(32.))
                .bg(rgb(PANEL))
                .border_t_1()
                .border_color(rgb(LINE))
                .text_size(px(11.))
                .text_color(rgb(MUTED))
                .child(img(logo()).size(px(16.)).mr_1())
                .child(div().flex_1().min_w_0().child(status))
                .child(if self.show_system && !self.activity {
                    if self.reading_saved {
                        String::new()
                    } else if self.saved.len() == 1 {
                        "1 saved sign-in".to_owned()
                    } else {
                        format!("{} saved sign-ins", self.saved.len())
                    }
                } else if !show_count {
                    String::new()
                } else if n == 1 {
                    "1 profile".into()
                } else {
                    format!("{n} profiles")
                })
                .child(
                    action(
                        "activity",
                        "Activity",
                        if self.activity { ACCENT } else { MUTED },
                    )
                    .when(self.activity, |button| {
                        button
                            .bg(rgb(ACCENT).opacity(0.12))
                            .font_weight(FontWeight::MEDIUM)
                    })
                    .on_click(cx.listener(|v, _, _, cx| {
                        v.inspector.close();
                        v.activity = !v.activity;
                        v.options = None;
                        cx.notify();
                    })),
                )
                .child(
                    action(
                        "settings",
                        "⚙︎",
                        if self.show_system && !self.activity {
                            ACCENT
                        } else {
                            MUTED
                        },
                    )
                    .w(px(TOOL))
                    .px_0()
                    .text_size(px(16.))
                    .when(self.show_system && !self.activity, |button| {
                        button.bg(rgb(ACCENT).opacity(0.12))
                    })
                    .tooltip(|_, cx| cx.new(|_| SettingsHint).into())
                    .on_click(cx.listener(|v, _, _, cx| {
                        v.activity = false;
                        v.options = None;
                        v.inspector.close();
                        v.show_system = !v.show_system;
                        if v.show_system {
                            v.desktop.refresh();
                            v.broker = unsafe { broker_status() };
                            v.refresh_saved(cx);
                            v.refresh(None, cx);
                        }
                        cx.notify();
                    })),
                ),
        )
    }
}
fn main() {
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("--check-runtime")) {
        unsafe extern "C" {
            fn bundled_openconnect_ready() -> i32;
        }
        if unsafe { bundled_openconnect_ready() } == 0
            || openconnect::binary().is_none()
            || ovpn_config::binary().is_none()
            || wg_config::installation().is_none()
            || ipsec_config::installation().is_none()
        {
            eprintln!("Missing VPN runtime components.");
            std::process::exit(1);
        }
        println!("Tunrook {} runtime OK", env!("CARGO_PKG_VERSION"));
        return;
    }
    let app = gpui_platform::application();
    app.on_open_urls(desktop::enqueue);
    app.on_reopen(|_| menu::show());
    app.run(|cx| {
        cx.on_window_closed(|cx, _| cx.quit()).detach();
        let bounds = Bounds::centered(None, size(px(390.), px(292.)), cx);
        cx.open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                window_min_size: Some(size(px(340.), px(185.))),
                ..Default::default()
            },
            |window, cx| {
                window.set_window_title("Tunrook");
                menu::install(window);
                window.on_window_should_close(cx, |_, _| {
                    menu::hide();
                    false
                });
                cx.new(Dashboard::new)
            },
        )
        .detach_and_log_err(cx);
        cx.activate(true);
    });
}

struct SettingsHint;
impl Render for SettingsHint {
    fn render(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
        div()
            .rounded_md()
            .bg(rgb(PANEL))
            .text_color(rgb(0xdcdfe6))
            .text_size(px(12.))
            .p_2()
            .child("Settings")
    }
}
fn remove_button(idx: usize) -> Stateful<Div> {
    action(("remove", idx), "Remove", RED)
}
#[cfg(test)]
mod dashboard_tests {
    use super::{Dashboard, Kind, Target, remove_button};
    #[test]
    fn tunnel_actions_follow_confirmed_status() {
        use super::TunnelAction::*;
        for (status, action) in [
            (None, Connect),
            (Some("Contacting the VPN gateway…"), Cancel),
            (Some("Waiting for one-time code…"), Cancel),
            (Some(crate::openvpn::SPLIT_DNS), Stop),
            (Some("Recent handshake"), Stop),
            (Some("Stopping…"), Stopping),
        ] {
            assert_eq!(super::TunnelAction::for_status(status), action);
        }
    }
    #[test]
    fn old_keychain_scan_cannot_restore_a_forgotten_login() {
        let mut v = Dashboard {
            saved_generation: 2,
            reading_saved: true,
            ..Default::default()
        };
        assert!(!v.finish_saved(1, vec![Target::Imported(Kind::OpenVpn, "Old".into())]));
        assert!(v.reading_saved && v.saved.is_empty());
        assert!(v.finish_saved(2, vec![]));
        assert!(!v.reading_saved);
    }
    #[test]
    fn remove_button_builds_without_duplicate_hover() {
        let _button = remove_button(0);
    }
}
