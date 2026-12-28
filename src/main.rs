mod macos;
mod openconnect;
use gpui::{prelude::*, *};
use macos::Profile;
use std::time::Duration;

#[derive(Default)]
struct Dashboard {
    gateways: Vec<openconnect::Gateway>,
    session: Option<openconnect::Session>,
    editing: bool,
    unreadable: bool,
    profiles: Option<Vec<Profile>>,
    error: Option<String>,
    read_error: Option<String>,
    loading: bool,
}

impl Dashboard {
    fn edit(&mut self, cx: &mut Context<Self>) {
        if self.session.is_some() {
            return;
        }
        if self.editing {
            return;
        }
        self.editing = true;
        unsafe extern "C" {
            fn show_form();
            fn poll_form() -> *const std::ffi::c_char;
        }
        // GPUI foreground tasks run on the AppKit thread. Copy before the next sheet.
        unsafe { show_form() };
        cx.spawn(async move |this, cx| {
            let result = loop {
                cx.background_executor()
                    .timer(Duration::from_millis(100))
                    .await;
                let ptr = unsafe { poll_form() };
                if !ptr.is_null() {
                    break openconnect::parse_form(
                        &unsafe { std::ffi::CStr::from_ptr(ptr) }.to_string_lossy(),
                    );
                }
            };
            let _ = this.update(cx, |view, cx| {
                view.editing = false;
                match result {
                    Ok(Some(g)) if !view.gateways.contains(&g) => {
                        let mut rows = view.gateways.clone();
                        rows.push(g);
                        view.persist(rows);
                    }
                    Err(e) => view.error = Some(e),
                    _ => {}
                }
                cx.activate(true);
                cx.notify();
            });
        })
        .detach();
        cx.notify();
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

    fn connections(&self, cx: &mut Context<Self>) -> Div {
        let mut section = div().mt_5().child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .mb_3()
                .child(div().font_weight(FontWeight::SEMIBOLD).child("OpenConnect"))
                .child(
                    div()
                        .id("new")
                        .text_sm()
                        .text_color(rgb(0x83dbc7))
                        .cursor_pointer()
                        .hover(|s| s.underline())
                        .when(self.session.is_some(), |el| el.opacity(0.45))
                        .child(if self.editing {
                            "Editing…"
                        } else {
                            "+ Add profile"
                        })
                        .when(!self.unreadable && self.session.is_none(), |el| {
                            el.on_click(cx.listener(|view, _, _, cx| view.edit(cx)))
                        }),
                ),
        );
        if self.unreadable {
            return section.child("Could not read profiles.json. Saving disabled.");
        }
        if openconnect::binary().is_none() {
            return section.child("Install OpenConnect with brew install openconnect.");
        }
        if self.gateways.is_empty() {
            return section.child(
                div()
                    .rounded_lg()
                    .p_4()
                    .bg(rgb(0x1d2a39))
                    .child("Add a VPN gateway")
                    .child(
                        div()
                            .mt_1()
                            .text_sm()
                            .text_color(rgb(0xb3c3d6))
                            .child("Choose a protocol, then sign in when you connect."),
                    ),
            );
        }
        for (i, g) in self.gateways.iter().enumerate() {
            let gateway = g.clone();
            let active = self.session.as_ref().is_some_and(|s| s.gateway == *g);
            let mut row = div()
                .flex()
                .mb_2()
                .items_center()
                .gap_3()
                .rounded_lg()
                .bg(rgb(0x1d2a39))
                .p_4()
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .child(div().truncate().child(g.address.clone()))
                        .child(
                            div()
                                .text_sm()
                                .text_color(rgb(0xb3c3d6))
                                .mt_1()
                                .child(g.label()),
                        ),
                );
            if !active {
                row = row.child(
                    div()
                        .id(("remove", i))
                        .cursor_pointer()
                        .text_sm()
                        .text_color(rgb(0xb3c3d6))
                        .hover(|s| s.underline())
                        .child("Remove")
                        .on_click(cx.listener(move |view, _, _, cx| {
                            let mut rows = view.gateways.clone();
                            rows.remove(i);
                            view.persist(rows);
                            cx.notify();
                        })),
                );
            }
            if self.session.is_none() || active {
                row = row.child(
                    div()
                        .id(("oc", i))
                        .cursor_pointer()
                        .rounded_md()
                        .px_4()
                        .py_2()
                        .text_sm()
                        .text_color(rgb(0x102732))
                        .bg(rgb(0x83dbc7))
                        .hover(|s| s.bg(rgb(0xa6ecdc)))
                        .child(if active { "Stop" } else { "Connect" })
                        .on_click(cx.listener(move |view, _, _, cx| {
                            view.error = None;
                            if let Some(session) = view.session.as_mut() {
                                if let Err(e) = session.stop() {
                                    view.error = Some(e.to_string());
                                }
                            } else {
                                match openconnect::Session::start(gateway.clone()) {
                                    Ok(s) => view.session = Some(s),
                                    Err(e) => view.error = Some(e.to_string()),
                                }
                            }
                            cx.notify();
                        })),
                );
            }
            section = section.child(row);
        }
        section.child(
            div()
                .text_sm()
                .text_color(rgb(0xb3c3d6))
                .child(match &self.session {
                    Some(session) => session.status,
                    None => "Closing Tunrook disconnects your OpenConnect session.",
                }),
        )
    }

    fn refresh(&mut self, action: Option<Profile>, cx: &mut Context<Self>) {
        if self.loading {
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
                view.read_error = None;
                if let Some(result) = result {
                    view.error = result.err();
                }
                view.profiles = Some(match list {
                    Ok(rows) => rows,
                    Err(error) => {
                        view.read_error = Some(error);
                        vec![]
                    }
                });
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    fn new(cx: &mut Context<Self>) -> Self {
        let mut view = Self::default();
        match openconnect::load() {
            Ok(rows) => view.gateways = rows,
            Err(_) => view.unreadable = true,
        }
        view.refresh(None, cx);
        cx.spawn(async move |this, cx| {
            let mut tick = 0;
            loop {
                cx.background_executor()
                    .timer(Duration::from_millis(250))
                    .await;
                tick = (tick + 1) % 12;
                if this
                    .update(cx, |view, cx| {
                        if let Some(session) = view.session.as_mut() {
                            let old = session.status;
                            match session.poll() {
                                Ok(true) if session.status == old => {}
                                Ok(true) => cx.notify(),
                                Ok(false) => {
                                    view.session = None;
                                    cx.notify();
                                }
                                Err(e) => {
                                    view.error = Some(e.to_string());
                                    view.session = None;
                                    cx.notify();
                                }
                            }
                        }
                        if tick == 0 {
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

impl Render for Dashboard {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        const SETTINGS: &str =
            "x-apple.systempreferences:com.apple.NetworkExtensionSettingsUI.NESettingsUIExtension";
        let mut panel = div()
            .id("panel")
            .size_full()
            .overflow_y_scroll()
            .bg(rgb(0x101822))
            .text_color(rgb(0xf1f6fc))
            .p_6()
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(img(logo()).size(px(44.)))
                            .text_2xl()
                            .font_weight(FontWeight::BOLD)
                            .child("Tunrook"),
                    )
                    .child(
                        div()
                            .id("settings")
                            .text_sm()
                            .text_color(rgb(0x83dbc7))
                            .cursor_pointer()
                            .hover(|s| s.underline())
                            .child("VPN settings")
                            .on_click(|_, _, cx| cx.open_url(SETTINGS)),
                    ),
            )
            .child(self.connections(cx));
        if let Some(error) = self.error.clone() {
            panel = panel.child(
                div()
                    .id("error")
                    .mt_3()
                    .text_sm()
                    .text_color(rgb(0xffb79d))
                    .cursor_pointer()
                    .child(format!("{error}   Dismiss"))
                    .on_click(cx.listener(|view, _, _, cx| {
                        view.error = None;
                        cx.notify();
                    })),
            );
        }
        panel = panel.child(
            div()
                .mt_6()
                .mb_3()
                .text_sm()
                .text_color(rgb(0x9caec2))
                .child("macOS VPN profiles"),
        );
        if let Some(error) = self.read_error.clone() {
            return panel.child(div().text_color(rgb(0xffb79d)).child(error));
        }
        let Some(rows) = &self.profiles else {
            return panel.child("Reading profiles…");
        };
        if rows.is_empty() && self.error.is_none() {
            return panel.child("Add a profile in VPN settings to get started.");
        }
        for (i, p) in rows.iter().enumerate() {
            let color = if p.state == "Connected" {
                0x80e0ba
            } else {
                0xb3c3d6
            };
            let mut row = div()
                .mb_2()
                .flex()
                .items_center()
                .justify_between()
                .gap_3()
                .rounded_lg()
                .p_4()
                .bg(rgb(0x1d2a39))
                .child(
                    div()
                        .min_w_0()
                        .child(
                            div()
                                .truncate()
                                .font_weight(FontWeight::MEDIUM)
                                .child(p.name.clone()),
                        )
                        .child(
                            div()
                                .mt_1()
                                .text_sm()
                                .text_color(rgb(color))
                                .child(p.state.clone()),
                        ),
                );
            if let Some((label, _)) = p.action() {
                let profile = p.clone();
                row = row.child(
                    div()
                        .id(("action", i))
                        .flex_none()
                        .rounded_md()
                        .px_4()
                        .py_2()
                        .text_sm()
                        .bg(rgb(0x83dbc7))
                        .text_color(rgb(0x102732))
                        .child(label)
                        .when(!self.loading, |el| {
                            el.cursor_pointer().hover(|s| s.bg(rgb(0xa6ecdc))).on_click(
                                cx.listener(move |view, _, _, cx| {
                                    view.refresh(Some(profile.clone()), cx)
                                }),
                            )
                        })
                        .when(self.loading, |el| el.opacity(0.5)),
                );
            }
            panel = panel.child(row);
        }
        panel
    }
}

fn main() {
    gpui_platform::application().run(|cx| {
        cx.on_window_closed(|cx, _| cx.quit()).detach();
        let bounds = Bounds::centered(None, size(px(540.), px(460.)), cx);
        cx.open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                window_min_size: Some(size(px(460.), px(340.))),
                ..Default::default()
            },
            |window, cx| {
                window.set_window_title("Tunrook");
                cx.new(Dashboard::new)
            },
        )
        .detach_and_log_err(cx);
        cx.activate(true);
    });
}
