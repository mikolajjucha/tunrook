use super::*;

#[derive(Clone, Copy, Default, PartialEq)]
pub(super) enum Setup {
    #[default]
    Connections,
    Choose,
    Fortinet,
}

fn icon(path: &'static str, color: &str) -> impl IntoElement {
    let source = format!(
        r#"<svg xmlns="http://www.w3.org/2000/svg" width="48" height="48" viewBox="0 0 24 24"><path d="{path}" fill="none" stroke="{color}" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round"/></svg>"#
    );
    img(std::sync::Arc::new(Image::from_bytes(
        ImageFormat::Svg,
        source.into_bytes(),
    )))
    .size(px(17.))
    .flex_none()
}
const SHIELD: &str = "M12 2 3.5 5.5V11Q4 18 12 22Q20 18 20.5 11V5.5Z M9 12l2 2 4-5";
const KEY: &str = "M10 14a6 6 0 1 1 2 2L6 22H2v-4z M17 7h.1";
const LOCK: &str =
    "M6 10V8a6 6 0 0 1 12 0v2 M5 10h14q1 0 1 1v9q0 1-1 1H5q-1 0-1-1v-9q0-1 1-1 M12 14v3";
const WORK: &str = "M3 8h18v13H3z M8 8V4h8v4 M3 13q9 3 18 0 M12 13v3";

fn choice(
    id: &'static str,
    symbol: &'static str,
    title: &'static str,
    detail: &'static str,
) -> Stateful<Div> {
    div()
        .id(id)
        .flex()
        .items_center()
        .gap(px(10.))
        .mx(px(7.))
        .px(px(9.))
        .h(px(34.))
        .rounded(px(7.))
        .cursor_pointer()
        .hover(|s| s.bg(rgb(0x2d3039)))
        .active(|s| s.bg(rgb(LINE)))
        .child(icon(symbol, "#b9c3d3"))
        .child(
            div()
                .flex_none()
                .font_weight(FontWeight::MEDIUM)
                .child(title),
        )
        .child(
            div()
                .flex_1()
                .min_w_0()
                .text_right()
                .truncate()
                .text_size(px(11.))
                .text_color(rgb(MUTED))
                .child(detail),
        )
        .child(icon("M10 6l6 6-6 6", "#828998"))
}

impl Dashboard {
    pub(super) fn setup_page(&self, cx: &mut Context<Self>) -> Stateful<Div> {
        let forti = self.setup == Setup::Fortinet;
        let bar = div()
            .flex()
            .items_center()
            .justify_between()
            .h(px(39.))
            .pl(px(16.))
            .pr(px(10.))
            .font_weight(FontWeight::SEMIBOLD)
            .text_size(px(15.))
            .child(if forti { "FortiGate" } else { "Add a VPN" })
            .when(forti || self.count() > 0 || self.unreadable, |s| {
                s.child(
                    action("back", if forti { "‹ Back" } else { "Cancel" }, MUTED).on_click(
                        cx.listener(move |v, _, _, cx| {
                            v.setup = if forti {
                                Setup::Choose
                            } else {
                                Setup::Connections
                            };
                            v.error = None;
                            cx.notify();
                        }),
                    ),
                )
            });
        let panel = div()
            .id(if forti { "fortigate" } else { "add-vpn" })
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .child(bar);
        if forti {
            return panel
                .child(
                    div()
                        .px(px(16.))
                        .py(px(8.))
                        .text_size(px(12.))
                        .text_color(rgb(MUTED))
                        .child("Match the VPN type in your setup instructions."),
                )
                .child(
                    choice("ipsec", KEY, "IPsec VPN", "IKEv2 · Pre-shared key + EAP")
                        .on_click(cx.listener(|v, _, _, cx| v.edit(Some(Kind::Ipsec), cx))),
                )
                .child(
                    choice("ssl", SHIELD, "SSL VPN", "Remote gateway + port")
                        .on_click(cx.listener(|v, _, _, cx| v.edit(None, cx))),
                )
                .child(
                    div()
                        .mx(px(16.))
                        .mt(px(12.))
                        .pt(px(12.))
                        .border_t_1()
                        .border_color(rgb(LINE))
                        .text_size(px(12.))
                        .text_color(rgb(MUTED))
                        .child(
                            "If your instructions mention Phase 1 and Phase 2, choose IPsec VPN.",
                        ),
                );
        }
        let import = div()
            .id("import-file")
            .mx(px(12.))
            .h(px(53.))
            .rounded(px(9.))
            .border_1()
            .border_color(rgb(0x365450))
            .bg(rgb(0x243633))
            .flex()
            .items_center()
            .px(px(13.))
            .gap(px(11.))
            .cursor_pointer()
            .hover(|s| s.bg(rgb(0x2a433f)))
            .active(|s| s.bg(rgb(0x35504b)))
            .drag_over::<ExternalPaths>(|s, _, _, _| {
                s.bg(rgb(0x33564f)).border_color(rgb(0x85d7c6))
            })
            .on_drop(
                cx.listener(|v, paths: &ExternalPaths, _, cx| match paths.paths() {
                    [path] => v.import(Some(path.clone()), cx),
                    _ => {
                        v.error = Some("Drop one .ovpn or .conf file at a time.".into());
                        cx.notify();
                    }
                }),
            )
            .on_click(cx.listener(|v, _, _, cx| v.import(None, cx)))
            .child(icon(
                "M12 2v13m-5-5 5 5 5-5 M3 14v5q0 2 2 2h14q2 0 2-2v-5",
                "#89e0cc",
            ))
            .child(
                div()
                    .flex_1()
                    .flex()
                    .flex_col()
                    .child(
                        div()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgb(0xa6ebdc))
                            .child("Import configuration"),
                    )
                    .child(
                        div()
                            .text_size(px(11.))
                            .text_color(rgb(0xb3c9c4))
                            .child("Choose or drop a .ovpn or .conf file"),
                    ),
            )
            .child(icon("M10 6l6 6-6 6", "#89e0cc"));
        panel
            .child(import)
            .child(
                div()
                    .h(px(27.))
                    .flex()
                    .items_end()
                    .px(px(16.))
                    .pb(px(2.))
                    .text_size(px(11.))
                    .text_color(rgb(MUTED))
                    .child("Set up manually"),
            )
            .child(
                choice("forti", SHIELD, "FortiGate", "FortiClient · IPsec or SSL").on_click(
                    cx.listener(|v, _, _, cx| {
                        v.setup = Setup::Fortinet;
                        v.error = None;
                        cx.notify();
                    }),
                ),
            )
            .child(
                choice("work", WORK, "Work VPN", "AnyConnect, GlobalProtect…")
                    .on_click(cx.listener(|v, _, _, cx| v.edit(None, cx))),
            )
            .child(
                choice("wg", KEY, "WireGuard", "Keys and peer")
                    .on_click(cx.listener(|v, _, _, cx| v.edit(Some(Kind::WireGuard), cx))),
            )
            .child(
                choice("ovpn", LOCK, "OpenVPN", "Server and certificates")
                    .on_click(cx.listener(|v, _, _, cx| v.edit(Some(Kind::OpenVpn), cx))),
            )
    }
}
