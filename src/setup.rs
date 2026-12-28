use super::*;

#[derive(Clone, Copy, Default, PartialEq)]
pub(super) enum Setup {
    #[default]
    Connections,
    Choose,
    Fortinet,
}

fn choice(
    id: &'static str,
    mark: &'static str,
    color: u32,
    title: &'static str,
    detail: &'static str,
) -> Stateful<Div> {
    div()
        .id(id)
        .flex()
        .items_center()
        .gap(px(11.))
        .px(px(13.))
        .h(px(48.))
        .flex_none()
        .cursor_pointer()
        .hover(|s| s.bg(rgb(0x2c2f37)))
        .active(|s| s.bg(rgb(LINE)))
        .child(
            div()
                .flex()
                .flex_none()
                .items_center()
                .justify_center()
                .size(px(29.))
                .rounded(px(8.))
                .bg(rgb(color).opacity(0.10))
                .text_color(rgb(color))
                .text_size(px(11.))
                .font_weight(FontWeight::SEMIBOLD)
                .child(mark),
        )
        .child(
            div()
                .flex_1()
                .min_w_0()
                .flex()
                .flex_col()
                .gap(px(2.))
                .child(div().font_weight(FontWeight::MEDIUM).child(title))
                .child(
                    div()
                        .text_size(px(11.))
                        .text_color(rgb(MUTED))
                        .truncate()
                        .child(detail),
                ),
        )
        .child(div().text_color(rgb(MUTED)).text_size(px(16.)).child("›"))
}

impl Dashboard {
    pub(super) fn setup_page(&self, cx: &mut Context<Self>) -> Stateful<Div> {
        let (title, back) = match self.setup {
            Setup::Fortinet => ("FortiClient  /  VPN type", Setup::Choose),
            _ => ("New VPN", Setup::Connections),
        };
        let panel = div()
            .id("setup")
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .child(
                heading(title).child(action("back", "‹ Back", BLUE).on_click(cx.listener(
                    move |v, _, _, cx| {
                        v.setup = back;
                        v.error = None;
                        cx.notify();
                    },
                ))),
            );
        match self.setup {
            Setup::Fortinet => panel
                .child(help("Which VPN type is listed in your instructions?"))
                .child(
                    choice("ipsec", "IP", AMBER, "IPsec VPN · IKEv2",
                        "Pre-shared key, EAP, Phase 1 and Phase 2")
                    .on_click(cx.listener(|v, _, _, cx| {
                        v.edit(Some(Kind::Ipsec),cx);
                    }))
                )
                .child(
                    choice("ssl", "SSL", GREEN, "SSL VPN",
                        "Remote Gateway and an optional custom port")
                    .on_click(cx.listener(|v, _, _, cx| v.edit(None, cx)))
                )
                .child(help("Choose IPsec if your instructions mention IKEv2 or a pre-shared key. No FortiClient installation is required.")),
            _ => panel
                .child(
                    choice("forti","F",0xf4a097,"FortiClient / FortiGate","IPsec · IKEv2 or SSL VPN")
                    .on_click(cx.listener(|v,_,_,cx|{
                        v.setup=Setup::Fortinet;
                        cx.notify();
                    }))
                )
                .child(
                    choice("work","OC",BLUE,"Other work VPN",
                        "AnyConnect, GlobalProtect, Pulse, Juniper, F5, Array")
                    .on_click(cx.listener(|v,_,_,cx|v.edit(None,cx)))
                )
                .child(
                    choice("wg","WG",GREEN,"WireGuard","Device keys and a peer address")
                    .on_click(cx.listener(|v,_,_,cx|v.edit(Some(Kind::WireGuard),cx)))
                )
                .child(
                    choice("ovpn","OV",AMBER,"OpenVPN","Server, certificates and DNS")
                    .on_click(cx.listener(|v,_,_,cx|v.edit(Some(Kind::OpenVpn),cx)))
                )
                .child(self.file_actions(cx))
        }
    }

    fn file_actions(&self, cx: &mut Context<Self>) -> Div {
        div()
            .px(px(9.))
            .flex()
            .items_center()
            .gap(px(6.))
            .h(px(34.))
            .border_t_1()
            .border_color(rgb(LINE))
            .child(
                div()
                    .pl(px(4.))
                    .flex_1()
                    .text_size(px(12.))
                    .text_color(rgb(MUTED))
                    .child("Have a file?"),
            )
            .child(
                action("conf", "Import .conf", BLUE)
                    .on_click(cx.listener(|v, _, _, cx| v.import(Kind::WireGuard, cx))),
            )
            .child(
                action("ovpn-import", "Import .ovpn", BLUE)
                    .on_click(cx.listener(|v, _, _, cx| v.import(Kind::OpenVpn, cx))),
            )
    }
}
fn help(text: &'static str) -> Div {
    div()
        .px(px(14.))
        .py(px(9.))
        .text_size(px(12.))
        .text_color(rgb(MUTED))
        .child(text)
}
