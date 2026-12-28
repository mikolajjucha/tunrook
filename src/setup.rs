use super::*;

#[derive(Clone, Copy, Default, PartialEq)]
pub(super) enum Setup {
    #[default]
    Connections,
    Choose,
    Fortinet,
    Ipsec,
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
            Setup::Ipsec => ("FortiClient  /  IPsec VPN", Setup::Fortinet),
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
                        v.setup = Setup::Ipsec;
                        cx.notify();
                    }))
                )
                .child(
                    choice("ssl", "SSL", GREEN, "SSL VPN",
                        "Remote Gateway and an optional custom port")
                    .on_click(cx.listener(|v, _, _, cx| v.edit(None, cx)))
                )
                .child(help("SSL VPN connects in Tunrook. IPsec opens a guide for setting up FortiClient.")),
            Setup::Ipsec => panel
                .child(help("Tunrook cannot connect to FortiGate IPsec yet. Create an IPsec VPN in FortiClient."))
                .child(fact("Connection name", "A label for this connection"))
                .child(fact("Remote Gateway", "Server IP or hostname from IT"))
                .child(fact("Authentication", "Use the key and login from IT"))
                .child(help("Match the IKE version and Phase 1 / 2 settings in your instructions. Enter secrets only in FortiClient."))
                .child(
                    div().flex().pl(px(8.)).child(
                        action("forti-app","Open FortiClient ↗",BLUE)
                            .on_click(cx.listener(|v,_,_,cx| v.open_forticlient(cx)))
                    )
                ),
            _ => panel
                .child(
                    choice("forti","F",0xf4a097,"FortiClient / FortiGate","IPsec or SSL VPN")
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

    fn open_forticlient(&mut self, cx: &mut Context<Self>) {
        self.error = None;
        cx.spawn(async move |this, cx| {
            let opened = cx
                .background_executor()
                .spawn(async {
                    std::process::Command::new("/usr/bin/open")
                        .args(["-b", "com.fortinet.FortiClient"])
                        .status()
                        .is_ok_and(|s| s.success())
                })
                .await;
            if !opened {
                let _ = this.update(cx, |v, cx| {
                    if v.setup == Setup::Ipsec {
                        v.error = Some(
                            "Could not open FortiClient. Ask IT for the macOS installer.".into(),
                        );
                        cx.notify();
                    }
                });
            }
        })
        .detach();
        cx.notify();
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
fn fact(name: &'static str, value: &'static str) -> Div {
    div()
        .mx(px(14.))
        .h(px(26.))
        .flex()
        .items_center()
        .border_b_1()
        .border_color(rgb(LINE))
        .text_size(px(12.))
        .child(div().w(px(118.)).text_color(rgb(MUTED)).child(name))
        .child(value)
}
