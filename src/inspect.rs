use crate::{ACCENT, Dashboard, MUTED, action, editor, heading};
use gpui::{prelude::*, *};
use std::{
    net::{TcpStream, ToSocketAddrs},
    process::Command,
    time::Duration,
};
#[derive(Default)]
pub struct Inspector {
    pub open: bool,
    generation: u64,
    pub interface: String,
    pub routes: Vec<String>,
    pub dns: Vec<String>,
    pub result: Option<String>,
}
impl Inspector {
    pub fn close(&mut self) {
        *self = Self {
            generation: self.generation + 1,
            ..Self::default()
        };
    }
}
fn lines(tool: &str, args: &[&str]) -> String {
    Command::new(tool)
        .args(args)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default()
}
fn routes(table: &str, device: &str) -> Vec<String> {
    table
        .lines()
        .filter_map(|line| {
            let mut cols = line.split_ascii_whitespace();
            let destination = cols.next()?;
            (cols.nth(2) == Some(device)).then(|| destination.to_owned())
        })
        .take(128)
        .collect()
}
fn resolvers(data: &str) -> Vec<String> {
    let mut list = vec![];
    for block in data.split("resolver #") {
        let mut suffix = "Default";
        for line in block.lines() {
            let Some((key, value)) = line.split_once(" : ") else {
                continue;
            };
            if key.trim() == "domain" {
                suffix = value.trim();
            }
            if key.trim().starts_with("nameserver[") {
                let entry = format!("{suffix}  ·  {}", value.trim());
                if !list.contains(&entry) {
                    list.push(entry);
                }
            }
        }
        if list.len() >= 64 {
            break;
        }
    }
    list
}
pub fn endpoint(host: &str, port: &str) -> Result<(String, u16), String> {
    let host = host.trim();
    if !crate::wg_config::hostname(host) && host.parse::<std::net::IpAddr>().is_err() {
        return Err("Enter a hostname or IP address.".into());
    }
    let port = port
        .trim()
        .parse::<u16>()
        .ok()
        .filter(|v| *v != 0)
        .ok_or("Enter a port from 1 to 65535.")?;
    Ok((host.to_owned(), port))
}
pub fn reachable(host: &str, port: u16) -> Option<bool> {
    Some(
        (host, port)
            .to_socket_addrs()
            .ok()?
            .take(4)
            .any(|a| TcpStream::connect_timeout(&a, Duration::from_secs(2)).is_ok()),
    )
}
fn probe(host: &str, port: u16) -> String {
    match reachable(host, port) {
        None => "Could not resolve this name.".into(),
        Some(true) => format!("TCP {port} reachable"),
        Some(false) => format!("TCP {port} unreachable. Check the port and routes."),
    }
}
impl Dashboard {
    pub fn inspect(&mut self, cx: &mut Context<Self>) {
        let Some(device) = self.desktop.interface() else {
            return;
        };
        self.inspector.close();
        self.inspector.open = true;
        self.inspector.interface = device.clone();
        let generation = self.inspector.generation;
        cx.notify();
        cx.spawn(async move |this, cx| {
            let routes_task = cx
                .background_executor()
                .spawn(async move { routes(&lines("/usr/sbin/netstat", &["-rn"]), &device) });
            let dns_task = cx
                .background_executor()
                .spawn(async { resolvers(&lines("/usr/sbin/scutil", &["--dns"])) });
            let (routes, dns) = (routes_task.await, dns_task.await);
            let _ = this.update(cx, |v, cx| {
                if v.inspector.generation == generation {
                    v.inspector.routes = routes;
                    v.inspector.dns = dns;
                    cx.notify();
                }
            });
        })
        .detach();
    }
    fn test_host(&mut self, cx: &mut Context<Self>) {
        if self.editing
            || self.inspector.result.as_deref() == Some("Testing…")
            || self.desktop.interface().is_none()
        {
            return;
        }
        self.editing = true;
        let generation = self.inspector.generation;
        let form = serde_json::json!({
            "title":"Test a service","action":"Test",
            "info":"Tests a TCP connection using macOS routing. Success confirms reachability. It does not identify the network path or send login details.",
            "controls":[["text","host","Host or IP address","intranet.example.com",""],["text","port","TCP port","443","443"]]
        });
        cx.spawn(async move |this, cx| {
            let input = editor::panel(form, cx, |fields| {
                endpoint(&fields["host"], &fields["port"])
            })
            .await;
            let valid = this
                .update(cx, |v, cx| {
                    v.editing = false;
                    let active =
                        generation == v.inspector.generation && v.desktop.interface().is_some();
                    if active && input.is_some() {
                        v.inspector.result = Some("Testing…".into());
                    }
                    cx.notify();
                    active
                })
                .unwrap_or(false);
            if valid && let Some((host, port)) = input {
                let result = cx
                    .background_executor()
                    .spawn(async move { probe(&host, port) })
                    .await;
                let _ = this.update(cx, |v, cx| {
                    if generation == v.inspector.generation {
                        v.inspector.result = Some(result);
                        cx.notify();
                    }
                });
            }
        })
        .detach();
    }
    fn traffic_row(&self) -> Div {
        let row = div()
            .flex()
            .flex_none()
            .items_center()
            .justify_between()
            .px(px(crate::EDGE))
            .h(px(26.))
            .gap_2()
            .text_size(px(11.))
            .text_color(rgb(MUTED))
            .child("Up + down");
        let Some((rate, bars)) = self.desktop.chart() else {
            return row.child(if self.desktop.sampling_traffic() {
                "Measuring…"
            } else {
                "Rate unavailable"
            });
        };
        let graph = div()
            .flex()
            .flex_1()
            .min_w_0()
            .items_end()
            .gap(px(2.))
            .h(px(20.))
            .children((0..32 - bars.len()).map(|_| div().flex_1()))
            .children(bars.into_iter().map(|value| {
                div()
                    .flex_1()
                    .rounded(px(1.5))
                    .h(px(f32::from(value.max(2))))
                    .when(value > 0, |s| s.bg(rgb(ACCENT)))
            }));
        row.child(graph).child(
            div()
                .w(px(90.))
                .text_right()
                .font_family("Menlo")
                .text_color(rgb(ACCENT))
                .child(rate),
        )
    }
    pub fn inspect_page(&self, cx: &mut Context<Self>) -> AnyElement {
        let info = &self.inspector;
        let mut page = div()
            .id("inspect-page")
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .text_size(px(12.))
            .child(
                heading("Connection").child(
                    div()
                        .flex()
                        .child(
                            action("test-service", "Test host", ACCENT)
                                .on_click(cx.listener(|v, _, _, cx| v.test_host(cx))),
                        )
                        .child(
                            action("refresh-network", "Refresh", MUTED)
                                .on_click(cx.listener(|v, _, _, cx| v.inspect(cx))),
                        )
                        .child(
                            action("close-network", "Done", ACCENT).on_click(cx.listener(
                                |v, _, _, cx| {
                                    v.inspector.close();
                                    cx.notify();
                                },
                            )),
                        ),
                ),
            )
            .child(
                div().px_3().pt_1().text_color(rgb(MUTED)).child(
                    match self
                        .desktop
                        .detail
                        .as_ref()
                        .filter(|d| !d.address.is_empty())
                    {
                        Some(d) => format!("{} · {}", info.interface, d.address),
                        None => info.interface.clone(),
                    },
                ),
            )
            .when_some(self.desktop.detail.as_ref(), |s, d| {
                s.child(crate::metrics(d)).child(self.traffic_row())
            });
        if let Some(result) = &info.result {
            page = page.child(
                div()
                    .px_3()
                    .py_1()
                    .text_color(rgb(ACCENT))
                    .child(result.clone()),
            );
        }
        for (title, rows) in [
            ("Interface routes", &info.routes),
            ("System DNS · all networks", &info.dns),
        ] {
            page = page.child(crate::section_label(title).pt_1());
            if rows.is_empty() {
                page = page.child(
                    div()
                        .px_3()
                        .py_1()
                        .text_color(rgb(MUTED))
                        .child("No matching entries."),
                );
            }
            for row in rows {
                page = page.child(
                    div()
                        .px_3()
                        .font_family("Menlo")
                        .text_size(px(11.))
                        .child(row.clone()),
                );
            }
        }
        page.into_any_element()
    }
}
#[cfg(test)]
mod tests {
    use super::{probe, resolvers, routes};
    #[test]
    fn scope_network_data() {
        assert_eq!(
            routes(
                "default a UG en0\n10/8 b UG utun2\n10/8 c UG utun20",
                "utun2"
            ),
            ["10/8"]
        );
        assert_eq!(
            resolvers(
                "resolver #1\n domain : corp.test\n nameserver[0] : 10.1.1.1\nresolver #2\n nameserver[0] : ::1"
            ),
            ["corp.test  ·  10.1.1.1", "Default  ·  ::1"]
        );
    }
    #[test]
    fn test_loopback_service() {
        let socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = socket.local_addr().unwrap().port();
        assert_eq!(probe("127.0.0.1", port), format!("TCP {port} reachable"));
    }
}
