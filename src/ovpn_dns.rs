use crate::ovpn_config::{dns_address, dns_domain};
use serde::{Deserialize, Serialize};
use std::{ffi::c_void, io, os::unix::net::UnixDatagram, path::Path, ptr::NonNull};

unsafe extern "C" {
    fn tunrook_dns_start(data: *const u8, len: usize) -> *mut c_void;
    fn tunrook_dns_stop(store: *mut c_void);
}
pub struct Session(NonNull<c_void>);
impl Drop for Session {
    fn drop(&mut self) {
        unsafe { tunrook_dns_stop(self.0.as_ptr()) }
    }
}

#[derive(Default, Serialize, Deserialize)]
struct Group {
    servers: Vec<String>,
    routes: Vec<String>,
}
#[derive(Default, Serialize, Deserialize)]
struct Settings {
    groups: Vec<Group>,
    domains: Vec<String>,
}
fn invalid() -> io::Error {
    io::Error::other("Invalid OpenVPN DNS options")
}
impl Settings {
    // OpenVPN 2.7 presents the effective server groups in priority order,
    // with addresses and resolve domains indexed independently per group.
    fn modern(vars: Vec<(String, String)>) -> io::Result<Self> {
        use std::collections::BTreeMap;
        let mut groups = BTreeMap::<u16, Group>::new();
        let mut domains = Vec::new();
        let mut entries = Vec::new();
        for (key, value) in vars {
            if (key.ends_with("_dnssec") && matches!(value.as_str(), "no" | "optional"))
                || (key.ends_with("_transport") && value == "plain")
            {
                continue;
            }
            let (field, index) = key.rsplit_once('_').ok_or_else(invalid)?;
            let index = index.parse::<u16>().map_err(|_| invalid())?;
            entries.push((index, field.to_owned(), value));
        }
        entries.sort_by_key(|e| e.0);
        for (_, field, value) in entries {
            if field == "dns_search_domain" {
                domains.push(value);
                continue;
            }
            let (number, attr) = field
                .strip_prefix("dns_server_")
                .and_then(|v| v.split_once('_'))
                .ok_or_else(invalid)?;
            let group = groups
                .entry(number.parse().map_err(|_| invalid())?)
                .or_default();
            match attr {
                "address" => group.servers.push(value),
                "resolve_domain" => group.routes.push(value),
                "port" if value == "53" => {}
                _ => return Err(invalid()),
            }
        }
        let settings = Self {
            groups: groups.into_values().collect(),
            domains,
        };
        settings.validate()?;
        Ok(settings)
    }
    fn legacy(options: impl IntoIterator<Item = String>) -> io::Result<Self> {
        let mut group = Group::default();
        let mut domains = Vec::new();
        for opt in options {
            let mut fields = opt.split_ascii_whitespace();
            if fields.next() != Some("dhcp-option") {
                continue;
            }
            let list = match fields.next() {
                Some("DNS" | "DNS6") => &mut group.servers,
                Some("DOMAIN" | "DOMAIN-SEARCH") => &mut domains,
                _ => continue,
            };
            let value = fields.next().ok_or_else(invalid)?.to_owned();
            if fields.next().is_some() {
                return Err(invalid());
            }
            if !list.contains(&value) {
                list.push(value);
            }
        }
        let groups = if group.servers.is_empty() {
            vec![]
        } else {
            vec![group]
        };
        let result = Self { groups, domains };
        result.validate()?;
        Ok(result)
    }
    fn validate(&self) -> io::Result<()> {
        if self.groups.len() > 16
            || self.domains.len() > 16
            || self.domains.iter().any(|v| !dns_domain(v))
            || self.groups.iter().any(|g| {
                g.servers.is_empty()
                    || g.servers.len() > 8
                    || g.routes.len() > 16
                    || g.servers.iter().any(|v| !dns_address(v))
                    || g.routes.iter().any(|v| !dns_domain(v))
            })
        {
            return Err(invalid());
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
enum Event {
    Dns(Settings),
    Up(Settings),
    Invalid,
}
fn event() -> io::Result<Event> {
    let vars = std::env::vars_os()
        .filter_map(|(k, v)| Some((k.into_string().ok()?, v.to_string_lossy().into_owned())));
    match std::env::var("script_type").as_deref() {
        Ok("dns-up") => Settings::modern(
            vars.filter(|(k, _)| {
                k.starts_with("dns_server_") || k.starts_with("dns_search_domain_")
            })
            .collect(),
        )
        .map(Event::Dns),
        Ok("up") => {
            let mut options = vars
                .filter_map(|(k, v)| {
                    Some((k.strip_prefix("foreign_option_")?.parse::<u32>().ok()?, v))
                })
                .collect::<Vec<_>>();
            options.sort_by_key(|v| v.0);
            Settings::legacy(options.into_iter().map(|(_, v)| v)).map(Event::Up)
        }
        _ => Err(invalid()),
    }
}
pub fn capture(socket: &Path) -> io::Result<()> {
    if std::env::var("script_type").as_deref() == Ok("dns-down") {
        return Ok(());
    }
    let data = serde_json::to_vec(&event().unwrap_or(Event::Invalid))?;
    let sender = UnixDatagram::unbound()?;
    sender.set_nonblocking(true)?;
    if let Err(e) = sender.send_to(&data, socket) {
        sender.send_to(br#""Invalid""#, socket)?;
        return Err(e);
    }
    Ok(())
}

// The DNS hook precedes up and is omitted when no DNS was supplied. The
// regular up hook marks a complete attempt and carries pre-2.7 options.
fn receive(socket: &UnixDatagram) -> io::Result<Settings> {
    socket.set_nonblocking(true)?;
    let mut buf = [0; 8192];
    let mut pending = None;
    let mut complete = None;
    loop {
        let len = match socket.recv(&mut buf) {
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
            Err(e) => return Err(e),
        };
        match serde_json::from_slice(&buf[..len])? {
            Event::Invalid => return Err(invalid()),
            Event::Dns(s) => pending = Some(s),
            Event::Up(legacy) => complete = Some(pending.take().unwrap_or(legacy)),
        }
    }
    if pending.is_some() {
        return Err(invalid());
    }
    let settings = complete.ok_or_else(invalid)?;
    settings.validate()?;
    Ok(settings)
}

pub fn activate(
    socket: &UnixDatagram,
    requires_routes: bool,
) -> io::Result<Option<(Vec<Session>, bool)>> {
    let settings = receive(socket)?;
    let split = settings.groups.iter().any(|g| !g.routes.is_empty());
    if requires_routes && !split {
        return Err(invalid());
    }
    if settings.groups.is_empty() {
        return Ok(None);
    }
    let mut sessions = Vec::new();
    for (i, group) in settings.groups.iter().enumerate() {
        let data = serde_json::to_vec(&serde_json::json!({
            "servers":group.servers,"routes":group.routes,
            "domains":if i==0{settings.domains.as_slice()}else{&[]},
            "order":i+1
        }))?;
        let handle = unsafe { tunrook_dns_start(data.as_ptr(), data.len()) };
        sessions.push(Session(
            NonNull::new(handle).ok_or_else(|| io::Error::other("macOS rejected VPN DNS"))?,
        ));
    }
    Ok(Some((sessions, split)))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn keeps_per_server_routes_and_priority() {
        let settings = Settings::modern(
            [
                ("dns_server_2_address_1", "fd00::53"),
                ("dns_server_1_resolve_domain_2", "apps.test"),
                ("dns_server_1_address_1", "10.0.0.53"),
                ("dns_search_domain_1", "short.test"),
                ("dns_server_1_resolve_domain_1", "corp.test"),
            ]
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .into(),
        )
        .unwrap();
        assert_eq!(settings.groups[0].routes, ["corp.test", "apps.test"]);
        assert_eq!(settings.groups[0].servers, ["10.0.0.53"]);
        assert_eq!(settings.groups[1].servers, ["fd00::53"]);
        assert!(settings.groups[1].routes.is_empty());
        assert_eq!(settings.domains, ["short.test"]);
    }
    #[test]
    fn rejects_invalid_or_incomplete_scopes() {
        for value in [
            "",
            "*.test",
            "corp..test",
            "corp.test other",
            "/",
            "-corp.test",
        ] {
            assert!(
                Settings::modern(vec![
                    ("dns_server_1_address_1".into(), "10.0.0.53".into()),
                    ("dns_server_1_resolve_domain_1".into(), value.into())
                ])
                .is_err()
            );
        }
        assert!(
            Settings::modern(vec![(
                "dns_server_1_resolve_domain_1".into(),
                "corp.test".into()
            )])
            .is_err()
        );
        let (sender, socket) = UnixDatagram::pair().unwrap();
        sender
            .send(br#"{"Up":{"groups":[],"domains":[]}}"#)
            .unwrap();
        assert!(activate(&socket, true).is_err());
    }
    #[test]
    fn reconnect_does_not_inherit_the_previous_dns_hook() {
        let (sender, socket) = UnixDatagram::pair().unwrap();
        sender.send(br#"{"Dns":{"groups":[{"servers":["10.1.1.1"],"routes":["corp.test"]}],"domains":[]}}"#).unwrap();
        for _ in 0..2 {
            sender
                .send(br#"{"Up":{"groups":[],"domains":[]}}"#)
                .unwrap();
        }
        assert!(receive(&socket).unwrap().groups.is_empty());
    }
    #[test]
    fn validates_options() {
        let s = Settings::legacy(
            [
                "dhcp-option DNS 10.1.1.1",
                "dhcp-option DNS6 fd00::53",
                "dhcp-option DOMAIN corp.test",
                "dhcp-option DOMAIN-SEARCH apps.test",
                "dhcp-option DNS 10.1.1.1",
                "dhcp-option WINS ignored",
            ]
            .map(String::from),
        )
        .unwrap();
        assert_eq!(s.groups[0].servers, ["10.1.1.1", "fd00::53"]);
        assert_eq!(s.domains, ["corp.test", "apps.test"]);
        for option in [
            "dhcp-option DNS invalid",
            "dhcp-option DOMAIN bad/name",
            "dhcp-option DNS ::",
            "dhcp-option DNS 10.0.0.1 extra",
        ] {
            assert!(Settings::legacy([option.to_owned()]).is_err());
        }
    }
}
