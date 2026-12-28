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
struct Settings {
    servers: Vec<String>,
    domains: Vec<String>,
}
fn invalid() -> io::Error {
    io::Error::other("Invalid OpenVPN DNS options")
}
impl Settings {
    fn parse(options: impl IntoIterator<Item = String>) -> io::Result<Self> {
        let mut settings = Self::default();
        for option in options {
            let mut fields = option.split_ascii_whitespace();
            if fields.next() != Some("dhcp-option") {
                continue;
            }
            let list = match fields.next() {
                Some("DNS" | "DNS6") => &mut settings.servers,
                Some("DOMAIN" | "DOMAIN-SEARCH") => &mut settings.domains,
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
        settings.validate()?;
        Ok(settings)
    }
    fn validate(&self) -> io::Result<()> {
        if self.servers.len() > 8
            || self.domains.len() > 16
            || self.servers.iter().any(|a| !dns_address(a))
            || self.domains.iter().any(|d| !dns_domain(d))
        {
            return Err(invalid());
        }
        Ok(())
    }
}

// OpenVPN invokes this fixed hook synchronously before CONNECTED. No shell,
// profile commands or unfiltered environment are forwarded to the supervisor.
pub fn capture(socket: &Path) -> io::Result<()> {
    let mut options = std::env::vars_os()
        .filter_map(|(key, value)| {
            let n = key
                .to_str()?
                .strip_prefix("foreign_option_")?
                .parse::<u32>()
                .ok()?;
            Some((n, value.to_string_lossy().into_owned()))
        })
        .collect::<Vec<_>>();
    options.sort_by_key(|(n, _)| *n);
    let data = Settings::parse(options.into_iter().map(|(_, value)| value))
        .and_then(|s| Ok(serde_json::to_vec(&s)?))
        .unwrap_or_default();
    let sender = UnixDatagram::unbound()?;
    sender.set_nonblocking(true)?;
    sender.send_to(&data, socket)?;
    Ok(())
}
pub fn activate(socket: &UnixDatagram) -> io::Result<Option<Session>> {
    let mut buf = [0; 8192];
    // A previous attempt can run the hook but fail before CONNECTED.
    // Only the most recent datagram describes the current tunnel.
    socket.set_nonblocking(true)?;
    let mut len = socket.recv(&mut buf)?;
    loop {
        match socket.recv(&mut buf) {
            Ok(n) => len = n,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
            Err(e) => return Err(e),
        }
    }
    let settings: Settings = serde_json::from_slice(&buf[..len])?;
    settings.validate()?;
    if settings.servers.is_empty() {
        return Ok(None);
    }
    let data = serde_json::to_vec(&settings)?;
    let handle = unsafe { tunrook_dns_start(data.as_ptr(), data.len()) };
    NonNull::new(handle)
        .map(|p| Some(Session(p)))
        .ok_or_else(|| io::Error::other("macOS rejected VPN DNS"))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn validates_options() {
        let s = Settings::parse(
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
        assert_eq!(s.servers, ["10.1.1.1", "fd00::53"]);
        assert_eq!(s.domains, ["corp.test", "apps.test"]);
        for option in [
            "dhcp-option DNS invalid",
            "dhcp-option DOMAIN bad/name",
            "dhcp-option DNS ::",
            "dhcp-option DNS 10.0.0.1 extra",
        ] {
            assert!(Settings::parse([option.to_owned()]).is_err());
        }
    }
}
