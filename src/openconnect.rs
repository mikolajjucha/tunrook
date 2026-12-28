use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::{self, Read},
    os::unix::{fs::DirBuilderExt, net::UnixStream},
    path::PathBuf,
    time::Duration,
};

pub(super) const PROTOCOLS: [(&str, &str); 7] = [
    ("anyconnect", "AnyConnect"),
    ("gp", "GlobalProtect"),
    ("fortinet", "FortiGate SSL"),
    ("pulse", "Pulse Secure"),
    ("nc", "Juniper"),
    ("f5", "F5 BIG-IP"),
    ("array", "Array"),
];

pub fn binary() -> Option<std::path::PathBuf> {
    crate::runtime::tool(
        "openconnect",
        &[
            "/opt/homebrew/bin/openconnect",
            "/usr/local/bin/openconnect",
        ],
    )
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Gateway {
    pub address: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    pub(super) protocol: String,
}

impl Gateway {
    pub fn login_id(&self) -> String {
        format!("oc:{}:{}", self.protocol, self.address)
    }
    pub fn display_name(&self) -> &str {
        if self.name.is_empty() {
            &self.address
        } else {
            &self.name
        }
    }
    pub fn same_endpoint(&self, other: &Self) -> bool {
        self.address == other.address && self.protocol == other.protocol
    }
    pub fn label(&self) -> &'static str {
        PROTOCOLS
            .iter()
            .find(|p| p.0 == self.protocol)
            .map_or("Unknown", |p| p.1)
    }
    pub(super) fn new(protocol: &str, input: &str) -> Result<Self, String> {
        let address = input
            .trim()
            .strip_prefix("https://")
            .unwrap_or(input.trim());
        let invalid = "Enter an HTTPS gateway without credentials, query or fragment.";
        if address.is_empty()
            || address.contains("://")
            || address.starts_with(['-', '/'])
            || address.contains(['@', '?', '#', '\\'])
            || address.chars().any(|c| c.is_control() || c.is_whitespace())
        {
            return Err(invalid.into());
        }
        let url = url::Url::parse(&format!("https://{address}")).map_err(|_| invalid)?;
        if url.host().is_none()
            || url.port() == Some(0)
            || !PROTOCOLS.iter().any(|p| p.0 == protocol)
        {
            return Err(invalid.into());
        }
        Ok(Self {
            name: String::new(),
            address: url.as_str()["https://".len()..]
                .trim_end_matches('/')
                .into(),
            protocol: protocol.into(),
        })
    }
}

pub fn parse_form(text: &str) -> Result<Option<Gateway>, String> {
    if text.is_empty() {
        return Ok(None);
    }
    let (index, addr) = text
        .split_once('\n')
        .ok_or("Could not open the profile editor.")?;
    let protocol = index
        .parse::<usize>()
        .ok()
        .and_then(|i| PROTOCOLS.get(i))
        .ok_or("Unknown protocol")?;
    Gateway::new(protocol.0, addr).map(Some)
}

fn storage() -> io::Result<PathBuf> {
    let dir = std::env::home_dir()
        .ok_or(io::ErrorKind::NotFound)?
        .join("Library/Application Support/Tunrook");
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir)?;
    Ok(dir.join("profiles.json"))
}
pub fn load() -> io::Result<Vec<Gateway>> {
    match fs::read(storage()?) {
        Ok(bytes) => Ok(serde_json::from_slice(&bytes)?),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(vec![]),
        Err(e) => Err(e),
    }
}
pub fn save(rows: &[Gateway]) -> io::Result<()> {
    let path = storage()?;
    let mut tmp = tempfile::NamedTempFile::new_in(path.parent().unwrap())?;
    serde_json::to_writer(&mut tmp, rows)?;
    tmp.persist(path)?;
    Ok(())
}

use std::{
    ffi::{CString, c_char, c_void},
    os::fd::AsRawFd,
    sync::mpsc,
    thread,
};

unsafe extern "C" {
    fn authenticate(
        protocol: *const c_char,
        url: *const c_char,
        cancel: i32,
        status: extern "C" fn(*const c_void, i32),
        context: *const c_void,
        credential: *mut c_void,
        out: *mut *mut c_void,
    ) -> i32;
    fn send_login(login: *mut c_void, fd: i32, protocol: *const c_char) -> i32;
    fn release_login(login: *mut c_void);
}
struct Login(*mut c_void);
impl Drop for Login {
    fn drop(&mut self) {
        unsafe { release_login(self.0) }
    }
}

pub const EXTERNAL: &str = "Complete sign-in in your browser. Select Stop here to cancel.";
pub const EMBEDDED: &str = "Complete sign-in in the Tunrook browser window.";
pub(super) extern "C" fn auth_status(context: *const c_void, stage: i32) {
    // authenticate borrows this sender only for the synchronous login call.
    let tx = unsafe { &*context.cast::<mpsc::Sender<&'static str>>() };
    let _ = tx.send(match stage {
        1 => EXTERNAL,
        2 => EMBEDDED,
        _ => "Signing in…",
    });
}

pub fn connect(
    gateway: Gateway,
    mut cancel: UnixStream,
    tx: mpsc::Sender<&'static str>,
    report: mpsc::Sender<crate::desktop::Sample>,
) -> io::Result<()> {
    let checked = Gateway::new(&gateway.protocol, &gateway.address).map_err(io::Error::other)?;
    let id = checked.login_id();
    let entry = crate::credentials::Entry::new(&id, id.as_bytes());
    let protocol = CString::new(checked.protocol)?;
    let url = CString::new(format!("https://{}", checked.address))?;
    let mut raw = std::ptr::null_mut();
    let _ = tx.send("Signing in · waiting for the VPN gateway…");
    // All libopenconnect state stays on this thread. AppKit only borrows a form
    // while the synchronous callback waits for inline sign-in to finish.
    let result = unsafe {
        authenticate(
            protocol.as_ptr(),
            url.as_ptr(),
            cancel.as_raw_fd(),
            auth_status,
            std::ptr::from_ref(&tx).cast(),
            entry.0,
            &mut raw,
        )
    };
    match result {
        0 if !raw.is_null() => {}
        1 => return Ok(()),
        8 => return Err(io::Error::other(crate::credentials::WARNING)),
        2 => {
            return Err(io::Error::other(
                "The gateway certificate could not be verified.",
            ));
        }
        3 => {
            return Err(io::Error::other(
                "This sign-in method is not supported yet.",
            ));
        }
        6 => {
            return Err(io::Error::other(
                "Cannot open the SSO page. Check the browser and the HTTPS sign-in address.",
            ));
        }
        7 => {
            return Err(io::Error::other(
                "Browser sign-in failed. Check the sign-in page and try again.",
            ));
        }
        4 => {
            return Err(io::Error::other(
                "OpenConnect is unavailable. Check your Homebrew installation.",
            ));
        }
        _ => {
            return Err(io::Error::other(
                "Sign-in failed. Check your gateway, protocol and credentials.",
            ));
        }
    }
    let login = Login(raw);
    cancel.set_nonblocking(true)?;
    let mut cancelled =
        || !matches!(cancel.read(&mut [0]),Err(e) if e.kind()==io::ErrorKind::WouldBlock);
    if cancelled() {
        return Ok(());
    }
    let mut stream =
        crate::session::authorize(crate::session::Helper::OpenConnect, &mut cancelled, &tx)?;
    if unsafe { send_login(login.0, stream.as_raw_fd(), protocol.as_ptr()) } != 0 {
        return Err(io::Error::other("Could not transfer the VPN session."));
    }
    drop(login);
    let _ = tx.send("Establishing the tunnel…");
    stream.set_read_timeout(Some(Duration::from_millis(250)))?;
    loop {
        if cancelled() {
            return Ok(());
        }
        let mut event = [0];
        match stream.read(&mut event) {
            Ok(1) if event[0] == b'T' => crate::desktop::receive(&mut stream, &report)?,
            Ok(1) if event[0] == b'C' => {
                entry.commit(&tx);
                let _ = tx.send("Connected");
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                thread::sleep(Duration::from_millis(100))
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "The VPN tunnel ended. Check your network and try again.",
                ));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_credentials_options_and_bad_urls() {
        for value in [
            "",
            "--script=/bin/sh",
            "http://host",
            "vpn.test:65536",
            "vpn.test:0",
            "a@vpn.test",
            "vpn.test?key=x",
            "vpn.test#token",
            "vpn.test\n--script",
            "/path",
        ] {
            assert!(Gateway::new("gp", value).is_err(), "{value}");
        }
        assert!(Gateway::new("unknown", "vpn.test").is_err());
        assert_eq!(parse_form("").unwrap(), None);
    }
    #[test]
    fn legacy_gateway_keeps_its_address_and_protocol() {
        let legacy: Gateway =
            serde_json::from_str(r#"{"address":"vpn.invalid","protocol":"fortinet"}"#).unwrap();
        assert_eq!(legacy.display_name(), "vpn.invalid");
        let mut named = parse_form("2\nhttps://vpn.invalid/").unwrap().unwrap();
        named.name = "Office".into();
        assert!(legacy.same_endpoint(&named));
        assert_eq!(named.display_name(), "Office");
        assert_eq!(named.label(), "FortiGate SSL");
        assert_eq!(
            serde_json::from_slice::<Gateway>(&serde_json::to_vec(&named).unwrap()).unwrap(),
            named
        );
    }
    #[test]
    fn maps_all_menu_choices_to_protocols() {
        for (index, (protocol, _)) in PROTOCOLS.iter().enumerate() {
            let g = parse_form(&format!("{index}\nhttps://VPN.test:8443/group"))
                .unwrap()
                .unwrap();
            assert_eq!(g.protocol, *protocol);
            assert_eq!(g.address, "vpn.test:8443/group");
            assert_eq!(
                serde_json::from_slice::<Gateway>(&serde_json::to_vec(&g).unwrap()).unwrap(),
                g
            );
        }
    }
    #[test]
    #[ignore = "requires local Homebrew OpenConnect"]
    fn installed_client_recognizes_each_protocol() {
        for (protocol, _) in PROTOCOLS {
            let out = std::process::Command::new(binary().unwrap())
                .arg(format!("--protocol={protocol}"))
                .arg("--version")
                .output()
                .unwrap();
            assert!(out.status.success(), "{protocol}");
        }
    }
}
