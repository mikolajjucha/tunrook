use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::{self, Read},
    os::unix::{
        fs::{DirBuilderExt, PermissionsExt},
        net::{UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
    process::Command,
    time::{Duration, Instant},
};

const PROTOCOLS: [(&str, &str); 7] = [
    ("anyconnect", "AnyConnect"),
    ("gp", "GlobalProtect"),
    ("fortinet", "Fortinet"),
    ("pulse", "Pulse Secure"),
    ("nc", "Juniper"),
    ("f5", "F5 BIG-IP"),
    ("array", "Array"),
];

pub fn binary() -> Option<&'static str> {
    [
        "/opt/homebrew/bin/openconnect",
        "/usr/local/bin/openconnect",
    ]
    .into_iter()
    .find(|p| Path::new(p).is_file())
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Gateway {
    pub address: String,
    protocol: String,
}

impl Gateway {
    pub fn label(&self) -> &'static str {
        PROTOCOLS
            .iter()
            .find(|p| p.0 == self.protocol)
            .map_or("Unknown", |p| p.1)
    }
    fn new(protocol: &str, input: &str) -> Result<Self, String> {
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
    process::Stdio,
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

const EXTERNAL: &str = "Complete sign-in in your browser. Select Stop here to cancel.";
const EMBEDDED: &str = "Complete sign-in in the Tunrook browser window.";
extern "C" fn auth_status(context: *const c_void, stage: i32) {
    // authenticate borrows this sender only for the synchronous login call.
    let tx = unsafe { &*context.cast::<mpsc::Sender<&'static str>>() };
    let _ = tx.send(match stage {
        1 => EXTERNAL,
        2 => EMBEDDED,
        _ => "Signing in…",
    });
}

pub struct Session {
    browser_started: Option<Instant>,
    timed_out: bool,
    pub gateway: Gateway,
    pub status: &'static str,
    cancel: UnixStream,
    progress: mpsc::Receiver<&'static str>,
    worker: Option<thread::JoinHandle<io::Result<()>>>,
}

impl Session {
    pub fn start(gateway: Gateway) -> io::Result<Self> {
        let (cancel, worker_cancel) = UnixStream::pair()?;
        let (tx, progress) = mpsc::channel();
        let profile = gateway.clone();
        let worker = thread::Builder::new()
            .name("vpn-login".into())
            .spawn(move || connect(profile, worker_cancel, tx))?;
        Ok(Self {
            gateway,
            browser_started: None,
            timed_out: false,
            status: "Contacting the VPN gateway…",
            cancel,
            progress,
            worker: Some(worker),
        })
    }
    pub fn stop(&mut self) -> io::Result<()> {
        self.status = "Stopping…";
        self.cancel.shutdown(std::net::Shutdown::Write)
    }
    pub fn poll(&mut self) -> io::Result<bool> {
        if self.status != "Stopping…" {
            for message in self.progress.try_iter() {
                self.browser_started = matches!(message, EXTERNAL | EMBEDDED).then(Instant::now);
                self.status = message;
            }
        }
        if self.status != "Stopping…"
            && self
                .browser_started
                .is_some_and(|t| t.elapsed() >= Duration::from_secs(300))
        {
            self.timed_out = true;
            self.stop()?;
        }
        if self.worker.as_ref().is_some_and(|t| t.is_finished()) {
            let result = self
                .worker
                .take()
                .unwrap()
                .join()
                .map_err(|_| io::Error::other("VPN worker stopped."))?;
            if self.timed_out {
                return Err(io::Error::other(
                    "Browser sign-in timed out. Connect again to retry.",
                ));
            }
            if self.status != "Stopping…" {
                result?;
            }
            return Ok(false);
        }
        Ok(true)
    }
}

fn root_peer(socket: &UnixStream) -> bool {
    let (mut user, mut group) = (u32::MAX, u32::MAX);
    // Only the system-authorized process may receive the session cookie.
    unsafe { libc::getpeereid(socket.as_raw_fd(), &mut user, &mut group) == 0 && user == 0 }
}

fn helper_path() -> io::Result<PathBuf> {
    let exe = std::env::current_exe()?;
    if exe.ends_with("Contents/MacOS/Tunrook") {
        Ok(exe.parent().unwrap().join("TunrookTunnel"))
    } else {
        Ok(Path::new(env!("OUT_DIR")).join("TunrookTunnel"))
    }
}

fn connect(
    gateway: Gateway,
    mut cancel: UnixStream,
    tx: mpsc::Sender<&'static str>,
) -> io::Result<()> {
    let checked = Gateway::new(&gateway.protocol, &gateway.address).map_err(io::Error::other)?;
    let protocol = CString::new(checked.protocol)?;
    let url = CString::new(format!("https://{}", checked.address))?;
    let mut raw = std::ptr::null_mut();
    let _ = tx.send("Signing in · waiting for the VPN gateway…");
    // All libopenconnect state stays on this thread. AppKit only borrows a form
    // while the synchronous callback waits for the sheet to finish.
    let result = unsafe {
        authenticate(
            protocol.as_ptr(),
            url.as_ptr(),
            cancel.as_raw_fd(),
            auth_status,
            std::ptr::from_ref(&tx).cast(),
            &mut raw,
        )
    };
    match result {
        0 if !raw.is_null() => {}
        1 => return Ok(()),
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
    let dir = tempfile::Builder::new()
        .prefix("tunrook-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")?;
    let socket = dir.path().join("control");
    let listener = UnixListener::bind(&socket)?;
    listener.set_nonblocking(true)?;
    let _ = tx.send("Allow macOS to create the VPN tunnel…");
    // Only local paths are passed to AppleScript. The script is constant.
    const AUTHORIZE: &str = include_str!("authorize.applescript");
    let mut admin = Command::new("/usr/bin/osascript")
        .args(["-e", AUTHORIZE])
        .arg(helper_path()?)
        .arg(&socket)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let start = Instant::now();
    let mut stream = loop {
        if cancelled() || start.elapsed() > Duration::from_secs(120) {
            drop(listener);
            drop(dir);
            let _ = admin.kill();
            let _ = admin.wait();
            return Err(io::Error::other("Authorization timed out."));
        }
        if admin.try_wait()?.is_some() {
            return Err(io::Error::other(
                "Authorization cancelled or tunnel helper unavailable.",
            ));
        }
        match listener.accept() {
            Ok((s, _)) if root_peer(&s) => break s,
            Ok(_) => continue,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(100))
            }
            Err(e) => return Err(e),
        }
    };
    drop(listener);
    drop(dir);
    thread::spawn(move || {
        let _ = admin.wait();
    });
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    if unsafe { send_login(login.0, stream.as_raw_fd(), protocol.as_ptr()) } != 0 {
        return Err(io::Error::other("Could not transfer the VPN session."));
    }
    drop(login);
    let _ = tx.send("Establishing the tunnel…");
    stream.set_nonblocking(true)?;
    loop {
        if cancelled() {
            return Ok(());
        }
        let mut event = [0];
        match stream.read(&mut event) {
            Ok(1) if event[0] == b'C' => {
                let _ = tx.send("Connected");
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(100))
            }
            _ => {
                return Err(io::Error::other(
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
    fn browser_events_and_timeout_cancel_the_worker() {
        let (cancel, mut worker_cancel) = UnixStream::pair().unwrap();
        worker_cancel
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let (tx, progress) = mpsc::channel::<&'static str>();
        let context = std::ptr::from_ref(&tx).cast();
        let mut session = Session {
            gateway: Gateway::new("anyconnect", "vpn.test").unwrap(),
            status: "Starting",
            cancel,
            progress,
            browser_started: None,
            timed_out: false,
            worker: Some(thread::spawn(move || {
                assert_eq!(worker_cancel.read(&mut [0])?, 0);
                Ok(())
            })),
        };
        auth_status(context, 1);
        assert!(session.poll().unwrap());
        assert_eq!(session.status, EXTERNAL);
        auth_status(context, 0);
        assert!(session.poll().unwrap() && session.browser_started.is_none());
        auth_status(context, 2);
        assert!(session.poll().unwrap());
        assert_eq!(session.status, EMBEDDED);
        session.browser_started = Some(Instant::now() - Duration::from_secs(301));
        let error = loop {
            match session.poll() {
                Ok(true) => thread::sleep(Duration::from_millis(5)),
                Ok(false) => panic!("missing timeout"),
                Err(e) => break e,
            }
        };
        assert!(error.to_string().contains("timed out"));
    }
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
    fn rejects_unprivileged_cookie_recipient() {
        let (a, _b) = UnixStream::pair().unwrap();
        assert_eq!(root_peer(&a), unsafe { libc::geteuid() == 0 });
    }
    #[test]
    #[ignore = "requires local Homebrew OpenConnect"]
    fn installed_client_recognizes_each_protocol() {
        for (protocol, _) in PROTOCOLS {
            let out = Command::new(binary().unwrap())
                .arg(format!("--protocol={protocol}"))
                .arg("--version")
                .output()
                .unwrap();
            assert!(out.status.success(), "{protocol}");
        }
    }
}
