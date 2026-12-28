use crate::openconnect::{self, EMBEDDED, EXTERNAL, Gateway};
use crate::profiles::Kind;
use std::{
    io,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{
            fs::PermissionsExt,
            net::{UnixListener, UnixStream},
        },
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

#[derive(Clone, Copy, PartialEq)]
#[repr(u64)]
pub enum Helper {
    WireGuard = 1,
    OpenVpn = 2,
    OpenConnect = 3,
    Ipsec = 4,
}

#[derive(Clone, PartialEq)]
pub enum Target {
    OpenConnect(Gateway),
    Imported(Kind, String),
}

pub struct Session {
    browser_started: Option<Instant>,
    timed_out: bool,
    pub gateway: Target,
    pub status: &'static str,
    pub warning: Option<&'static str>,
    cancel: UnixStream,
    pub samples: mpsc::Receiver<crate::desktop::Sample>,
    progress: mpsc::Receiver<&'static str>,
    worker: Option<thread::JoinHandle<io::Result<()>>>,
}

impl Session {
    pub fn start(gateway: Target) -> io::Result<Self> {
        let (cancel, worker_cancel) = UnixStream::pair()?;
        let (tx, progress) = mpsc::channel();
        let (report, samples) = mpsc::channel();
        let profile = gateway.clone();
        let worker =
            thread::Builder::new()
                .name("vpn-login".into())
                .spawn(move || match profile {
                    Target::OpenConnect(g) => openconnect::connect(g, worker_cancel, tx, report),
                    Target::Imported(Kind::Ipsec, name) => {
                        crate::ipsec::connect(name, worker_cancel, tx, report)
                    }
                    Target::Imported(Kind::OpenVpn, name) => {
                        crate::openvpn::connect(name, worker_cancel, tx, report)
                    }
                    Target::Imported(Kind::WireGuard, name) => {
                        crate::wireguard::connect(name, worker_cancel, tx, report)
                    }
                })?;
        Ok(Self {
            gateway,
            browser_started: None,
            timed_out: false,
            warning: None,
            status: "Contacting the VPN gateway…",
            cancel,
            progress,
            samples,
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
                if message == crate::credentials::WARNING {
                    self.warning = Some(message);
                    continue;
                }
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
            if self.status != "Stopping…"
                || matches!(
                    self.gateway,
                    Target::Imported(Kind::WireGuard | Kind::Ipsec, _)
                )
            {
                result?;
            }
            return Ok(false);
        }
        Ok(true)
    }
}

fn root_peer(socket: &UnixStream) -> bool {
    let (mut user, mut group) = (u32::MAX, u32::MAX);
    // Only the system-authorized process may receive the VPN session data.
    unsafe { libc::getpeereid(socket.as_raw_fd(), &mut user, &mut group) == 0 && user == 0 }
}

fn helper_path(kind: Helper) -> io::Result<PathBuf> {
    let exe = std::env::current_exe()?;
    if kind == Helper::Ipsec {
        return Ok(
            exe.with_file_name(if exe.ends_with("Contents/MacOS/Tunrook") {
                "TunrookIPsec"
            } else {
                "tunrook-ipsec"
            }),
        );
    }
    if kind == Helper::OpenVpn {
        return Ok(
            exe.with_file_name(if exe.ends_with("Contents/MacOS/Tunrook") {
                "TunrookOVPN"
            } else {
                "tunrook-ovpn"
            }),
        );
    }
    if exe.ends_with("Contents/MacOS/Tunrook") {
        Ok(exe.parent().unwrap().join(if kind == Helper::WireGuard {
            "TunrookWG"
        } else {
            "TunrookTunnel"
        }))
    } else {
        if kind == Helper::WireGuard {
            return Ok(exe.with_file_name("tunrook-wg"));
        }
        Ok(Path::new(env!("OUT_DIR")).join("TunrookTunnel"))
    }
}

pub fn authorize(
    kind: Helper,
    cancelled: &mut dyn FnMut() -> bool,
    tx: &mpsc::Sender<&'static str>,
) -> io::Result<UnixStream> {
    unsafe extern "C" {
        fn broker_connect(kind: u64) -> i32;
    }
    if cancelled() {
        return Err(io::ErrorKind::Interrupted.into());
    }
    let fd = unsafe { broker_connect(kind as u64) };
    if fd >= 0 {
        // XPC checked the pinned signature of the privileged Mach service.
        let stream = unsafe { UnixStream::from_raw_fd(fd) };
        stream.set_write_timeout(Some(Duration::from_secs(5)))?;
        if cancelled() {
            return Err(io::ErrorKind::Interrupted.into());
        }
        return Ok(stream);
    }
    if fd == -2 {
        return Err(io::Error::other(
            "VPN helper unavailable or busy. Retry or disable it in Settings.",
        ));
    }
    let dir = tempfile::Builder::new()
        .prefix("tunrook-")
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")?;
    let socket = dir.path().join("control");
    let listener = UnixListener::bind(&socket)?;
    listener.set_nonblocking(true)?;
    let _ = tx.send("Allow macOS to create the VPN tunnel…");
    // Only local paths are passed to AppleScript. The script is constant.
    const AUTHORIZE: &str = include_str!("authorize.applescript");
    let mut admin = Command::new("/usr/bin/osascript")
        .args(["-e", AUTHORIZE])
        .arg(helper_path(kind)?)
        .arg(&socket)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let start = Instant::now();
    let stream = loop {
        let stopped = cancelled();
        if stopped || start.elapsed() > Duration::from_secs(120) {
            drop(listener);
            drop(dir);
            let _ = admin.kill();
            let _ = admin.wait();
            if stopped {
                return Err(io::ErrorKind::Interrupted.into());
            }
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
    // Accepted sockets can inherit O_NONBLOCK on macOS. Honor I/O timeouts.
    stream.set_nonblocking(false)?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    Ok(stream)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::openconnect::auth_status;
    use std::io::Read;
    #[test]
    fn browser_events_and_timeout_cancel_the_worker() {
        let (cancel, mut worker_cancel) = UnixStream::pair().unwrap();
        worker_cancel
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let (tx, progress) = mpsc::channel::<&'static str>();
        let context = std::ptr::from_ref(&tx).cast();
        let mut session = Session {
            gateway: Target::OpenConnect(openconnect::parse_form("0\nvpn.test").unwrap().unwrap()),
            warning: None,
            status: "Starting",
            cancel,
            progress,
            samples: mpsc::channel().1,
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
    fn rejects_unprivileged_cookie_recipient() {
        let (a, _b) = UnixStream::pair().unwrap();
        assert_eq!(root_peer(&a), unsafe { libc::geteuid() == 0 });
    }
}
