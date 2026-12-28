#[path = "../channel.rs"]
mod channel;
#[path = "../runtime.rs"]
mod runtime;
// The management interface stays in a private helper directory. The GUI can
// supply a profile and respond to credential prompts, never issue commands.
#[path = "../ovpn_dns.rs"]
mod dns;
#[path = "../ovpn_config.rs"]
mod ovpn_config;
use std::os::unix::net::UnixDatagram;
use std::{
    io::{self, BufRead, BufReader, Read, Write},
    os::{
        fd::AsRawFd,
        unix::{
            fs::PermissionsExt,
            net::{UnixListener, UnixStream},
        },
    },
    process::{Child, Command, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

fn receive(stream: &mut UnixStream, limit: usize) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut size = [0; 4];
    stream.read_exact(&mut size)?;
    let len = u32::from_be_bytes(size) as usize;
    if len == 0 || len > limit {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut bytes = Zeroizing::new(vec![0; len]);
    stream.read_exact(&mut bytes)?;
    Ok(bytes)
}
fn credential(stream: &mut UnixStream, mgmt: &mut UnixStream, command: &[u8]) -> io::Result<()> {
    let value = receive(stream, 512)?;
    if value.iter().any(|b| b.is_ascii_control()) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut msg = Zeroizing::new(Vec::with_capacity(2 * value.len() + 64));
    msg.extend_from_slice(command);
    msg.extend_from_slice(b" \"");
    for b in value.iter() {
        if matches!(*b, b'"' | b'\\') {
            msg.push(b'\\');
        }
        msg.push(*b);
    }
    msg.extend_from_slice(b"\"\n");
    mgmt.write_all(&msg)
}
fn challenge(ui: &mut UnixStream, mgmt: &mut UnixStream) -> io::Result<()> {
    use base64::prelude::*;
    ui.write_all(b"M")?;
    credential(ui, mgmt, b"username \"Auth\"")?;
    let password = receive(ui, 512)?;
    let code = receive(ui, 128)?;
    if password.iter().chain(code.iter()).any(u8::is_ascii_control) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut msg = Zeroizing::new(String::with_capacity(1024));
    msg.push_str("password \"Auth\" \"SCRV1:");
    BASE64_STANDARD.encode_string(&password[..], &mut msg);
    msg.push(':');
    BASE64_STANDARD.encode_string(&code[..], &mut msg);
    msg.push_str("\"\n");
    mgmt.write_all(msg.as_bytes())
}
fn stopped(ui: &UnixStream) -> bool {
    let mut fd = libc::pollfd {
        fd: ui.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    unsafe { libc::poll(&mut fd, 1, 0) > 0 }
}

struct Client(Child);
impl Drop for Client {
    fn drop(&mut self) {
        if self.0.try_wait().ok().flatten().is_some() {
            return;
        }
        unsafe {
            libc::kill(self.0.id() as i32, libc::SIGTERM);
        }
        for _ in 0..100 {
            if self.0.try_wait().ok().flatten().is_some() {
                return;
            }
            thread::sleep(Duration::from_millis(100));
        }
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn supervise(
    ui: &mut UnixStream,
    mgmt: UnixStream,
    dns_socket: UnixDatagram,
    requires_routes: bool,
) -> io::Result<()> {
    supervise_with(ui, mgmt, || dns::activate(&dns_socket, requires_routes))
}
fn supervise_with<T>(
    ui: &mut UnixStream,
    mut mgmt: UnixStream,
    mut activate: impl FnMut() -> io::Result<Option<(T, bool)>>,
) -> io::Result<()> {
    let mut resolver = None;
    mgmt.set_nonblocking(false)?;
    let (tx, rx) = mpsc::sync_channel(16);
    let read = mgmt.try_clone()?;
    thread::spawn(move || {
        for line in BufReader::new(read).lines() {
            let Ok(line) = line else { break };
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    mgmt.set_write_timeout(Some(Duration::from_secs(5)))?;
    ui.set_read_timeout(Some(Duration::from_secs(300)))?;
    while !stopped(ui) {
        let line = match rx.recv_timeout(Duration::from_millis(150)) {
            Ok(line) => line,
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(_) => return Err(io::ErrorKind::UnexpectedEof.into()),
        };
        if line.starts_with(">HOLD:") {
            mgmt.write_all(b"state on\nhold off\nhold release\n")?;
        } else if line == ">PASSWORD:Need 'Auth' username/password" {
            ui.write_all(b"A")?;
            credential(ui, &mut mgmt, b"username \"Auth\"")?;
            credential(ui, &mut mgmt, b"password \"Auth\"")?;
        } else if line
            .strip_prefix(">PASSWORD:Need 'Auth' username/password SC:")
            .is_some_and(|s| s.starts_with("0,") || s.starts_with("1,"))
        {
            challenge(ui, &mut mgmt)?;
        } else if line == ">PASSWORD:Need 'Private Key' password" {
            ui.write_all(b"K")?;
            credential(ui, &mut mgmt, b"password \"Private Key\"")?;
        } else if line.starts_with(">PASSWORD:")
            || line.starts_with(">FATAL:")
            || line.starts_with("ERROR:")
        {
            ui.write_all(
                if line.starts_with(">PASSWORD:Verification Failed: 'Auth'") {
                    b"X"
                } else if line.starts_with(">PASSWORD:Verification Failed: 'Private Key'") {
                    b"Y"
                } else if line.starts_with(">PASSWORD:") {
                    b"F"
                } else {
                    b"E"
                },
            )?;
            return Err(io::ErrorKind::InvalidData.into());
        } else if let Some(state) = line
            .strip_prefix(">STATE:")
            .and_then(|s| s.split(',').nth(1))
        {
            match state {
                "CONNECTED" => {
                    drop(resolver.take());
                    resolver = match activate() {
                        Ok(session) => session,
                        Err(err) => {
                            ui.write_all(b"N")?;
                            return Err(err);
                        }
                    };
                    if let Some(ip) = line
                        .split(',')
                        .nth(3)
                        .and_then(|v| v.parse::<std::net::IpAddr>().ok())
                    {
                        channel::report(ui, &ip.to_string())?;
                    }
                    ui.write_all(match &resolver {
                        Some((_, true)) => b"P",
                        Some((_, false)) => b"S",
                        None => b"C",
                    })?;
                }
                "RECONNECTING" => {
                    drop(resolver.take());
                    ui.write_all(b"R")?;
                }
                "EXITING" => {
                    if matches!(
                        line.split(',').nth(2),
                        Some(
                            "ping-restart"
                                | "ping-exit"
                                | "connection-reset"
                                | "tls-timeout"
                                | "transport-error"
                        )
                    ) {
                        ui.write_all(b"L")?;
                    }
                    return Err(io::ErrorKind::ConnectionAborted.into());
                }
                _ => {}
            }
        }
    }
    Ok(())
}
fn run(ui: &mut UnixStream, exe: std::path::PathBuf) -> io::Result<()> {
    ui.set_read_timeout(Some(Duration::from_secs(10)))?;
    let raw = receive(ui, ovpn_config::LIMIT)?;
    let config =
        ovpn_config::parse(std::str::from_utf8(&raw).map_err(|_| io::ErrorKind::InvalidData)?)
            .map_err(io::Error::other)?;
    drop(raw);
    let requires_routes = config
        .lines()
        .any(|line| line.starts_with("dns server ") && line.contains(" resolve-domains "));
    let dir = tempfile::Builder::new()
        .prefix("tunrook-ovpn-")
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")?;
    let callback = dir.path().join("tunrook-dns");
    std::os::unix::fs::symlink(std::env::current_exe()?, &callback)?;
    let dns_path = dir.path().join("dns");
    let dns_socket = UnixDatagram::bind(&dns_path)?;
    // dns-updown takes a single executable path, unlike the up hook.
    let hook = callback.to_str().ok_or(io::ErrorKind::InvalidInput)?;
    let socket = dir.path().join("management");
    let listener = UnixListener::bind(&socket)?;
    listener.set_nonblocking(true)?;
    let mut client = Client(
        Command::new(&exe)
            .env_clear()
            .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
            .current_dir("/")
            .env("OPENSSL_CONF", "/dev/null")
            .env("OPENSSL_MODULES", crate::runtime::modules(&exe))
            .args(["--config", "stdin", "--management"])
            .arg(socket)
            .args([
                "unix",
                "--management-client",
                "--management-hold",
                "--management-query-passwords",
                "--auth-nocache",
                "--script-security",
                "2",
                "--ignore-unknown-option",
                "dns-updown",
                "--dns-updown",
                hook,
                "--up",
                hook,
                "--up-restart",
                "--verb",
                "3",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?,
    );
    client
        .0
        .stdin
        .take()
        .unwrap()
        .write_all(config.as_bytes())?;
    drop(config);
    let start = Instant::now();
    loop {
        if stopped(ui) {
            return Ok(());
        }
        if client.0.try_wait()?.is_some() || start.elapsed() > Duration::from_secs(15) {
            return Err(io::ErrorKind::ConnectionAborted.into());
        }
        match listener.accept() {
            Ok((mgmt, _)) => return supervise(ui, mgmt, dns_socket, requires_routes),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(60))
            }
            Err(e) => return Err(e),
        }
    }
}
fn main() {
    let mut args = std::env::args_os();
    let Some(program) = args.next() else { return };
    let program = std::path::Path::new(&program);
    if program.ends_with("tunrook-dns") {
        if dns::capture(&program.with_file_name("dns")).is_err() {
            std::process::exit(1);
        }
        return;
    }
    let Some(path) = args.next() else { return };
    let Ok(mut ui) = channel::connect(path) else {
        return;
    };
    let Some(exe) = ovpn_config::binary() else {
        return;
    };
    let ok = run(&mut ui, exe).is_ok();
    let _ = ui.write_all(if ok { b"D" } else { b"E" });
}

#[cfg(test)]
mod tests {
    use super::*;
    fn frame(ui: &mut UnixStream, body: &[u8]) {
        ui.write_all(&(body.len() as u32).to_be_bytes()).unwrap();
        ui.write_all(body).unwrap();
    }
    fn pair() -> (UnixStream, UnixStream) {
        let (a, b) = UnixStream::pair().unwrap();
        a.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        (a, b)
    }
    #[test]
    fn dns_lifetime_follows_connected_state() {
        use std::sync::Arc;
        for stop in [true, false] {
            let (mut ui, mut helper) = pair();
            let (mut server, mgmt) = pair();
            let token = Arc::new(());
            let weak = Arc::downgrade(&token);
            let worker = thread::spawn(move || {
                supervise_with(&mut helper, mgmt, || Ok(weak.upgrade().map(|t| (t, true))))
            });
            for (state, event, refs) in [
                ("CONNECTED", b'P', 2),
                ("RECONNECTING", b'R', 1),
                ("CONNECTED", b'P', 2),
            ] {
                writeln!(server, ">STATE:1,{state},SUCCESS,10.1.2.3,192.0.2.1").unwrap();
                if state == "CONNECTED" {
                    let mut sample = [0; 10];
                    ui.read_exact(&mut sample).unwrap();
                    assert_eq!(&sample, b"T\x0810.1.2.3");
                }
                let mut code = [0];
                ui.read_exact(&mut code).unwrap();
                assert_eq!(code, [event]);
                assert_eq!(Arc::strong_count(&token), refs);
            }
            if stop {
                drop(ui);
            } else {
                drop(server);
            }
            assert_eq!(worker.join().unwrap().is_ok(), stop);
            assert_eq!(Arc::strong_count(&token), 1);
        }
    }
    #[test]
    fn dns_failure_prevents_connected_status() {
        let (mut ui, mut helper) = pair();
        let (mut server, mgmt) = pair();
        let worker = thread::spawn(move || {
            supervise_with::<()>(&mut helper, mgmt, || Err(io::Error::other("denied")))
        });
        writeln!(server, ">STATE:1,CONNECTED,SUCCESS").unwrap();
        let mut code = [0];
        ui.read_exact(&mut code).unwrap();
        assert_eq!(&code, b"N");
        assert!(worker.join().unwrap().is_err());
    }
    #[test]
    fn authentication_failures_identify_only_the_rejected_secret() {
        for (line, expected) in [
            (">PASSWORD:Verification Failed: 'Auth'", b'X'),
            (">PASSWORD:Verification Failed: 'Private Key'", b'Y'),
            (">PASSWORD:Need 'Other' password", b'F'),
            (">FATAL:Connection timeout", b'E'),
        ] {
            let (mut ui, mut helper) = pair();
            let (mut server, mgmt) = pair();
            let (_sender, socket) = UnixDatagram::pair().unwrap();
            let worker = thread::spawn(move || supervise(&mut helper, mgmt, socket, false));
            writeln!(server, "{line}").unwrap();
            let mut code = [0];
            ui.read_exact(&mut code).unwrap();
            assert_eq!(code, [expected]);
            assert!(worker.join().unwrap().is_err());
        }
    }

    #[test]
    fn static_code_is_framed_separately() {
        let (mut ui, mut helper) = pair();
        let (mut server, mgmt) = pair();
        let worker = thread::spawn(move || supervise_with::<()>(&mut helper, mgmt, || Ok(None)));
        writeln!(server, ">PASSWORD:Need 'Auth' username/password SC:0,OTP").unwrap();
        let mut code = [0];
        ui.read_exact(&mut code).unwrap();
        assert_eq!(&code, b"M");
        frame(&mut ui, b"user");
        frame(&mut ui, b"bar");
        frame(&mut ui, b"8675309");
        let mut lines = BufReader::new(server.try_clone().unwrap()).lines();
        assert_eq!(lines.next().unwrap().unwrap(), "username \"Auth\" \"user\"");
        assert_eq!(
            lines.next().unwrap().unwrap(),
            "password \"Auth\" \"SCRV1:YmFy:ODY3NTMwOQ==\""
        );
        drop(ui);
        assert!(worker.join().unwrap().is_ok());
    }
    #[test]
    fn management_conversation() {
        let (mut ui, mut helper) = pair();
        let (mut server, mgmt) = pair();
        let (sender, socket) = UnixDatagram::pair().unwrap();
        sender
            .send(br#"{"Up":{"groups":[],"domains":[]}}"#)
            .unwrap();
        let worker = thread::spawn(move || supervise(&mut helper, mgmt, socket, false));
        server
            .write_all(b">PASSWORD:Need 'Auth' username/password\r\n")
            .unwrap();
        let mut code = [0];
        ui.read_exact(&mut code).unwrap();
        assert_eq!(&code, b"A");
        frame(&mut ui, b"test user");
        frame(&mut ui, br#"a"b\c"#);
        let mut reader = BufReader::new(server.try_clone().unwrap()).lines();
        assert_eq!(
            reader.next().unwrap().unwrap(),
            r#"username "Auth" "test user""#
        );
        assert_eq!(
            reader.next().unwrap().unwrap(),
            r#"password "Auth" "a\"b\\c""#
        );
        server.write_all(b">STATE:1,CONNECTED,SUCCESS\n>STATE:2,RECONNECTING,timeout\n>PASSWORD:Need 'Private Key' password\n").unwrap();
        let mut codes = [0; 3];
        ui.read_exact(&mut codes).unwrap();
        assert_eq!(&codes, b"CRK");
        frame(&mut ui, b"invalid\ncommand");
        assert_eq!(
            worker.join().unwrap().unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    #[ignore = "requires Homebrew OpenVPN, stops at login before sending credentials"]
    fn installed_client_requests_login() {
        for (extra, expected) in [("", b'A'), ("static-challenge \"Enter code\" 0\n", b'M')] {
            let (mut ui, mut helper) = pair();
            let pem = std::fs::read_to_string("/etc/ssl/cert.pem").unwrap();
            let ca = pem
                .split_once("-----BEGIN CERTIFICATE-----")
                .unwrap()
                .1
                .split_once("-----END CERTIFICATE-----")
                .unwrap()
                .0;
            let profile = format!(
                "client\ndev tun\nproto udp\nnobind\nremote 127.0.0.1 1\nauth-user-pass\n{extra}<ca>\n-----BEGIN CERTIFICATE-----{ca}-----END CERTIFICATE-----\n</ca>\n"
            );
            frame(&mut ui, profile.as_bytes());
            let worker = thread::spawn(move || run(&mut helper, ovpn_config::binary().unwrap()));
            let mut code = [0];
            let result = ui.read_exact(&mut code);
            drop(ui);
            let outcome = worker.join().unwrap();
            assert!(
                result.is_ok() && code == [expected],
                "result={result:?}, helper={outcome:?}"
            );
        }
    }
}
