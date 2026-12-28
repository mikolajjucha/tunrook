#[path = "../channel.rs"]
mod channel;
#[path = "../runtime.rs"]
mod runtime;
// One foreground charon per authorized session. No system service or shared VICI socket.
#[path = "../ipsec_config.rs"]
mod ipsec_config;
use ipsec_config::{MAX_PROFILE, Profile};
use std::{
    fmt::Write as _,
    fs::{self, OpenOptions},
    io::{self, Read, Seek, Write},
    os::unix::{
        fs::{OpenOptionsExt, PermissionsExt},
        net::UnixStream,
    },
    path::Path,
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;
type Result<T> = std::result::Result<T, u8>;
fn read_value(stream: &mut UnixStream, max: usize) -> Result<Zeroizing<Vec<u8>>> {
    let mut size = [0; 4];
    stream.read_exact(&mut size).map_err(|_| b'F')?;
    let len = u32::from_be_bytes(size) as usize;
    if !(1..=max).contains(&len) {
        return Err(b'F');
    }
    let mut data = Zeroizing::new(vec![0; len]);
    stream.read_exact(&mut data).map_err(|_| b'F')?;
    Ok(data)
}
fn config(p: &Profile, password: &[u8]) -> Result<Zeroizing<String>> {
    p.validate().map_err(|_| b'F')?;
    if password.is_empty() || password.len() > 512 {
        return Err(b'F');
    }
    let host = &p.host;
    let user = &p.user;
    let local = if p.local.is_empty() { user } else { &p.local };
    let remote = if p.remote.is_empty() {
        "%any"
    } else {
        &p.remote
    };
    let subnet = if p.subnet.is_empty() {
        "0.0.0.0/0"
    } else {
        &p.subnet
    };
    let mut out = Zeroizing::new(String::with_capacity(8192));
    write!(
        out,
        r#"connections {{
  tunrook {{
    version = 2
    remote_addrs = {host}
    vips = 0.0.0.0
    mobike = no
    dpd_delay = 30s
    proposals = aes256-aes128-sha256-modp2048-ecp256-modp3072
    local {{
      auth = eap
      id = {local}
      eap_id = {user}
    }}
    remote {{
      auth = psk
      id = {remote}
    }}
    children {{
      tunrook {{
        local_ts = dynamic
        remote_ts = {subnet}
        esp_proposals = aes256-aes128-sha256-modp2048-ecp256-modp3072-none
        dpd_action = clear
      }}
    }}
  }}
}}
secrets {{
  ike-tunrook {{
    secret = 0x"#
    )
    .unwrap();
    // Hex prevents quotes, whitespace and config directives from changing either secret.
    for b in p.psk.as_bytes() {
        write!(out, "{b:02x}").unwrap();
    }
    write!(
        out,
        "\n  }}\n  eap-tunrook {{\n    id = {user}\n    secret = 0x"
    )
    .unwrap();
    for b in password {
        write!(out, "{b:02x}").unwrap();
    }
    out.push_str("\n  }\n}\n");
    Ok(out)
}

fn settings(uri: &str) -> String {
    format!(
        r#"charon {{
  load = openssl nonce kdf kernel-pfkey kernel-pfroute socket-default vici eap-identity eap-mschapv2 osx-attr
  plugins {{
    vici {{
      socket = {uri}
    }}
  }}
  filelog {{
    stderr {{
      default = -1
    }}
  }}
}}
"#
    )
}
fn command(path: &Path, dir: &Path) -> Command {
    let mut c = Command::new(path);
    c.env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .env("LC_ALL", "C")
        .env("OPENSSL_CONF", "/dev/null")
        .env("OPENSSL_MODULES", crate::runtime::modules(path))
        .env("STRONGSWAN_CONF", dir.join("strongswan.conf"))
        .env("SWANCTL_DIR", dir)
        .current_dir(dir)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    c
}
fn stopped(s: &mut UnixStream) -> bool {
    !matches!(s.read(&mut [0]),Err(e) if e.kind()==io::ErrorKind::WouldBlock)
}
struct Daemon(Child);
impl Daemon {
    fn running(&mut self) -> bool {
        matches!(self.0.try_wait(), Ok(None))
    }
    fn shutdown(&mut self) -> bool {
        if !self.running() {
            return true;
        }
        unsafe {
            libc::kill(self.0.id() as i32, libc::SIGTERM);
        }
        for _ in 0..100 {
            if !self.running() {
                return true;
            }
            thread::sleep(Duration::from_millis(100));
        }
        let _ = self.0.kill();
        let _ = self.0.wait();
        false
    }
}
impl Drop for Daemon {
    fn drop(&mut self) {
        self.shutdown();
    }
}

struct Control<'a> {
    dir: &'a Path,
    bin: &'a Path,
    uri: &'a str,
}
impl Control<'_> {
    fn run(&self, s: &mut UnixStream, args: &[&str], timeout: u64) -> Result<Vec<u8>> {
        self.execute(s, args, timeout, Stdio::null())
    }
    fn load(&self, s: &mut UnixStream, conf: Zeroizing<String>) -> Result<()> {
        // swanctl memory-maps its input. Use an unlinked file inherited as stdin.
        let mut file = tempfile::tempfile_in(self.dir).map_err(|_| b'F')?;
        file.write_all(conf.as_bytes())
            .and_then(|_| file.rewind())
            .map_err(|_| b'F')?;
        drop(conf);
        self.execute(
            s,
            &["--load-all", "--noprompt", "--file", "/dev/fd/0"],
            10,
            file.into(),
        )
        .map(|_| ())
    }
    fn execute(
        &self,
        s: &mut UnixStream,
        args: &[&str],
        timeout: u64,
        stdin: Stdio,
    ) -> Result<Vec<u8>> {
        let mut child = command(self.bin, self.dir)
            .stdin(stdin)
            .args(args)
            .args(["--uri", self.uri])
            .stdout(Stdio::piped())
            .spawn()
            .map_err(|_| b'F')?;
        let mut pipe = child.stdout.take().unwrap();
        let reader = thread::spawn(move || {
            let mut out = vec![];
            let _ = pipe.by_ref().take(65536).read_to_end(&mut out);
            out
        });
        let start = Instant::now();
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break Ok(status.success()),
                Ok(None) if stopped(s) => break Err(b'D'),
                Ok(None) if start.elapsed() < Duration::from_secs(timeout) => {
                    thread::sleep(Duration::from_millis(100))
                }
                _ => break Err(b'N'),
            }
        };
        if status.is_err() {
            let _ = child.kill();
            let _ = child.wait();
        }
        let out = reader.join().map_err(|_| b'F')?;
        if status? {
            return Ok(out);
        }
        if args[0] != "--initiate" {
            return Err(b'F');
        }
        let msg = String::from_utf8_lossy(&out);
        Err(
            if msg.contains("AUTH_FAILED")
                || msg.contains("AUTHENTICATION_FAILED")
                || msg.contains("EAP method failed")
                || msg.contains("MAC mismatched")
            {
                b'A'
            } else if msg.contains("peer not responding")
                || msg.contains("Network is unreachable")
                || msg.contains("No route to host")
            {
                b'L'
            } else if msg.contains("NO_PROPOSAL")
                || msg.contains("NO_PROP")
                || msg.contains("TS_UNACCEPT")
            {
                b'P'
            } else {
                b'N'
            },
        )
    }
}
fn installed(output: &[u8]) -> bool {
    String::from_utf8_lossy(output)
        .lines()
        .any(|line| line.trim_start().starts_with("tunrook: #") && line.contains(", INSTALLED,"))
}
// Only forward typed counters and a virtual address, never the SA log or peer identity.
fn counters(output: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(output).ok()?;
    let mut ip = None;
    let mut rx = None;
    let mut tx = None;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with("local ")
            && let Some((_, suffix)) = line.rsplit_once(" [")
        {
            ip = suffix
                .trim_end_matches(']')
                .parse::<std::net::IpAddr>()
                .ok();
        }
        let mut words = line.split_ascii_whitespace();
        let Some(direction) = words.next() else {
            continue;
        };
        if matches!(direction, "in" | "out") && line.contains(" bytes") {
            let n = line
                .split_once(" bytes")?
                .0
                .split_ascii_whitespace()
                .next_back()?
                .parse::<u64>()
                .ok()?;
            if direction == "in" {
                rx = Some(n)
            } else {
                tx = Some(n)
            }
        }
    }
    Some(format!(
        "{} {} {}",
        ip.map_or_else(|| "-".into(), |v| v.to_string()),
        rx?,
        tx?
    ))
}
fn manage(
    s: &mut UnixStream,
    daemon: &mut Daemon,
    ctl: &Control,
    secret: Zeroizing<String>,
) -> Result<()> {
    let start = Instant::now();
    while !ctl.dir.join("vici").exists() {
        if stopped(s) {
            return Ok(());
        }
        if !daemon.running() || start.elapsed() > Duration::from_secs(8) {
            return Err(b'F');
        }
        thread::sleep(Duration::from_millis(100));
    }
    ctl.load(s, secret)?;
    s.write_all(b"I").map_err(|_| b'D')?;
    ctl.run(
        s,
        &["--initiate", "--child", "tunrook", "--timeout", "90"],
        95,
    )?;
    let mut connected = false;
    loop {
        if stopped(s) {
            return Ok(());
        }
        if !daemon.running() {
            return Err(b'L');
        }
        let sas = ctl.run(s, &["--list-sas", "--child", "tunrook"], 5)?;
        if !installed(&sas) {
            return Err(if connected { b'L' } else { b'N' });
        }
        if let Some(value) = counters(&sas) {
            channel::report(s, &value).map_err(|_| b'D')?;
        }
        if !connected {
            s.write_all(b"C").map_err(|_| b'D')?;
            connected = true;
        }
        for _ in 0..20 {
            if stopped(s) {
                return Ok(());
            }
            thread::sleep(Duration::from_millis(100));
        }
    }
}
fn run(s: &mut UnixStream) -> Result<()> {
    let base = ipsec_config::installation().ok_or(b'F')?;
    s.set_read_timeout(Some(Duration::from_secs(10)))
        .map_err(|_| b'F')?;
    let conf = {
        let p = Profile::decode(&read_value(s, MAX_PROFILE)?).map_err(|_| b'F')?;
        config(&p, &read_value(s, 512)?)?
    };
    s.set_nonblocking(true).map_err(|_| b'F')?;
    if stopped(s) {
        return Ok(());
    }
    if Path::new("/var/run/charon.pid").exists() {
        return Err(b'B');
    }
    let tmp = tempfile::Builder::new()
        .prefix("tunrook-ike-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in("/private/var/run")
        .map_err(|_| b'F')?;
    let dir = tmp.path();
    std::os::unix::fs::symlink(&base.plugins, dir.join("plugins")).map_err(|_| b'F')?;
    let uri = format!("unix://{}/vici", dir.display());
    let ctl = Control {
        dir,
        bin: &base.ctl,
        uri: &uri,
    };
    OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(dir.join("strongswan.conf"))
        .and_then(|mut f| f.write_all(settings(&uri).as_bytes()))
        .map_err(|_| b'F')?;
    let mut daemon = Daemon(command(&base.daemon, dir).spawn().map_err(|_| b'F')?);
    let result = manage(s, &mut daemon, &ctl, conf);
    if !daemon.shutdown() {
        return Err(b'E');
    }
    result
}
fn main() {
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    let Some(path) = std::env::args_os().nth(1) else {
        return;
    };
    let Ok(mut s) = channel::connect(path) else {
        return;
    };
    let tag = run(&mut s).err().unwrap_or(b'D');
    let _ = s.write_all(&[tag]);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;
    fn example() -> Profile {
        Profile {
            host: "vpn.invalid".into(),
            user: "example.user".into(),
            psk: " demo#\"{} ".into(),
            local: "".into(),
            remote: "".into(),
            subnet: "10.10.0.0/16".into(),
        }
    }
    #[test]
    fn restrict_input_and_keep_secrets_out_of_directives() {
        let mut p = example();
        let data = config(&p, b"some # password").unwrap();
        assert!(!data.contains("demo#") && !data.contains("some #"));
        assert!(data.contains("remote_ts = 10.10.0.0/16") && data.matches("sha256").count() == 2);
        for bad in ["bad\ninclude file", "a{", "/file", "demo:500", "a=b", "a,b"] {
            p.host = bad.into();
            assert!(config(&p, b"x").is_err());
        }
        let mut p = example();
        p.user = "name\n}".into();
        assert!(p.validate().is_err());
        p = example();
        p.subnet = "10.0.0.0/33".into();
        assert!(p.validate().is_err());
        p = example();
        p.remote = "%any".into();
        assert!(p.validate().is_err());
    }
    #[test]
    fn report_only_sa_bytes_and_ip() {
        let output=b" local 'demo' @ 192.0.2.1[4500] [10.0.0.8]\n  in  dead,  151 bytes, 2 packets\n  out cafe, 47 bytes, 1 packets";
        assert_eq!(counters(output).as_deref(), Some("10.0.0.8 151 47"));
        assert!(counters(b"unrecognized").is_none());
    }
    #[test]
    fn requires_installed_child() {
        assert!(!installed(
            b"tunrook: #1, ESTABLISHED, IKEv2\n  tunrook: #1, reqid 1, CONNECTING, TUNNEL"
        ));
        assert!(installed(
            b"  tunrook: #2, reqid 1, INSTALLED, TUNNEL, ESP:AES_CBC-256"
        ));
        assert!(!installed(b"  other: #1, reqid 1, INSTALLED, TUNNEL"));
    }
    #[test]
    fn reject_oversize_frame() {
        let (mut client, mut server) = UnixStream::pair().unwrap();
        client.write_all(&513_u32.to_be_bytes()).unwrap();
        assert!(read_value(&mut server, 512).is_err());
    }
    #[test]
    fn supervised_session_stops_when_the_gui_disconnects() {
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("control");
        fs::write(
            &bin,
            r#"#!/bin/sh
case "$1" in
  --load-all) cat >/dev/null ;;
  --initiate) exit 0 ;;
  --list-sas) echo '  tunrook: #1, reqid 1, INSTALLED, TUNNEL, ESP:AES_CBC-256' ;;
  *) exit 1 ;;
esac
"#,
        )
        .unwrap();
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(dir.path().join("vici"), []).unwrap();
        let (mut client, mut helper) = UnixStream::pair().unwrap();
        helper.set_nonblocking(true).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let worker = thread::spawn(move || {
            let ctl = Control {
                dir: dir.path(),
                bin: &bin,
                uri: "unix://unused",
            };
            let mut daemon = Daemon(Command::new("/bin/sleep").arg("20").spawn().unwrap());
            manage(
                &mut helper,
                &mut daemon,
                &ctl,
                config(&example(), b"test").unwrap(),
            )
            .unwrap();
            assert!(daemon.shutdown() && !daemon.running());
        });
        let mut events = [0; 2];
        client.read_exact(&mut events).unwrap();
        assert_eq!(&events, b"IC");
        drop(client);
        worker.join().unwrap();
    }
    // Real swanctl parses the generated profile and sends its VICI requests
    // to a local test socket. No admin privileges, daemon or network required.
    #[test]
    #[ignore = "requires Homebrew strongSwan"]
    fn real_swanctl_loads_both_secrets_and_ikev2() {
        let base = ipsec_config::installation().unwrap();
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let path = dir.path().join("vici");
        let uri = format!("unix://{}", path.display());
        let listener = UnixListener::bind(&path).unwrap();
        fs::write(dir.path().join("strongswan.conf"), settings(&uri)).unwrap();
        let service = thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut messages = vec![];
            while let Ok(payload) = read_value(&mut socket, 65536) {
                let reply: &[u8] = match payload[0] {
                    0 => b"\x01\x03\x07success\x00\x03yes",
                    3 | 4 => b"\x05",
                    _ => panic!("unexpected VICI message"),
                };
                messages.push(String::from_utf8_lossy(&payload).into_owned());
                socket
                    .write_all(&(reply.len() as u32).to_be_bytes())
                    .unwrap();
                socket.write_all(reply).unwrap();
            }
            messages
        });
        let (mut a, _b) = UnixStream::pair().unwrap();
        a.set_nonblocking(true).unwrap();
        let ctl = Control {
            dir: dir.path(),
            bin: &base.ctl,
            uri: &uri,
        };
        ctl.load(&mut a, config(&example(), b"fixture-pw").unwrap())
            .unwrap();
        let messages = service.join().unwrap();
        assert!(messages.iter().any(|m| m.contains("load-conn")
            && m.contains("vpn.invalid")
            && m.contains("eap_id")
            && m.contains("10.10.0.0/16")));
        for secret in [" demo#\"{} ", "fixture-pw"] {
            assert!(
                messages
                    .iter()
                    .any(|m| m.contains("load-shared") && m.contains(secret))
            );
        }
    }
}
