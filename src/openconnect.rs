use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::{self, Read, Write},
    os::unix::{
        fs::{DirBuilderExt, PermissionsExt},
        net::{UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
    process::Command,
    time::{Duration, Instant},
};
use tempfile::TempDir;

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
    fn args(&self) -> Result<Vec<String>, String> {
        let checked = Self::new(&self.protocol, &self.address)?;
        Ok(vec![
            format!("--protocol={}", checked.protocol),
            "--".into(),
            format!("https://{}", checked.address),
        ])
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

// The private directory only contains a launcher and a control socket.
// No VPN parameters are interpolated into shell code.
pub struct Session {
    _dir: TempDir,
    listener: UnixListener,
    channel: Option<UnixStream>,
    started: Instant,
    pub gateway: Gateway,
    pub stopping: bool,
}

impl Session {
    pub fn start(gateway: Gateway) -> io::Result<Self> {
        let dir = tempfile::Builder::new()
            .prefix("tunrook-")
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in("/tmp")?;
        let socket = dir.path().join("control");
        let listener = UnixListener::bind(&socket)?;
        listener.set_nonblocking(true)?;
        let file = dir.path().join("Tunrook.command");
        let exe = std::env::current_exe()?;
        let path = exe
            .to_str()
            .ok_or(io::ErrorKind::InvalidInput)?
            .replace('\'', "'\"'\"'");
        fs::write(
            &file,
            format!(
                "#!/bin/sh\nexec '{path}' --session '{}'\n",
                socket.display()
            ),
        )?;
        fs::set_permissions(&file, fs::Permissions::from_mode(0o700))?;
        if !Command::new("/usr/bin/open")
            .args(["-a", "Terminal"])
            .arg(file)
            .status()?
            .success()
        {
            return Err(io::Error::other("Cannot open Terminal"));
        }
        Ok(Self {
            _dir: dir,
            listener,
            channel: None,
            started: Instant::now(),
            gateway,
            stopping: false,
        })
    }
    pub fn stop(&mut self) -> io::Result<()> {
        if let Some(s) = &mut self.channel {
            s.shutdown(std::net::Shutdown::Write)?;
        }
        self.stopping = true;
        Ok(())
    }
    pub fn poll(&mut self) -> io::Result<bool> {
        if self.channel.is_none() {
            if self.stopping {
                return Ok(false);
            }
            match self.listener.accept() {
                Ok((mut stream, _)) => {
                    serde_json::to_writer(&stream, &self.gateway)?;
                    stream.write_all(b"\n")?;
                    stream.set_nonblocking(true)?;
                    self.channel = Some(stream);
                }
                Err(e)
                    if e.kind() == io::ErrorKind::WouldBlock
                        && self.started.elapsed().as_secs() < 30 =>
                {
                    return Ok(true);
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    return Err(io::Error::other("Terminal did not start."));
                }
                Err(e) => return Err(e),
            }
        }
        let mut byte = [0];
        match self.channel.as_mut().unwrap().read(&mut byte) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(true),
            Err(e) => Err(e),
            Ok(1) if byte[0] == b'!' => {
                self.stopping = true;
                Ok(true)
            }
            Ok(1) if byte[0] == b'0' || self.stopping => Ok(false),
            _ => Err(io::Error::other(
                "OpenConnect ended. Check Terminal for details.",
            )),
        }
    }
}

pub fn run(socket: &str) -> io::Result<()> {
    use std::io::BufRead;
    let stream = UnixStream::connect(socket)?;
    let mut line = String::new();
    io::BufReader::new(&stream).read_line(&mut line)?;
    let gateway: Gateway = serde_json::from_str(&line)?;
    let args = gateway.args().map_err(io::Error::other)?;
    println!(
        "Tunrook · {} · {}\nUse Control-C to disconnect.",
        gateway.label(),
        gateway.address
    );
    let child = Command::new("/usr/bin/sudo")
        .arg("--")
        .arg(binary().ok_or(io::ErrorKind::NotFound)?)
        .args(args)
        .spawn()?;
    supervise(stream, child)
}

fn supervise(mut stream: UnixStream, mut child: std::process::Child) -> io::Result<()> {
    stream.set_nonblocking(true)?;
    let mut stopping = false;
    loop {
        if let Some(status) = child.try_wait()? {
            return stream.write_all(if status.success() { b"0" } else { b"1" });
        }
        if !stopping
            && !matches!(stream.read(&mut [0]),Err(e) if e.kind()==io::ErrorKind::WouldBlock)
        {
            // A live, unreaped child owns this PID. sudo forwards SIGTERM to OpenConnect.
            unsafe {
                if libc::kill(child.id() as i32, libc::SIGTERM) != 0 {
                    eprintln!("Stop failed. Press Control-C in Terminal.");
                    let _ = stream.write_all(b"!");
                }
            }
            stopping = true;
        }
        std::thread::sleep(Duration::from_millis(200));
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
    fn maps_all_menu_choices_to_separate_arguments() {
        for (index, (protocol, _)) in PROTOCOLS.iter().enumerate() {
            let g = parse_form(&format!("{index}\nhttps://VPN.test:8443/group"))
                .unwrap()
                .unwrap();
            assert_eq!(
                g.args().unwrap(),
                [
                    format!("--protocol={protocol}"),
                    "--".into(),
                    "https://vpn.test:8443/group".into()
                ]
            );
            assert_eq!(
                serde_json::from_slice::<Gateway>(&serde_json::to_vec(&g).unwrap()).unwrap(),
                g
            );
        }
    }
    #[test]
    fn stop_and_window_close_terminate_a_mock_process() {
        for close in [true, false] {
            let (mut ui, worker) = UnixStream::pair().unwrap();
            let child = Command::new("/bin/sleep").arg("4").spawn().unwrap();
            let start = Instant::now();
            let handle = std::thread::spawn(move || supervise(worker, child));
            if close {
                drop(ui);
            } else {
                ui.shutdown(std::net::Shutdown::Write).unwrap();
                let mut status = [0];
                ui.read_exact(&mut status).unwrap();
                assert_eq!(status, [b'1']);
            }
            let result = handle.join().unwrap();
            if !close {
                result.unwrap();
            }
            assert!(start.elapsed() < Duration::from_secs(3));
        }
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
