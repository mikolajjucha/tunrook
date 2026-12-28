use std::{
    io::{self, Read, Write},
    os::unix::net::UnixStream,
    path::Path,
    sync::mpsc::Sender,
    time::{Duration, Instant},
};
pub fn connect(name: String, mut cancel: UnixStream, tx: Sender<&'static str>) -> io::Result<()> {
    if !["/opt/homebrew/bin", "/usr/local/bin"].iter().any(|dir| {
        ["wg", "wg-quick", "wireguard-go", "bash"]
            .iter()
            .all(|tool| Path::new(dir).join(tool).is_file())
    }) {
        return Err(io::Error::other(
            "Install wireguard-tools and wireguard-go via Homebrew.",
        ));
    }
    let _ = tx.send("Reading WireGuard profile…");
    let bytes = crate::profiles::Kind::WireGuard.read(&name)?;
    cancel.set_nonblocking(true)?;
    let mut cancelled =
        || !matches!(cancel.read(&mut [0]),Err(e) if e.kind()==io::ErrorKind::WouldBlock);
    if cancelled() {
        return Ok(());
    }
    let mut stream =
        match crate::session::authorize(crate::session::Helper::WireGuard, &mut cancelled, &tx) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => return Ok(()),
            result => result?,
        };
    stream.write_all(&(bytes.len() as u32).to_be_bytes())?;
    stream.write_all(&bytes)?;
    drop(bytes);
    let _ = tx.send("Starting WireGuard…");
    stream.set_read_timeout(Some(Duration::from_millis(200)))?;
    let mut stopping = None;
    loop {
        if stopping.is_none() && cancelled() {
            stream.shutdown(std::net::Shutdown::Write)?;
            stopping = Some(Instant::now());
        }
        if stopping.is_some_and(|t| t.elapsed() > Duration::from_secs(30)) {
            return Err(io::Error::other(
                "WireGuard shutdown not confirmed. Check your interfaces.",
            ));
        }
        let mut event = [0];
        match stream.read(&mut event) {
            Ok(1) => match event[0] {
                b'C' => {
                    let _ = tx.send("Recent handshake");
                }
                b'U' => {
                    let _ = tx.send("Interface up · no recent handshake");
                }
                b'D' => return Ok(()),
                b'E' => {
                    return Err(io::Error::other(
                        "WireGuard cleanup failed. Check your interfaces.",
                    ));
                }
                _ => return Err(io::ErrorKind::InvalidData.into()),
            },
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) => {}
            _ => {
                return Err(io::Error::other(
                    "WireGuard stopped unexpectedly. Check the configuration.",
                ));
            }
        }
    }
}
