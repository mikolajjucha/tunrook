use crate::{
    ovpn_config,
    profiles::Kind,
    session::{Helper, authorize},
};
use std::{
    ffi::{CStr, CString, c_char},
    io::{self, Read, Write},
    os::unix::net::UnixStream,
    sync::mpsc::Sender,
    time::Duration,
};
use zeroize::Zeroizing;
pub const SPLIT_DNS: &str = "Connected · Split DNS";
pub const CONNECTED_DNS: &str = "Connected · VPN DNS";
unsafe extern "C" {
    fn ovpn_prompt(
        profile: *const c_char,
        login: i32,
        user: *mut c_char,
        password: *mut c_char,
        capacity: usize,
    ) -> i32;
}
fn send(stream: &mut UnixStream, bytes: &[u8]) -> io::Result<()> {
    stream.write_all(&(bytes.len() as u32).to_be_bytes())?;
    stream.write_all(bytes)
}
fn prompt(stream: &mut UnixStream, name: &str, login: bool) -> io::Result<bool> {
    let profile = CString::new(name)?;
    let mut user = Zeroizing::new([0u8; 513]);
    let mut pass = Zeroizing::new([0u8; 513]);
    match unsafe {
        ovpn_prompt(
            profile.as_ptr(),
            login.into(),
            user.as_mut_ptr().cast(),
            pass.as_mut_ptr().cast(),
            pass.len(),
        )
    } {
        0 => return Ok(false),
        1 => {}
        _ => return Err(io::Error::other("Enter credentials of 1–512 bytes.")),
    }
    for value in [&user, &pass].into_iter().skip(usize::from(!login)) {
        let bytes = CStr::from_bytes_until_nul(&value[..])
            .map_err(|_| io::ErrorKind::InvalidData)?
            .to_bytes();
        send(stream, bytes)?;
    }
    Ok(true)
}
pub fn connect(name: String, mut cancel: UnixStream, tx: Sender<&'static str>) -> io::Result<()> {
    ovpn_config::binary()
        .ok_or_else(|| io::Error::other("Install OpenVPN with brew install openvpn."))?;
    let bytes = Kind::OpenVpn.read(&name)?;
    cancel.set_nonblocking(true)?;
    let mut cancelled =
        || !matches!(cancel.read(&mut [0]),Err(e) if e.kind()==io::ErrorKind::WouldBlock);
    let mut stream = match authorize(Helper::OpenVpn, &mut cancelled, &tx) {
        Err(e) if e.kind() == io::ErrorKind::Interrupted => return Ok(()),
        r => r?,
    };
    send(&mut stream, &bytes)?;
    drop(bytes);
    let _ = tx.send("Starting OpenVPN…");
    stream.set_read_timeout(Some(Duration::from_millis(200)))?;
    let mut stopping = false;
    loop {
        if !stopping && cancelled() {
            stream.shutdown(std::net::Shutdown::Write)?;
            stopping = true;
            stream.set_read_timeout(Some(Duration::from_secs(15)))?;
        }
        let mut event = [0];
        let status = match stream.read(&mut event) {
            Ok(1) => match event[0] {
                b'C' => "Connected",
                b'S' => CONNECTED_DNS,
                b'P' => SPLIT_DNS,
                b'R' => "Reconnecting…",
                b'A' | b'K' => {
                    if stopping || !prompt(&mut stream, &name, event[0] == b'A')? {
                        return Ok(());
                    }
                    "Authenticating…"
                }
                b'N' => {
                    return Err(io::Error::other(
                        "Could not apply VPN DNS. OpenVPN stopped.",
                    ));
                }
                b'F' => {
                    return Err(io::Error::other(
                        "OpenVPN sign-in failed or requires an unsupported challenge.",
                    ));
                }
                b'D' => return Ok(()),
                _ => {
                    return Err(io::Error::other(
                        "OpenVPN failed. Check the profile and server settings.",
                    ));
                }
            },
            Err(e)
                if !stopping
                    && matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
            {
                continue;
            }
            _ => return Err(io::Error::other("Lost contact with the OpenVPN helper.")),
        };
        let _ = tx.send(status);
    }
}
