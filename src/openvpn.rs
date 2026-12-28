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
    fn ovpn_code(profile: *const c_char, out: *mut c_char, capacity: usize) -> i32;
    fn ovpn_prompt(
        profile: *const c_char,
        login: i32,
        user: *mut c_char,
        password: *mut c_char,
        capacity: usize,
        entry: *mut std::ffi::c_void,
    ) -> i32;
}
fn send(stream: &mut UnixStream, bytes: &[u8]) -> io::Result<()> {
    stream.write_all(&(bytes.len() as u32).to_be_bytes())?;
    stream.write_all(bytes)
}
fn prompt(
    stream: &mut UnixStream,
    name: &str,
    login: bool,
    entry: &crate::credentials::Entry,
) -> io::Result<bool> {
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
            entry.0,
        )
    } {
        0 => return Ok(false),
        1 => {}
        -2 => return Err(io::Error::other(crate::credentials::WARNING)),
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
pub fn connect(
    name: String,
    mut cancel: UnixStream,
    tx: Sender<&'static str>,
    report: Sender<crate::desktop::Sample>,
) -> io::Result<()> {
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
    let login = crate::credentials::Entry::new(&format!("ovpn:{name}"), &bytes);
    let key = crate::credentials::Entry::new(&format!("key:{name}"), &bytes);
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
                b'T' => {
                    crate::desktop::receive(&mut stream, &report)?;
                    continue;
                }
                b'C' => "Connected",
                b'S' => CONNECTED_DNS,
                b'P' => SPLIT_DNS,
                b'R' => "Reconnecting…",
                b'L' => {
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        "OpenVPN tunnel was lost.",
                    ));
                }
                b'M' | b'A' | b'K' => {
                    if stopping
                        || !prompt(
                            &mut stream,
                            &name,
                            event[0] != b'K',
                            if event[0] != b'K' { &login } else { &key },
                        )?
                    {
                        return Ok(());
                    }
                    if event[0] == b'M' {
                        let _ = tx.send("Waiting for one-time code…");
                        let mut otp = Zeroizing::new([0u8; 129]);
                        let profile = CString::new(name.as_str())?;
                        match unsafe {
                            ovpn_code(profile.as_ptr(), otp.as_mut_ptr().cast(), otp.len())
                        } {
                            0 => return Ok(()),
                            1 => send(
                                &mut stream,
                                CStr::from_bytes_until_nul(&otp[..])
                                    .map_err(|_| io::ErrorKind::InvalidData)?
                                    .to_bytes(),
                            )?,
                            _ => {
                                return Err(io::Error::other(
                                    "Enter a one-time code of 1–128 bytes.",
                                ));
                            }
                        }
                    }
                    "Authenticating…"
                }
                b'N' => {
                    return Err(io::Error::other(
                        "Could not apply VPN DNS. OpenVPN stopped.",
                    ));
                }
                b'X' | b'Y' => {
                    let rejected = if event[0] == b'X' { &login } else { &key };
                    rejected.reject()?;
                    return Err(io::Error::other(if event[0] == b'X' {
                        "OpenVPN rejected the login. Connect again to enter it."
                    } else {
                        "Private key passphrase rejected. Connect again to retry."
                    }));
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
        if !stopping && matches!(event[0], b'C' | b'S' | b'P') {
            login.commit(&tx);
            key.commit(&tx);
        }
        let _ = tx.send(status);
    }
}
