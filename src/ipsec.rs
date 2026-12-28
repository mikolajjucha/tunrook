use crate::{
    ipsec_config::{Profile, installation},
    profiles::Kind,
    session::{Helper, authorize},
};
use std::{
    ffi::{CStr, CString, c_char},
    io::{self, Read, Write},
    os::unix::net::UnixStream,
    sync::mpsc::Sender,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

unsafe extern "C" {
    fn ipsec_prompt(
        title: *const c_char,
        password: *mut c_char,
        capacity: usize,
        entry: *mut std::ffi::c_void,
    ) -> i32;
}
pub fn connect(
    name: String,
    mut cancel: UnixStream,
    tx: Sender<&'static str>,
    report: Sender<crate::desktop::Sample>,
) -> io::Result<()> {
    installation()
        .ok_or_else(|| io::Error::other("Install strongSwan with brew install strongswan."))?;
    let bytes = Kind::Ipsec.read(&name)?;
    let p = Profile::decode(&bytes).map_err(io::Error::other)?;
    let title = CString::new(format!("{} at {}", p.user, p.host))?;
    drop(p);
    cancel.set_nonblocking(true)?;
    let mut cancelled =
        || !matches!(cancel.read(&mut [0]),Err(e) if e.kind()==io::ErrorKind::WouldBlock);
    if cancelled() {
        return Ok(());
    }
    let _ = tx.send("Waiting for IPsec password…");
    let entry = crate::credentials::Entry::new(&format!("ike:{name}"), &bytes);
    let mut pass = Zeroizing::new([0u8; 513]);
    match unsafe {
        ipsec_prompt(
            title.as_ptr(),
            pass.as_mut_ptr().cast(),
            pass.len(),
            entry.0,
        )
    } {
        0 => return Ok(()),
        1 => {}
        -2 => return Err(io::Error::other(crate::credentials::WARNING)),
        _ => return Err(io::Error::other("Enter an EAP password of 1–512 bytes.")),
    }
    if cancelled() {
        return Ok(());
    }
    let mut stream = match authorize(Helper::Ipsec, &mut cancelled, &tx) {
        Err(e) if e.kind() == io::ErrorKind::Interrupted => return Ok(()),
        result => result?,
    };
    for data in [
        bytes.as_slice(),
        CStr::from_bytes_until_nul(&pass[..])
            .map_err(|_| io::ErrorKind::InvalidData)?
            .to_bytes(),
    ] {
        stream.write_all(&(data.len() as u32).to_be_bytes())?;
        stream.write_all(data)?;
    }
    drop(pass);
    drop(bytes);
    let _ = tx.send("Starting IPsec…");
    stream.set_read_timeout(Some(Duration::from_millis(250)))?;
    let mut stopped = None;
    loop {
        if stopped.is_none() && cancelled() {
            stream.shutdown(std::net::Shutdown::Write)?;
            stopped = Some(Instant::now());
        }
        if stopped.is_some_and(|t| t.elapsed() > Duration::from_secs(30)) {
            return Err(io::Error::other("IPsec shutdown not confirmed."));
        }
        let mut tag = [0];
        match stream.read(&mut tag) {
            Ok(1) => match tag[0] {
                b'I' => {
                    let _ = tx.send("Negotiating IKEv2 and EAP…");
                }
                b'T' => crate::desktop::receive(&mut stream, &report)?,
                b'C' => {
                    if stopped.is_none() {
                        entry.commit(&tx);
                    }
                    let _ = tx.send("Connected");
                }
                b'D' => return Ok(()),
                b'B' => {
                    return Err(io::Error::other(
                        "Another strongSwan daemon is running. Stop it first.",
                    ));
                }
                b'A' => {
                    entry.reject()?;
                    return Err(io::Error::other(
                        "IPsec authentication failed. Check the key, username, password and IDs.",
                    ));
                }
                b'P' => {
                    return Err(io::Error::other(
                        "IPsec proposal or subnet rejected. Check Phase 1 and 2 settings with IT.",
                    ));
                }
                b'N' => {
                    return Err(io::Error::other(
                        "IKEv2 could not connect. Check the gateway, network and credentials.",
                    ));
                }
                b'L' => {
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        "The IPsec tunnel was lost.",
                    ));
                }
                b'E' => {
                    return Err(io::Error::other(
                        "IPsec cleanup failed. Check the tunnel before reconnecting.",
                    ));
                }
                _ => {
                    return Err(io::Error::other(
                        "Could not start strongSwan. Check the installation and available VPN ports.",
                    ));
                }
            },
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) => {}
            _ => return Err(io::Error::other("IPsec helper stopped unexpectedly.")),
        }
    }
}
