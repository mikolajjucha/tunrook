use crate::wg_config;
use std::{
    ffi::{CString, c_char, c_void},
    fs::OpenOptions,
    io::{self, Read, Write},
    os::unix::{fs::OpenOptionsExt, net::UnixStream},
    path::Path,
    sync::mpsc::Sender,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;
type Receive = extern "C" fn(*mut c_void, *const u8, usize);
unsafe extern "C" {
    fn wg_accounts(callback: Receive, ctx: *mut c_void) -> i32;
    fn wg_add(account: *const c_char, bytes: *const u8, len: usize) -> i32;
    fn wg_read(account: *const c_char, callback: Receive, ctx: *mut c_void) -> i32;
    fn wg_remove(account: *const c_char) -> i32;
}

fn check(code: i32) -> Result<(), String> {
    match code {
        0 => Ok(()),
        -25299 => Err("A WireGuard profile with this name already exists.".into()),
        _ => Err(format!("WireGuard Keychain access failed ({code}).")),
    }
}
pub fn list() -> Result<Vec<String>, String> {
    extern "C" fn receive(ctx: *mut c_void, ptr: *const u8, len: usize) {
        // Keychain callbacks are synchronous. Copy each borrowed account name.
        unsafe {
            let names = &mut *ctx.cast::<Vec<String>>();
            if let Ok(name) = std::str::from_utf8(std::slice::from_raw_parts(ptr, len)) {
                names.push(name.to_owned());
            }
        }
    }
    let mut names: Vec<String> = vec![];
    check(unsafe { wg_accounts(receive, std::ptr::from_mut(&mut names).cast()) })?;
    names.sort();
    Ok(names)
}
pub fn import(path: &Path) -> Result<String, String> {
    if !path
        .extension()
        .is_some_and(|s| s.eq_ignore_ascii_case("conf"))
    {
        return Err("Choose a WireGuard .conf file.".into());
    }
    let name = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or_default()
        .trim();
    if name.is_empty() || name.len() > 180 || name.chars().any(|c| c.is_control()) {
        return Err("Invalid profile name.".into());
    }
    let account = CString::new(name).map_err(|_| "Invalid file name.")?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| "Cannot open this file.")?;
    if !file
        .metadata()
        .is_ok_and(|m| m.is_file() && m.len() <= wg_config::LIMIT as u64)
    {
        return Err("Choose a regular file up to 256 KB.".into());
    }
    let mut data = Zeroizing::new(String::new());
    file.take(wg_config::LIMIT as u64 + 1)
        .read_to_string(&mut data)
        .map_err(|_| "Cannot read configuration as UTF-8.")?;
    let config = wg_config::parse(&data)?;
    check(unsafe { wg_add(account.as_ptr(), config.as_ptr(), config.len()) })?;
    Ok(name.into())
}
pub fn remove(name: &str) -> Result<(), String> {
    let account = CString::new(name).map_err(|_| "Invalid profile name.")?;
    check(unsafe { wg_remove(account.as_ptr()) })
}

fn read(name: &str) -> io::Result<Zeroizing<Vec<u8>>> {
    extern "C" fn receive(ctx: *mut c_void, ptr: *const u8, len: usize) {
        if len <= wg_config::LIMIT {
            unsafe {
                (*ctx.cast::<Vec<u8>>()).extend_from_slice(std::slice::from_raw_parts(ptr, len));
            }
        }
    }
    let account = CString::new(name)?;
    let mut bytes = Zeroizing::new(Vec::new());
    check(unsafe {
        wg_read(
            account.as_ptr(),
            receive,
            std::ptr::from_mut(&mut *bytes).cast(),
        )
    })
    .map_err(io::Error::other)?;
    if bytes.is_empty() {
        return Err(io::Error::other("Empty or invalid WireGuard profile."));
    }
    Ok(bytes)
}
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
    let bytes = read(&name)?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use base64::prelude::*;
    #[test]
    #[ignore = "creates and removes one synthetic Keychain item"]
    fn keychain_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let name = format!(
            "Tunrook test {}",
            dir.path().file_name().unwrap().to_string_lossy()
        );
        let path = dir.path().join(format!("{name}.conf"));
        let sample = format!(
            "[Interface]\nPrivateKey={}\nAddress=192.0.2.2/32\n[Peer]\nPublicKey={}\nEndpoint=example.invalid:51820\nAllowedIPs=192.0.2.0/24\n",
            BASE64_STANDARD.encode([1; 32]),
            BASE64_STANDARD.encode([2; 32])
        );
        std::fs::write(&path, &sample).unwrap();
        let imported = import(&path).unwrap();
        let saved = read(&imported);
        let duplicate = import(&path);
        let names = list();
        remove(&imported).unwrap();
        assert_eq!(name, imported);
        assert!(duplicate.is_err());
        assert!(names.unwrap().contains(&name));
        assert!(saved.unwrap().as_slice() == wg_config::parse(&sample).unwrap().as_bytes());
        assert!(!list().unwrap().contains(&name));
        assert!(path.exists());
    }
}
