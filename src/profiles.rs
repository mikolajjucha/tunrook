use crate::{ovpn_config, wg_config};
#[derive(Clone, Copy, PartialEq)]
#[repr(i32)]
pub enum Kind {
    WireGuard,
    OpenVpn,
    Ipsec,
}
const LIMIT: usize = wg_config::LIMIT;
const _: () = assert!(LIMIT == ovpn_config::LIMIT);
use std::{
    ffi::{CString, c_char, c_void},
    fs::OpenOptions,
    io::{self, Read},
    os::unix::fs::OpenOptionsExt,
    path::Path,
};
use zeroize::Zeroizing;
type Receive = extern "C" fn(*mut c_void, *const u8, usize);
unsafe extern "C" {
    fn profile_accounts(kind: Kind, callback: Receive, ctx: *mut c_void) -> i32;
    fn profile_add(kind: Kind, account: *const c_char, bytes: *const u8, len: usize) -> i32;
    fn profile_read(kind: Kind, account: *const c_char, callback: Receive, ctx: *mut c_void)
    -> i32;
    fn profile_replace(
        kind: Kind,
        previous: *const c_char,
        account: *const c_char,
        bytes: *const u8,
        len: usize,
    ) -> i32;
    fn profile_remove(kind: Kind, account: *const c_char) -> i32;
}

fn check(code: i32) -> Result<(), String> {
    match code {
        0 => Ok(()),
        -25299 => Err("A profile with this name already exists.".into()),
        _ => Err(format!("Keychain access failed ({code}).")),
    }
}
impl Kind {
    pub fn from_path(path: &Path) -> Result<Self, String> {
        match path.extension().and_then(|v| v.to_str()) {
            Some(ext) if ext.eq_ignore_ascii_case("ovpn") => Ok(Self::OpenVpn),
            Some(ext) if ext.eq_ignore_ascii_case("conf") => Ok(Self::WireGuard),
            _ => Err("Choose an OpenVPN .ovpn or WireGuard .conf file.".into()),
        }
    }
    pub fn list(self) -> Result<Vec<String>, String> {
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
        check(unsafe { profile_accounts(self, receive, std::ptr::from_mut(&mut names).cast()) })?;
        names.sort();
        Ok(names)
    }
    #[cfg(test)]
    pub fn import(self, path: &Path) -> Result<String, String> {
        let (name, data) = self.read_source(path)?;
        self.save_source(path, &name, &data, &Default::default(), &mut vec![])
    }
    pub fn read_source(self, path: &Path) -> Result<(String, Zeroizing<String>), String> {
        if Self::from_path(path)? != self {
            return Err("Profile type does not match the file.".into());
        }
        let name = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or_default()
            .trim();
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
            .map_err(|_| "Cannot open this file.")?;
        if !file
            .metadata()
            .is_ok_and(|m| m.is_file() && m.len() <= LIMIT as u64)
        {
            return Err("Choose a regular file up to 256 KB.".into());
        }
        let mut data = Zeroizing::new(String::new());
        file.take(LIMIT as u64 + 1)
            .read_to_string(&mut data)
            .map_err(|_| "Cannot read configuration as UTF-8.")?;
        if data.len() > LIMIT {
            return Err("Configuration exceeds 256 KB.".into());
        }
        Ok((name.into(), data))
    }
    pub fn save_source(
        self,
        path: &Path,
        name: &str,
        data: &str,
        picks: &std::collections::HashMap<String, String>,
        missing: &mut Vec<(String, String, String)>,
    ) -> Result<String, String> {
        let config = match self {
            Self::Ipsec => return Err("Use the IPsec form.".into()),
            Self::WireGuard => wg_config::parse(data)?,
            Self::OpenVpn => crate::ovpn_import::resolve(path, data, picks, missing)?,
        };
        self.store(name, &config)
    }
    pub(super) fn store(self, name: &str, config: &str) -> Result<String, String> {
        let name = name.trim();
        if name.is_empty() || name.len() > 180 || name.chars().any(|c| c.is_control()) {
            return Err("Invalid profile name.".into());
        }
        let account = CString::new(name).map_err(|_| "Invalid file name.")?;
        check(unsafe { profile_add(self, account.as_ptr(), config.as_ptr(), config.len()) })?;
        Ok(name.into())
    }
    pub fn replace(self, previous: &str, name: &str, config: &str) -> Result<(), String> {
        if name.is_empty() || name.len() > 180 || name.chars().any(|c| c.is_control()) {
            return Err("Invalid profile name.".into());
        }
        let old = CString::new(previous).map_err(|_| "Invalid profile name.")?;
        let new = CString::new(name).map_err(|_| "Invalid profile name.")?;
        check(unsafe {
            profile_replace(
                self,
                old.as_ptr(),
                new.as_ptr(),
                config.as_ptr(),
                config.len(),
            )
        })
    }
    pub fn remove(self, name: &str) -> Result<(), String> {
        let account = CString::new(name).map_err(|_| "Invalid profile name.")?;
        check(unsafe { profile_remove(self, account.as_ptr()) })
    }

    pub fn read(self, name: &str) -> io::Result<Zeroizing<Vec<u8>>> {
        extern "C" fn receive(ctx: *mut c_void, ptr: *const u8, len: usize) {
            if len <= LIMIT {
                unsafe {
                    (*ctx.cast::<Vec<u8>>())
                        .extend_from_slice(std::slice::from_raw_parts(ptr, len));
                }
            }
        }
        let account = CString::new(name)?;
        let mut bytes = Zeroizing::new(Vec::new());
        check(unsafe {
            profile_read(
                self,
                account.as_ptr(),
                receive,
                std::ptr::from_mut(&mut *bytes).cast(),
            )
        })
        .map_err(io::Error::other)?;
        if bytes.is_empty() {
            return Err(io::Error::other("Empty or invalid profile."));
        }
        Ok(bytes)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use base64::prelude::*;
    #[test]
    fn detect_import_type() {
        assert!(matches!(
            Kind::from_path(Path::new("office.OVPN")),
            Ok(Kind::OpenVpn)
        ));
        assert!(matches!(
            Kind::from_path(Path::new("home.Conf")),
            Ok(Kind::WireGuard)
        ));
        for file in ["cert.p12", "tls.key", "profile.ovpn.txt", "profile.ipsec"] {
            assert!(Kind::from_path(Path::new(file)).is_err());
        }
    }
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
        let kind = Kind::WireGuard;
        let imported = kind.import(&path).unwrap();
        let ovpn = path.with_extension("ovpn");
        let (head, block) = ovpn_config::tests::SAMPLE.split_once("<ca>").unwrap();
        let ca = dir.path().join("test.crt");
        std::fs::write(&ca, block.split_once("</ca>").unwrap().0).unwrap();
        std::fs::write(&ovpn, format!("{head}ca test.crt")).unwrap();
        let other = Kind::OpenVpn;
        assert_eq!(other.import(&ovpn).unwrap(), name);
        std::fs::remove_file(ca).unwrap();
        let ike = Kind::Ipsec;
        let test = r#"{"host":"vpn.invalid","user":"demo","psk":"dummy","remote":"","local":"","subnet":""}"#;
        ike.store(&name, test).unwrap();
        let data = ike.read(&name);
        ike.remove(&name).unwrap();
        assert_eq!(data.unwrap().as_slice(), test.as_bytes());
        let stored = other.read(&name);
        other.remove(&name).unwrap();
        assert!(
            stored.unwrap().as_slice()
                == ovpn_config::parse(ovpn_config::tests::SAMPLE)
                    .unwrap()
                    .as_bytes()
        );
        let saved = kind.read(&imported);
        let duplicate = kind.import(&path);
        let names = kind.list();
        kind.remove(&imported).unwrap();
        assert_eq!(name, imported);
        assert!(duplicate.is_err());
        assert!(names.unwrap().contains(&name));
        assert!(saved.unwrap().as_slice() == wg_config::parse(&sample).unwrap().as_bytes());
        assert!(!kind.list().unwrap().contains(&name));
        assert!(path.exists());
    }
}
