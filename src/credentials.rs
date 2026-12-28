use crate::{profiles::Kind, session::Target};
use std::{
    ffi::{CString, c_char, c_void},
    sync::mpsc::Sender,
};
unsafe extern "C" {
    fn credential_create(account: *const c_char, bytes: *const u8, size: usize) -> *mut c_void;
    fn credential_finish(entry: *mut c_void, connected: i32) -> i32;
    fn credential_release(entry: *mut c_void);
    fn credential_exists(account: *const c_char) -> i32;
    fn credential_forget(account: *const c_char) -> i32;
}

pub const WARNING: &str = "Could not update saved sign-in in Keychain.";
pub struct Entry(pub *mut c_void);
impl Entry {
    pub fn new(account: &str, profile: &[u8]) -> Self {
        let id = CString::new(account).expect("validated profile identifier");
        Self(unsafe { credential_create(id.as_ptr(), profile.as_ptr(), profile.len()) })
    }
    pub fn commit(&self, tx: &Sender<&'static str>) {
        if unsafe { credential_finish(self.0, 1) } == 0 {
            let _ = tx.send(WARNING);
        }
    }
    pub fn reject(&self) -> std::io::Result<()> {
        if unsafe { credential_finish(self.0, 0) } == 0 {
            return Err(std::io::Error::other(WARNING));
        }
        Ok(())
    }
}
impl Drop for Entry {
    fn drop(&mut self) {
        unsafe { credential_release(self.0) }
    }
}
impl Target {
    fn accounts(&self) -> Vec<String> {
        match self {
            Target::Imported(Kind::WireGuard, _) => vec![],
            Target::Imported(Kind::OpenVpn, name) => {
                vec![format!("ovpn:{name}"), format!("key:{name}")]
            }
            Target::Imported(Kind::Ipsec, name) => vec![format!("ike:{name}")],
            Target::OpenConnect(g) => vec![g.login_id()],
        }
    }
    pub fn has_login(&self) -> bool {
        self.accounts().iter().any(|id| {
            CString::new(id.as_str()).is_ok_and(|s| unsafe { credential_exists(s.as_ptr()) != 0 })
        })
    }
    pub fn forget_login(&self) -> Result<(), String> {
        for id in self.accounts() {
            let key = CString::new(id).map_err(|_| WARNING)?;
            if unsafe { credential_forget(key.as_ptr()) } == 0 {
                return Err(WARNING.into());
            }
        }
        Ok(())
    }
}
