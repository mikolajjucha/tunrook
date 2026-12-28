// The privileged helper accepts a fixed profile schema, never swanctl directives.
use serde::{Deserialize, Serialize};
use std::path::Path;
use zeroize::Zeroize;

pub const MAX_PROFILE: usize = 8192;

pub fn installation() -> Option<&'static Path> {
    ["/opt/homebrew/opt/strongswan", "/usr/local/opt/strongswan"]
        .map(Path::new)
        .into_iter()
        .find(|p| {
            [
                "libexec/ipsec/charon",
                "bin/swanctl",
                "lib/ipsec/plugins/libstrongswan-eap-mschapv2.so",
                "lib/ipsec/plugins/libstrongswan-vici.so",
            ]
            .iter()
            .all(|f| p.join(f).is_file())
        })
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    pub host: String,
    pub user: String,
    pub psk: String,
    pub local: String,
    pub remote: String,
    pub subnet: String,
}
impl Drop for Profile {
    fn drop(&mut self) {
        self.psk.zeroize();
    }
}
impl Profile {
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.host.len() > 253
            || !self.host.split('.').all(|part| {
                !part.is_empty()
                    && part.len() <= 63
                    && !part.starts_with('-')
                    && !part.ends_with('-')
                    && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
        {
            return Err("Enter the Remote Gateway IP or hostname without a port or https://.");
        }
        for value in [&self.user, &self.local, &self.remote] {
            if value.len() > 253
                || !value
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-@+".contains(&b))
            {
                return Err("Use letters, numbers or . _ - @ + in the username and IDs.");
            }
        }
        if self.user.is_empty() {
            return Err("Enter the EAP username.");
        }
        if self.psk.trim().is_empty()
            || self.psk.len() > 1024
            || self.psk.chars().any(char::is_control)
        {
            return Err("Enter a pre-shared key of up to 1024 bytes.");
        }
        if !self.subnet.is_empty()
            && !self.subnet.split_once('/').is_some_and(|(ip, bits)| {
                ip.parse::<std::net::Ipv4Addr>().is_ok()
                    && bits.parse::<u8>().is_ok_and(|n| n <= 32)
                    && bits.bytes().all(|b| b.is_ascii_digit())
            })
        {
            return Err("Use an IPv4 network such as 10.0.0.0/24 or leave it empty.");
        }
        Ok(())
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() > MAX_PROFILE {
            return Err("IPsec profile too large.");
        }
        let value: Self = serde_json::from_slice(bytes).map_err(|_| "Invalid IPsec profile.")?;
        value.validate()?;
        Ok(value)
    }
}
