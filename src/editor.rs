use crate::{
    openconnect, ovpn_config, ovpn_import, profiles::Kind, session::Target, wg_config as wg,
};
use gpui::AsyncApp;
use std::{
    collections::HashMap,
    ffi::{CString, c_char},
    fmt::Write,
    path::Path,
};
use zeroize::{Zeroize, Zeroizing};

unsafe extern "C" {
    fn show_editor(kind: i32);
    fn editor_input(len: *mut usize) -> *const u8;
    fn editor_reply(error: *const c_char);
}

pub async fn edit(kind: Option<Kind>, fortinet: bool, cx: &AsyncApp) -> Option<Target> {
    let page = match kind {
        Some(Kind::Ipsec) => 4,
        Some(Kind::WireGuard) => 0,
        Some(Kind::OpenVpn) => 1,
        None if fortinet => 3,
        None => 2,
    };
    unsafe { show_editor(page) };
    loop {
        cx.background_executor()
            .timer(std::time::Duration::from_millis(70))
            .await;
        let mut len = 0;
        let ptr = unsafe { editor_input(&mut len) };
        if ptr.is_null() {
            continue;
        }
        if len == 0 {
            return None;
        }
        // Copy before yielding to AppKit. Secret fields never enter dashboard state.
        let data = Zeroizing::new(unsafe { std::slice::from_raw_parts(ptr, len) }.to_vec());
        let result = cx
            .background_executor()
            .spawn(async move { save(kind, &data) })
            .await;
        match result {
            Ok(target) => {
                unsafe { editor_reply(std::ptr::null()) };
                return Some(target);
            }
            Err(error) => {
                let message = CString::new(error).unwrap_or_default();
                unsafe { editor_reply(message.as_ptr()) };
            }
        }
    }
}

struct Fields(HashMap<String, String>);
impl Drop for Fields {
    fn drop(&mut self) {
        for v in self.0.values_mut() {
            v.zeroize();
        }
    }
}
impl Fields {
    fn get(&self, key: &str) -> &str {
        self.0.get(key).map_or("", |s| s.trim())
    }
    fn wireguard(&self) -> Result<Zeroizing<String>, String> {
        let mut config = Zeroizing::new(String::with_capacity(4096));
        let mut section = "Interface";
        writeln!(config, "[Interface]").unwrap();
        for field in [
            "Address",
            "PrivateKey",
            "DNS",
            "MTU",
            "ListenPort",
            "Endpoint",
            "PublicKey",
            "AllowedIPs",
            "PresharedKey",
            "PersistentKeepalive",
        ] {
            if field == "Endpoint" {
                section = "Peer";
                config.push_str("[Peer]\n");
            }
            let value = self.get(field);
            if value.is_empty()
                && !matches!(
                    field,
                    "Address" | "PrivateKey" | "Endpoint" | "PublicKey" | "AllowedIPs"
                )
            {
                continue;
            }
            if value.contains('#') {
                return Err(format!("Check {field} in {section}."));
            }
            let valid = match field {
                "PrivateKey" | "PublicKey" | "PresharedKey" => wg::key(value),
                "Address" | "AllowedIPs" => wg::list(value, wg::network),
                "Endpoint" => wg::endpoint(value),
                "DNS" => wg::list(value, |d| {
                    d.parse::<std::net::IpAddr>().is_ok() || wg::hostname(d)
                }),
                "MTU" => value.parse::<u16>().is_ok_and(|n| n >= 576),
                _ => value.parse::<u16>().is_ok(),
            };
            if !valid {
                return Err(format!("Check {field} in {section}."));
            }
            writeln!(config, "{field} = {value}").unwrap();
        }
        wg::parse(&config)
    }
    fn openvpn(&self) -> Result<Zeroizing<String>, String> {
        let host = self.get("host");
        if !wg::hostname(host) && host.parse::<std::net::IpAddr>().is_err() {
            return Err("Enter a server hostname or IP address.".into());
        }
        let port = self
            .get("port")
            .parse::<u16>()
            .ok()
            .filter(|v| *v > 0)
            .ok_or("Enter a port from 1 to 65535.")?;
        let proto = match self.get("transport") {
            "0" => "udp",
            "1" => "tcp-client",
            _ => return Err("Choose UDP or TCP.".into()),
        };
        let mut config = Zeroizing::new(String::with_capacity(ovpn_config::LIMIT));
        writeln!(
            config,
            "client\ndev tun\nnobind\nproto {proto}\nremote {host} {port}"
        )
        .unwrap();
        let login = matches!(self.get("login"), "1" | "2");
        if login {
            config.push_str("auth-user-pass\n");
            if self.get("login") == "2" {
                config.push_str("static-challenge OTP 0\n");
            }
        }
        if self.get("ca").is_empty() && self.get("pkcs12").is_empty() {
            return Err("Choose a CA certificate or PKCS#12 in Identity.".into());
        }
        if !login && self.get("cert").is_empty() && self.get("pkcs12").is_empty() {
            return Err("Enable password login or choose a client certificate.".into());
        }
        let tls = match self.get("tls") {
            "1" | "2" => "tls-auth",
            "3" => "tls-crypt",
            "4" => "tls-crypt-v2",
            _ => "",
        };
        if tls.is_empty() != self.get("tlsFile").is_empty() {
            return Err("Choose both TLS protection and its key in Identity.".into());
        }
        for tag in ["ca", "cert", "key", "pkcs12", tls] {
            if tag.is_empty() {
                continue;
            }
            let file = self.get(if tag == tls { "tlsFile" } else { tag });
            if file.is_empty() {
                continue;
            }
            let path = Path::new(file);
            if !path.is_absolute() {
                return Err("Choose a certificate or key file.".into());
            }
            // These paths come from individual user picks, never an imported profile.
            ovpn_import::append_file(
                &mut config,
                path.parent().ok_or("Invalid file path.")?,
                file,
                tag,
            )?;
            if tag == "tls-auth" {
                writeln!(config, "key-direction {}", u8::from(self.get("tls") == "1")).unwrap();
            }
        }
        if self.0.contains_key("routing") {
            return routing::configure(&config, self);
        }
        self.append_dns(&mut config)?;
        ovpn_config::parse(&config)
    }
    fn append_dns(&self, config: &mut String) -> Result<(), String> {
        let servers = self.get("dns");
        let routes = self.get("domains");
        if !servers.is_empty() {
            let values: Vec<_> = servers.split(',').map(str::trim).collect();
            if values.len() > 8 || !values.iter().all(|v| ovpn_config::dns_address(v)) {
                return Err("Enter DNS IP addresses separated by commas.".into());
            }
            writeln!(config, "dns server 1 address {}", values.join(" ")).unwrap();
        }
        if !routes.is_empty() {
            let values: Vec<_> = routes.split(',').map(str::trim).collect();
            if servers.is_empty()
                || values.len() > 16
                || !values.iter().all(|v| ovpn_config::dns_domain(v))
            {
                return Err("Split DNS needs server IPs and valid domain names.".into());
            }
            writeln!(config, "dns server 1 resolve-domains {}", values.join(" ")).unwrap();
        }
        Ok(())
    }
}
fn save(kind: Option<Kind>, data: &[u8]) -> Result<Target, String> {
    let fields = Fields(serde_json::from_slice(data).map_err(|_| "Invalid form data.")?);
    if fields.0.values().any(|v| v.chars().any(|c| c.is_control())) {
        return Err("Remove line breaks and control characters.".into());
    }
    if let Some(kind) = kind {
        let name = fields.get("name");
        if name.is_empty() || name.len() > 180 {
            return Err("Enter a profile name up to 180 bytes.".into());
        }
        let config = match kind {
            Kind::Ipsec => {
                let p = crate::ipsec_config::Profile {
                    host: fields.get("host").into(),
                    user: fields.get("user").into(),
                    psk: fields.0.get("psk").cloned().unwrap_or_default(),
                    local: fields.get("local").into(),
                    remote: fields.get("remote").into(),
                    subnet: fields.get("subnet").into(),
                };
                p.validate()?;
                Zeroizing::new(
                    serde_json::to_string(&p).map_err(|_| "Could not save IPsec profile.")?,
                )
            }
            Kind::WireGuard => fields.wireguard()?,
            Kind::OpenVpn => fields.openvpn()?,
        };
        Ok(Target::Imported(kind, kind.store(name, &config)?))
    } else {
        let mut gateway = openconnect::parse_form(&format!(
            "{}\n{}",
            fields.get("protocol"),
            fields.get("gateway")
        ))?
        .ok_or("Enter a gateway.")?;
        let name = fields.get("name");
        if name.len() > 180 {
            return Err("Use a shorter connection name.".into());
        }
        gateway.name = name.to_owned();
        let mut rows = openconnect::load().map_err(|_| "Could not read saved gateways.")?;
        if rows.iter().any(|g| g.same_endpoint(&gateway)) {
            return Err("This gateway is already saved.".into());
        }
        rows.push(gateway.clone());
        openconnect::save(&rows).map_err(|_| "Could not save this gateway.")?;
        Ok(Target::OpenConnect(gateway))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::prelude::*;
    #[test]
    fn wireguard_fields_round_trip() {
        let mut fields = Fields(HashMap::from([
            ("Address".into(), "10.0.0.2/32".into()),
            ("PrivateKey".into(), BASE64_STANDARD.encode([1; 32])),
            ("PublicKey".into(), BASE64_STANDARD.encode([2; 32])),
            ("Endpoint".into(), "vpn.invalid:51820".into()),
            ("AllowedIPs".into(), "10.0.0.0/8, fd00::/64".into()),
            ("PersistentKeepalive".into(), "25".into()),
        ]));
        let profile = fields.wireguard().unwrap();
        assert_eq!(profile, wg::parse(&profile).unwrap());
        fields.0.insert("PrivateKey".into(), "secret".into());
        let err = fields.wireguard().unwrap_err();
        assert!(err.contains("PrivateKey") && !err.contains("secret"));
    }
    #[test]
    fn reject_injected_lines_before_storage() {
        let data = br#"{"name":"test","host":"vpn.invalid\nup bad"}"#;
        assert!(matches!(save(Some(Kind::OpenVpn),data),Err(e) if e.contains("line breaks")));
    }
    #[test]
    fn openvpn_picks_files_from_different_directories() {
        let dir = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        let ca = dir.path().join("Demo CA.crt");
        let key = other.path().join("ta.key");
        std::fs::write(
            &ca,
            "-----BEGIN CERTIFICATE-----\nZXhhbXBsZQ==\n-----END CERTIFICATE-----",
        )
        .unwrap();
        std::fs::write(
            &key,
            "-----BEGIN OpenVPN Static key V1-----\n1234\n-----END OpenVPN Static key V1-----",
        )
        .unwrap();
        let mut fields = Fields(HashMap::from([
            ("host".into(), "vpn.invalid".into()),
            ("port".into(), "443".into()),
            ("transport".into(), "1".into()),
            ("login".into(), "1".into()),
            ("ca".into(), ca.display().to_string()),
            ("tlsFile".into(), key.display().to_string()),
            ("tls".into(), "1".into()),
            ("dns".into(), "10.0.0.1, fd00::1".into()),
            ("domains".into(), "corp.invalid".into()),
        ]));
        let profile = fields.openvpn().unwrap();
        assert!(
            profile.contains("proto tcp-client")
                && profile.contains("key-direction 1")
                && profile.contains("dns server 1 resolve-domains corp.invalid")
                && !profile.contains("ta.key")
        );
        assert_eq!(profile, ovpn_config::parse(&profile).unwrap());
        fields.0.remove("dns");
        assert!(fields.openvpn().is_err());
    }
}

#[path = "revise.rs"]
mod revise;
pub use revise::existing;

pub async fn import(
    path: std::path::PathBuf,
    cx: &AsyncApp,
) -> Result<Option<(Kind, String)>, String> {
    unsafe extern "C" {
        fn show_existing(page: i32, input: *const u8, length: usize);
    }
    let kind = Kind::from_path(&path)?;
    let (path, name, data) = cx
        .background_executor()
        .spawn(async move {
            kind.read_source(&path)
                .map(|(name, data)| (path, name, data))
        })
        .await?;
    let source = std::sync::Arc::new((path, data));
    let mut fields = Fields(HashMap::new());
    let mut shown = false;
    loop {
        let input = source.clone();
        let label = if shown {
            fields.get("name").to_owned()
        } else {
            name.clone()
        };
        let (result, missing) = cx
            .background_executor()
            .spawn(async move {
                let mut missing = vec![];
                let result = kind.save_source(&input.0, &label, &input.1, &fields.0, &mut missing);
                (result, missing)
            })
            .await;
        match result {
            Ok(saved) => {
                if shown {
                    unsafe { editor_reply(std::ptr::null()) };
                }
                return Ok(Some((kind, saved)));
            }
            Err(e) if shown => {
                let msg = CString::new(e).unwrap_or_default();
                unsafe { editor_reply(msg.as_ptr()) }
            }
            Err(e) if missing.is_empty() => return Err(e),
            Err(_) => {
                let payload =
                    serde_json::to_vec(&serde_json::json!({"missing":missing,"name":name}))
                        .map_err(|_| "Cannot display import.")?;
                unsafe { show_existing(1, payload.as_ptr(), payload.len()) };
                shown = true;
            }
        }
        loop {
            cx.background_executor()
                .timer(std::time::Duration::from_millis(70))
                .await;
            let mut len = 0;
            let ptr = unsafe { editor_input(&mut len) };
            if ptr.is_null() {
                continue;
            }
            if len == 0 {
                return Ok(None);
            }
            fields = Fields(
                serde_json::from_slice(unsafe { std::slice::from_raw_parts(ptr, len) })
                    .map_err(|_| "Invalid file selection.")?,
            );
            break;
        }
    }
}

#[path = "routing.rs"]
mod routing;

pub async fn panel<T: Send + 'static>(
    data: serde_json::Value,
    cx: &AsyncApp,
    apply: impl Fn(&HashMap<String, String>) -> Result<T, String> + Send + Sync + 'static,
) -> Option<T> {
    unsafe extern "C" {
        fn show_panel(input: *const u8, len: usize);
    }
    let bytes = serde_json::to_vec(&data).ok()?;
    unsafe {
        show_panel(bytes.as_ptr(), bytes.len());
    }
    let apply = std::sync::Arc::new(apply);
    loop {
        cx.background_executor()
            .timer(std::time::Duration::from_millis(70))
            .await;
        let mut len = 0;
        let ptr = unsafe { editor_input(&mut len) };
        if ptr.is_null() {
            continue;
        }
        if len == 0 {
            return None;
        }
        let input = Zeroizing::new(unsafe { std::slice::from_raw_parts(ptr, len) }.to_vec());
        let op = apply.clone();
        let result = cx
            .background_executor()
            .spawn(async move {
                let fields = Fields(serde_json::from_slice(&input).map_err(|_| "Invalid form.")?);
                if fields.0.values().any(|v| v.chars().any(char::is_control)) {
                    return Err("Remove line breaks and control characters.".into());
                }
                op(&fields.0)
            })
            .await;
        match result {
            Ok(item) => {
                unsafe { editor_reply(std::ptr::null()) };
                return Some(item);
            }
            Err(e) => {
                let msg = CString::new(e).unwrap_or_default();
                unsafe { editor_reply(msg.as_ptr()) };
            }
        }
    }
}
