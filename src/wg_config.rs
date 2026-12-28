// Both sides of the privilege boundary accept only this subset of wg-quick.
use base64::prelude::*;
use std::{collections::HashSet, fmt::Write, net::IpAddr};
use zeroize::Zeroizing;
pub const LIMIT: usize = 256 * 1024;

pub fn quick_script(dir: &std::path::Path) -> std::path::PathBuf {
    if dir.ends_with("Contents/MacOS") {
        dir.join("../Resources/wg-quick")
    } else {
        dir.join("wg-quick")
    }
}
pub fn installation() -> Option<std::path::PathBuf> {
    let bin = crate::runtime::tool("wg", &["/opt/homebrew/bin/wg", "/usr/local/bin/wg"])?;
    let dir = bin.parent()?;
    if !quick_script(dir).is_file() || dir.as_os_str().as_encoded_bytes().contains(&b':') {
        return None;
    }
    ["wireguard-go", "bash"]
        .iter()
        .all(|tool| dir.join(tool).is_file())
        .then(|| dir.to_owned())
}

pub(super) fn network(value: &str) -> bool {
    let (address, prefix) = value
        .split_once('/')
        .map_or((value, None), |(a, b)| (a, Some(b)));
    let Ok(ip) = address.parse::<IpAddr>() else {
        return false;
    };
    prefix.is_none_or(|s| {
        s.parse::<u8>()
            .is_ok_and(|n| n <= if ip.is_ipv4() { 32 } else { 128 })
    })
}
pub(super) fn hostname(value: &str) -> bool {
    value.len() <= 253
        && value.trim_end_matches('.').split('.').all(|s| {
            !s.is_empty()
                && s.len() <= 63
                && !s.starts_with('-')
                && !s.ends_with('-')
                && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}
pub(super) fn endpoint(value: &str) -> bool {
    let Some((host, port)) = value.rsplit_once(':') else {
        return false;
    };
    port.parse::<u16>().is_ok_and(|n| n > 0)
        && (hostname(host)
            || host
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .is_some_and(|s| s.parse::<std::net::Ipv6Addr>().is_ok()))
}
pub(super) fn key(value: &str) -> bool {
    let mut bytes = Zeroizing::new([0u8; 32]);
    value.len() == 44
        && BASE64_STANDARD.decode_slice(value, &mut bytes[..]) == Ok(32)
        && bytes.iter().any(|b| *b != 0)
}
pub(super) fn list(value: &str, valid: impl Fn(&str) -> bool) -> bool {
    value.split(',').all(|item| valid(item.trim()))
}

pub fn parse(input: &str) -> Result<Zeroizing<String>, String> {
    if input.len() > LIMIT {
        return Err("Configuration exceeds 256 KB.".into());
    }
    let mut clean = Zeroizing::new(String::with_capacity(input.len() + 128));
    let mut seen = HashSet::new();
    let mut peers = HashSet::new();
    let mut interface = false;
    let mut peer = false;
    let mut has_endpoint = false;
    for (i, raw) in input.trim_start_matches('\u{feff}').lines().enumerate() {
        let line = raw.split('#').next().unwrap().trim();
        if line.is_empty() {
            continue;
        }
        let invalid = || format!("Invalid WireGuard setting on line {}.", i + 1);
        if line.eq_ignore_ascii_case("[Interface]") && !interface {
            interface = true;
            clean.push_str("[Interface]\n");
            continue;
        }
        if line.eq_ignore_ascii_case("[Peer]") && interface {
            if !peer && !(seen.contains("PrivateKey") && seen.contains("Address")) {
                return Err("Interface requires PrivateKey and Address.".into());
            }
            if peer && !(seen.contains("PublicKey") && seen.contains("AllowedIPs")) {
                return Err("Each peer needs PublicKey and AllowedIPs.".into());
            }
            peer = true;
            seen.clear();
            clean.push_str("[Peer]\n");
            continue;
        }
        let (field, value) = line.split_once('=').ok_or_else(invalid)?;
        let value = value.trim();
        if !interface || value.is_empty() || value.chars().any(|c| c.is_control()) {
            return Err(invalid());
        }
        let (name, valid) = match (peer, field.trim().to_ascii_lowercase().as_str()) {
            (false, "privatekey") => ("PrivateKey", key(value)),
            (false, "address") => ("Address", list(value, network)),
            (false, "dns") => (
                "DNS",
                list(value, |v| v.parse::<IpAddr>().is_ok() || hostname(v)),
            ),
            (false, "listenport") => ("ListenPort", value.parse::<u16>().is_ok()),
            (false, "mtu") => ("MTU", value.parse::<u16>().is_ok_and(|m| m >= 576)),
            (false, "table") => ("Table", matches!(value, "auto" | "main" | "off")),
            (true, "publickey") => ("PublicKey", key(value) && peers.insert(value)),
            (true, "presharedkey") => ("PresharedKey", key(value)),
            (true, "endpoint") => {
                has_endpoint = true;
                ("Endpoint", endpoint(value))
            }
            (true, "allowedips") => ("AllowedIPs", list(value, network)),
            (true, "persistentkeepalive") => (
                "PersistentKeepalive",
                value == "off" || value.parse::<u16>().is_ok(),
            ),
            (_, "preup" | "postup" | "predown" | "postdown" | "saveconfig") => {
                return Err("Scripts and SaveConfig are not allowed in imported profiles.".into());
            }
            _ => return Err(format!("Unsupported WireGuard setting on line {}.", i + 1)),
        };
        if !valid || (!seen.insert(name) && !matches!(name, "DNS" | "Address" | "AllowedIPs")) {
            return Err(invalid());
        }
        writeln!(clean, "{name} = {value}").unwrap();
    }
    if !peer || !seen.contains("PublicKey") || !seen.contains("AllowedIPs") || !has_endpoint {
        return Err("Add a peer with PublicKey, AllowedIPs and Endpoint.".into());
    }
    if clean.len() > LIMIT {
        return Err("Configuration exceeds 256 KB.".into());
    }
    Ok(clean)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn sample() -> String {
        format!(
            "[Interface]\r\nPrivateKey={} # example\nAddress=10.4.0.2/32, fd00::3/128\nDNS=1.1.1.1, corp.test\n[Peer]\nPublicKey={}\nEndpoint=[::1]:51820\nAllowedIPs=0.0.0.0/0, ::/0\nPersistentKeepalive=25\n",
            BASE64_STANDARD.encode([1; 32]),
            BASE64_STANDARD.encode([2; 32])
        )
    }
    #[test]
    fn imports_dual_stack_and_multiple_peers() {
        let data = sample()
            + &format!(
                "[Peer]\nPublicKey={}\nAllowedIPs=10.7.0.0/16\nEndpoint=vpn.test:443",
                BASE64_STANDARD.encode([3; 32])
            );
        let clean = parse(&data).unwrap();
        assert_eq!(clean.matches("[Peer]").count(), 2);
        assert!(!clean.contains('#'));
        assert!(parse(&clean).is_ok());
    }
    #[test]
    fn rejects_hooks_and_invalid_data() {
        for value in [
            "PostUp=echo test",
            "pReDown = true",
            "SaveConfig=true",
            "DNS=bad;command",
            "MTU=abc",
            "PrivateKey=value",
            "Table=123",
        ] {
            assert!(parse(&sample().replace("[Peer]", &format!("{value}\n[Peer]"))).is_err());
        }
        for (original, bad) in [
            ("[::1]:51820", "bad:99999"),
            ("::/0", "::/129"),
            ("PrivateKey=", "PrivateKey=broken"),
            ("10.4.0.2/32", "10.0.0.2/33"),
        ] {
            assert!(parse(&sample().replace(original, bad)).is_err());
        }
    }
}
