// Rebuild a self-contained client profile on both sides of the privilege boundary.
// No filenames, scripts, plugins, management options or nested profiles are forwarded.
use std::collections::HashSet;
use zeroize::Zeroizing;
pub const LIMIT: usize = 256 * 1024;

pub fn binary() -> Option<&'static str> {
    [
        "/opt/homebrew/sbin/openvpn",
        "/usr/local/sbin/openvpn",
        "/opt/homebrew/bin/openvpn",
        "/usr/local/bin/openvpn",
    ]
    .into_iter()
    .find(|p| std::path::Path::new(p).is_file())
}
fn proto(v: &str) -> bool {
    matches!(
        v,
        "udp"
            | "udp4"
            | "udp6"
            | "tcp"
            | "tcp4"
            | "tcp6"
            | "tcp-client"
            | "tcp4-client"
            | "tcp6-client"
    )
}
fn atom(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= 512
        && !v.starts_with('-')
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-_:,/@+%".contains(&b))
}
fn port(v: &str) -> bool {
    v.parse::<u16>().is_ok_and(|p| p != 0)
}
fn allowed(parts: &[&str]) -> bool {
    match parts {
        [
            "client"
            | "tls-client"
            | "pull"
            | "nobind"
            | "persist-key"
            | "persist-tun"
            | "remote-random"
            | "remote-random-hostname"
            | "auth-user-pass"
            | "auth-nocache"
            | "route-nopull"
            | "float"
            | "mute-replay-warnings"
            | "explicit-exit-notify"
            | "fast-io"
            | "push-peer-info"
            | "tls-exit"
            | "disable-dco"
            | "register-dns"
            | "block-outside-dns",
        ] => true,
        ["dev", "tun"]
        | ["dev-type", "tun"]
        | ["remote-cert-tls", "server"]
        | ["key-direction", "0" | "1"] => true,
        ["proto", v] => proto(v),
        ["remote", host, args @ ..] => {
            atom(host)
                && match args {
                    [] => true,
                    [p] => port(p),
                    [p, protocol] => port(p) && proto(protocol),
                    _ => false,
                }
        }
        ["port" | "rport" | "lport", p] => port(p),
        ["resolv-retry", "infinite"]
        | ["mssfix"]
        | ["auth-retry", "none" | "interact" | "nointeract"] => true,
        [
            "verb"
            | "mute"
            | "connect-retry-max"
            | "resolv-retry"
            | "connect-timeout"
            | "explicit-exit-notify"
            | "reneg-sec"
            | "ping"
            | "ping-restart"
            | "tun-mtu"
            | "mssfix"
            | "sndbuf"
            | "rcvbuf"
            | "route-metric"
            | "hand-window"
            | "server-poll-timeout",
            n,
        ] => n.parse::<u32>().is_ok(),
        ["keepalive" | "connect-retry", a, b] => {
            a.parse::<u32>().is_ok() && b.parse::<u32>().is_ok()
        }
        ["connect-retry", n] => n.parse::<u32>().is_ok(),
        [
            "auth"
            | "cipher"
            | "data-ciphers"
            | "data-ciphers-fallback"
            | "tls-cipher"
            | "tls-ciphersuites"
            | "tls-version-min"
            | "tls-version-max"
            | "tls-groups"
            | "ncp-ciphers",
            v,
        ] => atom(v) && !v.split(':').any(|a| a.eq_ignore_ascii_case("none")),
        ["verify-x509-name", v] | ["verify-x509-name", v, "name" | "name-prefix" | "subject"] => {
            atom(v)
        }
        ["redirect-gateway", flags @ ..] => flags.iter().all(|v| {
            matches!(
                *v,
                "def1"
                    | "ipv6"
                    | "!ipv4"
                    | "bypass-dhcp"
                    | "bypass-dns"
                    | "autolocal"
                    | "local"
                    | "block-local"
            )
        }),
        ["route" | "route-ipv6", values @ ..] => {
            (1..=4).contains(&values.len()) && values.iter().all(|v| atom(v))
        }
        [
            "dhcp-option",
            "DNS" | "DNS6" | "DOMAIN" | "DOMAIN-SEARCH",
            v,
        ] => atom(v),
        ["setenv", "opt", "block-outside-dns"] | ["setenv", "CLIENT_CERT", "0"] => true,
        ["allow-compression", "no"] | ["comp-lzo", "no"] => true,
        _ => false,
    }
}

pub fn parse(input: &str) -> Result<Zeroizing<String>, String> {
    let too_large = "Profile exceeds 256 KB.";
    if input.len() > LIMIT {
        return Err(too_large.into());
    }
    let mut out = Zeroizing::new(String::with_capacity(input.len() + 128));
    let mut blocks = HashSet::new();
    let mut options = HashSet::new();
    let mut block = None;
    let mut body_start = 0;
    for (i, raw) in input.trim_start_matches('\u{feff}').lines().enumerate() {
        let line = raw.trim();
        let bad = || format!("Unsupported or invalid OpenVPN setting on line {}.", i + 1);
        if raw.contains(['\0', '\r']) || line.len() > 4096 {
            return Err(bad());
        }
        if let Some(tag) = block {
            if line == format!("</{tag}>") {
                let body = &out[body_start..];
                let kind = match tag {
                    "ca" | "cert" => "CERTIFICATE",
                    "key" => "PRIVATE KEY",
                    "tls-crypt-v2" => "OpenVPN tls-crypt-v2 client key",
                    _ => "OpenVPN Static key V1",
                };
                if !body.contains("-----BEGIN ")
                    || !body.contains("-----END ")
                    || !body.contains(&format!("{kind}-----"))
                {
                    return Err(format!("Invalid inline {tag} block."));
                }
                block = None;
            } else if line.contains(['<', '>']) {
                return Err(bad());
            }
            out.push_str(line);
            out.push('\n');
            continue;
        }
        if line.is_empty() || line.starts_with(['#', ';']) {
            continue;
        }
        if let Some(tag) = line.strip_prefix('<').and_then(|s| s.strip_suffix('>')) {
            if !matches!(
                tag,
                "ca" | "cert" | "key" | "tls-auth" | "tls-crypt" | "tls-crypt-v2"
            ) || !blocks.insert(tag)
            {
                return Err(bad());
            }
            block = Some(tag);
            out.push_str(line);
            out.push('\n');
            body_start = out.len();
            continue;
        }
        let parts: Vec<_> = line
            .split_ascii_whitespace()
            .take_while(|v| !v.starts_with(['#', ';']))
            .collect();
        let Some(&opt) = parts.first() else {
            return Err(bad());
        };
        if matches!(
            opt,
            "ca" | "key" | "cert" | "tls-auth" | "tls-crypt" | "tls-crypt-v2" | "pkcs12"
        ) || (opt == "auth-user-pass" && parts.len() > 1)
        {
            return Err(
                "Use a self-contained .ovpn with inline certificates and no external files.".into(),
            );
        }
        if !allowed(&parts) {
            return Err(bad());
        }
        options.insert(opt);
        if matches!(
            opt,
            "verb"
                | "mute"
                | "block-outside-dns"
                | "register-dns"
                | "setenv"
                | "auth-retry"
                | "auth-nocache"
        ) {
            continue;
        }
        out.push_str(&parts.join(" "));
        out.push('\n');
    }
    if block.is_some() {
        return Err("Unclosed OpenVPN certificate or key block.".into());
    }
    if (!options.contains("client") && !options.contains("tls-client"))
        || !options.contains("remote")
        || !options.contains("dev")
        || !blocks.contains("ca")
    {
        return Err("Expected a client profile with dev tun, remote and inline <ca>.".into());
    }
    if blocks.contains("cert") != blocks.contains("key") {
        return Err("Include both <cert> and <key> in the profile.".into());
    }
    if !options.contains("remote-cert-tls") {
        out.push_str("remote-cert-tls server\n");
    }
    if out.len() > LIMIT {
        return Err(too_large.into());
    }
    Ok(out)
}

#[cfg(test)]
pub mod tests {
    use super::*;
    pub const SAMPLE: &str = "client\ndev tun\nproto udp\nremote vpn.invalid 1194\nauth-user-pass\n<ca>\n-----BEGIN CERTIFICATE-----\nZXhhbXBsZQ==\n-----END CERTIFICATE-----\n</ca>\n";
    #[test]
    fn round_trip() {
        let input = format!(
            "{}remote vpn2.invalid 443 tcp-client\nverb 4\n<cert>\n-----BEGIN CERTIFICATE-----\nZXhhbXBsZQ==\n-----END CERTIFICATE-----\n</cert>\n<key>\n-----BEGIN ENCRYPTED PRIVATE KEY-----\nZXhhbXBsZQ==\n-----END ENCRYPTED PRIVATE KEY-----\n</key>\n",
            SAMPLE.replace('\n', "\r\n")
        );
        let output = parse(&input).unwrap();
        assert!(output.contains("remote-cert-tls server"));
        assert!(!output.contains("verb"));
        assert!(parse(&output).unwrap() == output);
    }
    #[test]
    fn rejects_unsafe_directives_without_echoing_input() {
        for item in [
            "up /bin/false",
            "config another",
            "script-security 2",
            "plugin test",
            "auth-user-pass file",
            "management 127.0.0.1 9999",
            "log file",
            "ca sibling.crt",
            "dev tap",
            "<auth-user-pass>",
            "remote bad 0",
            "<key>",
            "route x\0y",
            "--daemon",
            "remote host 443\\",
        ] {
            let error = parse(&format!("{SAMPLE}{item} sensitive")).unwrap_err();
            assert!(!error.contains("sensitive"));
        }
        assert!(parse(&SAMPLE.replace("</ca>", "</ca> #\nup bad\n</ca>")).is_err());
    }
}
