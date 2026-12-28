// Rebuild a self-contained client profile on both sides of the privilege boundary.
// No filenames, scripts, plugins, management options or nested profiles are forwarded.
use std::collections::HashSet;
use zeroize::Zeroizing;
pub const LIMIT: usize = 256 * 1024;

pub fn binary() -> Option<std::path::PathBuf> {
    crate::runtime::tool(
        "openvpn",
        &[
            "/opt/homebrew/sbin/openvpn",
            "/usr/local/sbin/openvpn",
            "/opt/homebrew/bin/openvpn",
            "/usr/local/bin/openvpn",
        ],
    )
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
pub fn dns_address(s: &str) -> bool {
    s.parse::<std::net::IpAddr>().is_ok_and(|ip| {
        !ip.is_unspecified() && !ip.is_multicast() && ip != std::net::Ipv4Addr::BROADCAST
    })
}
pub fn dns_domain(s: &str) -> bool {
    s.len() <= 253
        && s.trim_end_matches('.').split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        && !s.ends_with("..")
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
        ["dhcp-option", "DNS" | "DNS6", v] => dns_address(v),
        ["dhcp-option", "DOMAIN" | "DOMAIN-SEARCH", v] => dns_domain(v),
        ["dns", "server", id, "address", values @ ..] => {
            id.parse::<i8>().is_ok()
                && (1..=8).contains(&values.len())
                && values.iter().all(|a| dns_address(a))
        }
        ["dns", "server", id, "resolve-domains", values @ ..] => {
            id.parse::<i8>().is_ok()
                && (1..=16).contains(&values.len())
                && values.iter().all(|v| dns_domain(v))
        }
        ["dns", "search-domains", values @ ..] => {
            (1..=16).contains(&values.len()) && values.iter().all(|a| dns_domain(a))
        }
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
                if tag == "pkcs12" {
                    if body.trim().is_empty()
                        || !body
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"+/=\n".contains(&b))
                    {
                        return Err("Invalid PKCS#12 block.".into());
                    }
                } else {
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
                "ca" | "cert" | "key" | "tls-auth" | "tls-crypt" | "tls-crypt-v2" | "pkcs12"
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
        let mut parts: Vec<_> = line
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
                "External credentials are unsupported. Use auth-user-pass without a filename."
                    .into(),
            );
        }
        // Never forward imported prompt text to the UI or the privileged process.
        if opt == "static-challenge" {
            if parts.len() < 3 || !matches!(parts.last(), Some(&"0" | &"1")) || !options.insert(opt)
            {
                return Err(bad());
            }
            out.push_str("static-challenge OTP 0\n");
            continue;
        }
        // pfSense quotes the expected certificate name. Only remove matching
        // delimiters, then apply the same atom and verification mode checks.
        if opt == "verify-x509-name"
            && let Some(value) = parts.get_mut(1)
        {
            for quote in ['"', '\''] {
                if let Some(name) = value
                    .strip_prefix(quote)
                    .and_then(|v| v.strip_suffix(quote))
                {
                    *value = name;
                    break;
                }
            }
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
        || (!blocks.contains("ca") && !blocks.contains("pkcs12"))
    {
        return Err(
            "Expected a client profile with dev tun, remote and a CA or PKCS#12 bundle.".into(),
        );
    }
    if options.contains("static-challenge") && !options.contains("auth-user-pass") {
        return Err("Static MFA requires auth-user-pass.".into());
    }
    if blocks.contains("pkcs12") && blocks.contains("cert") {
        return Err("Use either PKCS#12 or a certificate/key pair.".into());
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
    fn static_challenge_accepts_only_password_profiles_and_replaces_the_label() {
        let profile = format!("{SAMPLE}static-challenge \"Token PIN\" 1\n");
        let parsed = parse(&profile).unwrap();
        assert!(parsed.contains("static-challenge OTP 0\n"));
        assert!(!parsed.contains("Token PIN"));
        assert_eq!(parse(&parsed).unwrap(), parsed);
        assert!(parse(&profile.replace("auth-user-pass\n", "")).is_err());
        assert!(parse(&format!("{profile}static-challenge OTP 0\n")).is_err());
        assert!(parse(&format!("{SAMPLE}static-challenge OTP 2\n")).is_err());
    }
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
