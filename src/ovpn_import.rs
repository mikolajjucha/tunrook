// Resolve references only in the unprivileged importer. The privileged helper
// still accepts exclusively self-contained profiles.
use crate::ovpn_config::{LIMIT, parse};
use base64::prelude::*;
use std::{
    fs::OpenOptions,
    io::Read,
    os::unix::fs::OpenOptionsExt,
    path::{Component, Path},
};
use zeroize::Zeroizing;

fn reference(args: &str) -> Result<(&str, Option<&str>), String> {
    let bad = "Invalid certificate path. Quote filenames containing spaces.";
    let args = args.trim_start();
    let (name, rest) = if let Some(q @ ('"' | '\'')) = args.chars().next() {
        let (name, rest) = args[1..].split_once(q).ok_or(bad)?;
        if !rest.is_empty() && !rest.starts_with(char::is_whitespace) {
            return Err(bad.into());
        }
        (name, rest)
    } else {
        args.split_once(char::is_whitespace).unwrap_or((args, ""))
    };
    let mut tail = rest
        .split_ascii_whitespace()
        .take_while(|v| !v.starts_with(['#', ';']));
    let direction = tail.next();
    if name.is_empty() || name.contains(['\\', '\0']) || tail.next().is_some() {
        return Err(bad.into());
    }
    Ok((name, direction))
}

enum FileError {
    Outside,
    Unreadable,
}
impl FileError {
    fn describe(self, tag: &str) -> String {
        match self{
            Self::Outside=>"Keep certificates and keys beside the .ovpn file or in a subfolder. No links or '..'.".into(),
            Self::Unreadable=>format!("Cannot read {tag} file. Check its location and permissions.")
        }
    }
}
fn load(base: &Path, name: &str) -> Result<Zeroizing<Vec<u8>>, FileError> {
    let path = Path::new(name);

    let rel = if path.is_absolute() {
        path.strip_prefix(base).map_err(|_| FileError::Outside)?
    } else {
        path
    };
    if rel
        .components()
        .any(|c| !matches!(c, Component::CurDir | Component::Normal(_)))
    {
        return Err(FileError::Outside);
    }
    let error = || FileError::Unreadable;
    let dir = base.canonicalize().map_err(|_| error())?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW_ANY | libc::O_NONBLOCK)
        .open(dir.join(rel))
        .map_err(|_| error())?;
    let meta = file.metadata().map_err(|_| error())?;
    if !meta.is_file() || meta.len() > LIMIT as u64 {
        return Err(error());
    }
    let mut data = Zeroizing::new(Vec::with_capacity(meta.len() as usize + 1));
    file.take(LIMIT as u64 + 1)
        .read_to_end(&mut data)
        .map_err(|_| error())?;
    if data.is_empty() || data.len() > LIMIT {
        return Err(error());
    }
    Ok(data)
}

pub(super) fn append_file(
    out: &mut String,
    base: &Path,
    name: &str,
    tag: &str,
) -> Result<(), String> {
    let bytes = load(base, name).map_err(|e| e.describe(tag))?;
    embed(out, tag, &bytes)
}
fn embed(out: &mut String, tag: &str, bytes: &[u8]) -> Result<(), String> {
    out.push_str(&format!("<{tag}>\n"));
    if tag == "pkcs12" {
        if bytes.first() != Some(&0x30) {
            return Err("Expected a binary PKCS#12 file.".into());
        }
        for chunk in bytes.chunks(48) {
            BASE64_STANDARD.encode_string(chunk, out);
            out.push('\n');
        }
    } else {
        let pem = std::str::from_utf8(bytes).map_err(|_| "Expected PEM or OpenVPN key text.")?;
        if pem.contains(['<', '>', '\0']) {
            return Err("Invalid certificate or key contents.".into());
        }
        out.push_str(pem.trim());
        out.push('\n');
    }
    out.push_str(&format!("</{tag}>\n"));
    if out.len() > LIMIT {
        return Err("Combined profile exceeds 256 KB.".into());
    }
    Ok(())
}

#[cfg(test)]
pub fn import(path: &Path, input: &str) -> Result<Zeroizing<String>, String> {
    resolve(path, input, &Default::default(), &mut vec![])
}

// A replacement can only come from the file picker for that specific line.
pub fn resolve(
    path: &Path,
    input: &str,
    picks: &std::collections::HashMap<String, String>,
    missing: &mut Vec<(String, String, String)>,
) -> Result<Zeroizing<String>, String> {
    let base = path.parent().ok_or("Missing profile folder.")?;
    let mut out = Zeroizing::new(String::with_capacity(LIMIT));
    let mut closing = None;
    for (i, raw) in input.trim_start_matches('\u{feff}').lines().enumerate() {
        let line = raw.trim();
        let tag = line.split_ascii_whitespace().next().unwrap_or("");
        if let Some(end) = &closing {
            if line == end {
                closing = None;
            }
        } else if let Some(name) = line.strip_prefix('<').and_then(|s| s.strip_suffix('>')) {
            closing = Some(format!("</{name}>"));
        } else if matches!(
            tag,
            "ca" | "cert" | "key" | "tls-auth" | "tls-crypt" | "tls-crypt-v2" | "pkcs12"
        ) {
            let (name, direction) = reference(&line[tag.len()..])?;
            if let Some(d) = direction {
                if tag != "tls-auth" || !matches!(d, "0" | "1") {
                    return Err("Invalid external key option.".into());
                }
                out.push_str(&format!("key-direction {d}\n"));
            }
            let id = format!("file{i}");
            if let Some(selected) = picks.get(&id) {
                let path = Path::new(selected);
                if !path.is_absolute() {
                    return Err(format!("Choose a file for {tag}."));
                }
                append_file(
                    &mut out,
                    path.parent().ok_or("Invalid selection.")?,
                    selected,
                    tag,
                )?;
            } else {
                match load(base, name) {
                    Ok(bytes) => embed(&mut out, tag, &bytes)?,
                    Err(FileError::Outside) => return Err(FileError::Outside.describe(tag)),
                    Err(FileError::Unreadable) => {
                        if missing.len() >= 12 {
                            return Err("Too many missing files. Check your profile folder.".into());
                        }
                        let filename = Path::new(name)
                            .file_name()
                            .and_then(|v| v.to_str())
                            .unwrap_or("File");
                        missing.push((
                            id,
                            tag.into(),
                            filename
                                .chars()
                                .filter(|c| !c.is_control())
                                .take(120)
                                .collect(),
                        ));
                    }
                }
            }
            continue;
        }
        out.push_str(raw);
        out.push('\n');
    }
    if !missing.is_empty() {
        return Err("Choose the missing certificate or key files.".into());
    }
    parse(&out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::symlink};
    const CLIENT: &str = "client\ndev tun\nremote vpn.invalid\n";
    const CA: &str = "-----BEGIN CERTIFICATE-----\nZXhhbXBsZQ==\n-----END CERTIFICATE-----";
    #[test]
    fn pfsense_export_keeps_the_quoted_certificate_check() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("client.p12"), [0x30, 1, 0]).unwrap();
        fs::write(
            dir.path().join("client-tls.key"),
            "-----BEGIN OpenVPN Static key V1-----\n1234\n-----END OpenVPN Static key V1-----",
        )
        .unwrap();
        let profile = r#"dev tun
persist-tun
persist-key
data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305:AES-256-CBC
data-ciphers-fallback AES-256-CBC
auth SHA256
tls-client
client
resolv-retry infinite
remote vpn.invalid 2997 udp4
nobind
verify-x509-name "openvpn-server" name
auth-user-pass
pkcs12 client.p12
tls-auth client-tls.key 1
remote-cert-tls server
explicit-exit-notify
# route 10.1.0.0 255.255.255.0
"#;
        let parsed = import(&dir.path().join("test.ovpn"), profile).unwrap();
        assert!(parsed.contains("verify-x509-name openvpn-server name\n"));
        assert!(parsed.contains("key-direction 1\n") && parsed.contains("<pkcs12>"));
        assert!(!parsed.contains("route "));
        let other = tempfile::tempdir().unwrap();
        let path = other.path().join("office.ovpn");
        let mut missing = vec![];
        assert!(resolve(&path, profile, &Default::default(), &mut missing).is_err());
        assert_eq!(missing.len(), 2);
        assert_eq!(missing[0].1, "pkcs12");
        assert_eq!(missing[1].1, "tls-auth");
        let mut picks = std::collections::HashMap::new();
        for (id, _, file) in missing {
            picks.insert(id, dir.path().join(file).to_str().unwrap().to_string());
        }
        assert_eq!(
            resolve(&path, profile, &picks, &mut vec![]).unwrap(),
            parsed
        );
        assert!(
            resolve(
                &path,
                &format!("{profile}up bad-script\n"),
                &picks,
                &mut vec![]
            )
            .is_err()
        );
        assert_eq!(parse(&parsed).unwrap(), parsed);
        for bad in [
            r#""unclosed"#,
            r#""server"extra"#,
            r#""server;run""#,
            r#""" "#,
            r#""server" up script"#,
        ] {
            assert!(
                import(
                    &dir.path().join("test.ovpn"),
                    &profile.replace(r#""openvpn-server""#, bad)
                )
                .is_err()
            );
        }
    }

    #[test]
    fn imports_files_once() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let path = root.join("test.ovpn");
        fs::create_dir(root.join("keys")).unwrap();
        fs::write(root.join("keys/ca one.crt"), CA).unwrap();
        fs::write(
            root.join("client.key"),
            "-----BEGIN ENCRYPTED PRIVATE KEY-----\nYWJj\n-----END ENCRYPTED PRIVATE KEY-----",
        )
        .unwrap();
        fs::write(
            root.join("ta.key"),
            "-----BEGIN OpenVPN Static key V1-----\n1234\n-----END OpenVPN Static key V1-----",
        )
        .unwrap();
        let input = format!(
            "{CLIENT}ca \"keys/ca one.crt\" # test\n<cert>\n{CA}\n</cert>\nkey ./client.key\ntls-auth ta.key 1"
        );
        let config = import(&path, &input).unwrap();
        drop(dir);
        assert!(config.contains("key-direction 1") && !config.contains("client.key"));
        assert!(parse(&config).unwrap() == config);
        assert!(parse(&input).is_err());
    }
    #[test]
    fn blocks_external_access_and_injected_directives() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let path = root.join("test.ovpn");
        fs::write(root.join("ca.crt"), CA).unwrap();
        symlink(root.join("ca.crt"), root.join("link")).unwrap();
        symlink(root, root.join("sub")).unwrap();
        fs::write(
            root.join("bad"),
            format!("{CA}\n</ca>\nremote other.invalid\n<cert>"),
        )
        .unwrap();
        for name in [
            "link",
            "sub/ca.crt",
            "../ca.crt",
            "/etc/ssl/cert.pem",
            "bad",
            "missing",
            "ca.crt extra",
        ] {
            assert!(import(&path, &format!("{CLIENT}ca {name}")).is_err());
        }
    }
    #[test]
    fn imports_binary_bundle() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("client.p12"), [0x30, 1, 0]).unwrap();
        let config = import(
            &dir.path().join("test.ovpn"),
            &format!("{CLIENT}pkcs12 client.p12"),
        )
        .unwrap();
        assert!(config.contains("<pkcs12>\nMAEA\n</pkcs12>"));
    }
}
