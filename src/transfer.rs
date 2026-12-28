use crate::{
    Kind, Target, editor, ipsec_config::Profile, openconnect, ovpn_config, ovpn_import, wg_config,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    collections::HashMap,
    fs::OpenOptions,
    io::{Read, Write},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Template {
    version: u8,
    name: String,
    engine: String,
    settings: String,
}
pub fn matches(path: &Path) -> bool {
    path.extension()
        .is_some_and(|s| s.eq_ignore_ascii_case("tunrook"))
}

fn redact(kind: Kind, input: &str) -> String {
    let mut result = String::new();
    let mut inside = false;
    for line in input.lines() {
        if kind == Kind::OpenVpn && line.starts_with('<') {
            inside = !line.starts_with("</");
            if inside {
                result.push_str(&format!("@file {}\n", &line[1..line.len() - 1]));
            }
        } else if !inside {
            let safe = if kind == Kind::WireGuard && line.starts_with("PrivateKey = ") {
                "@key PrivateKey"
            } else if kind == Kind::WireGuard && line.starts_with("PresharedKey = ") {
                "@key PresharedKey"
            } else {
                line
            };
            result.push_str(safe);
            result.push('\n');
        }
    }
    result
}
fn template(target: &Target) -> Result<Template, String> {
    let (name, engine, settings) = match target {
        Target::OpenConnect(g) => (
            g.display_name().to_owned(),
            "OpenConnect",
            serde_json::to_string(&(&g.protocol, &g.address)).unwrap(),
        ),
        Target::Imported(k, name) => {
            let raw = k.read(name).map_err(|e| e.to_string())?;
            let text = std::str::from_utf8(&raw).map_err(|_| "Invalid profile.")?;
            let (kind, data) = match k {
                Kind::Ipsec => {
                    let p = Profile::decode(&raw)?;
                    (
                        "IPsec",
                        serde_json::to_string(&(&p.host, &p.user, &p.local, &p.remote, &p.subnet))
                            .unwrap(),
                    )
                }
                Kind::WireGuard => ("WireGuard", redact(*k, &wg_config::parse(text)?)),
                Kind::OpenVpn => ("OpenVPN", redact(*k, &ovpn_config::parse(text)?)),
            };
            (name.clone(), kind, data)
        }
    };
    Ok(Template {
        version: 1,
        name,
        engine: engine.into(),
        settings,
    })
}
pub fn write(target: &Target, path: &Path) -> Result<(), String> {
    let data =
        serde_json::to_vec_pretty(&template(target)?).map_err(|_| "Cannot encode template.")?;
    if data.len() > 524288 {
        return Err("Template exceeds 512 KB.".into());
    }
    let mut tmp = tempfile::NamedTempFile::new_in(path.parent().ok_or("Select a folder.")?)
        .map_err(|_| "Cannot create template.")?;
    tmp.write_all(&data).map_err(|_| "Cannot write template.")?;
    tmp.persist_noclobber(path)
        .map_err(|_| "Choose a new filename in a writable folder.")?;
    Ok(())
}
type Picks = HashMap<String, String>;
fn value<'a>(p: &'a Picks, k: &str) -> Result<&'a str, String> {
    p.get(k)
        .filter(|v| !v.trim().is_empty())
        .map(String::as_str)
        .ok_or("Complete all fields.".into())
}
impl Template {
    fn form(&self) -> Result<serde_json::Value, String> {
        if self.version != 1 || self.name.len() > 180 || self.name.chars().any(char::is_control) {
            return Err("Invalid template header.".into());
        }
        let mut rows = vec![json!(["text", "name", "Profile name", "Office", self.name])];
        let mut endpoints = vec![];
        match self.engine.as_str() {
            "OpenConnect" => {
                let (_, host): (String, String) =
                    serde_json::from_str(&self.settings).map_err(|_| "Invalid gateway.")?;
                endpoints.push(host);
            }
            "IPsec" => {
                let (host, _, _, _, _): (String, String, String, String, String) =
                    serde_json::from_str(&self.settings).map_err(|_| "Invalid IPsec template.")?;
                endpoints.push(host);
                rows.push(json!(["text", "secret", "Pre-shared key", "Enter key", ""]));
            }
            "WireGuard" | "OpenVPN" => {
                for (i, line) in self.settings.lines().enumerate() {
                    if let Some(host) = line
                        .strip_prefix("remote ")
                        .or_else(|| line.strip_prefix("Endpoint = "))
                    {
                        endpoints.push(host.into());
                    }
                    if let Some(tag) = line.strip_prefix("@file ") {
                        if !matches!(
                            tag,
                            "ca" | "key"
                                | "cert"
                                | "pkcs12"
                                | "tls-auth"
                                | "tls-crypt"
                                | "tls-crypt-v2"
                        ) {
                            return Err("Unknown certificate type.".into());
                        }
                        rows.push(json!(["pick", format!("file{i}"), tag]));
                    } else if let Some(tag) = line.strip_prefix("@key ") {
                        if !matches!(tag, "PrivateKey" | "PresharedKey") {
                            return Err("Invalid key type.".into());
                        }
                        rows.push(json!([
                            "text",
                            format!("secret{i}"),
                            format!("{tag} · line {}", i + 1),
                            "Paste key",
                            ""
                        ]));
                    } else if line.starts_with(['<', '@'])
                        || line.starts_with("PrivateKey")
                        || line.starts_with("PresharedKey")
                    {
                        return Err("Unexpected key data in template.".into());
                    }
                    if rows.len() > 64 {
                        return Err("Too many keys.".into());
                    }
                }
            }
            _ => return Err("Unknown template type.".into()),
        }
        let info = format!(
            "{} · {}\nImport only templates you trust. This does not connect.",
            self.engine,
            endpoints.join(", ").chars().take(105).collect::<String>()
        );
        Ok(json!({"title":"Import template","action":"Import","info":info,"controls":rows}))
    }
    fn save(&self, p: &Picks) -> Result<Target, String> {
        let name = value(p, "name")?.trim();
        if name.len() > 180 {
            return Err("Choose a shorter name.".into());
        }
        let (kind, config) = match self.engine.as_str() {
            "OpenConnect" => {
                let (protocol, host): (String, String) =
                    serde_json::from_str(&self.settings).map_err(|_| "Invalid gateway.")?;
                let mut g = openconnect::Gateway::new(&protocol, &host)?;
                g.name = name.into();
                let mut list = openconnect::load().map_err(|_| "Cannot load gateways.")?;
                if list.iter().any(|v| v.same_endpoint(&g)) {
                    return Err("Gateway already saved.".into());
                }
                list.push(g.clone());
                openconnect::save(&list).map_err(|_| "Cannot save gateway.")?;
                return Ok(Target::OpenConnect(g));
            }
            "IPsec" => {
                let (host, user, local, remote, subnet) =
                    serde_json::from_str(&self.settings).map_err(|_| "Invalid template.")?;
                let profile = Profile {
                    host,
                    user,
                    local,
                    remote,
                    subnet,
                    psk: value(p, "secret")?.into(),
                };
                profile.validate()?;
                (
                    Kind::Ipsec,
                    Zeroizing::new(serde_json::to_string(&profile).unwrap()),
                )
            }
            _ => self.restore(p)?,
        };
        Ok(Target::Imported(kind, kind.store(name, &config)?))
    }
    fn restore(&self, p: &Picks) -> Result<(Kind, Zeroizing<String>), String> {
        let mut out = Zeroizing::new(String::with_capacity(ovpn_config::LIMIT));
        for (i, line) in self.settings.lines().enumerate() {
            if let Some(tag) = line.strip_prefix("@file ") {
                let file = value(p, &format!("file{i}"))?;
                let path = Path::new(file);
                if !path.is_absolute() {
                    return Err("Choose a file.".into());
                }
                ovpn_import::append_file(
                    &mut out,
                    path.parent().ok_or("Invalid selection.")?,
                    file,
                    tag,
                )?;
            } else if let Some(tag) = line.strip_prefix("@key ") {
                let key = value(p, &format!("secret{i}"))?.trim();
                if !wg_config::key(key) {
                    return Err("Invalid WireGuard key.".into());
                }
                out.push_str(tag);
                out.push_str(" = ");
                out.push_str(key);
                out.push('\n');
            } else {
                out.push_str(line);
                out.push('\n');
            }
        }
        if self.engine == "WireGuard" {
            Ok((Kind::WireGuard, wg_config::parse(&out)?))
        } else {
            Ok((Kind::OpenVpn, ovpn_config::parse(&out)?))
        }
    }
}
pub async fn import(path: PathBuf, cx: &gpui::AsyncApp) -> Result<Option<Target>, String> {
    let t = cx
        .background_executor()
        .spawn(async move {
            let mut bytes = Zeroizing::new(Vec::new());
            let file = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(path)
                .map_err(|_| "Cannot open template.")?;
            if !file
                .metadata()
                .is_ok_and(|m| m.is_file() && m.len() <= 524288)
            {
                return Err("Choose a regular template up to 512 KB.");
            }
            file.take(524289)
                .read_to_end(&mut bytes)
                .map_err(|_| "Cannot read template.")?;
            if bytes.len() > 524288 {
                return Err("Template exceeds 512 KB.");
            }
            serde_json::from_slice::<Template>(&bytes).map_err(|_| "Invalid Tunrook template.")
        })
        .await?;
    Ok(editor::panel(t.form()?, cx, move |f| t.save(f)).await)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn no_file_material_or_arbitrary_paths() {
        let mut t = Template {
            version: 1,
            name: "work".into(),
            engine: "OpenVPN".into(),
            settings: redact(Kind::OpenVpn, ovpn_config::tests::SAMPLE),
        };
        assert!(!t.settings.contains("ZXhh") && t.settings.contains("@file ca"));
        assert!(t.form().is_ok());
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("chosen.crt");
        std::fs::write(
            &file,
            "-----BEGIN CERTIFICATE-----\nZXhhbXBsZQ==\n-----END CERTIFICATE-----",
        )
        .unwrap();
        let key = t.form().unwrap()["controls"][1][1]
            .as_str()
            .unwrap()
            .to_string();
        let picks = Picks::from([(key, file.to_str().unwrap().to_owned())]);
        assert!(t.restore(&picks).is_ok());
        t.settings.push_str("ca /tmp/untrusted\n");
        assert!(t.restore(&picks).is_err());
    }
    #[test]
    #[ignore = "temporary synthetic Keychain profiles"]
    fn ipsec_export_requires_new_key() {
        let dir = tempfile::tempdir().unwrap();
        let name = format!(
            "template-{}",
            dir.path().file_name().unwrap().to_string_lossy()
        );
        let next = format!("{name}-copy");
        let p = Profile {
            host: "vpn.invalid".into(),
            user: "tester".into(),
            psk: "private-fixture".into(),
            subnet: "10.2.0.0/16".into(),
            local: String::new(),
            remote: String::new(),
        };
        Kind::Ipsec
            .store(&name, &serde_json::to_string(&p).unwrap())
            .unwrap();
        let file = dir.path().join("export.tunrook");
        let result = write(&Target::Imported(Kind::Ipsec, name.clone()), &file);
        Kind::Ipsec.remove(&name).unwrap();
        result.unwrap();
        let raw = std::fs::read_to_string(file).unwrap();
        assert!(!raw.contains("private-fixture"));
        let t: Template = serde_json::from_str(&raw).unwrap();
        let mut picks = Picks::from([("name".into(), next.clone())]);
        assert!(t.save(&picks).is_err());
        picks.insert("secret".into(), "new-fixture".into());
        t.save(&picks).unwrap();
        let copy = Profile::decode(&Kind::Ipsec.read(&next).unwrap()).unwrap();
        Kind::Ipsec.remove(&next).unwrap();
        assert!(copy.psk == "new-fixture" && copy.subnet == p.subnet);
    }
    #[test]
    fn wg_templates_require_reentry() {
        use base64::prelude::*;
        let secret = BASE64_STANDARD.encode([5; 32]);
        let public = BASE64_STANDARD.encode([6; 32]);
        let config=wg_config::parse(&format!("[Interface]\nPrivateKey={secret}\nAddress=10.1.0.2/32\n[Peer]\nPublicKey={public}\nPresharedKey={secret}\nAllowedIPs=10.0.0.0/8\nEndpoint=demo.test:1234")).unwrap();
        let t = Template {
            version: 1,
            name: "work".into(),
            engine: "WireGuard".into(),
            settings: redact(Kind::WireGuard, &config),
        };
        assert!(!t.settings.contains(&secret));
        let mut picks = Picks::new();
        for r in t.form().unwrap()["controls"].as_array().unwrap() {
            picks.insert(r[1].as_str().unwrap().into(), secret.clone());
        }
        assert_eq!(t.restore(&picks).unwrap().1, config);
    }
}
