// Expose only editable fields. Keep inline certificates, private keys, and
// unrepresented directives in their original positions in the validated copy.
use super::*;
use crate::ipsec_config::Profile;
use serde_json::json;

pub struct Revision {
    pub target: Target,
    pub warning: Option<String>,
}
struct Draft {
    old: Target,
    config: Zeroizing<Vec<u8>>,
}
type Row = (String, String, String);
fn rows(kind: Kind, config: &str) -> Vec<Row> {
    let mut result = vec![];
    let mut block = false;
    let mut peer = 0;
    for (i, line) in config.lines().enumerate() {
        if line.starts_with('<') {
            block = !line.starts_with("</");
            continue;
        }
        if block {
            continue;
        }
        if kind == Kind::WireGuard {
            if line == "[Peer]" {
                peer += 1;
                continue;
            }
            if let Some((key, value)) = line.split_once(" = ")
                && matches!(
                    key,
                    "Address"
                        | "DNS"
                        | "MTU"
                        | "ListenPort"
                        | "Endpoint"
                        | "AllowedIPs"
                        | "PersistentKeepalive"
                        | "PublicKey"
                        | "Table"
                )
            {
                let label = if peer == 0 {
                    key.to_string()
                } else {
                    format!("Peer {peer} · {key}")
                };
                result.push((format!("line{i}"), label, value.into()));
            }
        } else if let Some((opt, value)) = line.split_once(' ') {
            let label = match opt {
                "remote" => "Server · host [port] [protocol]",
                "proto" => "Transport",
                "port" => "Port",
                "dns" => "DNS",
                "dhcp-option" => "DHCP option",
                "route" | "route-ipv6" => "Route",
                _ => continue,
            };
            result.push((format!("line{i}"), label.into(), value.into()));
        }
        if result.len() > 128 {
            break;
        }
    }
    result
}
fn revise_lines(kind: Kind, config: &str, fields: &Fields) -> Result<Zeroizing<String>, String> {
    let mut next = Zeroizing::new(String::with_capacity(config.len()));
    let delimiter = if kind == Kind::WireGuard { " = " } else { " " };
    let allowed = rows(kind, config);
    let mut rows = allowed.iter().peekable();
    for (i, line) in config.lines().enumerate() {
        if let Some((key, label, _)) = rows.peek()
            && *key == format!("line{i}")
        {
            if kind == Kind::OpenVpn
                && !fields.0.contains_key(key)
                && matches!(label.as_str(), "Route" | "DNS" | "DHCP option")
            {
                writeln!(next, "{line}").unwrap();
                rows.next();
                continue;
            }
            let value = fields.get(key);
            if value.is_empty() && matches!(label.as_str(), "Route" | "DNS" | "DHCP option") {
                rows.next();
                continue;
            }
            if value.is_empty() || value.contains(['#', ';', '\n', '\r']) {
                return Err(format!("Check {label}."));
            }
            let (prefix, _) = line.split_once(delimiter).unwrap();
            writeln!(next, "{prefix}{delimiter}{value}").unwrap();
            rows.next();
        } else {
            writeln!(next, "{line}").unwrap();
        }
    }
    if kind == Kind::OpenVpn {
        routing::configure(&next, fields)
    } else {
        let dns = fields.get("newDNS");
        if !dns.is_empty() {
            if dns.contains(['#', ';', '\n', '\r']) {
                return Err("Check DNS.".into());
            }
            let i = next.find("[Peer]").ok_or("Missing peer.")?;
            next.insert_str(i, &format!("DNS = {dns}\n"));
        }
        wg::parse(&next)
    }
}
impl Draft {
    fn load(old: Target) -> Result<Self, String> {
        let config = match &old {
            Target::Imported(k, n) => k.read(n).map_err(|e| e.to_string())?,
            Target::OpenConnect(_) => Zeroizing::new(vec![]),
        };
        Ok(Self { old, config })
    }
    fn form(&self) -> Result<(i32, serde_json::Value), String> {
        Ok(match &self.old {
            Target::OpenConnect(g) => {
                let index = openconnect::PROTOCOLS
                    .iter()
                    .position(|(id, _)| *id == g.protocol)
                    .ok_or("Unknown protocol.")?;
                (
                    if index == 2 { 3 } else { 2 },
                    json!({"gateway":g.address,"name":g.name,"protocol":index.to_string()}),
                )
            }
            Target::Imported(Kind::Ipsec, name) => {
                let p = Profile::decode(&self.config)?;
                (
                    4,
                    json!({"name":name,"user":p.user,"host":p.host,"remote":p.remote,"local":p.local,"subnet":p.subnet}),
                )
            }
            Target::Imported(kind, name) => {
                let source = std::str::from_utf8(&self.config).map_err(|_| "Invalid profile.")?;
                let mut values = rows(*kind, source);
                let mut settings = HashMap::new();
                if *kind == Kind::OpenVpn && values.len() <= 128 {
                    settings = routing::prefill(source);
                    if !settings.is_empty() {
                        values.retain(|(_, label, _)| {
                            !matches!(label.as_str(), "Route" | "DNS" | "DHCP option")
                        });
                    }
                }
                if values.len() > 128 {
                    return Err(
                        "Too many fields to edit. Update the original file and reimport it.".into(),
                    );
                }
                let add_dns =
                    *kind == Kind::WireGuard && !values.iter().any(|(_, label, _)| label == "DNS");
                (
                    *kind as i32,
                    json!({"name":name,"rows":values,"network":*kind==Kind::OpenVpn,"addDNS":add_dns,"settings":settings}),
                )
            }
        })
    }
    fn saved(&self, target: Target, clear: bool) -> Revision {
        let warning = (clear && self.old.forget_login().is_err())
            .then(|| "Profile saved. Could not remove the previous sign-in from Keychain.".into());
        Revision { target, warning }
    }
    fn apply(&self, data: &[u8]) -> Result<Revision, String> {
        let fields = Fields(serde_json::from_slice(data).map_err(|_| "Invalid form data.")?);
        if fields.0.values().any(|v| v.chars().any(char::is_control)) {
            return Err("Remove line breaks and control characters.".into());
        }
        let name = fields.get("name");
        if name.len() > 180 {
            return Err("Choose a shorter name.".into());
        }
        match &self.old {
            Target::OpenConnect(g) => {
                let mut new = openconnect::parse_form(&format!(
                    "{}\n{}",
                    fields.get("protocol"),
                    fields.get("gateway")
                ))?
                .ok_or("Enter a gateway.")?;
                new.name = name.to_owned();
                let mut list = openconnect::load().map_err(|_| "Cannot read profiles.")?;
                let i = list
                    .iter()
                    .position(|v| v == g)
                    .ok_or("Profile changed. Reopen Tunrook.")?;
                if list
                    .iter()
                    .enumerate()
                    .any(|(j, v)| i != j && v.same_endpoint(&new))
                {
                    return Err("This gateway is already saved.".into());
                }
                let clear = !g.same_endpoint(&new);
                list[i] = new.clone();
                openconnect::save(&list).map_err(|_| "Could not update gateway.")?;
                Ok(self.saved(Target::OpenConnect(new), clear))
            }
            Target::Imported(kind, old) => {
                if name.is_empty() {
                    return Err("Enter a profile name.".into());
                }
                let latest = kind.read(old).map_err(|e| e.to_string())?;
                if latest != self.config {
                    return Err("Profile changed. Reopen the editor.".into());
                }
                let updated = if *kind == Kind::Ipsec {
                    let mut p = Profile::decode(&latest)?;
                    p.host = fields.get("host").into();
                    p.user = fields.get("user").into();
                    p.local = fields.get("local").into();
                    p.remote = fields.get("remote").into();
                    p.subnet = fields.get("subnet").into();
                    if let Some(key) = fields.0.get("psk").filter(|s| !s.is_empty()) {
                        p.psk.zeroize();
                        p.psk = key.clone();
                    }
                    p.validate()?;
                    Zeroizing::new(serde_json::to_string(&p).map_err(|_| "Invalid profile.")?)
                } else {
                    revise_lines(
                        *kind,
                        std::str::from_utf8(&latest).map_err(|_| "Invalid profile.")?,
                        &fields,
                    )?
                };
                let changed = old != name || updated.as_bytes() != latest.as_slice();
                if changed {
                    if old != name && kind.list()?.iter().any(|v| v == name) {
                        return Err("This profile name is already in use.".into());
                    }
                    kind.replace(old, name, &updated)?;
                }
                Ok(self.saved(Target::Imported(*kind, name.to_owned()), changed))
            }
        }
    }
}

pub async fn existing(old: Target, cx: &AsyncApp) -> Result<Option<Revision>, String> {
    unsafe extern "C" {
        fn show_existing(page: i32, input: *const u8, length: usize);
    }
    let draft = std::sync::Arc::new(
        cx.background_executor()
            .spawn(async move { Draft::load(old) })
            .await?,
    );
    let (page, data) = draft.form()?;
    let input = serde_json::to_vec(&data).map_err(|_| "Could not open profile.")?;
    unsafe {
        show_existing(page, input.as_ptr(), input.len());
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
        let data = Zeroizing::new(unsafe { std::slice::from_raw_parts(ptr, len) }.to_vec());
        let next = draft.clone();
        let result = cx
            .background_executor()
            .spawn(async move { next.apply(&data) })
            .await;
        match result {
            Ok(target) => {
                unsafe { editor_reply(std::ptr::null()) };
                return Ok(Some(target));
            }
            Err(e) => {
                let msg = CString::new(e).unwrap_or_default();
                unsafe { editor_reply(msg.as_ptr()) };
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::prelude::*;
    #[test]
    fn preserve_certificates_and_multiple_servers() {
        let config = ovpn_config::parse(&ovpn_config::tests::SAMPLE.replace(
            "auth-user-pass",
            "remote backup.invalid 443\nauth-user-pass",
        ))
        .unwrap();
        let kind = Kind::OpenVpn;
        let mut fields = Fields(
            rows(kind, &config)
                .into_iter()
                .map(|(k, _, v)| (k, v))
                .collect(),
        );
        assert_eq!(fields.0.len(), 3);
        let id = fields
            .0
            .iter()
            .find(|(_, v)| v.starts_with("backup"))
            .unwrap()
            .0
            .clone();
        fields.0.insert(id.clone(), "new.invalid 443".into());
        assert_eq!(
            *revise_lines(kind, &config, &fields).unwrap(),
            config.replace("backup.invalid", "new.invalid")
        );
        fields.0.insert(id, "new.invalid\nup bad".into());
        assert!(revise_lines(kind, &config, &fields).is_err());
    }
    #[test]
    fn two_peers_keep_secret_keys() {
        let key = |i: u8| BASE64_STANDARD.encode([i; 32]);
        let config=wg::parse(&format!("[Interface]\nPrivateKey={}\nAddress=10.4.0.2/32\n[Peer]\nPublicKey={}\nPresharedKey={}\nEndpoint=a.invalid:51820\nAllowedIPs=10.2.0.0/16\n[Peer]\nPublicKey={}\nAllowedIPs=10.7.0.0/16\nEndpoint=b.invalid:443",key(1),key(2),key(3),key(4))).unwrap();
        let kind = Kind::WireGuard;
        let mut fields = Fields(HashMap::new());
        for (id, label, mut value) in rows(kind, &config) {
            assert!(value != key(1) && value != key(3));
            if label == "Peer 2 · Endpoint" {
                value = "new.invalid:443".into();
            }
            fields.0.insert(id, value);
        }
        assert_eq!(
            *revise_lines(kind, &config, &fields).unwrap(),
            config.replace("b.invalid", "new.invalid")
        );
    }
    #[test]
    #[ignore = "temporary synthetic Keychain profiles"]
    fn edit_ipsec_in_keychain() {
        let dir = tempfile::tempdir().unwrap();
        let name = format!("test-{}", dir.path().file_name().unwrap().to_string_lossy());
        let next = format!("{name}-new");
        let kind = Kind::Ipsec;
        let config=json!({"host":"demo.invalid","user":"demo","psk":"secret-fixture","local":"","remote":"","subnet":"10.10.0.0/16"}).to_string();
        kind.store(&name, &config).unwrap();
        let draft = Draft::load(Target::Imported(kind, name.clone())).unwrap();
        let (_, mut form) = draft.form().unwrap();
        assert!(!form.to_string().contains("secret-fixture"));
        form["name"] = json!(next);
        form["psk"] = json!("");
        form["user"] = json!("updated");
        kind.store(&next, &config).unwrap();
        assert!(draft.apply(form.to_string().as_bytes()).is_err());
        assert_eq!(kind.read(&next).unwrap().as_slice(), config.as_bytes());
        kind.remove(&next).unwrap();
        draft.apply(form.to_string().as_bytes()).unwrap();
        let updated = Profile::decode(&kind.read(&next).unwrap()).unwrap();
        kind.remove(&next).unwrap();
        assert!(updated.psk == "secret-fixture" && updated.user == "updated");
    }
}
