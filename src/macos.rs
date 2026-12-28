use std::process::Command;

#[derive(Clone, Debug, PartialEq)]
pub struct Profile {
    id: String,
    pub name: String,
    pub state: String,
    enabled: bool,
}

impl Profile {
    pub(super) fn parse(line: &str) -> Option<Self> {
        let line = line.trim();
        let enabled = line.starts_with('*');
        let (state, rest) = line
            .strip_prefix('*')
            .unwrap_or(line)
            .trim_start()
            .strip_prefix('(')?
            .split_once(')')?;
        let id = rest.split_whitespace().next()?;
        if id.len() != 36
            || !id.bytes().enumerate().all(|(i, b)| match i {
                8 | 13 | 18 | 23 => b == b'-',
                _ => b.is_ascii_hexdigit(),
            })
        {
            return None;
        }
        let name = rest.split_once('"')?.1.rsplit_once('"')?.0;
        Some(Self {
            id: id.into(),
            name: name.into(),
            state: state.into(),
            enabled,
        })
    }

    pub fn action(&self) -> Option<(&'static str, &'static str)> {
        match (self.enabled, self.state.as_str()) {
            (true, "Connected") => Some(("Disconnect", "stop")),
            (true, "Disconnected") => Some(("Connect", "start")),
            _ => None,
        }
    }

    pub fn toggle(&self) -> Result<(), String> {
        let (_, verb) = self.action().ok_or("Profile unavailable")?;
        if !list()?.contains(self) {
            return Err("Profile changed. Check its current status.".into());
        }
        run(&[verb, &self.id]).map(|_| ())
    }
}

fn run(args: &[&str]) -> Result<String, String> {
    let out = Command::new("/usr/sbin/scutil")
        .arg("--nc")
        .args(args)
        .env("LC_ALL", "C")
        .output()
        .map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err("macOS rejected the request. Check VPN settings or the provider app.".into());
    }
    String::from_utf8(out.stdout).map_err(|_| "Unexpected response from macOS".into())
}

pub fn list() -> Result<Vec<Profile>, String> {
    let output = run(&["list"])?;
    if !output.starts_with("Available network connection services") {
        return Err("Could not read VPN services.".into());
    }
    output
        .lines()
        .skip(1)
        .filter(|s| !s.trim().is_empty())
        .map(|s| Profile::parse(s).ok_or_else(|| "Unrecognized macOS service format.".into()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    const ROW: &str = r#"* (Disconnected) 12345678-ABCD-1234-ABCD-123456789012 VPN (provider) "Office West" [VPN:provider]"#;
    #[test]
    fn reads_service() {
        let p = Profile::parse(ROW).unwrap();
        assert_eq!(p.name, "Office West");
        assert_eq!(p.action().unwrap().1, "start");
        assert_eq!(
            Profile::parse(&ROW.replace("Disconnected", "Connected"))
                .unwrap()
                .action()
                .unwrap()
                .1,
            "stop"
        );
    }
    #[test]
    fn ignores_unavailable_actions() {
        for row in [
            ROW.replace('*', ""),
            ROW.replace("Disconnected", "Connecting"),
            ROW.replace("Disconnected", "Unknown"),
        ] {
            assert_eq!(Profile::parse(&row).unwrap().action(), None);
        }
    }
    #[test]
    fn rejects_invalid_ids() {
        assert!(Profile::parse(&ROW.replace("12345678-", "--invalid")).is_none());
    }
    #[test]
    #[ignore = "reads the current Mac's service list"]
    fn local_services() {
        list().unwrap();
    }
}
