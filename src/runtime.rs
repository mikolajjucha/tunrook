// A packaged app must never fall back to tools from a writable Homebrew installation.
use std::path::{Path, PathBuf};

fn lookup(exe: &Path, name: &str, development: &[&str]) -> Option<PathBuf> {
    let dir = exe.parent()?;
    if dir.ends_with("Contents/MacOS") {
        let path = dir.join(name);
        return path.is_file().then_some(path);
    }
    development.iter().map(PathBuf::from).find(|p| p.is_file())
}

pub fn tool(name: &str, development: &[&str]) -> Option<PathBuf> {
    lookup(&std::env::current_exe().ok()?, name, development)
}

// Do not let a bundled provider load code from Homebrew.
#[allow(dead_code)]
pub fn modules(tool: &Path) -> PathBuf {
    if let Some(dir) = tool.parent().filter(|dir| dir.ends_with("Contents/MacOS")) {
        return dir.join("../Frameworks");
    }
    let prefix = if tool.starts_with("/opt/homebrew") {
        "/opt/homebrew"
    } else {
        "/usr/local"
    };
    Path::new(prefix).join("opt/openssl@4/lib/ossl-modules")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn package_never_falls_back_to_external_tools() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("Test App.app/Contents/MacOS");
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("Tunrook");
        assert!(lookup(&exe, "wg", &["/bin/sh"]).is_none());
        std::fs::write(dir.join("wg"), []).unwrap();
        assert_eq!(lookup(&exe, "wg", &["/bin/sh"]), Some(dir.join("wg")));
    }
}
