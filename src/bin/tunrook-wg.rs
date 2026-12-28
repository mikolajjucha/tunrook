#[path = "../channel.rs"]
mod channel;
#[path = "../runtime.rs"]
mod runtime;
// One authorized session. The GUI sends a bounded configuration, never a path or command.
#[path = "../wg_config.rs"]
mod wg_config;
use std::{
    fs::{self, OpenOptions},
    io::{self, Read, Write},
    os::unix::{
        fs::{OpenOptionsExt, PermissionsExt},
        net::UnixStream,
    },
    path::Path,
    process::{Command, Stdio},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

fn command(bin: &Path, tool: &str) -> Command {
    let mut cmd = Command::new(bin.join(tool));
    cmd.env_clear()
        .env(
            "PATH",
            format!("{}:/usr/bin:/bin:/usr/sbin:/sbin", bin.display()),
        )
        .env("LC_ALL", "C")
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    cmd
}
fn recent(data: &[u8]) -> bool {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    data.split(|b| *b == b'\n').any(|line| {
        std::str::from_utf8(line)
            .ok()
            .and_then(|s| s.split_once('\t'))
            .and_then(|(_, t)| t.parse::<u64>().ok())
            .is_some_and(|t| t > 0 && now.abs_diff(t) < 180)
    })
}
fn run(stream: &mut UnixStream, bin: &Path, run_dir: &Path) -> io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    let mut size = [0; 4];
    stream.read_exact(&mut size)?;
    let len = u32::from_be_bytes(size) as usize;
    if len > wg_config::LIMIT {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let dir = tempfile::Builder::new()
        .prefix("tr")
        .rand_bytes(10)
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(run_dir)?;
    let name = dir.path().file_name().unwrap().to_str().unwrap();
    let path = dir.path().join(format!("{name}.conf"));
    {
        let mut bytes = Zeroizing::new(vec![0; len]);
        stream.read_exact(&mut bytes)?;
        let config =
            wg_config::parse(std::str::from_utf8(&bytes).map_err(|_| io::ErrorKind::InvalidData)?)
                .map_err(io::Error::other)?;
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)?;
        file.write_all(config.as_bytes())?;
    }
    let mapping = run_dir.join(format!("wireguard/{name}.name"));
    if mapping.exists() {
        return Err(io::ErrorKind::AlreadyExists.into());
    }
    let quick = |verb: &str| {
        let mut cmd = command(bin, "bash");
        cmd.arg(wg_config::quick_script(bin)).arg(verb).arg(&path);
        cmd
    };
    stream.set_read_timeout(Some(Duration::from_millis(250)))?;
    let mut up = quick("up").spawn()?;
    let mut started = false;
    let mut stopped = false;
    let mut event = 0;
    let start = Instant::now();
    let mut last = None;
    let mut interface = None;
    loop {
        match stream.read(&mut [0]) {
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) => {}
            _ => {
                stopped = true;
                break;
            }
        }
        if !started {
            if let Some(status) = up.try_wait()? {
                if !status.success() {
                    break;
                }
                started = true;
                // Down only needs the interface name. The monitor retains the DNS state.
                if fs::write(&path, "[Interface]\n").is_err() {
                    break;
                }
            } else if start.elapsed() > Duration::from_secs(45) {
                break;
            } else {
                continue;
            }
        }
        if last.is_some_and(|when: Instant| when.elapsed() < Duration::from_secs(3)) {
            continue;
        }
        last = Some(Instant::now());
        let Ok(device) = fs::read_to_string(&mapping) else {
            break;
        };
        let device = device.trim();
        if !device
            .strip_prefix("utun")
            .is_some_and(|s| s.parse::<u32>().is_ok())
        {
            break;
        }
        if interface
            .as_deref()
            .is_some_and(|previous| previous != device)
        {
            break;
        }
        if interface.is_none() {
            channel::report(stream, device)?;
        }
        interface = Some(device.to_owned());
        let Ok(result) = command(bin, "wg")
            .args(["show", device, "latest-handshakes"])
            .stdout(Stdio::piped())
            .output()
        else {
            break;
        };
        if !result.status.success() {
            break;
        }
        let next = if recent(&result.stdout) { b'C' } else { b'U' };
        if next != event && stream.write_all(&[next]).is_err() {
            break;
        }
        event = next;
    }
    if !started && up.try_wait()?.is_none() {
        // Let wg-quick execute its own cleanup trap.
        unsafe {
            libc::kill(up.id() as i32, libc::SIGTERM);
        }
        let _ = up.wait();
    }
    if mapping.exists()
        && (interface
            .is_some_and(|device| !fs::read_to_string(&mapping).is_ok_and(|s| s.trim() == device))
            || !quick("down").status()?.success())
    {
        let _ = stream.write_all(b"E");
        return Err(io::Error::other("Cleanup failed"));
    }
    if stopped {
        let _ = stream.write_all(b"D");
        Ok(())
    } else {
        // Report a recoverable loss only after cleanup completed.
        if started {
            let _ = stream.write_all(b"L");
        }
        Err(io::Error::other("WireGuard exited"))
    }
}
fn main() {
    let Some(path) = std::env::args_os().nth(1) else {
        return;
    };
    let Ok(mut stream) = channel::connect(path) else {
        return;
    };
    let Some(bin) = wg_config::installation() else {
        return;
    };
    if run(&mut stream, &bin, Path::new("/private/var/run")).is_err() {
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::prelude::*;
    use std::{os::unix::fs::symlink, thread};
    #[test]
    fn supervised_session_uses_private_config_and_cleans_up() {
        for (explicit, handshake) in [(true, true), (false, false)] {
            let root = tempfile::tempdir().unwrap();
            let dir = root.path();
            fs::create_dir(dir.join("wireguard")).unwrap();
            symlink("/bin/bash", dir.join("bash")).unwrap();
            fs::write(
                dir.join("wg-quick"),
                r#"set -eu
root=$(dirname "$0")
name=$(basename "$2" .conf)
mapping="$root/wireguard/$name.name"
case "$1" in
up)
    test "$(stat -f %Lp "$2")" = 600
    test "$(stat -f %Lp "$(dirname "$2")")" = 700
    case "$(cat "$2")" in *PrivateKey*) ;; *) exit 2;; esac
    echo utun42 > "$mapping"
    ;;
down)
    test "$(cat "$2")" = "[Interface]"
    rm "$mapping"
    touch "$root/stopped"
    ;;
*) exit 3;;
esac"#,
            )
            .unwrap();
            let script = if handshake {
                "#!/bin/sh\nprintf 'peer\\t%s\\n' \"$(date +%s)\""
            } else {
                "#!/bin/sh\nprintf 'peer\\t0\\n'"
            };
            fs::write(dir.join("wg"), script).unwrap();
            fs::set_permissions(dir.join("wg"), fs::Permissions::from_mode(0o700)).unwrap();
            let (mut client, mut server) = UnixStream::pair().unwrap();
            client
                .set_read_timeout(Some(Duration::from_secs(4)))
                .unwrap();
            let bin = dir.to_owned();
            let helper = thread::spawn(move || run(&mut server, &bin, &bin));
            let input = format!(
                "[Interface]\nPrivateKey={}\nAddress=192.0.2.2/32\n[Peer]\nPublicKey={}\nEndpoint=example.invalid:51820\nAllowedIPs=192.0.2.0/24\n",
                BASE64_STANDARD.encode([1; 32]),
                BASE64_STANDARD.encode([2; 32])
            );
            client
                .write_all(&(input.len() as u32).to_be_bytes())
                .unwrap();
            client.write_all(input.as_bytes()).unwrap();
            let mut frame = [0; 8];
            client.read_exact(&mut frame).unwrap();
            assert_eq!(&frame, b"T\x06utun42");
            let mut event = [0];
            client.read_exact(&mut event).unwrap();
            assert_eq!(event[0], if handshake { b'C' } else { b'U' });
            if explicit {
                client.shutdown(std::net::Shutdown::Write).unwrap();
                client.read_exact(&mut event).unwrap();
                assert_eq!(event[0], b'D');
            } else {
                drop(client);
            }
            helper.join().unwrap().unwrap();
            assert!(dir.join("stopped").is_file());
            assert!(
                !dir.read_dir().unwrap().any(|e| e
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .starts_with("tr"))
            );
        }
    }
}
