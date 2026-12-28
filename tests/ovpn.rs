// Exercise the actual OpenVPN up hook with a null device, no routes, no
// macOS DNS writes, a loopback destination and a disposable certificate.
#[path = "../src/ovpn_config.rs"]
mod ovpn_config;
#[path = "../src/ovpn_import.rs"]
mod ovpn_import;
use std::{
    io::Write,
    os::unix::net::UnixDatagram,
    process::{Command, Stdio},
    time::Duration,
};
#[test]
#[ignore = "uses Homebrew OpenVPN and OpenSSL"]
fn external_credentials_and_dns_hook() {
    let dir = tempfile::Builder::new().tempdir_in("/tmp").unwrap();
    let base = dir.path();
    let result = Command::new("openssl")
        .current_dir(base)
        .args([
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-subj",
            "/CN=test",
            "-keyout",
            "test.key",
            "-out",
            "test.crt",
        ])
        .output()
        .unwrap();
    assert!(result.status.success());
    let result = Command::new("openssl")
        .current_dir(base)
        .args([
            "pkcs12", "-export", "-in", "test.crt", "-inkey", "test.key", "-out", "test.p12",
            "-passout", "pass:",
        ])
        .output()
        .unwrap();
    assert!(result.status.success());
    let up = base.join("up");
    std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_tunrook-ovpn"), &up).unwrap();
    let path = base.join("dns");
    let socket = UnixDatagram::bind(&path).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    for (keys, dns) in [
        (
            "cert test.crt\nkey test.key",
            "dhcp-option DNS 10.1.1.1\ndhcp-option DOMAIN corp.test",
        ),
        (
            "pkcs12 test.p12",
            "dns server 1 address 10.1.1.1\ndns search-domains corp.test",
        ),
    ] {
        let input = format!(
            "tls-client\nca test.crt\n{keys}\ndev tun\nremote 127.0.0.1 1\nnobind\n{dns}\n"
        );
        let config = ovpn_import::import(&base.join("test.ovpn"), &input).unwrap();
        let mut child = Command::new(ovpn_config::binary().unwrap())
            .args([
                "--config",
                "stdin",
                "--ifconfig-noexec",
                "--route-noexec",
                "--script-security",
                "2",
                "--up",
            ])
            .arg(format!("{} --capture-dns {}", up.display(), path.display()))
            .arg("--up-restart")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(config.replace("dev tun", "dev null").as_bytes())
            .unwrap();
        let mut buf = [0; 8192];
        let got = socket.recv(&mut buf);
        let _ = child.kill();
        let result = child.wait_with_output().unwrap();
        assert!(got.is_ok(), "{}", String::from_utf8_lossy(&result.stdout));
        let data: serde_json::Value = serde_json::from_slice(&buf[..got.unwrap()]).unwrap();
        assert_eq!(
            data,
            serde_json::json!({"servers":["10.1.1.1"],"domains":["corp.test"]})
        );
    }
}
