#[path = "../src/runtime.rs"]
mod runtime;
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
    let up = base.join("tunrook-dns");
    std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_tunrook-ovpn"), &up).unwrap();
    let path = base.join("dns");
    let socket = UnixDatagram::bind(&path).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let hook = up.to_str().unwrap();
    for (keys, dns) in [
        (
            "cert test.crt\nkey test.key",
            "dns server 1 address 10.1.1.1\ndns server 1 resolve-domains corp.test apps.test\ndns server 2 address 10.2.2.2\ndns server 2 resolve-domains lab.test\ndns search-domains corp.test",
        ),
        (
            "cert test.crt\nkey test.key",
            "dhcp-option DNS 10.1.1.1\ndhcp-option DOMAIN corp.test",
        ),
        (
            "pkcs12 test.p12\nverify-x509-name \"openvpn-server\" name",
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
                "--ignore-unknown-option",
                "dns-updown",
                "--dns-updown",
                hook,
                "--up",
            ])
            .arg(hook)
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
        let mut marker = [0; 512];
        let last = socket.recv(&mut marker);
        let _ = child.kill();
        let result = child.wait_with_output().unwrap();
        assert!(got.is_ok(), "{}", String::from_utf8_lossy(&result.stdout));
        let data: serde_json::Value = serde_json::from_slice(&buf[..got.unwrap()]).unwrap();
        assert!(
            last.is_ok(),
            "{data} {}",
            String::from_utf8_lossy(&result.stdout)
        );
        let marker: serde_json::Value = serde_json::from_slice(&marker[..last.unwrap()]).unwrap();
        assert_eq!(marker, serde_json::json!({"Up":{"groups":[],"domains":[]}}));
        let mut groups = serde_json::json!([{"servers":["10.1.1.1"],"routes":[]}]);
        if dns.contains("resolve-domains") {
            groups[0]["routes"] = serde_json::json!(["corp.test", "apps.test"]);
            groups
                .as_array_mut()
                .unwrap()
                .push(serde_json::json!({"servers":["10.2.2.2"],"routes":["lab.test"]}));
        }
        assert_eq!(
            data,
            serde_json::json!({"Dns":{"groups":groups,"domains":["corp.test"]}})
        );
    }
}
