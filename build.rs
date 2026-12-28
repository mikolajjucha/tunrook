use std::{path::Path, process::Command};

fn main() {
    for name in [
        "src/service.h",
        "src/service.m",
        "src/desktop.m",
        "src/form.m",
        "src/editor.m",
        "src/dns.m",
        "src/menu.m",
        "src/login.m",
        "src/keychain.m",
        "src/auth.m",
        "src/sso.h",
        "src/login.h",
        "src/credential.h",
        "src/sso.m",
        "src/tunnel.c",
    ] {
        println!("cargo:rerun-if-changed={name}");
    }
    let prefix = ["/opt/homebrew", "/usr/local"]
        .into_iter()
        .find(|p| {
            Path::new(p)
                .join("opt/openconnect/include/openconnect.h")
                .exists()
        })
        .expect("Run brew install openconnect first");
    let lib = format!("{prefix}/opt/openconnect");
    cc::Build::new()
        .files([
            "src/service.m",
            "src/desktop.m",
            "src/dns.m",
            "src/menu.m",
            "src/login.m",
            "src/keychain.m",
            "src/form.m",
            "src/editor.m",
            "src/auth.m",
            "src/sso.m",
        ])
        .include(format!("{lib}/include"))
        .flag("-fobjc-arc")
        .compile("form");
    println!("cargo:rustc-link-lib=framework=QuartzCore");
    println!("cargo:rustc-link-lib=framework=Carbon");
    println!("cargo:rustc-link-lib=framework=CoreWLAN");
    println!("cargo:rustc-link-lib=framework=CoreLocation");
    println!("cargo:rustc-link-lib=framework=AppKit");
    println!("cargo:rustc-link-lib=framework=Security");
    println!("cargo:rustc-link-lib=framework=ServiceManagement");
    println!("cargo:rustc-link-lib=framework=UserNotifications");
    println!("cargo:rustc-link-lib=framework=SystemConfiguration");
    println!("cargo:rustc-link-lib=framework=WebKit");
    println!("cargo:rustc-link-arg-bin=tunrook={lib}/lib/libopenconnect.dylib");
    let out = std::env::var("OUT_DIR").unwrap();
    let status = Command::new("xcrun")
        .args([
            "clang",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-O2",
            "src/tunnel.c",
            "-o",
            &format!("{out}/TunrookTunnel"),
        ])
        .status()
        .unwrap();
    assert!(status.success());
}
