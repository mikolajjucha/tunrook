fn main() {
    println!("cargo:rerun-if-changed=src/form.m");
    cc::Build::new()
        .file("src/form.m")
        .flag("-fobjc-arc")
        .compile("form");
    println!("cargo:rustc-link-lib=framework=AppKit");
}
