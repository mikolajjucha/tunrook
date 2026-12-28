# Developing Tunrook

[Back to Tunrook](../README.md) · [Profile guide](profiles.md)

## Run locally

Install stable Rust, Xcode and Homebrew OpenConnect 9.12 or later on macOS, then run:

```sh
cargo build --locked --bins
cargo run --locked
```

For a local, ad-hoc signed development bundle:

```sh
./bundle.sh
open target/Tunrook.app
```

## Tests

`cargo test --locked` uses synthetic service rows. To also read the local VPN service list, check the installed OpenConnect binary and test Homebrew OpenVPN 2.7+ against a loopback address up to the login prompt and round-trip temporary synthetic Keychain items, run `cargo test --locked -- --include-ignored`. Install Homebrew strongSwan for the optional IPsec test. It runs the real `swanctl` against a simulated VICI socket and checks the connection and both synthetic credentials. A separate supervisor test uses a stub command to simulate tunnel startup and disconnect. The optional tests also generate disposable PEM and PKCS#12 files and exercise the DNS hook on a null device. Neither command establishes a VPN tunnel or changes macOS DNS.

To test the inline AppKit forms and the tunnel supervisor with synthetic input, run:

```sh
./tests/native.sh
python3 tests/tunnel.py
```

The native DNS test intercepts the Dynamic Store write. The other native tests use dummy form values, a stub browser launcher, synthetic GlobalProtect responses and an isolated inline WebKit view with local HTML. They do not authenticate with a real identity provider. The supervisor test replaces OpenConnect with a local child process. Neither requires administrator privileges. Regenerate the icon with `./scripts/icon.sh`.

Please use synthetic profiles in issues and tests.
