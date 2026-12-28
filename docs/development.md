# Developing Tunrook

[Back to Tunrook](../README.md) · [Profile guide](profiles.md)

## Run locally

Install stable Rust, Xcode and Homebrew OpenConnect 9.12 or later on macOS, then run:

```sh
cargo build --locked --bins
cargo run --locked
```

For a local, ad-hoc signed bundle, install all engines listed in the README first. Then run:

```sh
./bundle.sh
open target/0.2.0/Tunrook.app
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

## Local images

The builder copies the engines and their non-system Mach-O dependencies from installed Homebrew bottles. It verifies the stock OpenConnect network script, relocates the strongSwan plugin directory to the private session directory and re-signs each executable locally. The source checkout can still use Homebrew directly. The packaged app looks up engines only inside its own bundle.

Run `./packaging/dmg.sh 0.2.0` after building. The smoke check verifies the bundle signature and runs the engines with system-only PATH, including a strongSwan plugin load. It does not configure a VPN. Test on a clean Mac before releasing. These images are local test artifacts. Third-party components retain their licenses. Review corresponding source, license notices, modifications and redistribution obligations for every shipped dependency before publishing a binary. The included Homebrew recipes and available notices are an inventory, not a complete source distribution.
