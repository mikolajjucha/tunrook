# Developing Tunrook

[Back to Tunrook](../README.md) · [Profile guide](profiles.md)

## Run locally

Install stable Rust, Xcode and Homebrew OpenConnect 9.12 or later on macOS, then run:

```sh
cargo build --locked --bins
cargo run --locked
```

To build a local, ad-hoc signed app with all four VPN engines, run from the repository root:

```sh
brew install openconnect openvpn wireguard-tools wireguard-go bash strongswan
./bundle.sh
open target/0.8.2/Tunrook.app
```

## Tests

GitHub Actions runs formatting, Clippy, Rust tests, the supervisor test and native tests on macOS for pull requests and pushes to main. Native fixtures compile in parallel and run sequentially. Run the optional integration tests locally before packaging.


`cargo test --locked` uses synthetic service rows. To also read the local VPN service list, check the installed OpenConnect binary and test Homebrew OpenVPN 2.7+ against a loopback address up to the login prompt and round-trip temporary synthetic Keychain items, run `cargo test --locked -- --include-ignored`. Install Homebrew strongSwan for the optional IPsec test. It runs the real `swanctl` against a simulated VICI socket and checks the connection and both synthetic credentials. A separate supervisor test uses a stub command to simulate tunnel startup and disconnect. The optional tests also generate disposable PEM and PKCS#12 files and exercise the DNS hook on a null device. Neither command establishes a VPN tunnel or changes macOS DNS.

To test the inline AppKit forms and the tunnel supervisor with synthetic input, run:

```sh
./tests/native.sh
python3 tests/tunnel.py
python3 tests/loopback.py target/0.8.2/Tunrook.app/Contents/MacOS/openvpn
```

The loopback test uses the packaged OpenVPN binary as both client and server, disposable certificates and a PKCS#12 bundle. It checks mutual TLS on 127.0.0.1 with null devices and no route or DNS changes.

The native DNS test intercepts the Dynamic Store write. The other native tests use dummy form values, a stub browser launcher, synthetic GlobalProtect responses and an isolated inline WebKit view with local HTML. They do not authenticate with a real identity provider. The supervisor test replaces OpenConnect with a local child process. Neither requires administrator privileges. Regenerate the icon with `./scripts/icon.sh`.

Please use synthetic profiles in issues and tests.

## Prepare a preview

Set the package version in Cargo.toml, update Cargo.lock and increment CFBundleVersion in bundle.sh. The app and both installers read the marketing version from Cargo. Add release notes in `packaging/<version>.md`. For a local rehearsal, use the reviewed third-party archive from v0.8.0 and run

```sh
./packaging/prepare.sh /path/to/reviewed-third-party-sources.tar.gz
```

This builds the app, checks OpenVPN on loopback and stages the DMG, PKG, source archive and SHA256SUMS in a new directory under target. It verifies the pinned archive digest, normalized Cargo.lock, bundled Homebrew recipes and network scripts. Review and replace the pinned archive and hashes when dependencies change. It also writes a proposed README beside the directory. Review the diff, installation requirements and file sizes. Publish the four files only after approval. Verify the public downloads before applying the README changes. The script never tags, pushes or publishes.

## GitHub Releases

Run **macOS checks** manually on main to test packaging without publishing. After approval, push a tag matching the Cargo version (for example `v0.8.2`). Only the tag push enables the separate publish job. The macOS job builds and tests with read-only access. The publish job creates a draft, checks GitHub asset digests against the build, publishes a pre-release and verifies the four digests again. If the same tag is already public, the publish script exits successfully without replacing any assets. Inspect any failed draft before retrying. Check public downloads and update the README after publication.

## Local images

The builder copies the engines and their non-system Mach-O dependencies from installed Homebrew bottles. It verifies the stock OpenConnect network script, relocates the strongSwan plugin directory to the private session directory and re-signs each executable locally. The source checkout can still use Homebrew directly. The packaged app looks up engines only inside its own bundle.

Run `./packaging/dmg.sh 0.8.2` after building. The smoke check verifies the bundle signature and runs the engines with system-only PATH, including a strongSwan plugin load. It does not configure a VPN. Test on a clean Mac before releasing. These images are local test artifacts. Third-party components retain their licenses. Review corresponding source, license notices, modifications and redistribution obligations for every shipped dependency before publishing a binary. The included Homebrew recipes and available notices are an inventory, not a complete source distribution.

## Optional privileged helper (0.3.0, experimental)

Run `./packaging/pkg.sh` after building to make a local installer. The PKG places the app at `/Applications/Tunrook.app` with root ownership. It contains no installation scripts and does not register a daemon. The DMG is the simpler option for per-connection authorization.

**Settings → VPN helper → Enable** requests registration with SMAppService. If approval is pending, check Login Items & Extensions in System Settings. Disable it in Tunrook before uninstalling or upgrading. Unregistered and pending installations use the per-connection authorization flow. If the registered broker is unavailable, disable it explicitly to return to that flow.

The broker verifies root ownership and permissions, checks the active console user and the sender's executable path via the XPC audit token, and restricts requests to four fixed helpers. The two sides pin the installed code hashes. Each session gets a new socket pair. The GUI uses a local library validation exception for ad-hoc dependencies. The broker has no such exception. Revisit signing, library validation, identity requirements, updates and independent security review before a public release.

Run these checks without sudo after building:

```sh
clang -fobjc-arc tests/broker.m -framework Foundation -framework Security -o target/broker-test
target/broker-test "$PWD/target/0.8.2/Tunrook.app/Contents/MacOS"
python3 packaging/check.py target/0.8.2/Tunrook.app
```

The tests use anonymous XPC, a synthetic worker and a local runtime probe. They do not prove launchd registration, privileged execution or VPN connectivity. On a disposable Mac, install the PKG, approve the helper, connect twice, disconnect, quit, reopen and disable the helper. Confirm the next connection requests authorization again. Test an upgrade and removal before release.
