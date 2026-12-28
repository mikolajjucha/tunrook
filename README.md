# Tunrook

A desktop VPN client for macOS built in Rust with [GPUI](https://www.gpui.rs/).

## What works today

### OpenConnect

Install the Homebrew client with `brew install openconnect`. Choose **Add profile**, enter a gateway such as `vpn.example.com:8443/group`, select a [protocol](https://www.infradead.org/openconnect/protocols.html) and save. Options include AnyConnect, GlobalProtect, Fortinet, Pulse, Juniper, F5 and Array. Availability and login methods depend on the installed client and gateway.

**Connect** asks the gateway for its sign-in form using libopenconnect. Enter your username, password and any follow-up verification codes in the macOS sheet. Select a group when the gateway offers one. Hardware token configuration and certificate enrollment are not implemented. Untrusted gateway certificates are rejected.

**Browser sign-in** starts automatically when requested by the gateway. No profile migration or manual token entry is needed.

- AnyConnect external SSO opens your default browser. OpenConnect receives the redirect on its local listener. Closing the tab alone does not cancel the attempt. Choose **Stop** in Tunrook.
- GlobalProtect SAML and embedded AnyConnect SSO open a separate, temporary WebKit window. Check the hostname in the title bar. Closing the window cancels sign-in. Providers that require an external browser may reject embedded sign-in.
- The browser step times out after five minutes. Browser SSO availability depends on the gateway, identity provider and OpenConnect build. Other protocols keep their existing form-based flow.

After sign-in, macOS asks for authorization to start the tunnel helper. **Stop** and closing the dashboard request disconnection. Only one OpenConnect session can run per window.

The helper receives a short-lived session cookie via a private Unix socket after the app checks the peer UID. It passes the cookie to OpenConnect on standard input. This development build runs a locally built helper, Homebrew OpenConnect and its network script with administrator privileges. Only use a trusted installation. There is no system-wide daemon.

Profiles store only the address and protocol in `~/Library/Application Support/Tunrook/profiles.json`. Do not include secrets in paths. The app does not change sudoers or store passwords.

### System VPN

Tunrook lists existing macOS VPN services, refreshes their status every three seconds, and offers Connect and Disconnect for enabled services in a stable state. Use **VPN settings** to manage profiles.

Tunrook calls the system utility `/usr/sbin/scutil --nc` with the service UUID. macOS and the installed provider handle authentication and tunneling. Some providers require their own app. A listed profile does not guarantee that the provider accepts start or stop requests. Closing Tunrook leaves these system profiles alone.

No VPN server, account, administrator password, or telemetry is built into Tunrook. This is a development build. End-to-end connections still need testing.

## Run locally

Install stable Rust, Xcode and Homebrew OpenConnect 9.12 or later on macOS, then run:

```sh
cargo run --locked
```

For a local, ad-hoc signed development bundle:

```sh
./bundle.sh
open target/Tunrook.app
```

## Tests

`cargo test --locked` uses synthetic service rows. To also read the local VPN service list, run `cargo test --locked -- --include-ignored`. Neither command starts or stops a connection.

To test the AppKit login sheet and the tunnel supervisor with synthetic input, run:

```sh
./tests/native.sh
python3 tests/tunnel.py
```

The native tests use dummy form values, a stub browser launcher, synthetic GlobalProtect responses and an isolated WebKit window with local HTML. They do not authenticate with a real identity provider. The supervisor test replaces OpenConnect with a local child process. Neither requires administrator privileges. Regenerate the icon with `./scripts/icon.sh`.

## Planned backends

1. WireGuard with configuration import.
2. OpenVPN with profile import.

Please use synthetic profiles in issues and tests.

## License

[MIT](LICENSE)
