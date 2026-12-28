# Tunrook

A desktop VPN client for macOS built in Rust with [GPUI](https://www.gpui.rs/).

## What works today

### OpenConnect

Install the Homebrew client with `brew install openconnect`. Choose **Add profile**, enter a gateway such as `vpn.example.com:8443/group`, select a [protocol](https://www.infradead.org/openconnect/protocols.html) and save. Options include AnyConnect, GlobalProtect, Fortinet, Pulse, Juniper, F5 and Array. Availability and login methods depend on the installed client and gateway.

**Connect** opens Terminal for interactive sudo and VPN prompts. Check the gateway before authenticating. Terminal shows the actual connection status. **Stop** requests shutdown of the current session. Closing the dashboard also requests shutdown. If necessary use Control-C in Terminal. Only one OpenConnect session can run per window.

Profiles store only the address and protocol in `~/Library/Application Support/Tunrook/profiles.json`. Do not include secrets in paths. The app does not change sudoers or store passwords.

### System VPN

Tunrook lists existing macOS VPN services, refreshes their status every three seconds, and offers Connect and Disconnect for enabled services in a stable state. Use **VPN settings** to manage profiles.

Tunrook calls the system utility `/usr/sbin/scutil --nc` with the service UUID. macOS and the installed provider handle authentication and tunneling. Some providers require their own app. A listed profile does not guarantee that the provider accepts start or stop requests. Closing Tunrook leaves these system profiles alone.

No VPN server, account, administrator password, or telemetry is built into Tunrook. This is a development build. End-to-end connections still need testing.

## Run locally

Install stable Rust and Xcode on macOS, then run:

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

## Planned backends

1. WireGuard with configuration import.
2. OpenVPN with profile import.

Please use synthetic profiles in issues and tests.

## License

[MIT](LICENSE)
