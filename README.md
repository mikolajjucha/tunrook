# Tunrook

A desktop VPN client for macOS built in Rust with [GPUI](https://www.gpui.rs/).

## What works today

The first prototype lists existing macOS VPN services, refreshes their status every three seconds, and offers Connect and Disconnect for enabled services in a stable state. Use **VPN settings** to manage profiles.

Tunrook calls the system utility `/usr/sbin/scutil --nc` with the service UUID. macOS and the installed provider handle authentication and tunneling. Some providers require their own app. A listed profile does not guarantee that the provider accepts start or stop requests. Closing Tunrook leaves connections alone.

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

1. [OpenConnect](https://www.infradead.org/openconnect/protocols.html) for AnyConnect and GlobalProtect first, then Fortinet, Pulse, Juniper, F5 and Array. Test authentication and disconnect behavior separately for each gateway.
2. WireGuard with configuration import.
3. OpenVPN with profile import.

These backends are not bundled yet. Keep tunnel management separate from the UI and never store administrator credentials. Please use synthetic profiles in issues and tests.

## License

[MIT](LICENSE)
