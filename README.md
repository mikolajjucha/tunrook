# Tunrook

A desktop VPN client for macOS built in Rust with [GPUI](https://www.gpui.rs/).

## Menu bar

Launch Tunrook once, then close the window with the red button or **⌘W**. The rook stays in the macOS menu bar. Choose a saved WireGuard, OpenVPN, OpenConnect or macOS VPN profile to connect or disconnect. A check inside the rook indicates an active connection. The menu shows progress and errors. If sign-in is required, Tunrook reopens the same window and replaces the profile list with the form.

Click **Open Tunrook** or the Dock icon to bring the dashboard back. **Quit Tunrook** (**⌘Q**) exits the app and requests shutdown of its managed tunnel. System VPN services remain under macOS control.

## Forms

The gateway editor, sign-in, MFA, removal confirmation and embedded SSO share the dashboard window. Use **⌘V** to paste, **⌘A** to select all, and **Esc** to cancel a form. Passwords and verification codes stay masked. macOS still handles file selection and administrator authorization. External browser SSO opens in the default browser.

## What works today

### OpenVPN

Install OpenVPN with `brew install openvpn`. Choose **Import .ovpn** and select a trusted UTF-8 client profile. The filename becomes the profile name. **×** removes the saved copy from the macOS login Keychain. WireGuard and OpenVPN can use the same name.

#### Certificates and keys

Use `client`, `dev tun`, a `remote` and a CA certificate or PKCS#12 bundle. Inline blocks and external files can be mixed. For example, a profile can reference these files relative to the selected `.ovpn` file.

```text
ca "certs/Company CA.crt"
cert certs/client.crt
key certs/client.key
tls-auth ta.key 1
```

- Keep files in the profile directory or its subdirectories. Quote names containing spaces. Absolute paths must stay inside the profile directory. Symlinks and `..` are rejected.
- Use PEM certificates and keys, or `pkcs12 client.p12` in place of the certificate/key pair. External `tls-crypt` and `tls-crypt-v2` keys are supported too.
- Tunrook embeds the files during import, before requesting administrator access. The combined profile must fit in 256 KB. Originals are untouched. Remove and reimport to pick up renewed certificates.
- **Connect** requests macOS authorization. A helper checks the self-contained profile again and passes it to Homebrew OpenVPN via stdin. OpenVPN verifies certificate contents and the server role. For `auth-user-pass` without a filename or an encrypted private key, enter credentials in the Tunrook window. Login credentials are not saved.
- Credential files, TAP, custom scripts, plugins and unrecognized directives are rejected. Separate MFA challenges and OpenVPN browser login are unsupported.

#### DNS

Tunrook applies IPv4 and IPv6 DNS settings from the profile and server. OpenVPN determines which pushed options apply. `dhcp-option DNS`, `DNS6`, `DOMAIN` and `DOMAIN-SEARCH` remain supported.

For **split DNS**, use OpenVPN 2.7 or later. Give each resolver an address and use the same server number for its domain suffixes. The server can also push these rules.

```text
dns server 1 address 10.0.0.53
dns server 1 resolve-domains corp.example internal.example
dns server 2 address fd00::53
dns server 2 resolve-domains lab.example
dns search-domains corp.example
```

With this profile, macOS sends queries for `corp.example`, `internal.example` and their subdomains to `10.0.0.53`. Queries for `lab.example` and its subdomains go to `fd00::53`. Other names keep using existing resolvers. Make sure the VPN routes cover the DNS server addresses.

- **Connected · Split DNS** means at least one resolver has domain rules. A server without `resolve-domains` is a default resolver, even in a mixed configuration.
- **Connected · VPN DNS** means only default VPN resolvers were registered. Search domains expand short names and do not restrict where queries go.
- A profile requesting split DNS stops if OpenVPN returns no domain rules. Encrypted DNS directives and Windows DNS blocking are unsupported. Apps using their own resolvers may bypass macOS DNS.

Without DNS servers, existing settings stay in use. If the helper cannot install the supplied resolver, it stops OpenVPN. The temporary registration is released on **Stop**, reconnect or helper exit. Tunrook does not edit persistent network service settings.

### WireGuard

Install the tools with `brew install wireguard-tools wireguard-go`. Click **Import .conf** and select a trusted WireGuard client configuration. Tunrook uses the filename as the profile name and stores the validated configuration in your macOS login Keychain. It leaves the original file untouched. Duplicate names are rejected. Use **×** to remove a saved profile.

- Supports IPv4 and IPv6, multiple peers, DNS, MTU, split and default routes, preshared keys and keepalive. Supply an interface address and private key, a public key and allowed IPs for each peer, and at least one endpoint.
- Only UTF-8 files up to 256 KB are accepted. Shell hooks, SaveConfig and unsupported settings are rejected. Review DNS and routes before connecting.
- **Connect** requests macOS authorization. A separate helper runs Homebrew wg-quick and wireguard-go. A private temporary configuration under `/private/var/run` is cleared after startup and removed at teardown. Only use trusted builds and Homebrew installations.
- Amber means the interface is starting or has no recent handshake. Green means at least one peer completed a handshake within three minutes. A quiet tunnel can be idle until you send traffic. **Stop** or quitting Tunrook requests disconnection.

Tunrook runs one managed tunnel at a time. System VPN profiles remain independent.

### OpenConnect

Install the Homebrew client with `brew install openconnect`. Choose **+ Add gateway**, enter a gateway such as `vpn.example.com:8443/group`, select a [protocol](https://www.infradead.org/openconnect/protocols.html) and save. Options include AnyConnect, GlobalProtect, Fortinet, Pulse, Juniper, F5 and Array. Availability and login methods depend on the installed client and gateway.

**Connect** asks the gateway for its sign-in form using libopenconnect. Enter your username, password and any follow-up verification codes in the Tunrook window. Select a group when the gateway offers one. Hardware token configuration and certificate enrollment are not implemented. Untrusted gateway certificates are rejected.

**Browser sign-in** starts automatically when requested by the gateway. No profile migration or manual token entry is needed.

- AnyConnect external SSO opens your default browser. OpenConnect receives the redirect on its local listener. Closing the tab alone does not cancel the attempt. Choose **Stop** in Tunrook.
- GlobalProtect SAML and embedded AnyConnect SSO use an isolated WebKit view inside Tunrook. Check the hostname in the page header. Closing the window cancels sign-in. Providers that require an external browser may reject embedded sign-in.
- The browser step times out after five minutes. Browser SSO availability depends on the gateway, identity provider and OpenConnect build. Other protocols keep their existing form-based flow.

After sign-in, macOS asks for authorization to start the tunnel helper. **Stop** and quitting the app request disconnection. Only one managed tunnel can run at a time.

The helper receives a short-lived session cookie via a private Unix socket after the app checks the peer UID. It passes the cookie to OpenConnect on standard input. This development build runs a locally built helper, Homebrew OpenConnect and its network script with administrator privileges. Only use a trusted installation. There is no system-wide daemon.

Profiles store only the address and protocol in `~/Library/Application Support/Tunrook/profiles.json`. Do not include secrets in paths. The app does not change sudoers or store passwords.

### System VPN

Expand **macOS VPN** to see system profiles. Tunrook lists existing macOS VPN services, refreshes their status every three seconds, and offers Connect and Disconnect for enabled services in a stable state. Use the gear in the status bar to manage profiles.

Tunrook calls the system utility `/usr/sbin/scutil --nc` with the service UUID. macOS and the installed provider handle authentication and tunneling. Some providers require their own app. A listed profile does not guarantee that the provider accepts start or stop requests. Closing Tunrook leaves these system profiles alone.

No VPN server, account, administrator password, or telemetry is built into Tunrook. This is a development build. End-to-end connections still need testing.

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

`cargo test --locked` uses synthetic service rows. To also read the local VPN service list, check the installed OpenConnect binary and test Homebrew OpenVPN 2.7+ against a loopback address up to the login prompt and round-trip temporary synthetic Keychain items, run `cargo test --locked -- --include-ignored`. The optional tests also generate disposable PEM and PKCS#12 files and exercise the DNS hook on a null device. Neither command establishes a VPN tunnel or changes macOS DNS.

To test the inline AppKit forms and the tunnel supervisor with synthetic input, run:

```sh
./tests/native.sh
python3 tests/tunnel.py
```

The native DNS test intercepts the Dynamic Store write. The other native tests use dummy form values, a stub browser launcher, synthetic GlobalProtect responses and an isolated inline WebKit view with local HTML. They do not authenticate with a real identity provider. The supervisor test replaces OpenConnect with a local child process. Neither requires administrator privileges. Regenerate the icon with `./scripts/icon.sh`.

Please use synthetic profiles in issues and tests.

## License

[MIT](LICENSE)
