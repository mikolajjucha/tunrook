<p align="center">
  <img src="docs/images/tunrook.png" alt="Tunrook — a macOS VPN client showing WireGuard, OpenVPN, IPsec and OpenConnect profiles" width="100%">
</p>

<p align="center">
  <strong>macOS · Apple Silicon · v0.8.2 preview</strong><br>
  OpenVPN, WireGuard, OpenConnect and IPsec in one menu bar app.
</p>

<p align="center">
  <a href="https://github.com/mikolajjucha/tunrook/releases/download/v0.8.2/Tunrook-0.8.2-arm64.dmg"><img src="docs/images/download-dmg.svg" width="216" alt="Download DMG — recommended, 30 MB"></a>
  &nbsp;
  <a href="https://github.com/mikolajjucha/tunrook/releases/download/v0.8.2/Tunrook-0.8.2-arm64.pkg"><img src="docs/images/download-pkg.svg" width="216" alt="Download PKG — optional helper, 26 MB"></a>
</p>

<p align="center">
  <a href="https://github.com/mikolajjucha/tunrook/releases/tag/v0.8.2">Release notes</a> &nbsp; · &nbsp;
  <a href="https://github.com/mikolajjucha/tunrook/releases/download/v0.8.2/SHA256SUMS">SHA-256 checksums</a> &nbsp; · &nbsp;
  <a href="docs/profiles.md">Profile guide</a> &nbsp; · &nbsp;
  <a href="https://ko-fi.com/mikolajjucha/goal?g=0">Support on Ko-fi</a>
</p>

> [!IMPORTANT]
> **Test release for Apple Silicon Macs running macOS 27.2 or later.** Built and tested locally on macOS 27.3. The app is ad-hoc signed, the PKG is unsigned, and neither download is notarized by Apple. macOS may block installation. See the [release notes](https://github.com/mikolajjucha/tunrook/releases/tag/v0.8.2) for limitations.

**New in 0.8.2** · See live transfer speed in **Inspect**, cancel a pending connection and spot missing fields while setting up a profile.

[Share your test result](https://github.com/mikolajjucha/tunrook/issues/new?template=preview.yml) · [See all releases](https://github.com/mikolajjucha/tunrook/releases)

## See Tunrook in action

[![Import an OpenVPN profile, connect and inspect traffic, routes and DNS using demo data](docs/images/demo.webp)](https://github.com/mikolajjucha/tunrook/releases/download/v0.8.2/Tunrook.mp4)

[Download the full demo](https://github.com/mikolajjucha/tunrook/releases/download/v0.8.2/Tunrook.mp4) · 22 seconds · MP4 · 7.7 MB · Simulated connection

## Quick start

**Choose one installer.** Both include all four VPN engines. You’ll need a VPN server or provider account of your own.

- **DMG — recommended.** Open the disk image, drag Tunrook into Applications and launch it from there. macOS asks for administrator approval each time you connect.
- **PKG — experimental helper.** Run the installer, then open **⚙ → VPN helper → Enable** in Tunrook. Approve the helper in System Settings if prompted. It’s designed to avoid repeated administrator prompts. If registration fails, leave it disabled and approve connections individually.

Quit Tunrook before switching versions. If you enabled the helper, disable it before replacing or removing the app.

## Your first connection

<img align="right" src="docs/images/setup.png" width="340" alt="Add a VPN with file import and manual setup options">

1. Click **+ New VPN**. Drop a trusted `.ovpn`, `.conf` or `.tunrook` file onto **Import configuration** or choose a setup option below.
2. Select **Connect**. Enter your credentials and any verification code when prompted. Use **⌘V** to paste or **Esc** to cancel.
3. Press **⌘W** to hide the window. Click the rook in the menu bar to check your connection, stop it or start another one.

**⌘Q** quits Tunrook and requests shutdown of its managed tunnel. System VPN services run independently.

<br clear="right">

## Connection recovery

<img align="right" src="docs/images/recovery.png" width="330" alt="Profile recovery settings with timed retries, a TCP service check and an optional WireGuard backup">

Choose **••• → Recovery** while disconnected. Turn on retries for a connection you want to keep running. To monitor access to a work service, enter its hostname and TCP port.

Leave **Backup VPN** set to **None** for alerts only. If you choose a backup, three missed checks can disconnect the current VPN and start the backup. A service outage alone can trigger this change.

Use **Quick Connect** in the menu bar to search profiles. When connected, the same menu shows transfer rates and lets you pause for 5, 15 or 60 minutes.

[How recovery works and when it stops](docs/profiles.md#connection-recovery-in-070)

<br clear="right">

## Networking and live traffic

| Profile actions | Connection inspector |
| --- | --- |
| <img src="docs/images/options.png" width="390" alt="Profile menu with Edit, Export, Remove, At launch, Wi-Fi and Recovery"> | <img src="docs/images/inspect.png" width="390" alt="Active OpenVPN interface, routes, live transfer graph and system DNS servers"> |
| Choose **•••** to set a Wi-Fi rule or export a template without saved keys and passwords. | Choose **Inspect** while connected to see transfer speed, routes and system DNS, or test a TCP service. |

For a work VPN that should carry only company traffic, open **OpenVPN → Network** and choose **Selected networks**. [See the example with split DNS](docs/profiles.md#networking-in-060).

## Which profile should I choose?

| What you have | Choose in Tunrook | Setup guide |
| --- | --- | --- |
| OpenVPN `.ovpn` file | **Import configuration** | [Certificates, PKCS#12 and split DNS](docs/profiles.md#openvpn) |
| Tunrook `.tunrook` template (0.6.0) | **Import configuration** | [Restore a template](docs/profiles.md#moving-a-profile) |
| WireGuard `.conf` file | **Import configuration** | [Peers, routes and IPv6](docs/profiles.md#wireguard) |
| FortiClient instructions with IKEv2, a pre-shared key and EAP | **FortiGate → IPsec VPN** | [IPsec with strongSwan](docs/profiles.md#ipsec) |
| FortiGate SSL VPN address and port | **FortiGate → SSL VPN** | [OpenConnect](docs/profiles.md#openconnect) |
| AnyConnect, GlobalProtect, Pulse Secure, Juniper, F5 or Array | **Work VPN** | [Gateway, MFA and browser sign-in](docs/profiles.md#openconnect) |
| A VPN already set up in macOS | **⚙ → macOS VPN** | [System profiles](docs/profiles.md#system-vpn) |

You can also configure **OpenVPN** or **WireGuard** manually. Both FortiGate options work without installing FortiClient. Gateway compatibility and sign-in methods vary.

## Preview testing

The local test suite covers OpenVPN loopback. We’re looking for reports from independent test networks for all four engines. Screenshots use sample data.

| Profile | What to check on your test network |
| --- | --- |
| WireGuard | Import a single-peer profile, reach a private test service and disconnect. |
| OpenVPN | Import an `.ovpn` file with its certificates and check split DNS if configured. |
| OpenConnect | Try your gateway’s sign-in flow, including MFA or browser sign-in if required. |
| IPsec/IKEv2 | Check a FortiGate test gateway with a pre-shared key and EAP. |

Use an authorized test network without sensitive traffic. **Traffic can bypass the VPN during a pause or recovery.** The optional PKG helper still needs end-to-end testing with administrator approval.

[Report a successful connection or a blocker](https://github.com/mikolajjucha/tunrook/issues/new?template=preview.yml). Reports are public. Leave out profiles, logs, screenshots, addresses and credentials.

## Where your data goes

- **IPsec, WireGuard and OpenVPN** profiles live in your macOS login Keychain. Removing a profile leaves the original files untouched.
- **IPsec** stores the pre-shared key with the profile. You can remember the EAP password separately.
- **OpenConnect** saves the gateway address, optional name and protocol locally. Keep secrets out of gateway URLs.
- **[Remember in Keychain](docs/profiles.md#saved-sign-ins)** is off by default. Save reusable credentials after a successful connection. Choose **⚙ → Saved sign-ins → Forget** to clear them.
- **Recovery** keeps the optional service address, port and backup identifier in local preferences. Service checks connect to the configured endpoint using macOS routing.
- **Wi-Fi rules** keep network names in local macOS preferences. Enabling a rule requests location access to read the current Wi-Fi name.
- **Exported templates** omit passwords, private keys and certificate files. They can still reveal usernames, internal addresses and gateway paths. Share them privately.
- **Tunnel helpers** run with administrator privileges. Use trusted local builds. The optional helper is registered with macOS only when enabled in Settings.

See the [profile guide](docs/profiles.md) for certificate paths, temporary files, DNS behavior and protocol limitations.

## Support Tunrook

Tunrook is free and open source. I’m [raising funds on Ko-fi](https://ko-fi.com/mikolajjucha/goal?g=0) for one year of Apple Developer Program membership so I can sign and notarize macOS releases and make installation easier.

## Build from source

Tunrook uses Rust, [GPUI](https://www.gpui.rs/) and AppKit. See the [development guide](docs/development.md) for prerequisites, tests and packaging instructions. The [interface guide](docs/design.md) covers layout and visual checks.

## Contributing

When [reporting a problem](https://github.com/mikolajjucha/tunrook/issues), include your macOS version, VPN client version and steps to reproduce it. Use synthetic profiles and remove credentials, keys, cookies and private hostnames.

Tunrook is [MIT licensed](LICENSE). Bundled dependencies retain their own licenses. [Third-party sources and notices](https://github.com/mikolajjucha/tunrook/releases/download/v0.8.2/Tunrook-0.8.2-third-party-sources.tar.gz) are included with the release.
