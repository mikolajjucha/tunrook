<p align="center">
  <img src="docs/images/tunrook.png" alt="Tunrook — a macOS VPN client showing WireGuard, OpenVPN, IPsec and OpenConnect profiles" width="100%">
</p>

<p align="center">
  <a href="#quick-start"><strong>Quick start</strong></a> &nbsp; · &nbsp;
  <a href="docs/profiles.md">Profile guide</a> &nbsp; · &nbsp;
  <a href="docs/development.md">Build &amp; test</a> &nbsp; · &nbsp;
  <a href="LICENSE">MIT license</a> &nbsp; · &nbsp;
  <a href="https://ko-fi.com/mikolajjucha/goal?g=0">Support on Ko-fi</a>
</p>

**Tunrook** puts your VPN profiles in one small macOS window. Import a tunnel, add a work gateway or use a VPN already configured on your Mac. Once set up, you can switch connections from the menu bar.

Built with Rust, [GPUI](https://www.gpui.rs/) and AppKit. Bring your own VPN server or provider account.

> [!NOTE]
> Tunrook is a development build. Real-world gateway compatibility, routing and DNS still need testing. Use trusted configurations and review routes before connecting.

## Pick a connection

| Connection | Get started | Highlights |
| --- | --- | --- |
| [IPsec / IKEv2](docs/profiles.md#ipsec) | **FortiGate → IPsec VPN** | Pre-shared key, EAP username and password, optional IPv4 subnet |
| [WireGuard](docs/profiles.md#wireguard) | **WireGuard** or **Import configuration** (.conf) | Multiple peers, split routes, IPv6 and handshake status |
| [OpenVPN](docs/profiles.md#openvpn) | **OpenVPN** or **Import configuration** (.ovpn) | PEM and PKCS#12, encrypted keys and [split DNS](docs/profiles.md#dns) |
| [OpenConnect](docs/profiles.md#openconnect) | **Work VPN** | Passwords, MFA and browser sign-in on supported gateways |
| [macOS VPN](docs/profiles.md#system-vpn) | Use the gear icon | Start and stop existing system services |

For **FortiGate**, choose **SSL VPN** to connect with OpenConnect. **IPsec VPN** uses strongSwan directly. Neither path requires FortiClient.

Other work VPNs include AnyConnect, GlobalProtect, Pulse Secure, Juniper, F5 and Array. Sign-in options depend on the gateway and installed client.

## Quick start

**Local test builds for Apple Silicon** include all four engines. Pick one installation method.

- **DMG** — drag Tunrook into Applications. Approve each tunnel in macOS.
- **PKG** — install the administrator-owned app in Applications, then choose **⚙ → VPN helper → Enable**. Approve it in System Settings if prompted. This optional helper is experimental. If macOS refuses registration, leave it disabled and approve connections individually.

Quit any running copy before switching versions. Disable the helper before replacing or removing the app.

### Build from source

For a local build, install Xcode, stable Rust and Homebrew on the build Mac. The app includes the VPN engines, so the destination Mac does not need Homebrew. Use a matching architecture and macOS version.

```sh
brew install openconnect openvpn wireguard-tools wireguard-go bash strongswan
./bundle.sh
open target/0.3.0/Tunrook.app
./packaging/dmg.sh 0.3.0
./packaging/pkg.sh
```

This is a local test build with an ad-hoc signature. It has no Developer ID signature or Apple notarization. macOS may block downloaded copies. Only run builds you trust. See the [development guide](docs/development.md) before redistribution.

## From the menu bar

<img align="right" src="docs/images/setup.png" width="365" alt="New VPN offers FortiClient, other work VPNs, WireGuard, OpenVPN and file import">

1. Choose **+ New VPN**. Drop a `.ovpn` or `.conf` file onto **Import configuration**, click to browse, or select a manual setup option.
2. Choose **Connect**. If the gateway asks for credentials or an MFA code, enter them in the same window. **⌘V** pastes and **Esc** cancels.
3. Press **⌘W** to hide the dashboard. Click the rook in the menu bar to see status, stop a tunnel or start another one.

**⌘Q** quits Tunrook and requests shutdown of its managed tunnel. macOS VPN services run independently.

<br clear="right">

## Where your data goes

- **IPsec, WireGuard and OpenVPN** profiles live in your macOS login Keychain. Removing a profile leaves the original files untouched.
- **IPsec** stores the pre-shared key with the profile. You can remember the EAP password separately.
- **OpenConnect** saves the gateway address, optional name and protocol locally. Keep secrets out of gateway URLs.
- **[Remember in Keychain](docs/profiles.md#saved-sign-ins)** is off by default. Save reusable credentials after a successful connection. Choose **⚙ → Saved sign-ins → Forget** to clear them.
- **Tunnel helpers** run with administrator privileges. Use trusted local builds. The optional helper is registered with macOS only when enabled in Settings.

See the [profile guide](docs/profiles.md) for certificate paths, temporary files, DNS behavior and protocol limitations.

## Support Tunrook

Tunrook is free and open source. I’m [raising funds on Ko-fi](https://ko-fi.com/mikolajjucha/goal?g=0) for one year of Apple Developer Program membership so I can sign and notarize macOS releases and make installation easier.

## Contributing

Start with the [development guide](docs/development.md). When [reporting a problem](https://github.com/mikolajjucha/tunrook/issues), include your macOS version, VPN client version and steps to reproduce it. Use synthetic profiles and remove credentials, keys, cookies and private hostnames.

[MIT](LICENSE)
