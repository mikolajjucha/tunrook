<p align="center">
  <img src="docs/images/tunrook.png" alt="Tunrook — a macOS VPN client showing WireGuard, OpenVPN, IPsec and OpenConnect profiles" width="100%">
</p>

<p align="center">
  <a href="#quick-start"><strong>Quick start</strong></a> &nbsp; · &nbsp;
  <a href="docs/profiles.md">Profile guide</a> &nbsp; · &nbsp;
  <a href="docs/development.md">Build &amp; test</a> &nbsp; · &nbsp;
  <a href="LICENSE">MIT license</a>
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

For **FortiGate**, choose **SSL VPN** to connect with OpenConnect. **IPsec VPN** uses Homebrew strongSwan directly. Neither path requires FortiClient.

Other work VPNs include AnyConnect, GlobalProtect, Pulse Secure, Juniper, F5 and Array. Sign-in options depend on the gateway and installed client.

## Quick start

On macOS, install [Xcode](https://developer.apple.com/xcode/), [stable Rust](https://www.rust-lang.org/tools/install) and [Homebrew](https://brew.sh/). OpenConnect 9.12 or later is required to build Tunrook, even if you only plan to use another protocol.

```sh
git clone https://github.com/mikolajjucha/tunrook.git
cd tunrook
brew install openconnect
./bundle.sh
open target/Tunrook.app
```

Install the tools for any additional protocols you use.

```sh
brew install wireguard-tools wireguard-go  # WireGuard
brew install strongswan                    # IPsec / IKEv2
brew install openvpn                       # OpenVPN 2.7+ for split DNS
```

The build produces a locally signed app. macOS asks for administrator approval when a managed tunnel starts.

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
- **Tunnel helpers** run with administrator privileges. Use trusted local builds and Homebrew installations. Tunrook does not install a system-wide daemon.

See the [profile guide](docs/profiles.md) for certificate paths, temporary files, DNS behavior and protocol limitations.

## Contributing

Start with the [development guide](docs/development.md). When [reporting a problem](https://github.com/mikolajjucha/tunrook/issues), include your macOS version, VPN client version and steps to reproduce it. Use synthetic profiles and remove credentials, keys, cookies and private hostnames.

[MIT](LICENSE)
