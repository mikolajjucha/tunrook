# VPN profiles

[Back to Tunrook](../README.md) · [IPsec](#ipsec) · [OpenVPN](#openvpn) · [WireGuard](#wireguard) · [OpenConnect](#openconnect) · [System VPN](#system-vpn)

## Connection recovery in 0.7.0

All recovery options start off. Open **••• → Recovery** on a disconnected profile.

- **Smart reconnect** retries after 3, 10 and 30 seconds when a previously working tunnel reports a network loss. Two minutes of stable connection reset the retry budget. Initial sign-in errors, credential rejection, cancellation and configuration errors stop the sequence. A VPN engine may handle its own reconnects before Tunrook sees a failure.
- **Service to check** is optional. Choose one service you have permission to contact. Tunrook attempts a TCP connection about every 30 seconds while connected. No application data is sent. DNS resolution and TCP use the system routes and may go outside the tunnel. A successful check alone cannot confirm the VPN path.
- **Backup VPN** can replace the current connection after three consecutive failed checks or when all retries run out. With **None**, failed checks leave the tunnel alone. Choose a trusted backup that provides the access you need. Tunrook stops the current tunnel before starting the backup. Traffic can pass outside the VPN during this gap. Wi-Fi rules still apply. The backup may require sign-in, MFA or administrator approval. Tunrook will not follow a chain of backups.
- **Stop**, **Disconnect** or **Cancel** clears a pending attempt. A separate Wi-Fi rule can connect again on a later network change. Recovery settings are local and excluded from exported templates.

### Menu bar and Activity

Choose **Quick Connect** while disconnected. Type a profile name or protocol, move with the arrow keys and press Return. Enable the optional global shortcut **⌃⌥V** in Settings. With an active tunnel, the shortcut opens Tunrook instead.

The menu shows elapsed time and a chart of combined received and sent bytes per second when counters are available. Choose **Reconnect**, **Disconnect** or **Pause VPN** for 5, 15 or 60 minutes. The VPN is disconnected during a pause. Keep Tunrook running to resume automatically. **Resume now** ends the timer early. **Cancel** stays disconnected.

**Activity** shows recent events and session summaries. Enable **Connection notifications** in Settings for alerts including retries, unreachable services, backup connections and recognized verification prompts. The app can still request credentials in its window.

## Networking in 0.6.0

<img align="right" src="images/network.png" width="340" alt="OpenVPN Network tab with two selected networks, a DNS resolver and a split domain">

### Routes and DNS

Open **+ New VPN → OpenVPN → Network** or choose **••• → Edit → Network** for an existing profile.

- **Server settings** removes local route overrides and lets the server supply routes.
- **All IPv4 traffic** adds a default IPv4 route through OpenVPN. IPv6 remains separate.
- **Selected networks** replaces local routes and sets `route-nopull`. Enter comma-separated CIDRs, for example `10.8.0.0/16, 192.168.10.0/24`. Include the network containing your DNS resolver. Some pushed DNS options may no longer apply.
- **Custom servers** replaces local DNS entries. Enter DNS addresses and optional split domains. In the example, `corp.example` and its subdomains use `10.8.0.53`. [More about server options and DNS](#dns).
- **Keep profile** preserves imported rules, including advanced options. On the Profile tab, clear an existing route or DNS value to remove that entry.

<br clear="right">

WireGuard routes are set per peer in **Allowed IPs**. Use **DNS** for interface DNS. IPsec accepts one remote IPv4 network under **Advanced**. OpenConnect uses the gateway's routing policy.

### Wi-Fi rules

While disconnected, select **••• → Wi-Fi**. Choose **On listed Wi-Fi** for specific networks or **Outside trusted Wi-Fi** to skip the listed networks. Enter names exactly, separated by commas. Names containing commas are unsupported. Rules and names stay in local macOS preferences. Location access is requested when enabling a rule so macOS can provide the current network name.

An exact match takes priority over an outside rule. If the name is unavailable or equally ranked rules conflict, Tunrook skips that rule-based connection. A rule can start an idle VPN and restrict automatic restarts. It does not switch an active tunnel or block manual connections. A Wi-Fi name alone does not establish a network's identity.

### Inspect a connection

Use **Cancel** while connecting or **Stop** once the tunnel is active. Wait for **Stopping…** to finish before starting another VPN.

While connected, choose **Inspect** to view the interface, counters, up to 128 matching routes and a snapshot of system DNS across all networks. The **Up + down** graph shows the last 32 available speed samples, scaled to the highest rate in that window. **Measuring…** means the first reading is pending. **Rate unavailable** means the tunnel has no usable counters. Zero traffic can be normal for an idle tunnel. Choose **Refresh** after a routing or DNS change. Policy-based IPsec may have no dedicated interface or route entries. **Test host** tries a TCP connection to the host and port you enter using current macOS routing. Success confirms that a service answered. It does not verify which path was used.

### Moving a profile

Choose **••• → Export** and save a new `.tunrook` file. On the other Mac, drag it onto **Import configuration**. Review the endpoint, supply missing keys and certificates, then choose **Import**. The original profile remains unchanged.

Templates are plain text. They include network settings and may include usernames, gateway paths, peer public keys and internal addresses. Keep them private. Passwords, private keys, pre-shared keys, OpenVPN inline files and Wi-Fi rules are excluded. Only import templates you trust.

## Daily use in 0.5.0

- **Import missing files.** If Tunrook cannot read a relative OpenVPN certificate or key, the import form lists the missing files together. Click each filename to choose its replacement, check the profile name and save. Only pick files you trust. Cancelling leaves the original files untouched.
- **Profile actions.** While disconnected, click **•••** or right-click a profile. Choose **Edit**, **Remove** or **At launch** (**Connect at launch** in 0.5.0). Selecting a startup profile replaces the previous selection. Click the checked action again to turn it off. A three-second delay lets you cancel. Launching with a configuration file skips automatic startup. Turn on **Launch at login** separately to run Tunrook at macOS login.
- **Reconnect on network change** is optional. Tunrook watches local addresses on active physical network interfaces. After an address change it waits three seconds for the network to settle before restarting a previously confirmed tunnel. When offline, it waits for an address to return. A same-address Wi-Fi change may go undetected. OpenConnect and IPsec can also retry a reported tunnel loss. Stop cancels a pending restart. A new login or administrator prompt may appear.
- **Activity** shows up to 25 completed connection attempts and 80 recent status events for the current app run. Duration and transfer appear when available. Choose **Copy diagnostics** to copy this history and app version. The report excludes raw engine output, names, addresses and credentials. Review the timestamps before sharing. **Clear** removes the in-app history. It does not erase the clipboard.
- **Settings → Check for updates** contacts the public GitHub releases API on demand, including previews. **View release** opens the release in your browser. Installation is manual.

## Daily use in 0.4.0

- In Finder, use **Open With → Tunrook** for trusted OpenVPN `.ovpn` or WireGuard `.conf` files. Double-click if Tunrook is the selected app. This imports a copy without connecting or changing the original file.
- While disconnected, click **••• → Edit** to rename a profile or change its settings. WireGuard and OpenVPN show supported fields already present in the profile. Reimport to replace key files or certificates. Leave the IPsec pre-shared key blank to keep it. Changed imported profiles and changed gateway endpoints require a fresh sign-in.
- Click **☆** to pin a profile. Favorites and the last successful connection appear first in the window and menu bar.
- The active row shows elapsed time. Where the engine identifies the tunnel, it also shows the VPN address and received/sent bytes. Counters reflect the tunnel interface or current IPsec security association and can reset on rekey.
- In **⚙**, enable launch at login, hide the Dock icon, or opt into connection notifications. Notifications omit profile names and addresses. Use the menu bar icon to reopen the window.
- **Reconnect after wake** restarts a previously connected Tunrook tunnel once after wake. It can prompt for credentials, MFA or administrator approval. **Cancel** stops a pending retry. System VPN connections remain managed by macOS.

## Saved sign-ins

<img src="images/signin.png" width="370" alt="OpenVPN sign-in with Remember in Keychain unchecked">

Check **Remember in Keychain** for a reusable password. Tunrook saves it in the local macOS Keychain only after the tunnel connects. The next connection uses the saved credentials, including from the menu bar. macOS may still ask for administrator approval or Keychain access.

- **OpenVPN** offers separate choices for your username and password and for an encrypted private key or PKCS#12 passphrase.
- **IPsec** can remember your EAP password. The username and pre-shared key are already part of the profile.
- **OpenConnect** offers this option on simple username and password forms at the configured gateway. Custom forms, SSO and separate MFA prompts stay interactive.

Leave the box unchecked if you append a one-time code to your password. Disconnect and choose **⚙ → Saved sign-ins → Forget** to clear all remembered sign-in details for a profile without removing its configuration. Removing the profile also clears those details.

## IPsec

Choose **+ New VPN → FortiGate → IPsec VPN · IKEv2**. Tunrook starts strongSwan for the session. Leave any other strongSwan daemon stopped.

<img src="images/ipsec.png" width="370" alt="IPsec profile with example gateway, EAP username and a masked key field">

1. Enter a connection name, the **Remote Gateway** IP or hostname without a URL scheme or port, and your **EAP username**.
2. Paste the **pre-shared key** from IT. Save the profile to the macOS login Keychain. The key authenticates the gateway.
3. Choose **Connect** in the window or menu bar. Enter your **account password** in Tunrook and authorize the helper in macOS. **Stop** ends the session.

**Advanced** is optional. Local ID defaults to your username. Unless you supply a remote ID, any peer identity authenticated by the shared key is accepted. Use the expected ID if IT provides one. The connection requests a virtual IPv4 address. A blank remote network allows the gateway to negotiate up to all IPv4 traffic. To restrict traffic to one network, enter a CIDR such as `10.10.0.0/16`.

This development build targets IKEv2 with a gateway PSK and client EAP-MSCHAPv2. Phase 1 and Phase 2 offer AES-256 or AES-128 with SHA-256. IKEv1, certificate-based IPsec, custom proposals, IPv6 selectors and interactive challenge prompts are outside this preset. FortiGate compatibility and routing still need testing on a live gateway.

The helper starts a foreground `charon` with its own VICI socket in a private directory. It passes the configuration to `swanctl` through an unlinked temporary file on standard input. Credentials are absent from command arguments. The helper waits for an installed CHILD_SA before reporting a connection and requests daemon shutdown on disconnect or loss of the GUI.

See [strongSwan on macOS](https://docs.strongswan.org/docs/latest/os/macos.html) and the [swanctl configuration reference](https://docs.strongswan.org/docs/latest/swanctl/swanctlConf.html).

## OpenVPN

For manual setup, choose **+ New VPN → OpenVPN**.

1. In **Server**, name the connection, enter the host and port, then choose UDP or TCP and the sign-in method.
2. Select **Next** to open **Identity**. Choose a CA certificate or a PKCS#12 bundle. Add client credentials and a TLS key if your provider requires them. You can pick individual files from different folders.
3. Optionally open **Network** (**DNS** in 0.5.0) for a list of resolver IPs and split domains separated by commas. Leave both blank to use the server settings. Choose **Save profile**.

<img src="images/openvpn.png" width="370" alt="OpenVPN Identity tab with certificate and TLS key pickers">

Already have a profile? Choose **Import configuration** (.ovpn) and select a trusted UTF-8 client profile. The filename becomes the profile name. **••• → Remove** removes the saved copy from the macOS login Keychain. WireGuard and OpenVPN can use the same name.

### OpenVPN MFA in 0.7.0

For a server using OpenVPN static challenge (SCRV1), import a profile containing `auth-user-pass` and `static-challenge`, or select **Password + MFA (SCRV1)** in the manual setup form. Enter the reusable password first, then the one-time code in the masked verification field. Only the reusable login can be remembered in Keychain. Tunrook replaces imported challenge text with a generic prompt.

If your provider asks you to append a token to your password, use the standard password option and leave **Remember in Keychain** off.

### Certificates and keys

For pfSense exports, keep the `.ovpn`, `.p12` and TLS key files together and import only the `.ovpn`. A quoted certificate name such as `verify-x509-name "openvpn-server" name` keeps its verification mode. Lines starting with `#` are comments and do not install routes.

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
- **Connect** requests macOS authorization unless the optional helper is active. A helper checks the self-contained profile again and passes it to OpenVPN via stdin. OpenVPN verifies certificate contents and the server role. For `auth-user-pass` without a filename or an encrypted private key, enter credentials in the Tunrook window. You can [remember them in Keychain](#saved-sign-ins).
- Credential files, TAP, custom scripts, plugins and unrecognized directives are rejected. OpenVPN browser login and dynamic challenge messages are unsupported.

### DNS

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

## WireGuard

For a single peer, choose **+ New VPN → WireGuard**. In **This Mac**, name the profile and paste your device address and private key. Choose **Next** and enter the peer endpoint with its port, public key and allowed IP ranges. Select **Save profile**. Keep the private key on this Mac.

<img src="images/wireguard.png" width="370" alt="WireGuard device address, private key and optional DNS fields">

For multiple peers or an existing file, click **Import configuration** (.conf) and select a trusted WireGuard client configuration. Tunrook uses the filename as the profile name and stores the validated configuration in your macOS login Keychain. It leaves the original file untouched. Duplicate names are rejected. Use **••• → Remove** to remove a saved profile.

- Supports IPv4 and IPv6, multiple peers, DNS, MTU, split and default routes, preshared keys and keepalive. Supply an interface address and private key, a public key and allowed IPs for each peer, and at least one endpoint.
- Only UTF-8 files up to 256 KB are accepted. Shell hooks, SaveConfig and unsupported settings are rejected. Review DNS and routes before connecting.
- **Connect** requests macOS authorization unless the optional helper is active. A separate helper runs wg-quick and wireguard-go. A private temporary configuration under `/private/var/run` is cleared after startup and removed at teardown. Only use trusted builds.
- Amber means the interface is starting or has no recent handshake. Green means at least one peer completed a handshake within three minutes. A quiet tunnel can be idle until you send traffic. **Stop** or quitting Tunrook requests disconnection.

Tunrook runs one managed tunnel at a time. System VPN profiles remain independent.

## OpenConnect

Choose **+ New VPN**, then match the client in your instructions.

- **FortiGate → SSL VPN** uses the remote gateway and optional custom port, for example `vpn.example.com:10443`.
- For IKEv2 and a pre-shared key, use [IPsec](#ipsec).
- **Work VPN** lets you select a [protocol](https://www.infradead.org/openconnect/protocols.html) and enter a gateway such as `vpn.example.com:8443/group`. Give the connection a name or leave it blank to display the address.

<img src="images/gateway.png" width="370" alt="Work VPN client selector and remote gateway field">

**Connect** asks the gateway for its sign-in form using libopenconnect. Enter your username, password and any follow-up verification codes in the Tunrook window. Select a group when the gateway offers one. Hardware token configuration and certificate enrollment are not implemented. Untrusted gateway certificates are rejected.

**Browser sign-in** starts automatically when requested by the gateway. No profile migration or manual token entry is needed.

- AnyConnect external SSO opens your default browser. OpenConnect receives the redirect on its local listener. Closing the tab alone does not cancel the attempt. Choose **Stop** in Tunrook.
- GlobalProtect SAML and embedded AnyConnect SSO use an isolated WebKit view inside Tunrook. Check the hostname in the page header. Closing the window cancels sign-in. Providers that require an external browser may reject embedded sign-in.
- The browser step times out after five minutes. Browser SSO availability depends on the gateway, identity provider and OpenConnect build. Other protocols keep their existing form-based flow.

After sign-in, macOS asks for authorization to start the tunnel helper. **Stop** and quitting the app request disconnection. Only one managed tunnel can run at a time.

The helper receives a short-lived session cookie via a private Unix socket after the app checks the peer UID or the broker signature. It passes the cookie to OpenConnect on standard input. This development build runs a locally built helper, Homebrew OpenConnect and its network script with administrator privileges. Only use a trusted installation. The optional system helper can be disabled in Settings.

Profiles store the address, optional display name and protocol in `~/Library/Application Support/Tunrook/profiles.json`. Do not include secrets in paths. The app does not change sudoers. Optional saved passwords go in Keychain.

## System VPN

Use the gear icon to see system profiles. Tunrook lists existing macOS VPN services, refreshes their status every three seconds, and offers Connect and Disconnect for enabled services in a stable state. Enable **Show system profiles in menu bar** here to include them in the menu. System profiles stay separate from the Tunrook list and profile count.

Tunrook calls the system utility `/usr/sbin/scutil --nc` with the service UUID. macOS and the installed provider handle authentication and tunneling. Some providers require their own app. A listed profile does not guarantee that the provider accepts start or stop requests. Closing Tunrook leaves these system profiles alone.

No VPN server, account, administrator password, or telemetry is built into Tunrook. This is a development build. End-to-end connections still need testing.
