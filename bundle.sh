#!/bin/sh
set -eu
cd "$(dirname "$0")"
version=$(./packaging/version.sh)
cargo build --locked
stage=$(mktemp -d target/bundle.XXXXXX)
trap 'rm -rf "$stage"' EXIT
app="$stage/Tunrook.app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
cp assets/Tunrook.icns "$app/Contents/Resources/"
xcrun clang -Wall -Wextra -Werror -O2 src/tunnel.c -o "$app/Contents/MacOS/TunrookTunnel"
cp target/debug/tunrook-ipsec "$app/Contents/MacOS/TunrookIPsec"
cp target/debug/tunrook-wg "$app/Contents/MacOS/TunrookWG"
cp target/debug/tunrook-ovpn "$app/Contents/MacOS/TunrookOVPN"
cp target/debug/tunrook "$app/Contents/MacOS/Tunrook"
cat > "$app/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundleExecutable</key><string>Tunrook</string>
<key>CFBundleIconFile</key><string>Tunrook.icns</string>
<key>CFBundleName</key><string>Tunrook</string>
<key>CFBundleIdentifier</key><string>io.github.mikolajjucha.tunrook</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleVersion</key><string>81</string>
<key>CFBundleShortVersionString</key><string>$version</string>
<key>NSLocationUsageDescription</key><string>Read the current Wi-Fi name for your VPN automation rules.</string>
<key>NSLocationWhenInUseUsageDescription</key><string>Read the current Wi-Fi name for your VPN automation rules.</string>
<key>CFBundleDocumentTypes</key>
<array>
<dict>
<key>CFBundleTypeName</key><string>Tunrook template</string>
<key>CFBundleTypeRole</key><string>Viewer</string>
<key>LSHandlerRank</key><string>Alternate</string>
<key>CFBundleTypeExtensions</key><array><string>tunrook</string></array>
</dict>
<dict>
<key>CFBundleTypeName</key><string>OpenVPN profile</string>
<key>CFBundleTypeRole</key><string>Viewer</string>
<key>LSHandlerRank</key><string>Alternate</string>
<key>CFBundleTypeExtensions</key><array><string>ovpn</string></array>
</dict>
<dict>
<key>CFBundleTypeName</key><string>WireGuard configuration</string>
<key>CFBundleTypeRole</key><string>Viewer</string>
<key>LSHandlerRank</key><string>Alternate</string>
<key>CFBundleTypeExtensions</key><array><string>conf</string></array>
</dict>
</array>
<key>NSHighResolutionCapable</key><true/>
</dict></plist>
PLIST
mkdir -p "$app/Contents/Library/LaunchDaemons"
cp packaging/*.plist "$app/Contents/Library/LaunchDaemons/"
xcrun clang -Wall -Wextra -Werror -fobjc-arc -O2 src/broker.m -framework Foundation -framework Security -o "$app/Contents/MacOS/TunrookBroker"
python3 packaging/runtime.py "$app"
codesign --force --options runtime --sign - "$app/Contents/MacOS/TunrookBroker"
codesign --force --options runtime --entitlements packaging/local.entitlements --sign - "$app"
codesign --verify --deep --strict "$app"
out=target/$version
mkdir -p "$out"
if [ -e "$out/Tunrook.app" ]; then mv "$out/Tunrook.app" "$stage/previous.app"; fi
mv "$app" "$out/"
echo "$out/Tunrook.app"
