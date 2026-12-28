#!/bin/sh
set -eu
cd "$(dirname "$0")"
cargo build --locked
app=target/Tunrook.app
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
cp assets/Tunrook.icns "$app/Contents/Resources/"
xcrun clang -Wall -Wextra -Werror -O2 src/tunnel.c -o "$app/Contents/MacOS/TunrookTunnel"
codesign --force --sign - "$app/Contents/MacOS/TunrookTunnel"
cp target/debug/tunrook-ipsec "$app/Contents/MacOS/TunrookIPsec"
codesign --force --sign - "$app/Contents/MacOS/TunrookIPsec"
cp target/debug/tunrook-wg "$app/Contents/MacOS/TunrookWG"
codesign --force --sign - "$app/Contents/MacOS/TunrookWG"
cp target/debug/tunrook-ovpn "$app/Contents/MacOS/TunrookOVPN"
codesign --force --sign - "$app/Contents/MacOS/TunrookOVPN"
cp target/debug/tunrook "$app/Contents/MacOS/Tunrook"
cat > "$app/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundleExecutable</key><string>Tunrook</string>
<key>CFBundleIconFile</key><string>Tunrook.icns</string>
<key>CFBundleName</key><string>Tunrook</string>
<key>CFBundleIdentifier</key><string>io.github.mikolajjucha.tunrook</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleVersion</key><string>2</string>
<key>CFBundleShortVersionString</key><string>0.1.0</string>
<key>NSHighResolutionCapable</key><true/>
</dict></plist>
PLIST
codesign --force --sign - "$app"
codesign --verify --strict "$app"
