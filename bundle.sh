#!/bin/sh
set -eu
cd "$(dirname "$0")"
cargo build --locked
app=target/Tunrook.app
mkdir -p "$app/Contents/MacOS"
cp target/debug/tunrook "$app/Contents/MacOS/Tunrook"
cat > "$app/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundleExecutable</key><string>Tunrook</string>
<key>CFBundleName</key><string>Tunrook</string>
<key>CFBundleIdentifier</key><string>io.github.mikolajjucha.tunrook</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleVersion</key><string>1</string>
<key>CFBundleShortVersionString</key><string>0.1.0</string>
<key>NSHighResolutionCapable</key><true/>
</dict></plist>
PLIST
codesign --force --sign - "$app"
codesign --verify --strict "$app"
