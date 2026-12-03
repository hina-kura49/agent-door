#!/bin/sh
# Build AgentDoor.app (menu bar app). Usage: macos/build.sh [path/to/agent-door]
# If a agent-door binary is given, it is bundled inside the app.
set -eu
BIN=""
if [ $# -ge 1 ]; then BIN=$(cd "$(dirname "$1")" && pwd)/$(basename "$1"); fi
cd "$(dirname "$0")"
APP=build/AgentDoor.app
VERSION=$(sed -n 's/^version = "\(.*\)"/\1/p' ../Cargo.toml | head -1)
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
swiftc -O -parse-as-library -target "$(uname -m)-apple-macos13" \
  AgentDoorApp.swift PushGuard.swift -o "$APP/Contents/MacOS/AgentDoor"
cat > "$APP/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleName</key><string>AgentDoor</string>
  <key>CFBundleIdentifier</key><string>io.github.hina-kura49.agent-door</string>
  <key>CFBundleExecutable</key><string>AgentDoor</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>${VERSION}</string>
  <key>CFBundleVersion</key><string>${VERSION}</string>
  <key>LSMinimumSystemVersion</key><string>13.0</string>
  <key>LSUIElement</key><true/>
  <key>CFBundleIconFile</key><string>AppIcon</string>
  <key>NSHumanReadableCopyright</key><string>MIT</string>
</dict></plist>
PLIST
cp assets/AppIcon.icns assets/menubar.png assets/menubar@2x.png "$APP/Contents/Resources/"
if [ -n "$BIN" ]; then cp "$BIN" "$APP/Contents/Resources/agent-door"; fi
codesign --force --deep -s - "$APP" >/dev/null 2>&1 || true
echo "built $APP"
