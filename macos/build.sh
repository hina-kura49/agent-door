#!/bin/sh
# Build AgentDoor.app (menu bar app) into macos/build/.
#   macos/build.sh [path/to/agent-door]   -> bundle that CLI binary inside the app (Contents/Resources)
#   ARCHS=universal macos/build.sh ...     -> the app's own binary for arm64 + x86_64 (what releases ship;
#                                             pass a universal CLI binary too)
#   SIGN_IDENTITY="Developer ID Application: ..." macos/build.sh ...
#                                          -> hardened runtime + secure timestamp (default: ad hoc)
#   SIGN_IDENTITY=... NOTARIZE=1 macos/build.sh ...
#                                          -> also notarize and staple (needs NOTARY_*, see
#                                             scripts/signing/notarize.sh)
#   ZIP=1 macos/build.sh ...               -> also write macos/dist/AgentDoor-<version>-macOS.zip and its
#                                             .sha256 (NOTARIZE=1 implies ZIP=1)
set -eu
BIN=""
if [ $# -ge 1 ]; then BIN=$(cd "$(dirname "$1")" && pwd)/$(basename "$1"); fi
cd "$(dirname "$0")"
APP=build/AgentDoor.app
VERSION=$(sed -n 's/^version = "\(.*\)"/\1/p' ../Cargo.toml | head -1)
SIGN_IDENTITY="${SIGN_IDENTITY:--}"
ARCHS="${ARCHS:-native}"
NOTARIZE="${NOTARIZE:-0}"
ZIP="${ZIP:-$NOTARIZE}"

rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
if [ "$ARCHS" = universal ]; then
  TMP=$(mktemp -d)
  for a in arm64 x86_64; do
    swiftc -O -parse-as-library -target "$a-apple-macos13" \
      AgentDoorApp.swift PushGuard.swift GuideViews.swift CheckupViews.swift -o "$TMP/AgentDoor-$a"
  done
  lipo -create "$TMP/AgentDoor-arm64" "$TMP/AgentDoor-x86_64" -output "$APP/Contents/MacOS/AgentDoor"
  rm -rf "$TMP"
else
  swiftc -O -parse-as-library -target "$(uname -m)-apple-macos13" \
    AgentDoorApp.swift PushGuard.swift GuideViews.swift CheckupViews.swift -o "$APP/Contents/MacOS/AgentDoor"
fi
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

# Sign the bundled CLI first (it is a Mach-O outside Contents/MacOS, so codesign
# won't sign it as part of the app), then the app. A real identity also gets a
# secure timestamp, which notarization needs. No entitlements: the proxy only
# opens sockets and runs Apple's own tools, which the hardened runtime allows.
if [ "$SIGN_IDENTITY" = "-" ]; then TIMESTAMP=--timestamp=none; else TIMESTAMP=--timestamp; fi
if [ -n "$BIN" ]; then
  codesign --force --options runtime "$TIMESTAMP" --sign "$SIGN_IDENTITY" \
    --identifier io.github.hina-kura49.agent-door.cli "$APP/Contents/Resources/agent-door"
fi
codesign --force --options runtime "$TIMESTAMP" --sign "$SIGN_IDENTITY" "$APP"
codesign --verify --deep --strict "$APP"
echo "built $(pwd)/$APP"

[ "$ZIP" = 1 ] || exit 0
mkdir -p dist
OUT="dist/AgentDoor-$VERSION-macOS.zip"
rm -f "$OUT" "$OUT.sha256"
ditto -c -k --sequesterRsrc --keepParent "$APP" "$OUT"
if [ "$NOTARIZE" = 1 ]; then
  # Notarize the zip, staple the ticket to the app, then zip the stapled app again for the release.
  [ "$SIGN_IDENTITY" != "-" ] || { echo "NOTARIZE=1 needs SIGN_IDENTITY (a Developer ID Application identity)" >&2; exit 1; }
  ../scripts/signing/notarize.sh "$OUT"
  xcrun stapler staple "$APP"
  xcrun stapler validate "$APP"
  spctl -a -vv -t exec "$APP" 2>&1 | tee /dev/stderr | grep -q "source=Notarized Developer ID"
  rm -f "$OUT"
  ditto -c -k --sequesterRsrc --keepParent "$APP" "$OUT"
fi
(cd dist && shasum -a 256 "$(basename "$OUT")" > "$(basename "$OUT").sha256")
echo "$(pwd)/$OUT"
