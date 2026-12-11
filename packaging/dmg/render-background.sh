#!/bin/bash
# Renders background.svg into background.png (640x440) and background@2x.png (1280x880, 144 dpi)
# with headless Google Chrome, which has the Hiragino fonts the Japanese line needs.
# Run after editing the SVG and commit the PNGs: CI only reads the PNGs.
#   CHROME=/path/to/chrome packaging/dmg/render-background.sh
set -euo pipefail
dir="$(cd "$(dirname "$0")" && pwd)"
chrome="${CHROME:-/Applications/Google Chrome.app/Contents/MacOS/Google Chrome}"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
for scale in 1 2; do
  "$chrome" --headless=new --disable-gpu --hide-scrollbars --no-first-run --user-data-dir="$tmp/profile" \
    --window-size=640,440 --force-device-scale-factor="$scale" --default-background-color=00000000 \
    --screenshot="$tmp/bg-$scale.png" "file://$dir/background.svg" >/dev/null 2>&1
done
mv "$tmp/bg-1.png" "$dir/background.png"
mv "$tmp/bg-2.png" "$dir/background@2x.png"
# tiffutil -cathidpicheck (dmgbuild) pairs the two only if the @2x image is marked 144 dpi.
sips -s dpiWidth 144 -s dpiHeight 144 "$dir/background@2x.png" >/dev/null
sips -g pixelWidth -g pixelHeight -g dpiWidth "$dir/background.png" "$dir/background@2x.png"
