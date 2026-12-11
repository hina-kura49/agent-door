#!/bin/bash
# Renders the app and menu bar icons from the SVG sources in this folder with headless Google Chrome:
#   macos/assets/AppIcon.icns        every size macOS asks for (16-1024 px)
#   macos/assets/menubar.png, @2x    the menu bar template image (black + alpha; macOS recolours it)
#   assets/icon.png                  256 px, for the README
#   assets/social-preview.png        1280x640, GitHub's social preview (uploaded by hand in the repo settings)
# The SVGs come from build/build.py (`python3 assets/logo/build/build.py e` rewrites concept E).
# Run after changing them and commit the results: CI only reads the PNG / icns files.
#   CHROME=/path/to/chrome assets/logo/make-icons.sh
set -euo pipefail
dir="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$dir/../.." && pwd)"
chrome="${CHROME:-/Applications/Google Chrome.app/Contents/MacOS/Google Chrome}"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

# render SVG PX SCALE OUT: draw the SVG into a PX x PX page (with SCALE device pixels per point)
render() {
  local svg="$1" px="$2" scale="$3" out="$4" inner="$2" pad=0
  # The menu bar glyph is 16 pt drawn in an 18 pt image, like the system's own.
  if [ "$px" = 18 ]; then inner=16; pad=1; fi
  printf '<html><body style="margin:0;background:transparent"><img src="file://%s" width="%s" height="%s" style="display:block;margin:%spx"></body></html>' \
    "$svg" "$inner" "$inner" "$pad" > "$tmp/r.html"
  "$chrome" --headless=new --disable-gpu --hide-scrollbars --no-first-run --user-data-dir="$tmp/profile" \
    --window-size="$px,$px" --force-device-scale-factor="$scale" --default-background-color=00000000 \
    --screenshot="$out" "file://$tmp/r.html" >/dev/null 2>&1
}

set_dir="$tmp/AppIcon.iconset"
mkdir -p "$set_dir"
for s in 16 32 128 256 512; do
  render "$dir/e-checkpoint.svg" "$s" 1 "$set_dir/icon_${s}x${s}.png"
  render "$dir/e-checkpoint.svg" "$s" 2 "$set_dir/icon_${s}x${s}@2x.png"
done
iconutil -c icns "$set_dir" -o "$root/macos/assets/AppIcon.icns"
render "$dir/e-checkpoint.svg" 256 1 "$root/assets/icon.png"
render "$dir/e-checkpoint-menubar.svg" 18 1 "$root/macos/assets/menubar.png"
render "$dir/e-checkpoint-menubar.svg" 18 2 "$root/macos/assets/menubar@2x.png"
sips -s dpiWidth 144 -s dpiHeight 144 "$root/macos/assets/menubar@2x.png" >/dev/null
"$chrome" --headless=new --disable-gpu --hide-scrollbars --no-first-run --user-data-dir="$tmp/profile" \
  --window-size=1280,640 --default-background-color=00000000 \
  --screenshot="$root/assets/social-preview.png" "file://$dir/social-preview.svg" >/dev/null 2>&1
iconutil -c iconset "$root/macos/assets/AppIcon.icns" -o "$tmp/check.iconset"
ls "$tmp/check.iconset"
