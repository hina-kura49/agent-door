#!/bin/bash
# Builds the drag-to-Applications disk image: a fixed 640x440 window with the app on the left, a link to
# /Applications on the right, and a background with an arrow and the hint in Japanese and English.
#
#   scripts/make-dmg.sh macos/build/AgentDoor.app macos/dist/AgentDoor-<version>-macOS.dmg
#
#   SIGN_IDENTITY  sign the DMG with this Developer ID Application identity (default: not signed)
#   NOTARIZE=1     then notarize it (scripts/signing/notarize.sh, needs NOTARY_*) and staple the ticket
#   PYTHON         Python 3.11+ for dmgbuild (default: python3)
#
# The layout lives in packaging/dmg/ (settings.py, background.svg and the PNGs rendered from it).
# dmgbuild (pinned with hashes in packaging/dmg/requirements.txt) goes into target/dmgbuild-venv.
# Put the app in already signed (and notarized and stapled, for a release): this script only copies it.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
usage="usage: make-dmg.sh <App.app> <out.dmg>"
app="${1:?$usage}"
out="${2:?$usage}"
volume_name="AgentDoor"
volume_icon="$root/macos/assets/AppIcon.icns"
dmg="$root/packaging/dmg"
identity="${SIGN_IDENTITY:--}"
python="${PYTHON:-python3}"

[[ -d "$app" ]] || { echo "not an app bundle: $app" >&2; exit 1; }
app="$(cd "$(dirname "$app")" && pwd)/$(basename "$app")"
mkdir -p "$(dirname "$out")"
out="$(cd "$(dirname "$out")" && pwd)/$(basename "$out")"

venv="$root/target/dmgbuild-venv"
if ! cmp -s "$dmg/requirements.txt" "$venv/requirements.txt"; then
  "$python" -c 'import sys; sys.exit(sys.version_info < (3, 11))' || { echo "dmgbuild needs Python 3.11+ (set PYTHON)" >&2; exit 1; }
  rm -rf "$venv"
  "$python" -m venv "$venv"
  "$venv/bin/pip" install --quiet --disable-pip-version-check --require-hashes --only-binary :all: -r "$dmg/requirements.txt"
  cp "$dmg/requirements.txt" "$venv/requirements.txt"
fi

rm -f "$out"
"$venv/bin/dmgbuild" -s "$dmg/settings.py" \
  -D app="$app" -D background="$dmg/background.png" -D icon="$volume_icon" \
  "$volume_name" "$out"
hdiutil verify -quiet "$out"

if [[ "$identity" != "-" ]]; then
  codesign --force --timestamp --sign "$identity" "$out"
  codesign --verify --strict --verbose=2 "$out"
fi
if [[ "${NOTARIZE:-0}" == 1 ]]; then
  [[ "$identity" != "-" ]] || { echo "NOTARIZE=1 needs SIGN_IDENTITY" >&2; exit 1; }
  "$root/scripts/signing/notarize.sh" "$out"
  xcrun stapler staple "$out"
  xcrun stapler validate "$out"
  spctl -a -vv -t open --context context:primary-signature "$out" 2>&1 | tee /dev/stderr | grep -q "source=Notarized Developer ID"
fi
echo "Built: $out"
