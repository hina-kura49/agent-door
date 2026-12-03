#!/bin/bash
# Submits a .zip, .dmg or .pkg to Apple's notary service and waits for the result.
#
#   ./notarize.sh path/to/App.zip
#
#   NOTARY_KEY_ID          App Store Connect API key ID (10 characters)
#   NOTARY_ISSUER_ID       App Store Connect issuer ID (a UUID)
#   NOTARY_KEY_P8_BASE64   the AuthKey_<id>.p8 file, base64-encoded
#
# Exits non-zero (after printing Apple's log) unless the submission is Accepted.
# Stapling is up to the caller: staple the .app or .dmg, not a .zip.
set -euo pipefail
file="${1:?usage: notarize.sh <file.zip|file.dmg|file.pkg>}"
: "${NOTARY_KEY_ID:?}" "${NOTARY_ISSUER_ID:?}" "${NOTARY_KEY_P8_BASE64:?}"

tmp="${RUNNER_TEMP:-$(mktemp -d)}"
key="$tmp/AuthKey_$NOTARY_KEY_ID.p8"
trap 'rm -f "$key"' EXIT
printf '%s' "$NOTARY_KEY_P8_BASE64" | base64 --decode > "$key"
auth=(--key "$key" --key-id "$NOTARY_KEY_ID" --issuer "$NOTARY_ISSUER_ID")

out="$(xcrun notarytool submit "$file" "${auth[@]}" --wait --timeout 1h --output-format json)" || true
echo "$out"
id="$(printf '%s' "$out" | plutil -extract id raw -o - - 2>/dev/null || true)"
status="$(printf '%s' "$out" | plutil -extract status raw -o - - 2>/dev/null || true)"
if [ "$status" != "Accepted" ]; then
  echo "::error::Notarization of $(basename "$file") ended with status '${status:-unknown}'" >&2
  [ -n "$id" ] && xcrun notarytool log "$id" "${auth[@]}" >&2 || true
  exit 1
fi
echo "Notarized: $file ($id)"
