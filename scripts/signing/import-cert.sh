#!/bin/bash
# Imports the Developer ID Application certificate from CI secrets into a temporary keychain.
#
#   MACOS_CERT_P12_BASE64  the .p12 (certificate + private key), base64-encoded
#   MACOS_CERT_PASSWORD    the password chosen when exporting the .p12
#   KEYCHAIN_PASSWORD      any random string; protects the temporary keychain
#
# Prints the identity's SHA-1 and, on GitHub Actions, exports SIGN_IDENTITY to later steps.
# The keychain lives in $RUNNER_TEMP, which the runner deletes after the job.
set -euo pipefail
: "${MACOS_CERT_P12_BASE64:?}" "${MACOS_CERT_PASSWORD:?}" "${KEYCHAIN_PASSWORD:?}"

tmp="${RUNNER_TEMP:-$(mktemp -d)}"
keychain="$tmp/signing.keychain-db"
p12="$tmp/cert.p12"
trap 'rm -f "$p12"' EXIT

printf '%s' "$MACOS_CERT_P12_BASE64" | base64 --decode > "$p12"
security create-keychain -p "$KEYCHAIN_PASSWORD" "$keychain"
security set-keychain-settings -lut 21600 "$keychain"
security unlock-keychain -p "$KEYCHAIN_PASSWORD" "$keychain"
security import "$p12" -k "$keychain" -P "$MACOS_CERT_PASSWORD" -T /usr/bin/codesign -T /usr/bin/security
security set-key-partition-list -S apple-tool:,apple:,codesign: -s -k "$KEYCHAIN_PASSWORD" "$keychain" > /dev/null
# Put the new keychain first in the search list so codesign finds the identity.
security list-keychains -d user -s "$keychain" $(security list-keychains -d user | tr -d '"')

identity="$(security find-identity -v -p codesigning "$keychain" | awk '/Developer ID Application/ { print $2; exit }')"
if [ -z "$identity" ]; then
  echo "::error::No 'Developer ID Application' identity in the .p12" >&2
  security find-identity -v -p codesigning "$keychain" >&2
  exit 1
fi
security find-identity -v -p codesigning "$keychain" | grep "$identity"
if [ -n "${GITHUB_ENV:-}" ]; then
  echo "SIGN_IDENTITY=$identity" >> "$GITHUB_ENV"
  echo "SIGN_KEYCHAIN=$keychain" >> "$GITHUB_ENV"
fi
echo "$identity"
