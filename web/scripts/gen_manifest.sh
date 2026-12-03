#!/usr/bin/env bash
# Build, sign and bundle the static Serinus web app for WEBCAT.
# Requires: node/npx, webcat-cli, a Sigsum key, and a Sigsum trust policy.
set -euo pipefail
cd "$(dirname "$0")/.."

VERSION="${WEBCAT_VERSION:-0.1.0}"
DIST="$(mktemp -d)"
trap 'rm -rf "$DIST"' EXIT

npm ci --ignore-scripts --silent
npm run --silent build:verify
cp -a static/. "$DIST"/
mkdir -p "$DIST/.well-known/webcat"

npx --yes webcat@"${WEBCAT_CLI_VERSION:?pin the webcat CLI version}" manifest generate \
  --config webcat.config.json \
  --directory "$DIST" \
  --output "$DIST/manifest_unsigned.json"

npx --yes webcat@"${WEBCAT_CLI_VERSION:?pin the webcat CLI version}" manifest sign \
  --policy-file "${WEBCAT_POLICY:?set WEBCAT_POLICY to a Sigsum trust policy}" \
  -i "$DIST/manifest_unsigned.json" \
  -k "${WEBCAT_SIGNER:?set WEBCAT_SIGNER to a Sigsum private key}" \
  -o "$DIST/manifest.json"

if [ -n "${WEBCAT_ENROLLMENT:-}" ]; then
  npx --yes webcat@"${WEBCAT_CLI_VERSION:?pin the webcat CLI version}" bundle create \
    --enrollment "$WEBCAT_ENROLLMENT" \
    --manifest "$DIST/manifest.json" \
    --output "$DIST/.well-known/webcat/bundle.json"
fi

mkdir -p out
rm -rf out/webcat
cp -a "$DIST" out/webcat
echo "WEBCAT dist: out/webcat (version $VERSION)"
