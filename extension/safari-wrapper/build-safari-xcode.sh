#!/usr/bin/env bash
set -euo pipefail

# Converts the built WebExtension in extension/dist/safari into a native macOS + iOS Safari Xcode project.
# Run this script on macOS with Xcode 15+ installed.

ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
SAFARI_SRC="$ROOT_DIR/extension/dist/safari"
OUT_DIR="$ROOT_DIR/extension/dist/safari-xcode"

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "Note: Apple's 'xcrun safari-web-extension-converter' requires macOS with Xcode."
  echo "On macOS, run this script to generate the signed .app / .appex bundle:"
  echo "  ./extension/safari-wrapper/build-safari-xcode.sh"
  echo "For Orion Browser (WebKit/Safari-like), you can load $SAFARI_SRC directly."
  exit 1
fi

if [[ ! -f "$SAFARI_SRC/manifest.json" ]]; then
  echo "Safari WebExtension dist not found. Run ./scripts/build-extensions.sh first."
  exit 1
fi

rm -rf "$OUT_DIR"
xcrun safari-web-extension-converter "$SAFARI_SRC" \
  --project-location "$OUT_DIR" \
  --app-name "ShieldAntiDark" \
  --bundle-identifier "org.savehumanity.shield-antidark" \
  --swift \
  --no-open \
  --force

echo "✅ Generated Safari Xcode project at: $OUT_DIR/ShieldAntiDark"
echo "Open it in Xcode and press Cmd+R to enable in Safari -> Settings -> Extensions."
