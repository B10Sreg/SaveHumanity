#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
WASM_CRATE="$ROOT_DIR/crates/extension-wasm"
WASM_PKG="$WASM_CRATE/pkg"
EXT_DIR="$ROOT_DIR/extension"
DIST_DIR="$EXT_DIR/dist"

echo "🔨 [1/4] Building Rust -> WebAssembly (extension-wasm)..."
wasm-pack build "$WASM_CRATE" --target web --release

echo "📦 [2/4] Assembling Chrome, Firefox, and Safari extension bundles..."
rm -rf "$DIST_DIR"
mkdir -p "$DIST_DIR/chrome/pkg" "$DIST_DIR/firefox/pkg" "$DIST_DIR/safari/pkg"

for target in chrome firefox safari; do
  TARGET_DIR="$DIST_DIR/$target"
  cp -r "$EXT_DIR/common/"* "$TARGET_DIR/"
  cp "$WASM_PKG/extension_wasm.js" "$TARGET_DIR/pkg/"
  cp "$WASM_PKG/extension_wasm_bg.wasm" "$TARGET_DIR/pkg/"
  cp "$EXT_DIR/manifests/manifest.$target.json" "$TARGET_DIR/manifest.json"
done

echo "🗜️ [3/4] Creating distributable packages (.zip for Chrome/Safari, .xpi for Firefox)..."
(cd "$DIST_DIR/chrome" && zip -qr "$DIST_DIR/shield-antidark-chrome.zip" .)
(cd "$DIST_DIR/firefox" && zip -qr "$DIST_DIR/shield-antidark-firefox.xpi" .)
(cd "$DIST_DIR/safari" && zip -qr "$DIST_DIR/shield-antidark-safari.zip" .)

echo "✅ [4/4] Validating manifests and WASM binaries..."
python3 - <<'PY'
import json, os, sys

dist = os.path.abspath("extension/dist")
for target in ("chrome", "firefox", "safari"):
    m_path = os.path.join(dist, target, "manifest.json")
    w_path = os.path.join(dist, target, "pkg", "extension_wasm_bg.wasm")
    with open(m_path, "r", encoding="utf-8") as f:
        m = json.load(f)
    assert m["manifest_version"] == 3, f"{target}: expected MV3"
    assert os.path.isfile(w_path) and os.path.getsize(w_path) > 10_000, f"{target}: missing wasm binary"
    if target == "firefox":
        assert "gecko" in m.get("browser_specific_settings", {}), "firefox: missing gecko settings"
        assert "scripts" in m["background"], "firefox: expected background.scripts"
    else:
        assert "service_worker" in m["background"], f"{target}: expected background.service_worker"
    print(f"  ✓ {target:7s} manifest valid | WASM size: {os.path.getsize(w_path) / 1024:.1f} KiB")
PY

echo ""
echo "🎉 Cross-browser extensions built successfully:"
echo "   • Chrome-like  (Chrome/Edge/Brave/Opera/Yandex): extension/dist/chrome/  & extension/dist/shield-antidark-chrome.zip"
echo "   • Firefox-like (Firefox/LibreWolf/Zen/Android):  extension/dist/firefox/ & extension/dist/shield-antidark-firefox.xpi"
echo "   • Safari-like  (Safari macOS/iOS, Orion):        extension/dist/safari/  & extension/dist/shield-antidark-safari.zip"
echo "     (Plus Xcode Swift wrapper: extension/safari-wrapper/build-safari-xcode.sh)"
