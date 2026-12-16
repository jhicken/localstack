#!/usr/bin/env bash
# Builds dist/LStack.app — the SwiftUI menu bar app with the Rust `lstack` binary (daemon + CLI)
# bundled at Contents/Helpers/lstack — plus a .zip and .dmg for distribution.
#
#   macos/build.sh             build dist/LStack.app, dist/LStack-<ver>.zip, dist/LStack-<ver>.dmg
#   macos/build.sh --install   …then replace /Applications/LStack.app and launch it
#
# Signs with the "LStack Release Signing" certificate when it's in the keychain (see macos/signing.sh), so
# macOS keeps the permissions it granted earlier builds. Otherwise ad-hoc, which makes macOS ask again.
#   SIGN_IDENTITY="…"   sign with another identity ("-" forces ad-hoc)
#   SIGN_KEYCHAIN=path   look for the identity in this keychain (CI)
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
VERSION="$(sed -n 's/^version *= *"\(.*\)"/\1/p' Cargo.toml | head -1)"
ARCH="$(uname -m)"
KEYCHAIN=(); [[ -n "${SIGN_KEYCHAIN:-}" ]] && KEYCHAIN=(--keychain "$SIGN_KEYCHAIN")
SIGN="${SIGN_IDENTITY:-}"
if [[ -z "$SIGN" ]]; then
  # The SHA-1 rather than the name, which would be ambiguous if the certificate were imported twice.
  SIGN="$(security find-identity -p codesigning ${SIGN_KEYCHAIN:+"$SIGN_KEYCHAIN"} | awk '/"LStack Release Signing"/&& !f {print $2; f=1}')"
  [[ -n "$SIGN" ]] || { SIGN="-"; echo "⚠ no \"LStack Release Signing\" certificate (macos/signing.sh create): signing ad-hoc, so macOS will ask for permissions again"; }
fi

# --install is for local use: a faster Rust profile, and no zip/dmg.
LOCAL=0; [[ "${1:-}" == "--install" ]] && LOCAL=1
echo "▸ building lstack $VERSION (rust)"
if [[ $LOCAL == 1 ]]; then
  cargo build --profile local --quiet; RUST_BIN=target/local/lstack
else
  cargo build --release --quiet; RUST_BIN=target/release/lstack
fi
echo "▸ building menu bar app (swift)"
(cd macos && swift build -c release 2>&1 | grep -E "error|warning: " || true)
SWIFT_BIN="$(cd macos && swift build -c release --show-bin-path)/LStack"

APP="dist/LStack.app"
rm -rf "$APP"
# Helpers/ rather than MacOS/: `LStack` and `lstack` would collide on a case-insensitive volume.
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Helpers" "$APP/Contents/Resources"
cp "$SWIFT_BIN" "$APP/Contents/MacOS/LStack"
cp "$RUST_BIN" "$APP/Contents/Helpers/lstack"
cp macos/Resources/AppIcon.icns "$APP/Contents/Resources/AppIcon.icns"

cat > "$APP/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key><string>LStack</string>
  <key>CFBundleDisplayName</key><string>LStack</string>
  <key>CFBundleIdentifier</key><string>dev.lstack.menubar</string>
  <key>CFBundleExecutable</key><string>LStack</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleIconFile</key><string>AppIcon</string>
  <key>CFBundleIconName</key><string>AppIcon</string>
  <key>CFBundleShortVersionString</key><string>$VERSION</string>
  <key>CFBundleVersion</key><string>$VERSION</string>
  <key>LSMinimumSystemVersion</key><string>14.0</string>
  <key>LSUIElement</key><true/>
  <key>NSHighResolutionCapable</key><true/>
  <key>NSAppleEventsUsageDescription</key><string>LStack opens Terminal to attach to your services.</string>
</dict>
</plist>
PLIST

# Sign inside-out: the helper first, then the bundle.
# Hardened runtime even for ad-hoc builds: other processes of yours can't attach a debugger to read
# memory, and DYLD_* variables can't inject code.
RUNTIME=(--options runtime)
# Apple's timestamp server is only useful (and only needed for notarization) with a Developer ID.
[[ "$SIGN" == "Developer ID"* ]] && RUNTIME+=(--timestamp)
codesign --force --sign "$SIGN" "${KEYCHAIN[@]+"${KEYCHAIN[@]}"}" "${RUNTIME[@]}" --identifier dev.lstack.cli "$APP/Contents/Helpers/lstack"
codesign --force --sign "$SIGN" "${KEYCHAIN[@]+"${KEYCHAIN[@]}"}" "${RUNTIME[@]}" "$APP"
codesign --verify --strict "$APP"
echo "  signed: $(codesign -d -r- "$APP" 2>&1 | sed -n 's/^#* *designated => //p')"

echo "✓ $APP  ($(du -sh "$APP" | cut -f1))"
if [[ $LOCAL == 0 ]]; then
ZIP="dist/LStack-$VERSION-$ARCH.zip"
DMG="dist/LStack-$VERSION-$ARCH.dmg"
rm -f "$ZIP" "$DMG"
ditto -c -k --keepParent "$APP" "$ZIP"
STAGE="$(mktemp -d)"
cp -R "$APP" "$STAGE/"
ln -s /Applications "$STAGE/Applications"
# hdiutil occasionally fails with "Resource busy" (notably on CI runners); retry a few times.
for attempt in 1 2 3 4; do
  hdiutil create -quiet -volname "LStack $VERSION" -srcfolder "$STAGE" -ov -format UDZO "$DMG" && break
  [[ $attempt == 4 ]] && { echo "✗ hdiutil failed" >&2; exit 1; }
  sleep $((attempt * 3))
done
rm -rf "$STAGE"

echo "✓ $ZIP"
echo "✓ $DMG"
fi

if [[ "${1:-}" == "--install" ]]; then
  osascript -e 'tell application id "dev.lstack.menubar" to quit' >/dev/null 2>&1 || true
  sleep 1
  rm -rf /Applications/LStack.app
  ditto "$APP" /Applications/LStack.app
  echo "✓ installed /Applications/LStack.app"
  open /Applications/LStack.app
fi
