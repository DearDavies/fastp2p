#!/usr/bin/env bash
set -euo pipefail

repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
out=${FASTP2P_IOS_OUT:-$repo/dist/ios}
version=$(sed -n 's/.*project(fastp2p_c VERSION \([0-9.]*\).*/\1/p' "$repo/CMakeLists.txt")
if [[ -z "$version" ]]; then
  echo "Could not read version from CMakeLists.txt" >&2
  exit 1
fi
build_num=$(python3 -c 'import sys; p=[int(x) for x in sys.argv[1].split(".")]; print(p[0]*10000+p[1]*100+p[2])' "$version")

echo "=== 1. Build iOS C Core XCFramework ($version) ==="
FASTP2P_IOS_OUT="$out" bash "$repo/scripts/build-ios.sh"

echo "=== 2. Generate Xcode Project ==="
if ! command -v xcodegen >/dev/null 2>&1; then
  echo "xcodegen is required (brew install xcodegen)" >&2
  exit 1
fi
xcodegen generate --spec "$repo/ios/project.yml" --project "$repo/ios"

echo "=== 3. Build FastP2P.app + FastP2PPacketTunnel.appex (iphoneos arm64) ==="
derived="$repo/build/ios-xcode"
rm -rf "$derived"
xcodebuild \
  -project "$repo/ios/FastP2P.xcodeproj" \
  -scheme FastP2P \
  -configuration Release \
  -sdk iphoneos \
  -arch arm64 \
  -derivedDataPath "$derived" \
  MARKETING_VERSION="$version" \
  CURRENT_PROJECT_VERSION="$build_num" \
  CODE_SIGNING_ALLOWED=NO \
  CODE_SIGNING_REQUIRED=NO \
  CODE_SIGN_IDENTITY="" \
  AD_HOC_CODE_SIGNING_ALLOWED=YES \
  build

app_path="$derived/Build/Products/Release-iphoneos/FastP2P.app"
appex_path="$app_path/PlugIns/FastP2PPacketTunnel.appex"
if [[ ! -d "$app_path" || ! -d "$appex_path" ]]; then
  echo "Expected FastP2P.app and PlugIns/FastP2PPacketTunnel.appex under $derived" >&2
  exit 1
fi

plutil -lint "$app_path/Info.plist"
plutil -lint "$appex_path/Info.plist"
python3 - "$app_path/Info.plist" "$appex_path/Info.plist" "$repo/ios/App/FastP2P.entitlements" "$repo/ios/PacketTunnel/PacketTunnel.entitlements" "$version" <<'PY'
import plistlib, sys
app_info = plistlib.loads(open(sys.argv[1], "rb").read())
ext_info = plistlib.loads(open(sys.argv[2], "rb").read())
app_ent = plistlib.loads(open(sys.argv[3], "rb").read())
ext_ent = plistlib.loads(open(sys.argv[4], "rb").read())
ver = sys.argv[5]
assert "UILaunchScreen" in app_info, f"Missing UILaunchScreen in app Info.plist: {list(app_info)}"
assert app_info.get("CFBundleShortVersionString") == ver, f"Unexpected version: {app_info.get('CFBundleShortVersionString')}"
assert app_info.get("CFBundleDisplayName") == "FastP2P", "Missing CFBundleDisplayName"
ns_ext = ext_info.get("NSExtension") or {}
assert ns_ext.get("NSExtensionPointIdentifier") == "com.apple.networkextension.packet-tunnel", f"Missing NSExtension in appex Info.plist: {ext_info}"
assert "packet-tunnel-provider" in (app_ent.get("com.apple.developer.networking.networkextension") or []), "Missing app NE entitlement"
assert "packet-tunnel-provider" in (ext_ent.get("com.apple.developer.networking.networkextension") or []), "Missing appex NE entitlement"
print("Verified app/appex Info.plist and entitlements")
PY
file "$app_path/FastP2P"
file "$appex_path/FastP2PPacketTunnel"

echo "=== 4. Package Unsigned IPA (for Developer Account / Re-signing) ==="
stage_unsigned="$repo/build/ios-stage-unsigned"
rm -rf "$stage_unsigned"
mkdir -p "$stage_unsigned/Payload"
cp -R "$app_path" "$stage_unsigned/Payload/FastP2P.app"
rm -rf "$stage_unsigned/Payload/FastP2P.app/_CodeSignature" "$stage_unsigned/Payload/FastP2P.app/PlugIns/FastP2PPacketTunnel.appex/_CodeSignature"
rm -f "$out/fastp2p-ios-unsigned.ipa"
(cd "$stage_unsigned" && zip -qr "$out/fastp2p-ios-unsigned.ipa" Payload)
echo "Unsigned IPA: $out/fastp2p-ios-unsigned.ipa"

echo "=== 5. Package TrollStore TIPA (ad-hoc signed with NetworkExtension entitlements) ==="
stage_ts="$repo/build/ios-stage-trollstore"
rm -rf "$stage_ts"
mkdir -p "$stage_ts/Payload"
cp -R "$app_path" "$stage_ts/Payload/FastP2P.app"
codesign --force --sign - --entitlements "$repo/ios/PacketTunnel/PacketTunnel.entitlements" \
  "$stage_ts/Payload/FastP2P.app/PlugIns/FastP2PPacketTunnel.appex"
codesign --force --sign - --entitlements "$repo/ios/App/FastP2P.entitlements" \
  "$stage_ts/Payload/FastP2P.app"
rm -f "$out/fastp2p-ios-trollstore.tipa"
(cd "$stage_ts" && zip -qr "$out/fastp2p-ios-trollstore.tipa" Payload)
echo "TrollStore TIPA: $out/fastp2p-ios-trollstore.tipa"

ls -lh "$out/fastp2p-ios-unsigned.ipa" "$out/fastp2p-ios-trollstore.tipa"
