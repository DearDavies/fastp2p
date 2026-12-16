#!/usr/bin/env bash
set -euo pipefail

repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
work=${FASTP2P_IOS_WORK:-$HOME/fastp2p-dev/cross}
out=${FASTP2P_IOS_OUT:-$repo/dist/ios}
build_sim=${FASTP2P_IOS_BUILD_SIM:-0}
jobs=${FASTP2P_IOS_JOBS:-$(sysctl -n hw.ncpu 2>/dev/null || echo 3)}

build_slice() {
  local target=$1
  local arch=$2
  local toolchain=$3
  local bdir="$repo/build/$target"
  local prefix="$work/prefix/$target"

  python3 "$repo/scripts/build-deps.py" "$target" --work "$work" --jobs "$jobs"

  rm -rf "$bdir"
  cmake -S "$repo" -B "$bdir" -G Ninja \
    -DCMAKE_BUILD_TYPE=MinSizeRel \
    -DCMAKE_TOOLCHAIN_FILE="$repo/cmake/$toolchain" \
    -DCMAKE_OSX_ARCHITECTURES="$arch" \
    -DCMAKE_OSX_DEPLOYMENT_TARGET=15.0 \
    -DFASTP2P_BUILD_SHARED=OFF \
    -DFASTP2P_BUILD_CLI=OFF \
    -DBUILD_TESTING=OFF \
    -DFASTP2P_DEPS_ROOT="$prefix"

  cmake --build "$bdir" --target fastp2p fastp2p_ios_bridge --parallel "$jobs"

  local merged="$bdir/libFastP2PCore.a"
  libtool -static -o "$merged" \
    "$bdir/libfastp2p.a" \
    "$bdir/libfastp2p_ios_bridge.a" \
    "$bdir/libfastp2p_bootstrap.a" \
    "$bdir/libfastp2p_platform.a" \
    "$bdir/libfastp2p_quic.a" \
    "$bdir/libfastp2p_port_mapping.a" \
    "$prefix/lib/libngtcp2.a" \
    "$prefix/lib/libngtcp2_crypto_ossl.a" \
    "$prefix/lib/libcurl.a" \
    "$prefix/lib/libjson-c.a" \
    "$prefix/lib/libminiupnpc.a" \
    "$prefix/lib/libnatpmp.a" \
    "$prefix/lib/libssl.a" \
    "$prefix/lib/libcrypto.a"
  echo "Merged static core: $merged ($(wc -c < "$merged") bytes)"
}

mkdir -p "$out"
build_slice ios-arm64 arm64 ios-arm64.cmake

headers="$repo/build/ios-headers"
rm -rf "$headers"
mkdir -p "$headers"
cp "$repo/include/fastp2p.h" "$headers/fastp2p.h"
cp "$repo/ios/CoreBridge/FastP2PBridge.h" "$headers/FastP2PBridge.h"
cp "$repo/ios/CoreBridge/module.modulemap" "$headers/module.modulemap"

xcfw="$out/FastP2PCore.xcframework"
rm -rf "$xcfw"

if [[ "$build_sim" == "1" ]]; then
  build_slice ios-sim-x86_64 x86_64 ios-sim-x86_64.cmake
  xcodebuild -create-xcframework \
    -library "$repo/build/ios-arm64/libFastP2PCore.a" -headers "$headers" \
    -library "$repo/build/ios-sim-x86_64/libFastP2PCore.a" -headers "$headers" \
    -output "$xcfw"
else
  xcodebuild -create-xcframework \
    -library "$repo/build/ios-arm64/libFastP2PCore.a" -headers "$headers" \
    -output "$xcfw"
fi

echo "iOS core artifacts ready under: $out"
