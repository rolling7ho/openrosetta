#!/bin/bash
# EXP-010 (P2.4): Native arm64 Graphics Toolchain Viability Probe
set -uo pipefail

DXMT="/Users/ivan/Documents/Projects/gmac-workspace/dxmt"
GMAC="/Users/ivan/Documents/Projects/gmac-workspace/gmac"

echo "=== 1. Host Build Tools ==="
for tool in meson ninja cmake clang llvm-config arm64ec-w64-mingw32-gcc arm64ec-w64-mingw32-clang nix; do
  if p=$(which "$tool" 2>/dev/null); then
    echo "FOUND   $tool -> $p ($($tool --version 2>/dev/null | head -n 1))"
  else
    echo "MISSING $tool"
  fi
done

echo "=== 2. Metal Cryptex Toolchain ==="
METAL_TC=$(ls -d /var/run/com.apple.security.cryptexd/mnt/com.apple.MobileAsset.MetalToolchain-*/Metal.xctoolchain 2>/dev/null | tail -n 1 || true)
echo "METAL_TC=$METAL_TC"
if [ -n "$METAL_TC" ] && [ -x "$METAL_TC/usr/bin/metal" ]; then
  "$METAL_TC/usr/bin/metal" --version || true
  "$METAL_TC/usr/bin/metallib" --version 2>&1 || true
fi

echo "=== 3. Local DXMT LLVM-Darwin & MoltenVK Architectures ==="
if [ -f "$DXMT/toolchains/llvm-darwin/lib/libLLVMCore.a" ]; then
  lipo -info "$DXMT/toolchains/llvm-darwin/lib/libLLVMCore.a"
fi
if [ -f "$DXMT/toolchains/llvm-darwin/bin/llvm-tblgen" ]; then
  file "$DXMT/toolchains/llvm-darwin/bin/llvm-tblgen"
fi
if [ -f "$GMAC/runtime/runtime-up/payload/libMoltenVK.dylib" ]; then
  lipo -info "$GMAC/runtime/runtime-up/payload/libMoltenVK.dylib"
fi
echo "Homebrew llvm 23.1.3 clang arch:"
file /opt/homebrew/opt/llvm/bin/clang-23

echo "=== 4. Dry-run Meson Setup (dxmt arm64ec + d3d12 + gmacmetal) ==="
TMP_BUILD="/tmp/openrosetta-p2-dxmt-build"
rm -rf "$TMP_BUILD"
cd "$DXMT"
meson setup --cross-file build-arm64ec.txt \
  -Dnative_llvm_path="$DXMT/toolchains/llvm-darwin" \
  -Denable_d3d12=true \
  -Dwinemetal_name=gmacmetal \
  "$TMP_BUILD" 2>&1 || echo "MESON_SETUP_EXIT=$?"
rm -rf "$TMP_BUILD"
