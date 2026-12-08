#!/bin/bash
# Spec: Khronos Vulkan 1.4 & Mesa KosmicKrisp Native ARM64 Build Automation (ADR-004)
set -euo pipefail

WORK_DIR=${1:?usage: build_kosmickrisp_arm64.sh BUILD_DIRECTORY OUTPUT_DIRECTORY [VENV_BIN]}
OUT_DIR=${2:?usage: build_kosmickrisp_arm64.sh BUILD_DIRECTORY OUTPUT_DIRECTORY [VENV_BIN]}
VENV_BIN=${3:-}

export PATH="/usr/bin:/bin:/opt/homebrew/bin:/opt/homebrew/opt/llvm/bin:$PATH"
if [ -n "$VENV_BIN" ]; then
    export PATH="$VENV_BIN:$PATH"
fi
export PKG_CONFIG_PATH="/opt/homebrew/opt/libclc/share/pkgconfig:/opt/homebrew/opt/spirv-tools/lib/pkgconfig:/opt/homebrew/opt/llvm/lib/pkgconfig:${PKG_CONFIG_PATH:-}"
export MACOSX_DEPLOYMENT_TARGET="${MACOSX_DEPLOYMENT_TARGET:-26.0}"

mkdir -p "$WORK_DIR" "$OUT_DIR"
WORK_DIR=$(cd "$WORK_DIR" && pwd -P)
OUT_DIR=$(cd "$OUT_DIR" && pwd -P)

NCPU=$(sysctl -n hw.ncpu)

cmake -S "$WORK_DIR/recipe" -B "$WORK_DIR/driver-build" \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_OSX_ARCHITECTURES=arm64 \
    -DCMAKE_OSX_DEPLOYMENT_TARGET="$MACOSX_DEPLOYMENT_TARGET"
cmake --build "$WORK_DIR/driver-build" --parallel "$NCPU"

cmake -S "$WORK_DIR/headers" -B "$WORK_DIR/headers-build" \
    -DCMAKE_INSTALL_PREFIX="$WORK_DIR/headers-install"
cmake --install "$WORK_DIR/headers-build"

cmake --fresh -S "$WORK_DIR/loader" -B "$WORK_DIR/loader-build" \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_OSX_ARCHITECTURES=arm64 \
    -DCMAKE_SYSTEM_NAME=Darwin \
    -DCMAKE_SYSTEM_PROCESSOR=arm64 \
    -DCMAKE_OSX_DEPLOYMENT_TARGET="$MACOSX_DEPLOYMENT_TARGET" \
    -DBUILD_TESTS=OFF \
    -DCMAKE_PREFIX_PATH="$WORK_DIR/headers-install" \
    -DVULKAN_HEADERS_INSTALL_DIR="$WORK_DIR/headers-install"
cmake --build "$WORK_DIR/loader-build" --parallel "$NCPU"

cp -L "$WORK_DIR/driver-build/outputs/libvulkan_kosmickrisp.dylib" "$OUT_DIR/"
cp -L "$WORK_DIR/loader-build/loader/libvulkan.1.dylib" "$OUT_DIR/"

if otool -L "$OUT_DIR/libvulkan_kosmickrisp.dylib" | grep -q '@rpath/libz.1.dylib'; then
    ZLIB_BUILT="$WORK_DIR/driver-build/externals/mesa/build-target/subprojects/zlib-1.3.1/libz.1.dylib"
    if [ -f "$ZLIB_BUILT" ]; then
        cp -L "$ZLIB_BUILT" "$OUT_DIR/"
        chmod u+w "$OUT_DIR/libvulkan_kosmickrisp.dylib"
        install_name_tool -change '@rpath/libz.1.dylib' '@loader_path/libz.1.dylib' "$OUT_DIR/libvulkan_kosmickrisp.dylib"
    fi
fi

python3 - "$WORK_DIR/driver-build/outputs/kosmickrisp_mesa_icd.json" "$OUT_DIR/kosmickrisp_icd.json" <<'PY'
import json
import sys

with open(sys.argv[1], "r", encoding="utf-8") as stream:
    manifest = json.load(stream)
manifest["ICD"]["library_path"] = "./libvulkan_kosmickrisp.dylib"
with open(sys.argv[2], "w", encoding="utf-8") as stream:
    json.dump(manifest, stream, indent=2)
    stream.write("\n")
PY

for library in "$OUT_DIR"/*.dylib; do
    [ "$(lipo -archs "$library")" = "arm64" ] || {
        echo "Unexpected architecture in $library: $(lipo -archs "$library")" >&2
        exit 1
    }
    chmod u+w "$library"
    install_name_tool -id "@loader_path/$(basename "$library")" "$library"
    otool -L "$library" | tail -n +3 | while read -r dependency _rest; do
        case "$dependency" in
            /usr/lib/*|/System/Library/*) ;;
            @loader_path/libz.1.dylib) test -f "$OUT_DIR/libz.1.dylib" ;;
            *)
                echo "Unbundled dependency in $library: $dependency" >&2
                exit 1
                ;;
        esac
    done
    codesign --force --sign - --timestamp=none "$library"
    codesign --verify --strict "$library"
done

echo "KosmicKrisp arm64 build complete: $OUT_DIR"
