#!/bin/bash
#
# Build the usbliter8 firmware and its .uf2 for one RP2350 board.
#
# This is the README's two cmake invocations, with the paths a configured host
# actually has, plus the checks that say the artifact is the one asked for.
#
#   tools/build-firmware.sh                     # waveshare_rp2350_usb_a
#   tools/build-firmware.sh pico2               # another board
#   tools/build-firmware.sh --payload           # also build the T8027 payloads
#   tools/build-firmware.sh --canary            # manual one-shot T8027 canary UF2
#   tools/build-firmware.sh --clean             # throw the build directory away
#
# Environment, all optional:
#   PICO_SDK_PATH         Pico SDK checkout      default <project>/.tooling/pico-sdk
#   PICO_TOOLCHAIN_PATH   Arm GNU toolchain root default /opt/homebrew/opt/arm-gcc-bin@15
#   BUILD_DIR             cmake build directory  default <repo>/build
#
# The firmware builds whatever the placeholder state is.  exploit.c includes
# resources/*_t8027.h only when they exist (__has_include) and
# t8027_exploit_run() refuses to run without them, so a placeholder build
# produces a real .uf2 that carries the refusal and no T8027 payload.  --payload
# runs the two payload scripts with T8027_ALLOW_PLACEHOLDERS=1, which compiles
# and size-checks the payloads and still installs nothing into resources/.
# See docs/t8027-firmware-build.md in the project root.

set -euo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(cd "$HERE/.." && pwd)
PROJECT=$(cd "$ROOT/../.." && pwd)

BOARD=waveshare_rp2350_usb_a
payload=0
canary=0
clean=0

usage() { sed -n '3,10p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; }

for arg in "$@"; do
    case "$arg" in
        --payload) payload=1 ;;
        --canary)  canary=1 ;;
        --clean)   clean=1 ;;
        -h|--help) usage; exit 0 ;;
        -*) echo "unknown option: $arg" >&2; exit 2 ;;
        *)  BOARD=$arg ;;
    esac
done

export PICO_SDK_PATH=${PICO_SDK_PATH:-$PROJECT/.tooling/pico-sdk}
export PICO_TOOLCHAIN_PATH=${PICO_TOOLCHAIN_PATH:-/opt/homebrew/opt/arm-gcc-bin@15}

if (( payload && canary )); then
    echo "--payload and --canary are mutually exclusive" >&2
    exit 2
fi

if [[ -z ${BUILD_DIR:-} ]]; then
    if (( canary )); then
        BUILD_DIR=$ROOT/build-canary
    else
        BUILD_DIR=$ROOT/build
    fi
fi

# ---------- what has to be there before cmake is asked anything ----------
command -v cmake >/dev/null || { echo "no cmake on PATH (brew install cmake)" >&2; exit 1; }
command -v ninja >/dev/null || { echo "no ninja on PATH (brew install ninja)" >&2; exit 1; }

for d in "$PICO_SDK_PATH" "$PICO_TOOLCHAIN_PATH"; do
    [[ -d $d ]] || { echo "missing toolchain component: $d" >&2; exit 1; }
done
[[ -x $PICO_TOOLCHAIN_PATH/bin/arm-none-eabi-gcc ]] || {
    echo "no arm-none-eabi-gcc under $PICO_TOOLCHAIN_PATH/bin" >&2; exit 1; }

# A board file here that the SDK does not know would build for whatever the
# SDK falls back to, which is the one thing a board argument must never do.
[[ -f $ROOT/boards/$BOARD.cmake ]] || {
    echo "no board definition boards/$BOARD.cmake" >&2; exit 1; }
[[ -f $PICO_SDK_PATH/src/boards/include/boards/$BOARD.h ]] || {
    echo "boards/$BOARD.cmake has no Pico SDK counterpart ($BOARD.h)" >&2; exit 1; }

# ---------- the payloads, when asked for ----------
if (( payload )); then
    echo "== T8027 payloads, development build (installs nothing)"
    T8027_ALLOW_PLACEHOLDERS=1 "$ROOT/t8027_shellcode/make.sh"
    T8027_ALLOW_PLACEHOLDERS=1 TARGET=t8027 "$ROOT/usb_req_handler/make.sh"
fi

# ---------- the firmware ----------
if (( clean )); then
    rm -rf "$BUILD_DIR"
fi

echo "== configuring $BOARD"
echo "   PICO_SDK_PATH=$PICO_SDK_PATH"
echo "   PICO_TOOLCHAIN_PATH=$PICO_TOOLCHAIN_PATH"
cmake_args=(
    -DPICO_BOARD="$BOARD"
    -DPICO_SDK_PATH="$PICO_SDK_PATH"
    -DPICO_TOOLCHAIN_PATH="$PICO_TOOLCHAIN_PATH"
)

if (( canary )); then
    echo "== T8027 canary-only manual firmware (no payload, one attempt per boot)"
    cmake_args+=(
        -DUSBLITER8_ENABLE_SHELL=1
        -DUSBLITER8_T8027_CANARY_ONLY=ON
    )
fi

cmake -S "$ROOT" -B "$BUILD_DIR" -G Ninja "${cmake_args[@]}"

echo "== building"
cmake --build "$BUILD_DIR"

# ---------- the artifact ----------
uf2=$BUILD_DIR/usbliter8.uf2
[[ -f $uf2 ]] || { echo "the build produced no $uf2" >&2; exit 1; }

size=$(wc -c < "$uf2" | tr -d ' ')
echo
echo "uf2:  $uf2"
echo "size: $size bytes ($((size / 512)) blocks of 512, $((size / 512 * 256)) bytes of image)"
shasum -a 256 "$uf2"

# picotool is the SDK's own reader: it decodes the UF2 back into the image the
# bootrom would see, which is the cheapest check that the file is a UF2 for
# this chip and not just 110 KB of the right size.
pt=$BUILD_DIR/_deps/picotool/picotool
if [[ -x $pt ]]; then
    echo
    "$pt" info "$uf2"
elif command -v picotool >/dev/null; then
    echo
    picotool info "$uf2"
else
    echo "note: no picotool to decode the UF2 (the SDK builds one into $BUILD_DIR/_deps)" >&2
fi
