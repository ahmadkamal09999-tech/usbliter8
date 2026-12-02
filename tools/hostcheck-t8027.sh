#!/bin/bash
#
# Type check exploit.c on a host that has neither PICO_SDK_PATH nor an
# arm-none-eabi toolchain.
#
# This is NOT a firmware build.  It compiles exploit.c with
# `clang -fsyntax-only` against tools/hostcheck/stub-sdk, which is a minimal
# stand-in for the parts of the Pico SDK the file touches.  It catches C
# errors in the target-specific code — in particular the T8027 path, which
# is the only part of this repository that cannot be built with the payload
# toolchain — and nothing else: no code is generated, no size is meaningful,
# and the PIO/USB behaviour is not modelled.
#
# Two configurations are checked, because they compile different code:
#
#   placeholder  no resources/*_t8027.h, placeholders active  -> the refusal
#   payload      generated payload headers present            -> the real
#                                                              exploit path
#   canary       no payload headers, T8027_CANARY_ONLY=1       -> the one-shot
#                                                              measurement path
#
# The payload configuration generates the headers from the development
# build's .bin files into a temporary include directory; it does not write
# resources/, so it cannot be mistaken for an install.
#
# usage: tools/hostcheck-t8027.sh [--payload]

set -euo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(cd "$HERE/.." && pwd)
STUB=$HERE/hostcheck/stub-sdk
CLANG=${CLANG:-clang}

cd "$ROOT"

# -Wno-* : the stub headers duplicate a couple of SDK idioms (a second
# `inline` on __force_inline, DEBUG_ENABLED defined twice).
WARN_OK=(-Wno-duplicate-decl-specifier -Wno-macro-redefined -Wno-unused-parameter)

check() {
    local label=$1; shift
    echo "== $label"
    "$CLANG" -fsyntax-only -arch arm64 -Wall -Wextra "${WARN_OK[@]}" "$@" exploit.c
    echo "   ok"
}

# RP2350 and RP2040 both, because the dispatch has per-chip branches.
for chip in PICO_RP2350 PICO_RP2040; do
    check "placeholder configuration ($chip)" \
        -I"$STUB" -I. -Ipio_usb/src -D"$chip"=1

    check "canary configuration ($chip)" \
        -I"$STUB" -I. -Ipio_usb/src -D"$chip"=1 -DT8027_CANARY_ONLY=1
done

if [[ "${1:-}" == "--payload" ]]; then
    shc=$ROOT/t8027_shellcode/build/shellcode_t8027.bin
    hnd=$ROOT/usb_req_handler/build/handler_t8027.bin
    for f in "$shc" "$hnd"; do
        if [[ ! -f $f ]]; then
            echo "missing $f — run T8027_ALLOW_PLACEHOLDERS=1 ./t8027_shellcode/make.sh" >&2
            exit 1
        fi
    done

    fake=$(mktemp -d)
    trap 'rm -rf "$fake"' EXIT
    mkdir -p "$fake/resources"
    { echo -n "const "; xxd -i -n shellcode_t8027 "$shc"; } > "$fake/resources/shellcode_t8027.h"
    { echo -n "const "; xxd -i -n handler_t8027 "$hnd"; } > "$fake/resources/handler_t8027.h"

    for chip in PICO_RP2350 PICO_RP2040; do
        check "payload configuration ($chip)" \
            -I"$STUB" -I"$fake" -I. -Ipio_usb/src -D"$chip"=1
    done
fi
