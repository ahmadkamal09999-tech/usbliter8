#!/bin/bash
#
# Build the T8027 ROM-restart shellcode.
#
# Two stages, and the second one is the point:
#
#   stage 1 (always, if the guards allow it)
#       compile -> link -> flatten -> check the size constraints
#   stage 2 (only when nothing is a placeholder)
#       install resources/shellcode_t8027.h, which is what exploit.c embeds
#
# Guards, both of which have to be defeated before a payload exists:
#
#   * tools/t8027-placeholder-guard.py fails the build while any group in
#     usb_req_handler/targets/t8027/placeholders.h is unresolved, and
#   * placeholders.h #errors under T8027_BUILD_PAYLOAD for the same reason,
#     so a build that skips the script still cannot emit a payload.
#
# T8027_ALLOW_PLACEHOLDERS=1 is a development escape hatch: it compiles and
# size-checks the payload (so the toolchain and the layout stay honest) and
# still refuses to install it.
#
# Upstream's vmacho is not published; tools/macho2flat.py replaces it. It
# was verified to reproduce the shipped t8030 payloads' layout, symbols and
# data byte for byte (see docs/t8027-m3-build-report.md).

set -euo pipefail

TARGET=t8027

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(cd "$HERE/.." && pwd)
BUILD=$HERE/build

CLANG=${CLANG:-clang}
PYTHON=${PYTHON:-python3}

PLACEHOLDERS=$ROOT/usb_req_handler/targets/t8027/placeholders.h

mkdir -p "$BUILD"

allow=0
if [[ "${T8027_ALLOW_PLACEHOLDERS:-0}" == "1" ]]; then
    allow=1
fi

# ---------- guard 1: placeholders ----------
if (( allow )); then
    "$PYTHON" "$ROOT/tools/t8027-placeholder-guard.py" --header "$PLACEHOLDERS" --allow
else
    "$PYTHON" "$ROOT/tools/t8027-placeholder-guard.py" --header "$PLACEHOLDERS"
fi

# ---------- stage 1: build ----------
define_flags=(-DT8027_BUILD_PAYLOAD=1)
if (( allow )); then
    define_flags+=(-DT8027_ALLOW_PLACEHOLDERS=1)
fi

# Same flags as t8030_shellcode/make.sh: freestanding, preloaded, section
# order fixed by symorder.txt so `start` is at offset 0.
"$CLANG" -arch arm64 -Os \
    -Wl,-preload -Wl,-segalign,0x10 -Wl,-order_file,"$HERE/symorder.txt" \
    -nostdlib -fno-vectorize \
    "${define_flags[@]}" \
    "$HERE/start.S" "$HERE/patch.c" "$HERE/tt.c" \
    -o "$BUILD/shellcode_$TARGET.o"

"$PYTHON" "$ROOT/tools/macho2flat.py" \
    "$BUILD/shellcode_$TARGET.o" "$BUILD/shellcode_$TARGET.bin"

# ---------- stage 1b: size constraints ----------
"$PYTHON" "$ROOT/tools/t8027-payload-check.py" --kind shellcode \
    "$BUILD/shellcode_$TARGET.o" "$BUILD/shellcode_$TARGET.bin"

# ---------- stage 2: install ----------
if (( allow )); then
    cat >&2 <<'EOF'

t8027: development build (T8027_ALLOW_PLACEHOLDERS=1).
t8027: resources/shellcode_t8027.h was NOT written: this payload embeds
t8027: guessed SRAM addresses and must not be embedded in firmware.
EOF
    exit 0
fi

echo -n "const " > "$ROOT/resources/shellcode_$TARGET.h"
xxd -i -n shellcode_$TARGET "$BUILD/shellcode_$TARGET.bin" >> "$ROOT/resources/shellcode_$TARGET.h"
echo "t8027: installed resources/shellcode_$TARGET.h"
