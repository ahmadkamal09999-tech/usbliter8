#!/bin/bash

set -e

if [[ ! -n ${TARGET:-} ]]; then
    echo "no TARGET specified!"; exit;
fi

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(cd "$HERE/.." && pwd)
BUILD=$HERE/build

PYTHON=${PYTHON:-python3}

# handler.c and -Itargets/$TARGET are relative, so run from here.
cd "$HERE"

mkdir -p "$BUILD"

# T8027: the handler target is the one place where a placeholder can leak
# into a payload (MAIN_TASK_STACK_LR, the USB task's saved-x30 slot), so the
# build carries the placeholder guard and the size check.  See
# targets/t8027/placeholders.h and t8027_shellcode/make.sh.
define_flags=()
allow=0
if [[ "$TARGET" == "t8027" ]]; then
    define_flags+=(-DT8027_BUILD_PAYLOAD=1)
    if [[ "${T8027_ALLOW_PLACEHOLDERS:-0}" == "1" ]]; then
        allow=1
        define_flags+=(-DT8027_ALLOW_PLACEHOLDERS=1)
        "$PYTHON" "$ROOT/tools/t8027-placeholder-guard.py" \
            --header "$ROOT/usb_req_handler/targets/t8027/placeholders.h" --allow
    else
        "$PYTHON" "$ROOT/tools/t8027-placeholder-guard.py" \
            --header "$ROOT/usb_req_handler/targets/t8027/placeholders.h"
    fi
fi

clang -arch arm64 handler.c -Os -Wl,-preload -nostdlib -e _custom_handle_usb_req -Wl,-order_file,symorder.txt "${define_flags[@]}" -Itargets/$TARGET -o build/handler_$TARGET.o

# upstream uses `vmacho -f` here, which is not published; macho2flat.py is
# the replacement and was verified against the shipped t8030 payload.
"$PYTHON" "$ROOT/tools/macho2flat.py" build/handler_$TARGET.o build/handler_$TARGET.bin

if [[ "$TARGET" == "t8027" ]]; then
    "$PYTHON" "$ROOT/tools/t8027-payload-check.py" --kind handler \
        build/handler_$TARGET.o build/handler_$TARGET.bin

    if (( allow )); then
        cat >&2 <<'EOF'

t8027: development build (T8027_ALLOW_PLACEHOLDERS=1).
t8027: resources/handler_t8027.h was NOT written: this handler embeds a
t8027: guessed MAIN_TASK_STACK_LR and must not be embedded in firmware.
EOF
        exit 0
    fi
fi

echo -n "const " > ../resources/handler_$TARGET.h
xxd -i -n handler_$TARGET build/handler_$TARGET.bin >> ../resources/handler_$TARGET.h
