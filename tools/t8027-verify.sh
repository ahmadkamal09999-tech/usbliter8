#!/bin/bash
#
# Everything that can be checked about the T8027 port without a device.
#
#  1  the host toolchain reproduces the shipped T8030 payloads
#  2  the restart parameter set satisfies its constraints (32 checks)
#  3  the heap configuration is internally consistent
#  4  the payload build refuses to run while placeholders are active
#  5  the development build compiles and meets the size limits
#  6  the five ROM patches decode to what they are meant to be
#  7  exploit.c type checks (stub SDK) in placeholder, canary, and payload configurations
#
# usage: tools/t8027-verify.sh [--rom /path/to/t8027_4172.0.0.100.14.bin]
#
# Without --rom, step 6 is skipped: the SecureROM image is not part of this
# repository.

set -uo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(cd "$HERE/.." && pwd)
PYTHON=${PYTHON:-python3}

rom=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        --rom) rom=$2; shift 2 ;;
        *) echo "unknown argument: $1" >&2; exit 2 ;;
    esac
done

cd "$ROOT"

fail=0
step() { echo; echo "########## $* ##########"; }
run()  { "$@"; local rc=$?; if (( rc )); then fail=$((fail+1)); echo ">>> FAILED (rc=$rc): $*"; fi; }

step "1. toolchain reproduction against the shipped T8030 payloads"
run "$PYTHON" tools/check-toolchain-repro.py

step "2. restart layout constraints"
run "$PYTHON" tools/t8027-layout-check.py

step "3. heap configuration internal consistency"
run "$PYTHON" tools/t8027-heap-check.py

step "4. payload build must refuse while placeholders are active"
if "$ROOT/t8027_shellcode/make.sh" >/dev/null 2>&1; then
    echo ">>> FAILED: the payload build succeeded with placeholders active"
    fail=$((fail+1))
else
    echo "ok: the build refused while placeholders are active"
fi

step "5. development build (T8027_ALLOW_PLACEHOLDERS=1)"
run env T8027_ALLOW_PLACEHOLDERS=1 "$ROOT/t8027_shellcode/make.sh"
run env T8027_ALLOW_PLACEHOLDERS=1 TARGET=t8027 "$ROOT/usb_req_handler/make.sh"

step "6. ROM patch encodings against the published image"
if [[ -n $rom ]]; then
    run "$PYTHON" tools/t8027-patch-check.py --rom "$rom" \
        --obj t8027_shellcode/build/shellcode_t8027.o
else
    echo "skipped: no --rom given"
fi

step "7. exploit.c type check (stub SDK, placeholder/canary/payload configurations)"
run "$ROOT/tools/hostcheck-t8027.sh" --payload

echo
if (( fail )); then
    echo "t8027-verify: $fail step(s) FAILED"
    exit 1
fi
echo "t8027-verify: all steps passed"
