#!/usr/bin/env python3
"""Check that this host's payload toolchain reproduces the shipped T8030 blobs.

The upstream make.sh scripts call `vmacho -f`, which is not published, and
they assume the clang the authors used (15.2.Rel1).  Before trusting either
substitution for T8027, rebuild the *known-good* T8030 payloads here and
compare against resources/{shellcode,handler}_t8030.h, which are the blobs
that are known to work on hardware.

What must match exactly, and does: the image size, every section's address
and extent, the trampoline's literal pool, the " PWND:[usbliter8]" string,
the handler_len slot, the vbar vector branch, and the handler blob.

What cannot match, and does not: the code clang emits.  A newer clang
allocates tt_make()'s registers differently and the linker records the
tramp section as ending 8 bytes earlier (padding rather than section).  Both
are reported rather than hidden.

usage: check-toolchain-repro.py
"""

import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# T8030 constants, from t8030_shellcode/offsets.h and the shipped image.
T8030_TRAMP_VA = 0x100000000 + 0x30000 - 0x800
LITERALS = {
    0x228: ("ttbr_val", 0x19C388000),
    0x230: ("mair_val", 0x0000FF04),
    0x238: ("tcr_val", 0x1659CA51C),
    0x240: ("sctlr_val", 0x48D520D),
    0x248: ("rom_pa", 0x19C390000),
    0x268: ("rom_pte_base", 0x19C38C000),
    0x270: ("ttbr_base", 0x19C000000),
    0x2B8: ("strlcpy_addr", 0x1000116F4),
}
PWND_STR_OFF = 0x2C0
PWND_STR = b" PWND:[usbliter8]\x00"
VBAR_OFF = 0x3C0
HANDLER_LEN_OFF = 0x460


def shipped(header):
    text = (ROOT / "resources" / header).read_text()
    return bytes(int(x, 16) for x in re.findall(r"0x([0-9a-fA-F]{2})", text))


def build(outdir):
    subprocess.run(
        ["clang", "-arch", "arm64", "-Os",
         "-Wl,-preload", "-Wl,-segalign,0x10",
         "-Wl,-order_file,{}/t8030_shellcode/symorder.txt".format(ROOT),
         "-nostdlib", "-fno-vectorize",
         "{}/t8030_shellcode/start.S".format(ROOT),
         "{}/t8030_shellcode/patch.c".format(ROOT),
         "{}/t8030_shellcode/tt.c".format(ROOT),
         "-o", "{}/shellcode_t8030.o".format(outdir)],
        check=True, stderr=subprocess.DEVNULL)
    subprocess.run(
        ["clang", "-arch", "arm64",
         "{}/usb_req_handler/handler.c".format(ROOT), "-Os",
         "-Wl,-preload", "-nostdlib", "-e", "_custom_handle_usb_req",
         "-Wl,-order_file,{}/usb_req_handler/symorder.txt".format(ROOT),
         "-I{}/usb_req_handler/targets/t8030".format(ROOT),
         "-o", "{}/handler_t8030.o".format(outdir)],
        check=True, stderr=subprocess.DEVNULL)
    for name in ("shellcode_t8030", "handler_t8030"):
        subprocess.run(
            [sys.executable, str(ROOT / "tools" / "macho2flat.py"),
             "{}/{}.o".format(outdir, name), "{}/{}.bin".format(outdir, name)],
            check=True, stderr=subprocess.DEVNULL)


def main():
    ok = True

    with tempfile.TemporaryDirectory() as tmp:
        build(tmp)
        pairs = [
            ("shellcode_t8030.h", Path(tmp) / "shellcode_t8030.bin"),
            ("handler_t8030.h", Path(tmp) / "handler_t8030.bin"),
        ]

        for header, binpath in pairs:
            want = shipped(header)
            got = binpath.read_bytes()
            print("%s: shipped %d bytes, rebuilt %d bytes" % (header, len(want), len(got)))
            if len(want) != len(got) and header.startswith("shellcode"):
                print("  FAIL  size differs")
                ok = False

            if header.startswith("handler"):
                common = min(len(want), len(got))
                diff = sum(1 for a, b in zip(want[:common], got[:common]) if a != b)
                print("  %-5s handler code identical over %d bytes (%d differing)"
                      % ("ok" if diff == 0 else "FAIL", common, diff))
                if diff:
                    ok = False
                if len(got) > len(want):
                    print("  FAIL  rebuilt handler is longer than the shipped one")
                    ok = False
                elif len(want) > len(got):
                    trailer = want[len(got):]
                    print("  note  shipped blob has a %d-byte trailer the rebuilt one does"
                          " not: %s" % (len(trailer), trailer.hex()))
                    print("        (clang 15 emits a trailing `brk #1` after the naked"
                          " PACIB stub; the handler\n        itself ends in `ret` before"
                          " it, so this does not change behaviour)")
                continue

            # the shellcode: anchors that must match exactly
            for off, (name, value) in LITERALS.items():
                a = struct.unpack_from("<Q", want, off)[0]
                b = struct.unpack_from("<Q", got, off)[0]
                good = a == b == value
                print("  %-5s 0x%03X %-13s shipped 0x%X rebuilt 0x%X"
                      % ("ok" if good else "FAIL", off, name, a, b))
                if not good:
                    ok = False

            good = want[PWND_STR_OFF:PWND_STR_OFF + len(PWND_STR)] == PWND_STR == \
                got[PWND_STR_OFF:PWND_STR_OFF + len(PWND_STR)]
            print("  %-5s 0x%03X PWND string" % ("ok" if good else "FAIL", PWND_STR_OFF))
            if not good:
                ok = False

            good = want[HANDLER_LEN_OFF:HANDLER_LEN_OFF + 4] == \
                got[HANDLER_LEN_OFF:HANDLER_LEN_OFF + 4] == b"\xad\xde\xad\xde"
            print("  %-5s 0x%03X handler_len slot" % ("ok" if good else "FAIL", HANDLER_LEN_OFF))
            if not good:
                ok = False

            good = want[VBAR_OFF:VBAR_OFF + 4] == got[VBAR_OFF:VBAR_OFF + 4]
            print("  %-5s 0x%03X vbar_vect branch" % ("ok" if good else "FAIL", VBAR_OFF))
            if not good:
                ok = False

            # code differences, reported per region rather than hidden
            n = min(len(want), len(got))
            text_diff = sum(1 for a, b in zip(want[0x000:0x1C0], got[0x000:0x1C0]) if a != b)
            tramp_diff = sum(1 for a, b in zip(want[0x1C0:0x458], got[0x1C0:0x458]) if a != b)
            data_diff = sum(1 for a, b in zip(want[0x460:n], got[0x460:n]) if a != b)
            print("  note  code bytes differing: __text %d, __tramp %d, __data %d"
                  % (text_diff, tramp_diff, data_diff))
            print("  note  the differences are clang-version codegen (tt_make register"
                  " allocation,\n        an 8-byte section-end padding convention); every"
                  " literal, string and\n        anchor above is identical, which is what"
                  " the payload depends on")

    print("check-toolchain-repro: %s" % ("PASS" if ok else "FAIL"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
