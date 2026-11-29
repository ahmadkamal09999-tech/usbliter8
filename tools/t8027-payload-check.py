#!/usr/bin/env python3
"""Check a T8027 payload against the restart's size constraints.

The constraints are not style: TRAMP_OFF is -0x800 and HANDLER_OFF is
-0x400, so the trampoline section and the handler each have 0x400 bytes
before they start overwriting each other, and start.S stages the ROM's own
boot trampoline at start+0x800, so the shellcode image itself must stay
below 0x800 (docs/t8027-m2-restart-parameters.md §5.4).

Reads the linked Mach-O (for section and symbol extents) and the flattened
binary (for the image size), so it checks what was actually produced rather
than what the sources say.

usage: t8027-payload-check.py --kind shellcode <payload.o> <payload.bin>
       t8027-payload-check.py --kind handler   <payload.o> <payload.bin>
"""

import argparse
import struct
import sys

MH_MAGIC_64 = 0xFEEDFACF
LC_SEGMENT_64 = 0x19
LC_SYMTAB = 0x2

TRAMP_LIMIT = 0x400
HANDLER_LIMIT = 0x400
IMAGE_LIMIT = 0x800
VBAR_ORG = 0x200


def parse_macho(path):
    blob = open(path, "rb").read()
    magic, _ct, _cs, _ft, ncmds, sizeofcmds, _fl, _rs = \
        struct.unpack_from("<IIIIIIII", blob, 0)
    if magic != MH_MAGIC_64:
        raise SystemExit("%s: not a 64-bit Mach-O" % path)

    sections = {}
    symtab = None
    off = 32
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", blob, off)
        if cmd == LC_SEGMENT_64:
            nsects = struct.unpack_from("<I", blob, off + 64)[0]
            so = off + 72
            for _s in range(nsects):
                name = blob[so:so + 16].rstrip(b"\0").decode("ascii", "replace")
                addr, size = struct.unpack_from("<QQ", blob, so + 32)
                fileoff = struct.unpack_from("<I", blob, so + 48)[0]
                sections[name] = (addr, size, fileoff)
                so += 80
        elif cmd == LC_SYMTAB:
            symtab = struct.unpack_from("<IIII", blob, off + 8)
        off += cmdsize

    symbols = {}
    if symtab:
        symoff, nsyms, stroff, _strsize = symtab
        for i in range(nsyms):
            n_strx, n_type, _n_sect, _n_desc, n_value = \
                struct.unpack_from("<IBBHQ", blob, symoff + i * 16)
            if n_type & 0x0E == 0x0E:  # N_SECT
                end = blob.index(b"\0", stroff + n_strx)
                name = blob[stroff + n_strx:end].decode("ascii", "replace")
                symbols[name] = n_value

    return sections, symbols


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--kind", choices=("shellcode", "handler"), required=True)
    ap.add_argument("obj")
    ap.add_argument("bin")
    args = ap.parse_args(argv)

    sections, symbols = parse_macho(args.obj)
    image = open(args.bin, "rb").read()

    ok = True

    def check(label, value, limit, what):
        nonlocal ok
        status = "ok" if value <= limit else "FAIL"
        if value > limit:
            ok = False
        print("  %-34s 0x%-6x <= 0x%-6x  %s  (%s)" % (label, value, limit, status, what))

    print("t8027-payload-check: %s (%d bytes flat)" % (args.bin, len(image)))

    if args.kind == "shellcode":
        if "start" not in symbols:
            raise SystemExit("no `start` symbol")
        if symbols["start"] != 0:
            print("  FAIL: `start` is at 0x%x, not 0" % symbols["start"])
            ok = False

        tramp = sections.get("__tramp")
        if not tramp:
            raise SystemExit("no __TEXT,__tramp section")
        check("__TEXT,__tramp section", tramp[1], TRAMP_LIMIT,
              "must not reach the handler at -0x400")
        check("shellcode image", len(image), IMAGE_LIMIT,
              "start.S stages the boot trampoline at start+0x800")

        if "handler_len" in symbols:
            want = len(image) - 0x10
            got = symbols["handler_len"]
            status = "ok" if got == want else "FAIL"
            if got != want:
                ok = False
            print("  %-34s 0x%-6x == 0x%-6x  %s  (exploit writes it at image_size-0x10)"
                  % ("handler_len literal slot", got, want, status))
        else:
            print("  FAIL: no handler_len symbol")
            ok = False

        if "handler_start" in symbols:
            got = symbols["handler_start"]
            status = "ok" if got == len(image) else "FAIL"
            if got != len(image):
                ok = False
            print("  %-34s 0x%-6x == 0x%-6x  %s  (handler is appended here)"
                  % ("handler_start", got, len(image), status))

        if "vbar_vect" in symbols and tramp:
            want = tramp[0] + VBAR_ORG
            got = symbols["vbar_vect"]
            status = "ok" if got == want else "FAIL"
            if got != want:
                ok = False
            print("  %-34s 0x%-6x == 0x%-6x  %s  (tramp sets VBAR = VA+0x200)"
                  % ("vbar_vect (.org 0x200)", got, want, status))
    else:
        check("handler image", len(image), HANDLER_LIMIT,
              "HANDLER_OFF is -0x400 from ROM_NEW_PA+ROM_SIZE")

    print("t8027-payload-check: %s" % ("PASS" if ok else "FAIL"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
