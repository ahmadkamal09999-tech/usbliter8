#!/usr/bin/env python3
"""Verify the five T8027 ROM patches against the published image.

rom_patchup() (t8027_shellcode/patch.c) writes four words at ROM+0x73EC, one
word each at ROM+0x74E8, ROM+0x79AC, ROM+0x68C0 and ROM+0xED88.  This script

  1  verifies the ROM image's SHA-256 (it must be t8027_4172.0.0.100.14.bin),
  2  checks the *pre-patch* word at each site against the instruction the
     patch is meant to replace, so a shifted site cannot pass silently,
  3  computes the patch words with an independent implementation of the same
     encoders patch.c uses,
  4  applies them to a copy of the image, and
  5  decodes the patched words back and checks their meaning: C1's adr must
     land on the LOAD_AREA_SIZE word, C2/C4's BLs must resolve to the
     payload's own trampoline functions, C5's adr must reach HANDLER_VA.

Step 5 is the point: it is the difference between "we wrote some numbers"
and "the restarted ROM will branch where we think it will".

usage:
  t8027-patch-check.py --rom ROM.bin --obj shellcode_t8027.o
"""

import argparse
import hashlib
import struct
import sys

EXPECTED_SHA256 = "223866855772be24ac57d4ac0033fd6f99012a2e94646b9e2094b3adee7a8baf"

# From t8027_shellcode/offsets.h — duplicated here on purpose so that a wrong
# header cannot silently agree with a wrong check.
ROM_BASE = 0x100000000
ROM_SIZE = 0x28000
ROM_NEW_PA = 0x19C3D8000
TRAMP_OFF = -0x800
HANDLER_OFF = -0x400
LOAD_AREA_SIZE = 0x3A0000
HANDLER_VA = ROM_BASE + ROM_SIZE + HANDLER_OFF

PATCH_LOAD_AREA = 0x73EC
PATCH_ROM_REMAP = 0x74E8
PATCH_FORCE_DFU = 0x79AC
PATCH_PWND_SN = 0x68C0
PATCH_HANDLER_ADR = 0xED88

MH_MAGIC_64 = 0xFEEDFACF
LC_SEGMENT_64 = 0x19
LC_SYMTAB = 0x2


# ---------------------------------------------------------------- encoders

def assemble_bl(src, dst):
    delta = dst - src
    if delta % 4:
        raise SystemExit("BL delta 0x%x is not a multiple of 4" % delta)
    if not -(1 << 27) <= delta < (1 << 27):
        raise SystemExit("BL delta 0x%x out of range" % delta)
    return (0b100101 << 26) | ((delta // 4) & 0x3FFFFFF)


def assemble_adr(src, dst, rd):
    delta = dst - src
    if not -(1 << 20) <= delta < (1 << 20):
        raise SystemExit("ADR delta 0x%x out of range" % delta)
    imm = delta & 0x1FFFFF
    return ((imm & 0x3) << 29) | (0b10000 << 24) | ((imm >> 2) << 5) | (rd & 0x1F)


# ---------------------------------------------------------------- decoders

def decode_bl(word, pc):
    """Return the BL target VA, or None if the word is not a BL."""
    if (word >> 26) != 0b100101:
        return None
    imm = word & 0x3FFFFFF
    if imm & (1 << 25):
        imm -= 1 << 26
    return pc + imm * 4


def decode_adr(word, pc, want_rd):
    """Return the ADR target VA if the word is `adr x<want_rd>, #imm`."""
    if (word >> 24) != 0b10010000 and (word >> 24) != 0b00010000:
        return None
    if (word & 0x1F) != want_rd:
        return None
    immlo = (word >> 29) & 0x3
    immhi = (word >> 5) & 0x7FFFF
    imm = (immhi << 2) | immlo
    if imm & (1 << 20):
        imm -= 1 << 21
    return pc + imm


def describe(word):
    if word == 0xD503237F:
        return "pacibsp"
    if word == 0xD65F03C0:
        return "ret"
    if word == 0xD65F0FFF:
        return "retab"
    if word == 0x52800020:
        return "mov w0, #1"
    return "0x%08x" % word


# ---------------------------------------------------------------- mach-o

def macho_symbols(path):
    blob = open(path, "rb").read()
    magic, _ct, _cs, _ft, ncmds, _sc, _fl, _rs = struct.unpack_from("<IIIIIIII", blob, 0)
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
                sections[name] = struct.unpack_from("<QQ", blob, so + 32)
                so += 80
        elif cmd == LC_SYMTAB:
            symtab = struct.unpack_from("<IIII", blob, off + 8)
        off += cmdsize

    syms = {}
    if symtab:
        symoff, nsyms, stroff, _ss = symtab
        for i in range(nsyms):
            n_strx, n_type, _sect, _desc, n_value = \
                struct.unpack_from("<IBBHQ", blob, symoff + i * 16)
            if n_type & 0x0E == 0x0E:
                end = blob.index(b"\0", stroff + n_strx)
                syms[blob[stroff + n_strx:end].decode("ascii", "replace")] = n_value
    return sections, syms


# ---------------------------------------------------------------- main

def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--rom", required=True)
    ap.add_argument("--obj", required=True, help="the linked shellcode Mach-O")
    args = ap.parse_args(argv)

    rom = bytearray(open(args.rom, "rb").read())
    digest = hashlib.sha256(rom).hexdigest()
    if digest != EXPECTED_SHA256:
        print("patch-check: wrong image: sha256 %s != %s" % (digest, EXPECTED_SHA256),
              file=sys.stderr)
        return 1
    print("patch-check: image %s (%d bytes, sha256 ok)" % (args.rom, len(rom)))

    sections, syms = macho_symbols(args.obj)
    tramp_addr, _tramp_size = sections["__tramp"]
    tramp_va = ROM_BASE + ROM_SIZE + TRAMP_OFF

    def tramp_va_of(sym):
        # Mach-O prefixes C symbols with an underscore; asm-declared globals
        # such as `start` keep their name.
        for candidate in (sym, "_" + sym):
            if candidate in syms:
                return tramp_va + (syms[candidate] - tramp_addr)
        raise SystemExit("payload has no `%s` symbol" % sym)

    restore_rom_table = tramp_va_of("restore_rom_table")
    add_pwnd_hook = tramp_va_of("add_pwnd_hook")
    print("patch-check: payload trampoline at 0x%X, restore_rom_table 0x%X, "
          "add_pwnd_hook 0x%X" % (tramp_va, restore_rom_table, add_pwnd_hook))

    ok = True

    def fail(msg):
        nonlocal ok
        ok = False
        print("  FAIL  %s" % msg)

    def read32(off):
        return struct.unpack_from("<I", rom, off)[0]

    def write32(off, word):
        struct.pack_into("<I", rom, off, word)

    # ---- step 2: the pre-patch words -------------------------------
    print("pre-patch words (must be the instruction each patch replaces):")
    pre = [
        (PATCH_LOAD_AREA, 0xD503237F, "C1 function entry"),
        (PATCH_ROM_REMAP, None, "C2 map(ROM_BASE, 0x2000000) call"),
        (PATCH_FORCE_DFU, 0x1A9F17E0, "C3 cset w0, eq"),
        (PATCH_PWND_SN, None, "C4 bl strlcpy"),
        (PATCH_HANDLER_ADR, 0x10000309, "C5 adr x9, #0x10000EDE8"),
    ]
    for off, want, what in pre:
        got = read32(off)
        if want is None:
            target = decode_bl(got, ROM_BASE + off)
            print("  ok    0x%05X %-34s 0x%08X -> %s" % (
                off, what, got, ("bl 0x%X" % target) if target else describe(got)))
            if target is None:
                fail("0x%05X is not a BL" % off)
        else:
            print("  %-4s  0x%05X %-34s 0x%08X (%s)" % (
                "ok" if got == want else "FAIL", off, what, got, describe(got)))
            if got != want:
                fail("0x%05X holds 0x%08X, expected 0x%08X" % (off, got, want))

    # C2's and C4's original BL targets, from M2 §10 / M1 §6.2 / data sheet C4
    t = decode_bl(read32(PATCH_ROM_REMAP), ROM_BASE + PATCH_ROM_REMAP)
    if t != 0x100001598:
        fail("C2 pre-patch BL goes to 0x%X, expected the map() wrapper 0x100001598"
             % (t or 0))
    t = decode_bl(read32(PATCH_PWND_SN), ROM_BASE + PATCH_PWND_SN)
    if t != 0x1000116C8:
        fail("C4 pre-patch BL goes to 0x%X, expected strlcpy 0x1000116C8" % (t or 0))

    # C5's pre-patch adr target, from the raw word the data sheet records
    t = decode_adr(read32(PATCH_HANDLER_ADR), ROM_BASE + PATCH_HANDLER_ADR, 9)
    if t != 0x10000EDE8:
        fail("C5 pre-patch adr targets 0x%X, expected the ROM handler 0x10000EDE8"
             % (t or 0))

    # ---- step 3/4: apply the patches exactly as patch.c does -------
    write32(PATCH_LOAD_AREA + 0x0, 0x10000060)
    write32(PATCH_LOAD_AREA + 0x4, 0xB9400000)
    write32(PATCH_LOAD_AREA + 0x8, 0xD65F03C0)
    write32(PATCH_LOAD_AREA + 0xC, LOAD_AREA_SIZE)
    write32(PATCH_ROM_REMAP,
            assemble_bl(ROM_BASE + PATCH_ROM_REMAP, restore_rom_table))
    write32(PATCH_FORCE_DFU, 0x52800020)
    write32(PATCH_PWND_SN, assemble_bl(ROM_BASE + PATCH_PWND_SN, add_pwnd_hook))
    write32(PATCH_HANDLER_ADR,
            assemble_adr(ROM_BASE + PATCH_HANDLER_ADR, HANDLER_VA, 9))

    # ---- step 5: decode the patched words back ---------------------
    print("patched words, decoded:")
    entry = ROM_BASE + PATCH_LOAD_AREA
    words = [read32(PATCH_LOAD_AREA + 4 * i) for i in range(4)]
    t = decode_adr(words[0], entry, 0)
    print("  C1 0x%05X %s  (target 0x%X)" % (PATCH_LOAD_AREA,
                                             "adr x0, #0xc" if t == entry + 0xC
                                             else "0x%08x" % words[0], t or 0))
    if t != entry + 0xC:
        fail("C1 adr does not land on the LOAD_AREA_SIZE word (got 0x%X, want 0x%X)"
             % (t or 0, entry + 0xC))
    if words[1] != 0xB9400000:
        fail("C1 second word is not `ldr w0, [x0]`")
    if words[2] != 0xD65F03C0:
        fail("C1 third word is not `ret`")
    if words[3] != LOAD_AREA_SIZE:
        fail("C1 LOAD_AREA_SIZE word is 0x%X, expected 0x%X" % (words[3], LOAD_AREA_SIZE))
    else:
        print("      +0xC holds LOAD_AREA_SIZE = 0x%X" % words[3])

    t = decode_bl(read32(PATCH_ROM_REMAP), ROM_BASE + PATCH_ROM_REMAP)
    print("  C2 0x%05X bl 0x%X  (restore_rom_table)" % (PATCH_ROM_REMAP, t or 0))
    if t != restore_rom_table:
        fail("C2 BL does not resolve to the payload's restore_rom_table")

    got = read32(PATCH_FORCE_DFU)
    print("  C3 0x%05X 0x%08X (%s)" % (PATCH_FORCE_DFU, got, describe(got)))
    if got != 0x52800020:
        fail("C3 is not `mov w0, #1`")

    t = decode_bl(read32(PATCH_PWND_SN), ROM_BASE + PATCH_PWND_SN)
    print("  C4 0x%05X bl 0x%X  (add_pwnd_hook)" % (PATCH_PWND_SN, t or 0))
    if t != add_pwnd_hook:
        fail("C4 BL does not resolve to the payload's add_pwnd_hook")

    t = decode_adr(read32(PATCH_HANDLER_ADR), ROM_BASE + PATCH_HANDLER_ADR, 9)
    print("  C5 0x%05X adr x9, #0x%X  (HANDLER_VA 0x%X, delta 0x%X)" % (
        PATCH_HANDLER_ADR, t or 0, HANDLER_VA, HANDLER_VA - (ROM_BASE + PATCH_HANDLER_ADR)))
    if t != HANDLER_VA:
        fail("C5 adr targets 0x%X, expected HANDLER_VA 0x%X" % (t or 0, HANDLER_VA))

    # ---- the patches must all be inside the copied ROM --------------
    print("patch sites inside the copy and above the load-area clear:")
    clear_end = 0x19C030000 + LOAD_AREA_SIZE
    for off, name in ((PATCH_LOAD_AREA, "C1"), (PATCH_ROM_REMAP, "C2"),
                      (PATCH_FORCE_DFU, "C3"), (PATCH_PWND_SN, "C4"),
                      (PATCH_HANDLER_ADR, "C5")):
        pa = ROM_NEW_PA + off
        inside = off + 4 <= ROM_SIZE
        above = pa >= clear_end
        print("  %-2s 0x%05X -> PA 0x%X  %s  %s" % (
            name, off, pa,
            "inside copy" if inside else "OUTSIDE COPY",
            "above clear end 0x%X" % clear_end if above else "INSIDE THE CLEAR"))
        if not inside:
            fail("%s patch site is outside the ROM copy" % name)
        if not above:
            fail("%s patch site is inside the DFU clear range" % name)

    print("patch-check: %s" % ("PASS" if ok else "FAIL"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
