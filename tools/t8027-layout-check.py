#!/usr/bin/env python3
"""Re-run the ROM-restart layout constraints on the T8027 parameter set.

The same constraints are asserted at build time in
t8027_shellcode/offsets.h, by the C preprocessor.  This is a second,
independent implementation of the arithmetic (python, reading the header as
text) plus the T8030 unit check from docs/t8027-m2-restart-parameters.md
§4.3 — if the method that produced the T8027 numbers does not reproduce
T8030's documented layout, the T8027 numbers are not trustworthy either.

usage: t8027-layout-check.py [path/to/t8027_shellcode/offsets.h]
"""

import re
import sys

DEFAULT_HEADER = "t8027_shellcode/offsets.h"

DEFINE_RE = re.compile(r"^\s*#define\s+([A-Z][A-Z0-9_]*)\s+([^/]+?)\s*(?:/\*.*)?$")

# T8030's documented inputs and layout (offsets.h in t8030_shellcode/ plus
# M2 §3 / §4.3).  Used only as the unit check.
T8030 = dict(
    SRAM_END=0x19C3C0000, ROM_SIZE=0x30000, LOAD_AREA_BASE=0x19C030000,
    PAGE_SIZE=0x4000, L1_PAGE_SIZE=0x2000000, ROM_DEFAULT_LOAD_AREA=0x390000,
)
T8030_EXPECT = dict(
    ROM_NEW_PA=0x19C390000, ROM_PTE_BASE=0x19C38C000, TTBR_BASE=0x19C388000,
    LOAD_AREA_SIZE=0x358000, TRAMP_PA=0x19C3BF800, HANDLER_PA=0x19C3BFC00,
    HANDLER_VA=0x10002FC00,
)


def parse_header(path):
    """Resolve the simple integer #defines in a header, in dependency order."""
    raw = {}
    with open(path) as f:
        for line in f:
            m = DEFINE_RE.match(line)
            if m:
                raw[m.group(1)] = m.group(2).strip()

    values = {}
    pending = dict(raw)
    for _ in range(8):
        progressed = False
        for name, expr in list(pending.items()):
            e = expr
            for known, val in values.items():
                e = re.sub(r"\b%s\b" % known, str(val), e)
            e = e.strip().strip("()")
            try:
                values[name] = int(eval(e, {"__builtins__": {}}, {}))  # noqa: S307
            except Exception:
                # not resolvable yet (another macro in the expression), or not
                # an integer at all; retry on the next pass
                continue
            del pending[name]
            progressed = True
        if not progressed:
            break
    return values, raw


def layout(p):
    """The closed form of M2 §4.1, applied to a parameter set."""
    out = {}
    out["ROM_NEW_PA"] = p["SRAM_END"] - p["ROM_SIZE"]
    out["ROM_PTE_BASE"] = out["ROM_NEW_PA"] - 0x4000
    out["TTBR_BASE"] = out["ROM_PTE_BASE"] - 0x4000
    out["LOAD_AREA_SIZE"] = out["TTBR_BASE"] - p["LOAD_AREA_BASE"]
    out["TRAMP_PA"] = out["ROM_NEW_PA"] + p["ROM_SIZE"] - 0x800
    out["HANDLER_PA"] = out["ROM_NEW_PA"] + p["ROM_SIZE"] - 0x400
    out["HANDLER_VA"] = 0x100000000 + p["ROM_SIZE"] - 0x400
    return out


class Checker:
    def __init__(self):
        self.failed = 0
        self.n = 0

    def check(self, label, ok, detail=""):
        self.n += 1
        if not ok:
            self.failed += 1
        print("  %-2d %-58s %s%s" % (self.n, label, "PASS" if ok else "FAIL",
                                      ("  " + detail) if detail else ""))


def unit_check_t8030(c):
    print("T8030 unit check (the method must reproduce the documented layout):")
    got = layout(T8030)
    for k, want in T8030_EXPECT.items():
        c.check("%s == 0x%X" % (k, want), got[k] == want, "got 0x%X" % got[k])
    c.check("L3 entries used == 12", T8030["ROM_SIZE"] // T8030["PAGE_SIZE"] == 12,
            "got %d" % (T8030["ROM_SIZE"] // T8030["PAGE_SIZE"]))


def check_t8027(v, c):
    print("T8027 parameter set (%s):" % DEFAULT_HEADER)

    page = v["PAGE_SIZE"]
    rom_size = v["ROM_SIZE"]
    rom_new_pa = v["ROM_NEW_PA"]
    rom_pte = v["ROM_PTE_BASE"]
    ttbr = v["TTBR_BASE"]
    load_area_size = v["LOAD_AREA_SIZE"]
    load_area_base = v["LOAD_AREA_BASE"]
    sram_end = v["SRAM_END"]
    l1 = v["L1_PAGE_SIZE"]

    c.check("ROM_SIZE % PAGE_SIZE == 0", rom_size % page == 0)
    c.check("ROM_SIZE <= L1_PAGE_SIZE", rom_size <= l1)
    c.check("ROM_SIZE/PAGE_SIZE <= 2048 (one 0x4000 L3 table)",
            rom_size // page <= 2048, "%d entries" % (rom_size // page))
    c.check("ROM_NEW_PA % PAGE_SIZE == 0", rom_new_pa % page == 0)
    c.check("ROM_PTE_BASE % 0x4000 == 0", rom_pte % 0x4000 == 0)
    c.check("TTBR_BASE % 0x4000 == 0", ttbr % 0x4000 == 0)
    c.check("ROM_PTE_BASE == ROM_NEW_PA - 0x4000", rom_pte == rom_new_pa - 0x4000)
    c.check("TTBR_BASE == ROM_PTE_BASE - 0x4000", ttbr == rom_pte - 0x4000)
    c.check("LOAD_AREA_SIZE % 0x4000 == 0", load_area_size % 0x4000 == 0)
    c.check("LOAD_AREA_SIZE == TTBR_BASE - LOAD_AREA_BASE",
            load_area_size == ttbr - load_area_base)
    c.check("LOAD_AREA_SIZE <= ROM_DEFAULT_LOAD_AREA (0x3D0000)",
            load_area_size <= 0x3D0000, "margin 0x%X" % (0x3D0000 - load_area_size))
    c.check("LOAD_AREA_BASE + LOAD_AREA_SIZE < ROM_NEW_PA (C1 coupling)",
            load_area_base + load_area_size < rom_new_pa,
            "gap 0x%X" % (rom_new_pa - load_area_base - load_area_size))
    c.check("ROM_NEW_PA + ROM_SIZE <= SRAM_END", rom_new_pa + rom_size <= sram_end,
            "%s SRAM_END" % ("flush at" if rom_new_pa + rom_size == sram_end else "below"))
    c.check("HANDLER_OFF - TRAMP_OFF >= 0x400",
            (v["HANDLER_OFF"] - v["TRAMP_OFF"]) >= 0x400,
            "0x%X apart" % (v["HANDLER_OFF"] - v["TRAMP_OFF"]))
    c.check("BOOT_TRAMP_LEN <= 0x800", v["BOOT_TRAMP_LEN"] <= 0x800,
            "0x%X" % v["BOOT_TRAMP_LEN"])

    # the values the header claims, against the closed form
    derived = dict(SRAM_END=sram_end, ROM_SIZE=rom_size,
                   LOAD_AREA_BASE=load_area_base, PAGE_SIZE=page,
                   L1_PAGE_SIZE=l1, ROM_DEFAULT_LOAD_AREA=0x3D0000)
    got = layout(derived)
    for k in ("ROM_NEW_PA", "ROM_PTE_BASE", "TTBR_BASE", "LOAD_AREA_SIZE",
              "TRAMP_PA", "HANDLER_PA", "HANDLER_VA"):
        c.check("%s == closed form" % k, got[k] == v[k],
                "header 0x%X, closed form 0x%X" % (v[k], got[k]))

    c.check("HANDLER_VA - C5 patch site < 0x100000 (adr range)",
            (v["HANDLER_VA"] - (0x100000000 + 0xED88)) < 0x100000,
            "delta 0x%X" % (v["HANDLER_VA"] - 0x100000000 - 0xED88))
    c.check("last L3 entry covers the tramp and the handler",
            (rom_new_pa + (rom_size // page - 1) * page) <= v["TRAMP_PA"],
            "entry %d at 0x%X" % (rom_size // page - 1,
                                  rom_new_pa + (rom_size // page - 1) * page))


def main(argv):
    path = argv[1] if len(argv) > 1 else DEFAULT_HEADER
    values, raw = parse_header(path)

    missing = [n for n in ("PAGE_SIZE", "L1_PAGE_SIZE", "SRAM_BASE", "SRAM_END",
                           "IO_BASE", "LOAD_AREA_BASE", "NEW_SP", "ROM_BASE",
                           "ROM_SIZE", "ROM_NEW_PA", "ROM_PTE_BASE", "TTBR_BASE",
                           "TRAMP_OFF", "HANDLER_OFF", "LOAD_AREA_SIZE",
                           "BOOT_TRAMP", "BOOT_TRAMP_LEN", "STRLCPY", "MEMCPY",
                           "TRAMP_PA", "HANDLER_PA", "TRAMP_VA", "HANDLER_VA",
                           "PATCH_LOAD_AREA", "PATCH_ROM_REMAP", "PATCH_FORCE_DFU",
                           "PATCH_PWND_SN", "PATCH_HANDLER_ADR")
               if n not in values]
    if missing:
        print("layout-check: unresolved defines in %s: %s" % (path, ", ".join(missing)),
              file=sys.stderr)
        return 1

    c = Checker()
    unit_check_t8030(c)
    print()
    check_t8027(values, c)

    print()
    print("t8027-layout-check: %d/%d checks passed" % (c.n - c.failed, c.n))
    return 0 if c.failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
