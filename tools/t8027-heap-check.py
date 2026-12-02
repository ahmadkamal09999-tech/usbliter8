#!/usr/bin/env python3
"""Check the T8027 heap configuration for internal consistency.

This does not prove that the runtime candidates are the device's values.  It
checks the parts docs/t8027-heap-layout.md did close statically: the object
addresses, the object-relative panic repair, the exact cursor/ACK arithmetic,
and the backward-BSS-smash constraints.  If one of these fails, the port is
not merely unmeasured — it is internally inconsistent.

usage: t8027-heap-check.py [path/to/placeholders.h]
"""

import re
import sys

DEFAULT_HEADER = "usb_req_handler/targets/t8027/placeholders.h"
DEFINE_RE = re.compile(r"^\s*#define\s+(T8027_[A-Z0-9_]+)\s+([^/]+?)\s*$")
MARKER_RE = re.compile(r"^\s*#define\s+T8027_PH_([A-Z0-9_]+)\s+1\s*$")


def parse_defines(path):
    raw = {}
    markers = []
    with open(path) as f:
        for line in f:
            mm = MARKER_RE.match(line)
            if mm:
                markers.append(mm.group(1))
            m = DEFINE_RE.match(line)
            if m:
                raw[m.group(1)] = m.group(2).strip()

    values = {}
    pending = dict(raw)
    for _ in range(12):
        progressed = False
        for name, expr in list(pending.items()):
            e = expr
            for known, val in values.items():
                e = re.sub(r"\b%s\b" % re.escape(known), str(val), e)
            try:
                values[name] = int(eval(e, {"__builtins__": {}}, {}))  # noqa: S307
            except Exception:
                continue
            del pending[name]
            progressed = True
        if not progressed:
            break
    return values, markers, pending


class Checker:
    def __init__(self):
        self.n = 0
        self.failed = 0

    def check(self, label, ok, detail=""):
        self.n += 1
        if not ok:
            self.failed += 1
        print("  %-2d %-64s %s%s" % (self.n, label, "PASS" if ok else "FAIL",
                                      ("  " + detail) if detail else ""))


def main(argv):
    path = argv[1] if len(argv) > 1 else DEFAULT_HEADER
    try:
        v, markers, pending = parse_defines(path)
    except OSError as exc:
        print("t8027-heap-check: cannot read %s: %s" % (path, exc), file=sys.stderr)
        return 1

    needed = [
        "T8027_PANIC_OBJ_LEN",
        "T8027_LOCKREF_ADDR_A", "T8027_LOCKREF_ADDR_B", "T8027_LOCKREF_ADDR_C",
        "T8027_LOCKREF_MAGIC_A", "T8027_LOCKREF_MAGIC_B",
        "T8027_LOCKREF_MAGIC_C", "T8027_LOCKREF_MAGIC_D",
        "T8027_BSS_SMASH_BASE", "T8027_BSS_SMASH_DWORDS",
        "T8027_USB_MAGIC_BASE", "T8027_USB_MAGIC_0", "T8027_USB_MAGIC_1",
        "T8027_USB_MAGIC_2", "T8027_USB_MAGIC_3",
        "T8027_X22_STRUCT_BASE",
        "T8027_PANIC_OBJ_LOW", "T8027_SHC_START", "T8027_PANICDEPTH_OW_START",
        "T8027_PANIC_OBJ_PTR", "T8027_PANIC_OBJ_A", "T8027_PANIC_OBJ_B",
        "T8027_PUSH_COUNT_1", "T8027_PUSH_COUNT_2",
        "T8027_PUSH_COUNT_3", "T8027_PUSH_COUNT_4",
    ]
    missing = [name for name in needed if name not in v]
    if missing:
        print("t8027-heap-check: unresolved defines: %s" % ", ".join(missing),
              file=sys.stderr)
        if pending:
            print("t8027-heap-check: unparsed expressions: %s" %
                  ", ".join(sorted(pending)), file=sys.stderr)
        return 1

    c = Checker()
    low = v["T8027_PANIC_OBJ_LOW"]
    shc = v["T8027_SHC_START"]
    ow = v["T8027_PANICDEPTH_OW_START"]

    print("T8027 heap configuration (%s):" % path)
    print("  panic object low candidate 0x%X; shellcode cursor 0x%X; overwrite cursor 0x%X"
          % (low, shc, ow))
    print("  active markers: %d (%d runtime, %d static)"
          % (len(markers),
             sum(m.startswith("RUNTIME_") for m in markers),
             sum(m.startswith("STATIC_") for m in markers)))
    print()

    c.check("D1 cursor relation: SHC_START == object_low - 0x10C38",
            shc == low - 0x10C38,
            "delta 0x%X" % (low - shc))
    c.check("D3 cursor relation: overwrite start == object_low + 0xCC",
            ow == low + 0xCC,
            "delta 0x%X" % (ow - low))
    c.check("panic object A == object_low + 0x98",
            v["T8027_PANIC_OBJ_A"] == low + 0x98)
    c.check("panic object B == object_low + 0xA0",
            v["T8027_PANIC_OBJ_B"] == low + 0xA0)
    c.check("panic object low inside heap window [0x19C028000,0x19C030000)",
            0x19C028000 <= low < 0x19C030000)
    c.check("shellcode cursor inside staging page [0x19C018000,0x19C01C000)",
            0x19C018000 <= shc < 0x19C01C000)

    drift = 4 * (v["T8027_PUSH_COUNT_1"] + v["T8027_PUSH_COUNT_2"] +
                 0x81 + v["T8027_PUSH_COUNT_3"])
    c.check("ACK drift before shellcode == 0x10D04",
            drift == 0x10D04, "got 0x%X" % drift)
    c.check("push counts are positive",
            min(v["T8027_PUSH_COUNT_1"], v["T8027_PUSH_COUNT_2"],
                v["T8027_PUSH_COUNT_3"], v["T8027_PUSH_COUNT_4"]) > 0)

    c.check("D7 ADDR_B is low32(task-list head 0x19C00C460)",
            v["T8027_LOCKREF_ADDR_B"] == 0x9C00C460)
    c.check("D7 ADDR_C is low32(idle-task+8 0x19C010618)",
            v["T8027_LOCKREF_ADDR_C"] == 0x9C010618)
    c.check("D7 magic words unchanged",
            (v["T8027_LOCKREF_MAGIC_A"], v["T8027_LOCKREF_MAGIC_B"],
             v["T8027_LOCKREF_MAGIC_C"], v["T8027_LOCKREF_MAGIC_D"]) ==
            (0x68, 0x69, 0x71, 0x72))

    c.check("D9 smash base is the validated T8027 base",
            v["T8027_BSS_SMASH_BASE"] == 0x19C014FBC)
    c.check("D9 smash length is 0x140C dwords",
            v["T8027_BSS_SMASH_DWORDS"] == 0x140C)
    smash_len = 4 * v["T8027_BSS_SMASH_DWORDS"]
    smash_low = v["T8027_BSS_SMASH_BASE"] - smash_len
    c.check("D9 backward write reaches the x22 struct",
            smash_low <= v["T8027_X22_STRUCT_BASE"],
            "write low 0x%X, x22 0x%X" % (smash_low, v["T8027_X22_STRUCT_BASE"]))
    c.check("D9 backward write reaches the USB driver block",
            smash_low <= v["T8027_USB_MAGIC_BASE"],
            "write low 0x%X, usb 0x%X" % (smash_low, v["T8027_USB_MAGIC_BASE"]))

    c.check("D10 USB driver block base is 0x19C010864",
            v["T8027_USB_MAGIC_BASE"] == 0x19C010864)
    c.check("D10 static one/status values unchanged",
            (v["T8027_USB_MAGIC_0"], v["T8027_USB_MAGIC_3"]) == (1, 0x300A))
    c.check("D10 runtime-state candidates are the T8030 first candidates",
            (v["T8027_USB_MAGIC_1"], v["T8027_USB_MAGIC_2"]) == (0x3FF, 0x7FFFF))

    c.check("D11 x22 struct base is 0x19C010058",
            v["T8027_X22_STRUCT_BASE"] == 0x19C010058)
    c.check("D4 object length is 0x4E00",
            v["T8027_PANIC_OBJ_LEN"] == 0x4E00)
    c.check("D4 pointer no longer carries the T8030 BSS value",
            v["T8027_PANIC_OBJ_PTR"] != 0x19C01031D,
            "got 0x%X" % v["T8027_PANIC_OBJ_PTR"])
    c.check("D7 ADDR_A remains in the heap as a low32 value",
            0x9C028000 <= v["T8027_LOCKREF_ADDR_A"] < 0x9C030000,
            "got 0x%X" % v["T8027_LOCKREF_ADDR_A"])

    print()
    print("t8027-heap-check: %d/%d checks passed" % (c.n - c.failed, c.n))
    return 0 if c.failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
