#!/usr/bin/env python3
"""Refuse to build a T8027 payload while placeholder values are unresolved.

usb_req_handler/targets/t8027/placeholders.h is the single location for
every T8027 value this port does not know yet.  Each unresolved group carries
a `T8027_PH_<CLASS>_<GROUP> 1` marker, where CLASS is RUNTIME for
measurements/hardware calibration and STATIC for static-analysis remainders.

This script is the first of the two guards:

  * it fails the payload build with a readable list (this script), and
  * the compiler fails it too, via the #error in placeholders.h, so a build
    that bypasses this script still cannot emit a payload.

`--allow` downgrades the failure to a warning for development builds; the
make.sh scripts pair it with a refusal to install anything into resources/,
so even a development build cannot produce a shippable payload.

exit status: 0 = no placeholders active (or --allow), 1 = refuse.
"""

import argparse
import re
import sys

DEFAULT_HEADER = "usb_req_handler/targets/t8027/placeholders.h"

MARKER_RE = re.compile(r"^\s*#define\s+T8027_PH_([A-Z0-9_]+)\s+(\S+)")


def scan(path):
    active = []
    with open(path) as f:
        for line in f:
            m = MARKER_RE.match(line)
            if m and m.group(2).strip() == "1":
                active.append(m.group(1))
    return active


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--header", default=DEFAULT_HEADER)
    ap.add_argument("--allow", action="store_true",
                    help="warn instead of failing (development builds only)")
    args = ap.parse_args(argv)

    try:
        active = scan(args.header)
    except OSError as exc:
        print("t8027-guard: cannot read %s: %s" % (args.header, exc), file=sys.stderr)
        return 1

    if not active:
        print("t8027-guard: 0 placeholder groups active — payload may be installed")
        return 0

    runtime = [n for n in active if n.startswith("RUNTIME_")]
    static = [n for n in active if n.startswith("STATIC_")]
    unclassified = [n for n in active if n not in runtime and n not in static]

    verb = "warning" if args.allow else "REFUSING TO BUILD"
    print("t8027-guard: %s: %d placeholder group(s) unresolved in %s "
          "(%d runtime-only, %d static-analysis):"
          % (verb, len(active), args.header, len(runtime), len(static)), file=sys.stderr)
    for name in active:
        print("    T8027_PH_%s" % name, file=sys.stderr)
    if unclassified:
        print("t8027-guard: warning: %d marker(s) have no RUNTIME_/STATIC_ class"
              % len(unclassified), file=sys.stderr)
    print("", file=sys.stderr)

    if args.allow:
        print("t8027-guard: T8027_ALLOW_PLACEHOLDERS=1 — this build is a "
              "development artifact and will NOT be installed into resources/",
              file=sys.stderr)
        return 0

    print("t8027-guard: a payload that embeds guessed SRAM addresses is not "
          "a payload.\n"
          "t8027-guard: resolve the groups above (runtime groups by measurement/calibration; "
          "static groups by analysis) and set their markers to 0,\n"
          "t8027-guard: or set T8027_ALLOW_PLACEHOLDERS=1 for a development "
          "build that cannot be installed.", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
