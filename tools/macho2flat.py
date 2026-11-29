#!/usr/bin/env python3
"""macho2flat - flatten a linked MH_PRELOAD Mach-O into a raw binary image.

This is a drop-in replacement for the `vmacho -f` step the upstream
make.sh scripts use. `vmacho` is not published, so it cannot be assumed
present; this script reproduces the only behaviour those scripts rely on:
concatenate every section at its vmaddr, in vmaddr order, into one buffer
that starts at vmaddr 0 and ends at the last section's end.

Section extents (not segment extents) are what the upstream scripts rely
on: a `-e _symbol` link such as usb_req_handler's gets a page-sized
__TEXT *segment* (0x1000) around a 0x90-byte __text *section*, and the
shipped handler_t8030 blob is section-sized, not page-sized. Using
segment extents there would emit 4 KiB of padding into the payload.

For the payloads in this repository the link is `-nostdlib -Wl,-preload`
with a single `-order_file`, so the result is a flat image whose byte
offset equals the payload's own address. The `adr`/`ldr` literals and the
`section$start$__TEXT$__tramp` symbol arithmetic in start.S depend on
exactly that property.

usage: macho2flat.py <in.macho> <out.bin>
"""

import struct
import sys

MH_MAGIC_64 = 0xFEEDFACF
MH_PRELOAD = 5
LC_SEGMENT_64 = 0x19


def flatten(path):
    with open(path, "rb") as f:
        blob = f.read()

    if len(blob) < 32:
        raise SystemExit("%s: too short to be a Mach-O" % path)

    magic, _cputype, _cpusub, filetype, ncmds, sizeofcmds, _flags, _res = \
        struct.unpack_from("<IIIIIIII", blob, 0)

    if magic != MH_MAGIC_64:
        raise SystemExit("%s: not a 64-bit Mach-O (magic 0x%08X)" % (path, magic))

    if filetype != MH_PRELOAD:
        # Not fatal: a MH_EXECUTE with a single __TEXT/__DATA pair flattens
        # the same way. Say so rather than silently doing something else.
        sys.stderr.write(
            "macho2flat: warning: %s filetype %d is not MH_PRELOAD (%d)\n"
            % (path, filetype, MH_PRELOAD)
        )

    segments = []
    sections = []
    off = 32
    end = 32 + sizeofcmds
    for _ in range(ncmds):
        if off + 8 > len(blob) or off + 8 > end:
            raise SystemExit("%s: truncated load commands" % path)
        cmd, cmdsize = struct.unpack_from("<II", blob, off)
        if cmdsize < 8 or off + cmdsize > len(blob):
            raise SystemExit("%s: bad load command size %d" % (path, cmdsize))
        if cmd == LC_SEGMENT_64:
            segname = blob[off + 8:off + 24].rstrip(b"\0").decode("ascii", "replace")
            vmaddr, vmsize, fileoff, filesize = struct.unpack_from("<QQQQ", blob, off + 24)
            segments.append((vmaddr, vmsize, fileoff, filesize, segname))
            nsects = struct.unpack_from("<I", blob, off + 64)[0]
            sect_off = off + 72
            for _s in range(nsects):
                if sect_off + 80 > len(blob):
                    raise SystemExit("%s: truncated section headers" % path)
                sectname = blob[sect_off:sect_off + 16].rstrip(b"\0").decode("ascii", "replace")
                s_addr, s_size = struct.unpack_from("<QQ", blob, sect_off + 32)
                s_fileoff = struct.unpack_from("<I", blob, sect_off + 48)[0]
                sections.append((s_addr, s_size, s_fileoff, sectname))
                sect_off += 80
        off += cmdsize

    if not segments:
        raise SystemExit("%s: no LC_SEGMENT_64" % path)

    segments.sort()
    if not sections:
        # No section headers: fall back to segment extents.
        sections = [(vmaddr, filesize, fileoff, segname)
                    for vmaddr, _vmsize, fileoff, filesize, segname in segments]

    sections.sort()
    total = max(addr + size for addr, size, _fo, _n in sections)
    out = bytearray(total)

    for s_addr, s_size, s_fileoff, sectname in sections:
        if s_fileoff + s_size > len(blob):
            raise SystemExit(
                "%s: section %s file range 0x%x+0x%x is past EOF"
                % (path, sectname, s_fileoff, s_size)
            )
        if s_addr + s_size > total:
            raise SystemExit("%s: section %s overflows the image" % (path, sectname))
        out[s_addr:s_addr + s_size] = blob[s_fileoff:s_fileoff + s_size]

    return bytes(out), sections


def main(argv):
    if len(argv) != 3:
        raise SystemExit("usage: %s <in.macho> <out.bin>" % argv[0])

    image, sections = flatten(argv[1])

    with open(argv[2], "wb") as f:
        f.write(image)

    for s_addr, s_size, _fo, sectname in sections:
        sys.stderr.write(
            "macho2flat: %-10s addr 0x%06x size 0x%06x\n" % (sectname, s_addr, s_size)
        )
    sys.stderr.write("macho2flat: %s -> %s (%d bytes)\n" % (argv[1], argv[2], len(image)))


if __name__ == "__main__":
    main(sys.argv)
