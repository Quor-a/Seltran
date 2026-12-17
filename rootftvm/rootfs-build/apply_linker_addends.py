#!/usr/bin/env python3
"""Write 64-bit addends into R_AARCH64_RELATIVE relocation slots of linker64.

Our rebuilt static-pie linker64 was linked without --apply-dynamic-relocs, so
the file contains zero in the 64-bit RELATIVE relocation slots.  The linker's
own __linker_init() reads `linktime_addr` from the un-relocated image to
compute its load bias before relocating itself.  A zero in that slot produces
a bad load bias, self-relocation fails, and __linker_cannot_link() calls
socket() through a not-yet-relocated GOT slot (0) -> SIGSEGV at pc=0.
This mirrors GNU ld / lld's --apply-dynamic-relocs output, and makes the
self-relocation data match the unmodified AOSP linker64.
"""
import os
import re
import struct
import subprocess
import sys

READELF = os.environ.get(
    "READELF",
    "/home/user/Doubao/chats/38430395813537538/.build/android-ndk-r23c/"
    "toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-readelf",
)


def load_segments(path):
    out = subprocess.check_output([READELF, "-lW", path], text=True)
    segs = []
    for line in out.splitlines():
        m = re.match(r"\s*LOAD\s+(0x[0-9a-f]+)\s+(0x[0-9a-f]+)\s+0x[0-9a-f]+"
                     r"\s+(0x[0-9a-f]+)\s+(0x[0-9a-f]+)", line)
        if m:
            off, vaddr, filesz, memsz = (int(x, 16) for x in m.groups())
            segs.append((vaddr, vaddr + memsz, off))
    return segs


def vaddr_to_offset(segs, vaddr):
    for start, end, off in segs:
        if start <= vaddr < end:
            return off + (vaddr - start)
    raise ValueError("vaddr 0x%x not in any LOAD segment" % vaddr)


def main(path):
    segs = load_segments(path)
    out = subprocess.check_output([READELF, "-rW", path], text=True)
    relocs = []
    for line in out.splitlines():
        m = re.match(r"\s*([0-9a-f]+)\s+[0-9a-f]+\s+R_AARCH64_RELATIVE\s+([0-9a-f]+)", line)
        if m:
            relocs.append((int(m.group(1), 16), int(m.group(2), 16)))
    if not relocs:
        print("no R_AARCH64_RELATIVE relocations found", file=sys.stderr)
        return 1
    data = bytearray(open(path, "rb").read())
    for vaddr, addend in relocs:
        off = vaddr_to_offset(segs, vaddr)
        data[off:off + 8] = struct.pack("<Q", addend)
    with open(path, "wb") as f:
        f.write(data)
    print("patched %d R_AARCH64_RELATIVE slots in %s" % (len(relocs), path))
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("usage: %s <linker64>" % sys.argv[0], file=sys.stderr)
        sys.exit(2)
    sys.exit(main(sys.argv[1]))