"""Write tiny synthetic ELF files for tests, the demo and the codelab.

The files carry only what ifscheck reads (header, PT_LOAD, PT_INTERP,
PT_DYNAMIC, a string table). They are not runnable programs: they stand in
for real QNX 8.0 binaries so the checker can be shown without an SDP.
"""

from __future__ import annotations

import os
import struct
from typing import Iterable, Optional

from .elf import DT_NEEDED, DT_RUNPATH, DT_SONAME, DT_STRSZ, DT_STRTAB, ET_DYN, ET_EXEC

MACHINE_IDS = {"aarch64": 183, "x86_64": 62, "arm": 40, "x86": 3}
BASE = 0x10000


def make_elf(machine: str = "aarch64", bits: int = 64, little: bool = True,
             etype: Optional[int] = None, interp: Optional[str] = None,
             needed: Iterable[str] = (), soname: Optional[str] = None,
             runpath: Optional[str] = None) -> bytes:
    needed = list(needed)
    if etype is None:
        etype = ET_DYN if (soname or interp) else ET_EXEC
    e = "<" if little else ">"
    ehsize = 64 if bits == 64 else 52
    phentsize = 56 if bits == 64 else 32
    dynamic = bool(needed or soname or runpath)
    phnum = 1 + (1 if interp else 0) + (1 if dynamic else 0)

    # String table.
    strtab = bytearray(b"\x00")
    offsets = {}

    def add(s: str) -> int:
        if s not in offsets:
            offsets[s] = len(strtab)
            strtab.extend(s.encode() + b"\x00")
        return offsets[s]

    dyn_entries = [(DT_NEEDED, add(n)) for n in needed]
    if soname:
        dyn_entries.append((DT_SONAME, add(soname)))
    if runpath:
        dyn_entries.append((DT_RUNPATH, add(runpath)))

    interp_bytes = (interp.encode() + b"\x00") if interp else b""
    off = ehsize + phnum * phentsize
    interp_off = off
    off += len(interp_bytes)
    strtab_off = off
    off += len(strtab)
    off = (off + 7) & ~7
    dyn_off = off
    entsize = 16 if bits == 64 else 8
    dyn_entries = dyn_entries + [(DT_STRTAB, BASE + strtab_off), (DT_STRSZ, len(strtab)), (0, 0)]
    dyn_size = len(dyn_entries) * entsize if dynamic else 0
    total = dyn_off + dyn_size

    out = bytearray(total)
    out[0:4] = b"\x7fELF"
    out[4] = 2 if bits == 64 else 1
    out[5] = 1 if little else 2
    out[6] = 1
    mach = MACHINE_IDS[machine]
    if bits == 64:
        struct.pack_into(e + "HHIQQQIHHHHHH", out, 16, etype, mach, 1, BASE, ehsize, 0, 0,
                         ehsize, phentsize, phnum, 64, 0, 0)
    else:
        struct.pack_into(e + "HHIIIIIHHHHHH", out, 16, etype, mach, 1, BASE, ehsize, 0, 0,
                         ehsize, phentsize, phnum, 40, 0, 0)

    phdrs = [(1, 0, BASE, total)]
    if interp:
        phdrs.append((3, interp_off, BASE + interp_off, len(interp_bytes)))
    if dynamic:
        phdrs.append((2, dyn_off, BASE + dyn_off, dyn_size))
    for i, (ptype, poff, vaddr, size) in enumerate(phdrs):
        base = ehsize + i * phentsize
        if bits == 64:
            struct.pack_into(e + "IIQQQQQQ", out, base, ptype, 5, poff, vaddr, vaddr, size, size, 8)
        else:
            struct.pack_into(e + "IIIIIIII", out, base, ptype, poff, vaddr, vaddr, size, size, 5, 4)

    out[interp_off:interp_off + len(interp_bytes)] = interp_bytes
    out[strtab_off:strtab_off + len(strtab)] = strtab
    if dynamic:
        fmt = e + ("qQ" if bits == 64 else "iI")
        for i, (tag, val) in enumerate(dyn_entries):
            struct.pack_into(fmt, out, dyn_off + i * entsize, tag, val)
    return bytes(out)


def write_elf(path: str, mode: int = 0o755, **kwargs) -> str:
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "wb") as fh:
        fh.write(make_elf(**kwargs))
    os.chmod(path, mode)
    return path
