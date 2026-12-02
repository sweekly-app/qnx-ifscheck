"""A small, defensive ELF reader: just what an image check needs.

Reads the header, the program headers and the dynamic section, and returns
the class, byte order, machine, file type, the requested program interpreter
(PT_INTERP), DT_NEEDED, DT_SONAME, DT_RPATH and DT_RUNPATH. Nothing else is
parsed. Malformed input raises ElfError instead of crashing.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import List, Optional

ELF_MAGIC = b"\x7fELF"

ET_EXEC = 2
ET_DYN = 3

PT_LOAD = 1
PT_DYNAMIC = 2
PT_INTERP = 3

SHT_DYNAMIC = 6

DT_NULL = 0
DT_NEEDED = 1
DT_STRTAB = 5
DT_STRSZ = 10
DT_SONAME = 14
DT_RPATH = 15
DT_RUNPATH = 29

MACHINES = {
    3: "x86",
    8: "mips",
    20: "ppc",
    40: "arm",
    42: "sh",
    62: "x86_64",
    183: "aarch64",
}

MAX_TABLE_ENTRIES = 65536
MAX_STRING = 4096          # longest DT_NEEDED/SONAME/RPATH string read
MAX_NAMES = 4096           # most DT_NEEDED entries kept


class ElfError(ValueError):
    """The file starts like an ELF file but cannot be read as one."""


@dataclass
class ElfInfo:
    bits: int
    little_endian: bool
    machine: int
    etype: int
    osabi: int
    interp: Optional[str] = None
    needed: List[str] = field(default_factory=list)
    soname: Optional[str] = None
    rpath: List[str] = field(default_factory=list)
    has_dynamic: bool = False

    @property
    def machine_name(self) -> str:
        return MACHINES.get(self.machine, "machine %d" % self.machine)

    @property
    def is_shared_library(self) -> bool:
        return self.etype == ET_DYN and self.interp is None and self.soname is not None

    @property
    def is_executable(self) -> bool:
        if self.etype == ET_EXEC:
            return True
        return self.etype == ET_DYN and self.interp is not None


def is_elf(data: bytes) -> bool:
    return data[:4] == ELF_MAGIC


def read_elf_file(path: str, limit: int = 256 * 1024 * 1024) -> ElfInfo:
    with open(path, "rb") as fh:
        data = fh.read(limit)
    return parse_elf(data)


def _cstr(data: bytes, offset: int, end: int) -> str:
    if offset < 0 or offset >= end or offset >= len(data):
        raise ElfError("string offset %d out of range" % offset)
    stop = data.find(b"\x00", offset, min(end, len(data), offset + MAX_STRING + 1))
    if stop < 0:
        raise ElfError("unterminated or overlong string at %d" % offset)
    return data[offset:stop].decode("utf-8", "replace")


def parse_elf(data: bytes) -> ElfInfo:
    if len(data) < 16 or not is_elf(data):
        raise ElfError("not an ELF file")
    ei_class = data[4]
    ei_data = data[5]
    if ei_class not in (1, 2):
        raise ElfError("bad ELF class %d" % ei_class)
    if ei_data not in (1, 2):
        raise ElfError("bad ELF byte order %d" % ei_data)
    bits = 32 if ei_class == 1 else 64
    end = "<" if ei_data == 1 else ">"
    hdr_size = 52 if bits == 32 else 64
    if len(data) < hdr_size:
        raise ElfError("truncated ELF header")

    etype, machine = struct.unpack_from(end + "HH", data, 16)
    if bits == 64:
        phoff, shoff = struct.unpack_from(end + "QQ", data, 32)
        phentsize, phnum, shentsize, shnum = struct.unpack_from(end + "HHHH", data, 54)
    else:
        phoff, shoff = struct.unpack_from(end + "II", data, 28)
        phentsize, phnum, shentsize, shnum = struct.unpack_from(end + "HHHH", data, 42)

    info = ElfInfo(bits=bits, little_endian=(ei_data == 1), machine=machine,
                   etype=etype, osabi=data[7])

    # Program headers.
    loads = []  # (vaddr, offset, filesz)
    dyn_off = dyn_size = None
    ph_min = 56 if bits == 64 else 32
    if phnum:
        if phentsize < ph_min or phnum > MAX_TABLE_ENTRIES:
            raise ElfError("bad program header table")
        if phoff + phnum * phentsize > len(data):
            raise ElfError("program header table past end of file")
        for i in range(phnum):
            base = phoff + i * phentsize
            if bits == 64:
                p_type, _flags, p_offset, p_vaddr, _paddr, p_filesz = struct.unpack_from(
                    end + "IIQQQQ", data, base)
            else:
                p_type, p_offset, p_vaddr, _paddr, p_filesz = struct.unpack_from(
                    end + "IIIII", data, base)
            if p_type == PT_LOAD:
                loads.append((p_vaddr, p_offset, p_filesz))
            elif p_type == PT_INTERP:
                if p_offset + p_filesz > len(data) or p_filesz == 0:
                    raise ElfError("PT_INTERP past end of file")
                info.interp = data[p_offset:p_offset + min(p_filesz, MAX_STRING)].split(b"\x00", 1)[0].decode(
                    "utf-8", "replace")
            elif p_type == PT_DYNAMIC:
                dyn_off, dyn_size = p_offset, p_filesz

    # Fall back to section headers for the dynamic section.
    if dyn_off is None and shnum and shoff:
        sh_min = 64 if bits == 64 else 40
        if shentsize >= sh_min and shnum <= MAX_TABLE_ENTRIES and \
                shoff + shnum * shentsize <= len(data):
            for i in range(shnum):
                base = shoff + i * shentsize
                if bits == 64:
                    _name, sh_type, _fl, _addr, sh_offset, sh_size = struct.unpack_from(
                        end + "IIQQQQ", data, base)
                else:
                    _name, sh_type, _fl, _addr, sh_offset, sh_size = struct.unpack_from(
                        end + "IIIIII", data, base)
                if sh_type == SHT_DYNAMIC:
                    dyn_off, dyn_size = sh_offset, sh_size
                    break

    if dyn_off is None:
        return info
    if dyn_off + dyn_size > len(data):
        raise ElfError("dynamic section past end of file")
    info.has_dynamic = True

    entsize = 16 if bits == 64 else 8
    fmt = end + ("qQ" if bits == 64 else "iI")
    entries = []
    for i in range(min(dyn_size // entsize, MAX_TABLE_ENTRIES)):
        tag, val = struct.unpack_from(fmt, data, dyn_off + i * entsize)
        if tag == DT_NULL:
            break
        entries.append((tag, val))

    strtab_addr = next((v for t, v in entries if t == DT_STRTAB), None)
    strsz = next((v for t, v in entries if t == DT_STRSZ), None)
    if strtab_addr is None:
        return info

    strtab_off = None
    for vaddr, offset, filesz in loads:
        if vaddr <= strtab_addr < vaddr + filesz:
            strtab_off = offset + (strtab_addr - vaddr)
            break
    if strtab_off is None:
        if not loads:
            strtab_off = strtab_addr  # unrelocated object: address == offset
        else:
            raise ElfError("DT_STRTAB not inside a loadable segment")
    str_end = len(data) if strsz is None else min(len(data), strtab_off + strsz)

    if sum(1 for t, _v in entries if t in (DT_NEEDED, DT_RPATH, DT_RUNPATH)) > MAX_NAMES:
        raise ElfError("more than %d DT_NEEDED/DT_RPATH/DT_RUNPATH entries" % MAX_NAMES)
    for tag, val in entries:
        if tag == DT_NEEDED:
            info.needed.append(_cstr(data, strtab_off + val, str_end))
        elif tag == DT_SONAME:
            info.soname = _cstr(data, strtab_off + val, str_end)
        elif tag in (DT_RPATH, DT_RUNPATH):
            info.rpath.extend(p for p in _cstr(data, strtab_off + val, str_end).split(":") if p)
    return info
