"""The image model: buildfile entries resolved against the host file system."""

from __future__ import annotations

import mmap
import os
import re
import posixpath
import shlex
import stat
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Mapping, Optional, Set, Tuple

from .buildfile import (Buildfile, Entry, _strip_comment, expand_vars, parse_attr_group, split_lines,
                        search_dirs_from_attr, split_attr_groups)
from .elf import ElfError, ElfInfo, is_elf, parse_elf

SCRIPT_BUILTINS = {"display_msg", "procmgr_symlink", "reopen", "waitfor"}

# Target CPU names used in virtual= and their ELF identity: (machine, bits, little endian).
CPUS = {
    "aarch64le": (183, 64, True),
    "aarch64be": (183, 64, False),
    "x86_64": (62, 64, True),
    "armle-v7": (40, 32, True),
    "armle": (40, 32, True),
    "x86": (3, 32, True),
    "ppcbe": (20, 32, False),
    "ppcbe-spe": (20, 32, False),
    "mipsle": (8, 32, True),
    "mipsbe": (8, 32, False),
    "shle": (42, 32, True),
}
QNX8_CPUS = ("aarch64le", "x86_64")

ROOT_SUBDIRS = ("sbin", "usr/sbin", "bin", "usr/bin", "lib", "usr/lib", "lib/dll", "boot/sys", "")

ELF_READ_LIMIT = 64 * 1024 * 1024
SCRIPT_READ_LIMIT = 1024 * 1024


@dataclass
class Options:
    search: List[str] = field(default_factory=list)
    roots: List[str] = field(default_factory=list)
    assume_present: Set[str] = field(default_factory=set)
    external_lib_dirs: List[str] = field(default_factory=list)
    env: Optional[Mapping[str, str]] = None
    no_host: bool = False


@dataclass
class HostFile:
    path: Optional[str] = None
    size: int = 0
    mode: int = 0
    elf: Optional[ElfInfo] = None
    elf_error: Optional[str] = None
    shebang: Optional[str] = None
    tried: List[str] = field(default_factory=list)


@dataclass
class Command:
    line: int
    path: str                  # file the line is in (buildfile or host script)
    words: List[str]
    attrs: Dict[str, object]
    background: bool
    env: Dict[str, str]

    @property
    def name(self) -> str:
        return self.words[0] if self.words else ""


@dataclass
class BootProgram:
    name: str
    line: int
    host: HostFile


@dataclass
class Image:
    buildfile: Buildfile
    options: Options
    entries: List[Entry]
    host: Dict[int, HostFile]                     # id(entry) -> host file
    paths: Dict[str, List[Entry]]                 # target path -> entries
    by_name: Dict[str, List[Entry]]               # basename -> entries (files, inline, links)
    dirs: Set[str]
    cpu: Optional[str]
    cpu_line: int
    bootstrap: Optional[Entry]
    boot_programs: List[BootProgram]
    scripts: List[Tuple[Entry, List[Command]]]
    script_path_dirs: List[str]
    aliases: Dict[str, Entry] = field(default_factory=dict)   # SONAME links mkifs adds itself
    # procmgr_symlink lines: (link entry made for it, file the line is in, target as written)
    script_links: List[Tuple[Entry, str, str]] = field(default_factory=list)

    def host_of(self, entry: Entry) -> HostFile:
        return self.host.get(id(entry), HostFile())

    def _exists(self, path: str) -> bool:
        return path in self.paths or path in self.dirs or path in self.aliases

    def _link_dest(self, path: str) -> Optional[str]:
        e = self.aliases.get(path)
        if e is None:
            entries = self.paths.get(path)
            e = entries[-1] if entries else None
        if e is None or e.kind != "link" or not e.link_target:
            return None
        dest = e.link_target
        if not dest.startswith("/"):
            dest = posixpath.join(posixpath.dirname(path), dest)
        return posixpath.normpath(dest)

    def has_path(self, path: str) -> bool:
        """True if path exists in the image, following links to directories in its prefix."""
        path = posixpath.normpath(path)
        for _ in range(16):  # bounded, so link loops end
            if self._exists(path):
                return True
            parts = path.strip("/").split("/")
            moved = False
            for i in range(len(parts) - 1, 0, -1):
                prefix = "/" + "/".join(parts[:i])
                dest = self._link_dest(prefix)
                if dest is not None:
                    path = posixpath.normpath(posixpath.join(dest, *parts[i:]))
                    moved = True
                    break
            if not moved:
                return False
        return False

    def elf_entries(self) -> Iterable[Tuple[Entry, HostFile]]:
        for e in self.entries:
            hf = self.host.get(id(e))
            if hf is not None and hf.elf is not None:
                yield e, hf


def _is_assignment(word: str) -> bool:
    if "=" not in word:
        return False
    name = word.split("=", 1)[0]
    return bool(name) and (name[0].isalpha() or name[0] == "_") and \
        all(c.isalnum() or c == "_" for c in name)


def _sniff(path: str) -> HostFile:
    hf = HostFile(path=path)
    try:
        st = os.stat(path)
    except OSError:
        return HostFile(tried=[path])
    hf.size = st.st_size
    hf.mode = stat.S_IMODE(st.st_mode)
    if not stat.S_ISREG(st.st_mode):
        return hf
    try:
        with open(path, "rb") as fh:
            head = fh.read(4)
            if is_elf(head):
                # Map the whole file: the dynamic section of a large library can sit past any
                # fixed prefix. parse_elf only slices the headers, tables and strings it needs.
                try:
                    data = mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ)
                except (OSError, ValueError):
                    fh.seek(0)
                    data = fh.read(ELF_READ_LIMIT)
                try:
                    hf.elf = parse_elf(data)
                except ElfError as exc:
                    hf.elf_error = str(exc)
                finally:
                    if isinstance(data, mmap.mmap):
                        data.close()
            elif head[:2] == b"#!":
                fh.seek(0)
                first = fh.readline(512).decode("utf-8", "replace").strip()
                words = first[2:].split()
                hf.shebang = words[0] if words else None
    except OSError as exc:
        hf.elf_error = "cannot read: %s" % exc
    return hf


def _search_dirs(entry: Entry, opts: Options, env: Mapping[str, str], cpu: Optional[str]) -> List[str]:
    dirs: List[str] = []
    if "search" in entry.attrs:
        dirs.extend(search_dirs_from_attr(entry.attrs["search"], env))
    dirs.extend(opts.search)
    mk = env.get("MKIFS_PATH")
    if mk:
        dirs.extend(d for d in expand_vars(mk, env)[0].split(os.pathsep) if d)
    for root in opts.roots:
        bases = [os.path.join(root, cpu)] if cpu else []
        bases.append(root)
        for base in bases:
            for sub in ROOT_SUBDIRS:
                dirs.append(os.path.join(base, sub) if sub else base)
    seen = set()
    out = []
    for d in dirs:
        if d not in seen:
            seen.add(d)
            out.append(d)
    return out


def _resolve(name: str, given: bool, base_dir: str, dirs: List[str]) -> HostFile:
    candidates: List[str] = []
    if os.path.isabs(name):
        candidates.append(name)
    else:
        rel = name.lstrip("/")
        if given:
            candidates.append(os.path.join(base_dir, rel))
        for d in dirs:
            candidates.append(os.path.join(d, rel))
        base = os.path.basename(rel)
        if base != rel:
            for d in dirs:
                candidates.append(os.path.join(d, base))
    for c in candidates:
        if os.path.isfile(c):
            return _sniff(c)
    return HostFile(tried=candidates)


def parse_script(text: str, first_line: int, path: str) -> List[Command]:
    cmds: List[Command] = []
    for offset, raw in enumerate(split_lines(text)):
        line = first_line + offset
        body = _strip_comment(raw).strip()
        if not body:
            continue
        groups, rest, err = split_attr_groups(body)
        attrs: Dict[str, object] = {}
        if not err:
            for g in groups:
                uses, _ = parse_attr_group(g, line)
                for u in uses:
                    attrs[u.name] = u.value
        else:
            rest = body
        background = False
        if rest.endswith("&"):
            background = True
            rest = rest[:-1].rstrip()
        try:
            words = shlex.split(rest, posix=True)
        except ValueError:
            words = rest.split()
        env: Dict[str, str] = {}
        while words and _is_assignment(words[0]):
            k, v = words.pop(0).split("=", 1)
            env[k] = v
        cmds.append(Command(line=line, path=path, words=words, attrs=attrs,
                            background=background, env=env))
    return cmds


def _parse_cpu(value: object) -> Optional[str]:
    if not isinstance(value, str) or not value:
        return None
    # virtual=cpu,format or cpu/format; a value with neither names no CPU (mkifs then uses
    # $PROCESSOR, else x86_64)
    if "," not in value and "/" not in value:
        return None
    return re.split(r"[,/]", value, maxsplit=1)[0].strip() or None


def build_image(bf: Buildfile, opts: Optional[Options] = None) -> Image:
    opts = opts or Options()
    env = dict(os.environ) if opts.env is None else dict(opts.env)
    base_dir = os.path.dirname(os.path.abspath(bf.path)) if bf.path and not bf.path.startswith("<") \
        else os.getcwd()

    bootstrap = next((e for e in bf.entries if e.is_bootstrap), None)
    cpu = None
    cpu_line = 0
    if bootstrap is not None:
        spec = bootstrap.attrs.get("virtual") or bootstrap.attrs.get("physical")
        cpu = _parse_cpu(spec)
        if cpu is None and isinstance(spec, str) and spec:
            cpu = (env.get("PROCESSOR") or "x86_64").strip() or "x86_64"
        cpu_line = bootstrap.line

    host: Dict[int, HostFile] = {}
    paths: Dict[str, List[Entry]] = {}
    by_name: Dict[str, List[Entry]] = {}
    dirs: Set[str] = {"/"}

    for e in bf.entries:
        if e.is_bootstrap:
            continue
        paths.setdefault(e.target, []).append(e)
        parent = posixpath.dirname(e.target)
        while parent and parent not in dirs:
            dirs.add(parent)
            parent = posixpath.dirname(parent)
        if e.kind == "dir":
            dirs.add(e.target)
        if e.kind in ("file", "inline", "link"):
            by_name.setdefault(posixpath.basename(e.target), []).append(e)
        if e.kind == "file" and not opts.no_host and e.host is not None:
            dirs_for = _search_dirs(e, opts, env, cpu)
            host[id(e)] = _resolve(e.host, e.host_given, base_dir, dirs_for)

    # mkifs stores a shared object under its SONAME and links the written name to it
    # (autolink, on unless -autolink), so the SONAME exists in the image too.
    aliases: Dict[str, Entry] = {}
    for e in bf.entries:
        hf = host.get(id(e))
        if hf is None or hf.elf is None or not hf.elf.soname or e.attrs.get("autolink") is False:
            continue
        alias = posixpath.join(posixpath.dirname(e.target), hf.elf.soname)
        if alias != e.target and alias not in paths:
            aliases[alias] = e
            by_name.setdefault(hf.elf.soname, []).append(e)

    boot_programs: List[BootProgram] = []
    if bootstrap is not None and bootstrap.content is not None:
        for cmd in parse_script(bootstrap.content, bootstrap.content_line, bf.path):
            if not cmd.words:
                continue
            name = cmd.words[0]
            hf = HostFile()
            if not opts.no_host:
                hf = _resolve(name, False, base_dir, _search_dirs(bootstrap, opts, env, cpu))
            boot_programs.append(BootProgram(name=name, line=cmd.line, host=hf))

    scripts: List[Tuple[Entry, List[Command]]] = []
    for e in bf.entries:
        if not e.is_script:
            continue
        if e.kind == "inline" and e.content is not None:
            scripts.append((e, parse_script(e.content, e.content_line, bf.path)))
        elif e.kind == "file":
            hf = host.get(id(e))
            if hf is not None and hf.path:
                try:
                    with open(hf.path, "r", encoding="utf-8", errors="replace") as fh:
                        scripts.append((e, parse_script(fh.read(SCRIPT_READ_LIMIT), 1, hf.path)))
                except OSError:
                    pass

    # procmgr_symlink in the startup script (or bootstrap) makes a link at run time;
    # count it as part of the image, like a [type=link] line.
    link_cmds = [c for _e, cmds in scripts for c in cmds]
    if bootstrap is not None and bootstrap.content:
        link_cmds += parse_script(bootstrap.content, bootstrap.content_line, bf.path)
    script_links: List[Tuple[Entry, str, str]] = []
    for c in link_cmds:
        if c.name != "procmgr_symlink" or len(c.words) < 3:
            continue
        dest, link = c.words[1], c.words[2]
        written = dest
        if not link.startswith("/"):
            continue
        link = posixpath.normpath(link)
        if not dest.startswith("/"):
            dest = posixpath.normpath(posixpath.join(posixpath.dirname(link), dest))
        if link in paths or link in aliases:
            continue
        synthetic = Entry(name=link, target=link, kind="link", line=c.line, link_target=dest)
        script_links.append((synthetic, c.path, written))
        aliases[link] = synthetic
        by_name.setdefault(posixpath.basename(link), []).append(synthetic)
        parent = posixpath.dirname(link)
        while parent and parent not in dirs:
            dirs.add(parent)
            parent = posixpath.dirname(parent)

    script_path: List[str] = []
    if bootstrap is not None and bootstrap.content:
        for cmd in parse_script(bootstrap.content, bootstrap.content_line, bf.path):
            if "PATH" in cmd.env:
                script_path = [p for p in cmd.env["PATH"].split(":") if p]

    return Image(buildfile=bf, options=opts, entries=list(bf.entries), host=host, paths=paths,
                 by_name=by_name, dirs=dirs, cpu=cpu, cpu_line=cpu_line, bootstrap=bootstrap,
                 boot_programs=boot_programs, scripts=scripts, script_path_dirs=script_path,
                 aliases=aliases, script_links=script_links)
