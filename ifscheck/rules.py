"""The checks. Each finding names a rule, a severity and a buildfile line."""

from __future__ import annotations

import difflib
import os
import posixpath
import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set

from .buildfile import Entry
from .image import CPUS, QNX8_CPUS, SCRIPT_BUILTINS, Image, _search_dirs

SEVERITIES = ("error", "warning", "note")

RULES: Dict[str, Dict[str, str]] = {
    "IFS001": {"severity": "error", "title": "Buildfile syntax error",
               "help": "The line cannot be read as an attribute group, a file line or an inline file."},
    "IFS002": {"severity": "error", "title": "Host file not found",
               "help": "mkifs will stop on this file. Check the search path (search=, MKIFS_PATH, "
                       "--search or --root) or mark the file [+optional]."},
    "IFS003": {"severity": "warning", "title": "Target path defined twice",
               "help": "Two lines put something at the same path in the image; only one can win."},
    "IFS010": {"severity": "error", "title": "Shared library missing from the image",
               "help": "A binary in the image lists this library in DT_NEEDED, and nothing in the image "
                       "provides it under that name (mkifs's automatic SONAME links are taken into "
                       "account). The program fails to start at run time. Add the library (or a "
                       "[type=link] with that name), or declare it with --assume-present / "
                       "--external-libs if a file system mounted later provides it."},
    "IFS011": {"severity": "error", "title": "Runtime linker path missing",
               "help": "Dynamically linked binaries ask the kernel for the program interpreter named in "
                       "PT_INTERP. If that path does not exist in the image, every dynamic program fails "
                       "to start. On QNX 8.0 the runtime linker is its own file: QNX's board buildfiles "
                       "put ldqnx-64.so.2 in /proc/boot and link it from the startup script with "
                       "'procmgr_symlink ../../proc/boot/ldqnx-64.so.2 /usr/lib/ldqnx-64.so.2'; a line "
                       "such as /usr/lib/ldqnx-64.so.2=ldqnx-64.so.2 works too."},
    "IFS012": {"severity": "error", "title": "Binary built for another operating system",
               "help": "The program interpreter is a Linux (glibc or musl) loader: this binary was built "
                       "with a host toolchain, not the QNX 8.0 toolchain."},
    "IFS013": {"severity": "error", "title": "Architecture does not match the image",
               "help": "The binary's ELF machine or byte order differs from the CPU in the bootstrap's "
                       "virtual= attribute."},
    "IFS014": {"severity": "error", "title": "32-bit target on QNX 8.0",
               "help": "QNX 8.0 targets are 64-bit (aarch64le and x86_64). 32-bit binaries and 32-bit "
                       "virtual= CPUs belong to earlier releases."},
    "IFS015": {"severity": "error", "title": "Executable without execute permission",
               "help": "The file is an ELF executable but its image permissions have no execute bit."},
    "IFS016": {"severity": "warning", "title": "ELF file cannot be read",
               "help": "The file starts like an ELF file but its headers are damaged or truncated."},
    "IFS017": {"severity": "warning", "title": "Script interpreter not in the image",
               "help": "A '#!' script names an interpreter path that the image does not contain."},
    "IFS020": {"severity": "error", "title": "Link points to a missing boot file",
               "help": "A [type=link] entry, or a procmgr_symlink line in the startup script, "
                       "points into /proc/boot at a name the image does not contain."},
    "IFS030": {"severity": "error", "title": "Boot script runs a program that is not in the image",
               "help": "The startup script starts a program that cannot be found on its PATH inside "
                       "the image."},
    "IFS031": {"severity": "warning", "title": "Device used before it is waited for",
               "help": "Drivers started in the background create their /dev entries a little later. "
                       "A 'waitfor /dev/...' line before the first use avoids a boot-time race."},
    "IFS032": {"severity": "error", "title": "Bootstrap is incomplete",
               "help": "A bootable image needs a startup program and the procnto kernel in its "
                       "bootstrap (the inline file with virtual=)."},
    "IFS033": {"severity": "warning", "title": "No startup script",
               "help": "The image has a bootstrap but no [+script] file, so nothing is started after "
                       "the kernel."},
    "IFS040": {"severity": "warning", "title": "Unknown attribute (probable typo)",
               "help": "The attribute is not one mkifs knows and is close to one it does."},
    "IFS050": {"severity": "note", "title": "Library not referenced by any binary",
               "help": "Nothing in the image lists this library in DT_NEEDED. It may be loaded with "
                       "dlopen() (drivers, plug-ins); otherwise it is dead weight."},
}

KNOWN_ATTRS = {
    # file and image attributes
    "autolink", "autoso", "bigendian", "chain", "code", "compress", "data", "dperms", "drive", "filter",
    "followlink", "gid", "image", "keeplinked", "linker", "module", "mtime", "newpath",
    "optional", "pagealign", "perms", "physical", "prefix", "ram", "raw", "script", "search",
    "type", "uid", "virtual", "vboot",
    # boot script modifiers
    "argv0", "cd", "cpu", "debug", "external", "pri", "sched_aps", "session",
}

PROCNTO_DEVICES = ("/dev/null", "/dev/zero", "/dev/shmem", "/dev/mem", "/dev/text",
                   "/dev/tymem", "/dev/sem", "/dev/tty", "/dev/fd")

LINUX_LOADERS = ("ld-linux", "ld-musl", "/lib64/ld-", "ld.so.1")


@dataclass
class Fix:
    """One safe edit to the buildfile: insert a line before `line`, or replace the first
    whole-word `old` on `line` with `new`. Applied by ifscheck.fix; shown in JSON output."""
    kind: str               # "insert" or "replace"
    line: int
    new: str
    old: Optional[str] = None

    def as_dict(self) -> Dict[str, object]:
        return {"kind": self.kind, "line": self.line, "old": self.old, "new": self.new}


@dataclass
class Finding:
    rule: str
    severity: str
    message: str
    line: int
    path: str
    target: Optional[str] = None
    hint: Optional[str] = None
    related: List[str] = field(default_factory=list)
    fix: Optional[Fix] = None

    @property
    def title(self) -> str:
        return RULES.get(self.rule, {}).get("title", self.rule)



def printable(text: str, keep: str = "") -> str:
    """Escape control and other non-printable characters so a damaged buildfile cannot write raw bytes to a terminal."""
    if text.isprintable():
        return text
    return "".join(c if c.isprintable() or c in keep else ("\\x%02x" % ord(c) if ord(c) < 0x100 else "\\u%04x" % ord(c))
                   for c in text)

_SAFE_NAME_RE = re.compile(r"[A-Za-z0-9_+][A-Za-z0-9_.+-]*\Z")
_SAFE_PATH_RE = re.compile(r"(/[A-Za-z0-9_+][A-Za-z0-9_.+-]*)+\Z")


def safe_lib_name(name: str) -> bool:
    """A DT_NEEDED name we may look up on the host or write into the buildfile: one plain
    file name, no path, space, quote or buildfile syntax. ELF strings come from files we
    did not build and must never become extra buildfile lines or host paths."""
    return bool(_SAFE_NAME_RE.match(name))


def safe_interp_path(path: str) -> bool:
    """A PT_INTERP we may write into the buildfile: a clean absolute path of plain names."""
    return bool(_SAFE_PATH_RE.match(path)) and ".." not in path.split("/")


def _osa_distance(a: str, b: str) -> int:
    """Edit distance counting a swap of two neighbouring letters as one edit."""
    d = [[0] * (len(b) + 1) for _ in range(len(a) + 1)]
    for i in range(len(a) + 1):
        d[i][0] = i
    for j in range(len(b) + 1):
        d[0][j] = j
    for i in range(1, len(a) + 1):
        for j in range(1, len(b) + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            d[i][j] = min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)
    return d[len(a)][len(b)]


def host_has_modes() -> bool:
    """Windows reports no execute bits; mkifs guesses them from the ELF type there."""
    return os.name != "nt"


def _versioned_of_entry(name: str, img) -> bool:
    """True if name looks like a versioned SONAME of a library the image lists (libc.so.6
    for libc.so)."""
    for base in img.by_name:
        if ".so" in base and name.startswith(base + ".") and \
                name[len(base) + 1:].replace(".", "").isdigit():
            return True
    return False


def _closest_attr(name: str) -> Optional[str]:
    if name in KNOWN_ATTRS or len(name) < 3 or len(name) > 64:
        return None
    limit = 1 if len(name) < 4 else 2
    best = None
    for known in sorted(KNOWN_ATTRS):
        dist = _osa_distance(name.lower(), known)
        if dist <= limit and (best is None or dist < best[0]):
            best = (dist, known)
    if best is None:
        m = difflib.get_close_matches(name, sorted(KNOWN_ATTRS), n=1, cutoff=0.8)
        return m[0] if m else None
    return best[1]


def _perms(value: object) -> Optional[int]:
    if not isinstance(value, str):
        return None
    v = value.strip()
    if v.startswith("+") or v.startswith("-") or "," in v or "=" in v:
        return None  # symbolic forms: not evaluated
    try:
        return int(v, 8)
    except ValueError:
        return None


class Checker:
    def __init__(self, image: Image):
        self.img = image
        self.bf = image.buildfile
        self.out: List[Finding] = []

    def add(self, rule: str, message: str, line: int, path: Optional[str] = None,
            severity: Optional[str] = None, **kw) -> None:
        path = path or self.bf.path
        if path == self.bf.path and self.bf.suppressed(rule, line):
            return
        if kw.get("hint"):
            kw["hint"] = printable(kw["hint"])
        self.out.append(Finding(rule=rule, severity=severity or RULES[rule]["severity"],
                                message=printable(message), line=line, path=path, **kw))

    # ------------------------------------------------------------------
    def run(self) -> List[Finding]:
        for d in self.bf.diagnostics:
            self.add(d.rule, d.message, d.line, severity=d.severity)
        self.check_attrs()
        self.check_duplicates()
        self.check_host_files()
        self.check_bootstrap()
        self.check_elves()
        self.check_links()
        self.check_scripts()
        self.out.sort(key=lambda f: (f.path != self.bf.path, f.path, f.line, f.rule))
        return self.out

    # ------------------------------------------------------------------
    def check_attrs(self) -> None:
        seen: Set[tuple] = set()
        for use in self.bf.attr_uses:
            if use.name in KNOWN_ATTRS:
                continue
            match = _closest_attr(use.name)
            if match and (use.name, use.line) not in seen:
                seen.add((use.name, use.line))
                self.add("IFS040", "unknown attribute '%s'; did you mean '%s'?" % (use.name, match),
                         use.line, hint="mkifs reads '%s' as a different attribute" % use.name,
                         fix=Fix("replace", use.line, match, old=use.name))

    def check_duplicates(self) -> None:
        for target, entries in self.img.paths.items():
            if len(entries) > 1:
                first = entries[0]
                for dup in entries[1:]:
                    self.add("IFS003", "%s is already defined on line %d" % (target, first.line),
                             dup.line, target=target)

    def check_host_files(self) -> None:
        if self.img.options.no_host:
            return
        for e in self.img.entries:
            if e.kind != "file":
                continue
            hf = self.img.host_of(e)
            if hf.path:
                continue
            msg = "host file for %s not found: %s" % (e.target, e.host)
            hint = None
            if e.unresolved_vars:
                hint = "variable(s) not set: %s" % ", ".join("$" + v for v in e.unresolved_vars)
            elif not hf.tried:
                hint = "no search directories: use --search DIR or --root DIR"
            if e.optional:
                self.add("IFS002", msg + " (optional, skipped by mkifs)", e.line,
                         severity="note", target=e.target, hint=hint)
            else:
                self.add("IFS002", msg, e.line, target=e.target, hint=hint)

    def check_bootstrap(self) -> None:
        img = self.img
        if img.bootstrap is None:
            if img.scripts:
                self.add("IFS032", "the image has a startup script but no bootstrap "
                         "(an inline file with virtual=)", img.scripts[0][0].line)
            return
        b = img.bootstrap
        cpu = img.cpu
        if cpu is None:
            self.add("IFS032", "virtual= does not name a CPU", b.line)
        elif cpu not in QNX8_CPUS:
            if cpu in CPUS and CPUS[cpu][1] == 32:
                self.add("IFS014", "virtual=%s is a 32-bit target; QNX 8.0 supports %s"
                         % (cpu, " and ".join(QNX8_CPUS)), b.line)
            else:
                self.add("IFS032", "virtual=%s is not a QNX 8.0 target (%s)"
                         % (cpu, " or ".join(QNX8_CPUS)), b.line, severity="warning")
        names = [posixpath.basename(p.name) for p in img.boot_programs]
        odd = [p for p in img.boot_programs if posixpath.basename(p.name).startswith("procnto")
               and posixpath.basename(p.name) not in KERNELS]
        for p in odd:
            near = difflib.get_close_matches(posixpath.basename(p.name), KERNELS, n=1, cutoff=0.8)
            self.add("IFS032", "the bootstrap starts %s, which is not a QNX kernel name" % p.name,
                     p.line, hint="did you mean %s?" % near[0] if near else
                     "QNX 8.0 bootstraps start procnto-smp-instr")
        if not odd and not any(n.startswith("procnto") for n in names):
            self.add("IFS032", "the bootstrap does not start the procnto kernel", b.line,
                     hint="QNX 8.0 bootstraps end with a line such as 'PATH=/proc/boot procnto-smp-instr'")
        if not any(n.startswith("startup-") for n in names):
            self.add("IFS032", "the bootstrap has no startup-* program for the board", b.line,
                     severity="warning")
        if not img.options.no_host:
            for p in img.boot_programs:
                if not p.host.path:
                    self.add("IFS002", "host file for bootstrap program %s not found" % p.name, p.line)
                elif p.host.elf is not None:
                    self._check_arch(p.host.elf, p.name, p.line)
        if not img.scripts:
            self.add("IFS033", "the bootstrap starts the kernel but no [+script] file follows", b.line)

    # ------------------------------------------------------------------
    def _check_arch(self, elf, what: str, line: int) -> bool:
        if elf.bits == 32:
            if self.img.cpu in CPUS and CPUS[self.img.cpu][1] == 32:
                return False  # already reported once on the virtual= line
            self.add("IFS014", "%s is a 32-bit %s binary; QNX 8.0 binaries are 64-bit"
                     % (what, elf.machine_name), line)
            return False
        cpu = self.img.cpu
        if cpu in CPUS:
            mach, bits, little = CPUS[cpu]
            if elf.machine != mach or elf.little_endian != little:
                self.add("IFS013", "%s is %s (%s-endian) but the image is %s"
                         % (what, elf.machine_name, "little" if elf.little_endian else "big", cpu), line)
                return False
        return True

    def _lib_available(self, soname: str) -> bool:
        if soname in self.img.by_name or soname in self.img.options.assume_present:
            return True
        if not safe_lib_name(soname):
            return False  # never resolve a path-like name outside --external-libs
        for d in self.img.options.external_lib_dirs:
            if os.path.exists(os.path.join(d, soname)):
                return True
        return False

    def _find_on_host(self, soname: str, cpu: Optional[str]) -> Optional[str]:
        if not safe_lib_name(soname):
            return None  # a "/etc/x" or "../x" name would leave the search directories
        env = dict(os.environ) if self.img.options.env is None else dict(self.img.options.env)
        probe = Entry(name=soname, target="/" + soname, kind="file", line=0)
        for d in _search_dirs(probe, self.img.options, env, cpu):
            cand = os.path.join(d, soname)
            if os.path.isfile(cand):
                return cand
        return None

    def _library_insert_line(self, fallback: int) -> int:
        """Where a new library or runtime-linker line goes: before the first shared-library
        line of the buildfile itself, so it lands with the other libraries; else before the
        first binary that needs it."""
        for e in self.img.entries:
            if e.kind != "file" or e.line <= 0:
                continue
            hf = self.img.host.get(id(e))
            is_lib = hf.elf.is_shared_library if hf is not None and hf.elf is not None else False
            if is_lib or ".so" in posixpath.basename(e.target):
                return e.line
        return fallback

    def check_elves(self) -> None:
        img = self.img
        missing: Dict[str, List] = {}
        interp_missing: Dict[str, List] = {}
        referenced: Set[str] = set()
        for e, hf in img.elf_entries():
            elf = hf.elf
            if not self._check_arch(elf, e.target, e.line):
                continue
            if elf.interp:
                if any(tag in elf.interp for tag in LINUX_LOADERS):
                    self.add("IFS012", "%s asks for a non-QNX loader %s: built with a host "
                             "toolchain, not for QNX" % (e.target, elf.interp), e.line, target=e.target)
                    continue
                if not img.has_path(elf.interp):
                    interp_missing.setdefault(elf.interp, []).append(e)
            for lib in elf.needed:
                referenced.add(lib)
                if not self._lib_available(lib):
                    missing.setdefault(lib, []).append(e)
            if elf.is_executable and e.kind == "file":
                perms = _perms(e.attrs.get("perms"))
                if perms is None and not host_has_modes():
                    perms = 0o755  # like mkifs on Windows: an ELF executable gets the x bits
                mode = perms if perms is not None else hf.mode
                if mode & 0o111 == 0:
                    src = "perms=%s" % e.attrs.get("perms") if perms is not None else "host file mode"
                    fix = None
                    if perms is not None and any(u.name == "perms" and u.line == e.line
                                                for u in self.bf.attr_uses):
                        fix = Fix("replace", e.line, "perms=%04o" % (mode | 0o111), old=src)
                    self.add("IFS015", "%s is an executable but has mode %04o (%s)"
                             % (e.target, mode, src), e.line, target=e.target, fix=fix)

        for lib, users in sorted(missing.items()):
            first = users[0]
            names = [u.target for u in users]
            more = "" if len(names) == 1 else " and %d more" % (len(names) - 1)
            hint = "add a line for %s to the buildfile" % lib
            found = self._find_on_host(lib, img.cpu)
            if found:
                hint = "found on the host at %s: add it to the buildfile" % found
            severity = None
            fix = Fix("insert", self._library_insert_line(first.line), lib) if found else None
            if found and any(str(u.attrs.get("autoso", "none")).lower().startswith("a")
                             for u in users):
                severity = "note"
                hint = "autoso=add on this line will add %s from %s" % (lib, found)
                fix = None
            self.add("IFS010", "%s is needed by %s%s but is not in the image" % (lib, names[0], more),
                     first.line, target=first.target, hint=hint, related=names, severity=severity,
                     fix=fix)

        for interp, users in sorted(interp_missing.items()):
            names = [u.target for u in users]
            more = "" if len(names) == 1 else " and %d more" % (len(names) - 1)
            base = posixpath.basename(interp)
            line = "%s=%s" % (interp, base)
            rel = posixpath.relpath("/proc/boot/" + base, posixpath.dirname(interp))
            hint = ("add the line %s, or (the form QNX's board buildfiles use) add %s and, in the "
                    "startup script, 'procmgr_symlink %s %s'" % (line, base, rel, interp))
            fix = Fix("insert", self._library_insert_line(users[0].line), line) if (
                safe_interp_path(interp) and self._find_on_host(base, img.cpu)) else None
            self.add("IFS011", "runtime linker %s (asked for by %s%s) is not in the image"
                     % (interp, names[0], more), users[0].line, target=users[0].target,
                     hint=hint, related=names, fix=fix)

        for e in img.entries:
            hf = img.host.get(id(e))
            if hf is None:
                continue
            if hf.elf_error:
                self.add("IFS016", "%s: %s" % (e.target, hf.elf_error), e.line, target=e.target)
            if hf.shebang and hf.shebang.startswith("/") and not img.has_path(hf.shebang):
                self.add("IFS017", "%s starts with #!%s, which is not in the image"
                         % (e.target, hf.shebang), e.line, target=e.target)
        self.referenced_libs = referenced

    def check_links(self) -> None:
        img = self.img
        for e, path, written in img.script_links:
            dest = e.link_target or ""
            if dest.startswith("/proc/boot/") and not img.has_path(dest):
                name = posixpath.basename(dest)
                if img.options.no_host and _versioned_of_entry(name, img):
                    continue
                hint = None
                if name in img.by_name:
                    hint = "the image has %s" % img.by_name[name][0].target
                self.add("IFS020", "procmgr_symlink %s -> %s: the target is not in the image"
                         % (e.target, dest), e.line, path, target=e.target, hint=hint)
        for e in img.entries:
            if e.kind != "link" or not e.link_target:
                continue
            dest = e.link_target
            if not dest.startswith("/"):
                dest = posixpath.normpath(posixpath.join(posixpath.dirname(e.target), dest))
            if dest == e.target:
                self.add("IFS020", "link %s points to itself" % e.target, e.line, target=e.target)
                continue
            if dest.startswith("/proc/boot/") and not img.has_path(dest):
                hint = None
                name = posixpath.basename(dest)
                if img.options.no_host and _versioned_of_entry(name, img):
                    continue  # without host files the SONAME links mkifs adds are unknown
                fix = None
                if name in img.by_name:
                    hint = "the image has %s" % img.by_name[name][0].target
                elif e.link_target == dest:
                    near = sorted({p for p in img.paths if posixpath.dirname(p) == "/proc/boot"
                                   and _osa_distance(posixpath.basename(p), name) == 1})
                    if len(near) == 1:
                        hint = "did you mean %s?" % near[0]
                        fix = Fix("replace", e.line, near[0], old=dest)
                self.add("IFS020", "link %s -> %s: the target is not in the image" % (e.target, dest),
                         e.line, target=e.target, hint=hint, fix=fix)

    def check_scripts(self) -> None:
        img = self.img
        for entry, cmds in img.scripts:
            path_dirs = list(img.script_path_dirs) or ["/proc/boot"]
            waited: Set[str] = set()
            started_bg = False
            ready: Set[str] = set()
            for cmd in cmds:
                if not cmd.words:
                    if "PATH" in cmd.env:
                        path_dirs = [p for p in cmd.env["PATH"].split(":") if p]
                    continue
                name = cmd.name
                args = cmd.words[1:]
                if name == "waitfor":
                    if args:
                        waited.add(args[0])
                    continue
                if name == "reopen":
                    dev = args[0] if args else None
                    if dev and started_bg and not _waited(dev, waited) and not _ready(dev, ready) and \
                            not dev.startswith(PROCNTO_DEVICES):
                        self.add("IFS031", "reopen %s without an earlier 'waitfor %s'" % (dev, dev),
                                 cmd.line, cmd.path, hint="add 'waitfor %s' before this line" % dev,
                                 fix=Fix("insert", cmd.line, "waitfor %s" % dev))
                        waited.add(dev)
                    continue
                if name in SCRIPT_BUILTINS:
                    continue
                dirs = [p for p in cmd.env.get("PATH", "").split(":") if p] or path_dirs
                self._check_command(name, dirs, cmd)
                if started_bg:
                    for a in args:
                        if a.startswith("/dev/") and not a.startswith(PROCNTO_DEVICES) and \
                                not _ready(a, ready) and not _waited(a, waited):
                            self.add("IFS031", "%s uses %s, but no earlier line waits for it"
                                     % (name, a), cmd.line, cmd.path,
                                     hint="add 'waitfor %s' before this line" % a,
                                     fix=Fix("insert", cmd.line, "waitfor %s" % a))
                            waited.add(a)
                            break
                if cmd.background:
                    started_bg = True
                else:
                    for prefix, devs in DRIVER_DEVICES:
                        if posixpath.basename(name).startswith(prefix):
                            ready.update(devs)
                            break
                # A driver started in the foreground (no '&') returns once it has created its
                # device, as QNX's own board buildfiles assume; only '&' can race.

    def _check_command(self, name: str, dirs: List[str], cmd) -> None:
        img = self.img
        if "/" in name:
            if not name.startswith("/"):
                return
            if img.has_path(name):
                return
            if name.startswith("/proc/boot/"):
                self.add("IFS030", "%s is not in the image" % name, cmd.line, cmd.path)
            return
        for d in dirs:
            if img.has_path(posixpath.join(d, name)):
                return
        outside = [d for d in dirs if not d.startswith("/proc/boot") and d not in img.dirs]
        hint = None
        if name in img.by_name:
            hint = "the image has %s, which is not on PATH (%s)" % (
                img.by_name[name][0].target, ":".join(dirs))
        if outside:
            self.add("IFS030", "%s is not in the image; it can only come from %s, mounted later"
                     % (name, ":".join(outside)), cmd.line, cmd.path, severity="warning", hint=hint)
        else:
            self.add("IFS030", "%s is not in the image (PATH=%s)" % (name, ":".join(dirs)),
                     cmd.line, cmd.path, hint=hint)


# Driver name prefix -> the /dev paths such a driver creates; the first matching prefix wins.
# ifscheck treats a driver started in the foreground as having created them by the next line.
DRIVER_DEVICES = (
    ("devc-pty", ("/dev/pty", "/dev/ttyp")),
    ("devc-con", ("/dev/con",)),
    ("devc-ser", ("/dev/ser",)),
    ("devc-", ("/dev/ser", "/dev/con", "/dev/tty")),
    ("devb-", ("/dev/hd", "/dev/sd", "/dev/emmc", "/dev/umass", "/dev/cd")),
    ("devf-", ("/dev/fs",)),
    ("devu-", ("/dev/usb",)),
    ("io-usb", ("/dev/usb",)),
)

# Kernel names a QNX bootstrap can start.
KERNELS = ("procnto", "procnto-smp", "procnto-instr", "procnto-smp-instr")


_PARTITION = re.compile(r"t\d+(\.\d+)?$")


def _waited(dev: str, waited: Set[str]) -> bool:
    """True if an earlier 'waitfor' covers dev: the same path, a path below it, or a
    partition of a waited disk (QNX names partitions /dev/hd0t177, /dev/hd0t177.1)."""
    for w in waited:
        base = w.rstrip("/")
        if dev == w or dev.startswith(base + "/"):
            return True
        if dev.startswith(base) and _PARTITION.match(dev[len(base):]):
            return True
    return False


def _ready(dev: str, ready: Set[str]) -> bool:
    return any(dev.startswith(p) for p in ready)


def check(image: Image) -> List[Finding]:
    return Checker(image).run()


def unreferenced_libraries(image: Image) -> List[str]:
    referenced: Set[str] = set()
    interps: Set[str] = set()
    for _e, hf in image.elf_entries():
        referenced.update(hf.elf.needed)
        if hf.elf.interp:
            interps.add(posixpath.normpath(hf.elf.interp))
    out = []
    for e, hf in image.elf_entries():
        name = posixpath.basename(e.target)
        if e.target in interps:
            continue
        if hf.elf.is_shared_library and name not in referenced and \
                (hf.elf.soname or name) not in referenced:
            out.append(e.target)
    return sorted(out)
