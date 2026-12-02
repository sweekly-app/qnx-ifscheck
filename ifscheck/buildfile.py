"""Parser for mkifs-style image buildfiles (QNX 8.0).

Written from the public description of the format: attribute groups in
square brackets (standalone lines change the defaults for the lines that
follow; a group in front of a file line applies to that line only), file
lines of the form ``target``, ``target=host`` or ``target={ inline }``,
``#`` comments, and ``${VAR}`` expansion in host paths.
"""

from __future__ import annotations

import os
import posixpath
import re
import shlex
from dataclasses import dataclass, field
from typing import Dict, List, Mapping, Optional, Tuple, Union

AttrValue = Union[bool, str]

DEFAULT_PREFIX = "proc/boot"

_IGNORE_RE = re.compile(r"ifscheck:\s*ignore(?:\s+([A-Z0-9_, ]+))?")
_VAR_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)")


@dataclass
class Diagnostic:
    rule: str
    severity: str
    message: str
    line: int
    path: str = ""


@dataclass
class AttrUse:
    name: str
    value: AttrValue
    line: int


@dataclass
class Entry:
    name: str                       # target as written
    target: str                     # absolute path inside the image
    kind: str                       # file | inline | link | dir | fifo
    line: int
    attrs: Dict[str, AttrValue] = field(default_factory=dict)
    host: Optional[str] = None      # host path as written, variables expanded
    host_given: bool = False        # True when "target=host" was written
    link_target: Optional[str] = None
    content: Optional[str] = None   # inline contents
    content_line: int = 0           # buildfile line of the first content line
    unresolved_vars: List[str] = field(default_factory=list)

    @property
    def is_script(self) -> bool:
        return self.attrs.get("script") is True

    @property
    def is_bootstrap(self) -> bool:
        return self.kind == "inline" and ("virtual" in self.attrs or "physical" in self.attrs)

    @property
    def optional(self) -> bool:
        return self.attrs.get("optional") is True


@dataclass
class Buildfile:
    path: str
    entries: List[Entry] = field(default_factory=list)
    diagnostics: List[Diagnostic] = field(default_factory=list)
    attr_uses: List[AttrUse] = field(default_factory=list)
    suppressions: Dict[int, Optional[set]] = field(default_factory=dict)
    final_attrs: Dict[str, AttrValue] = field(default_factory=dict)

    def suppressed(self, rule: str, line: int) -> bool:
        if line not in self.suppressions:
            return False
        rules = self.suppressions[line]
        return rules is None or rule in rules


def expand_vars(text: str, env: Mapping[str, str]) -> Tuple[str, List[str]]:
    missing: List[str] = []

    def sub(m: "re.Match[str]") -> str:
        name = m.group(1) or m.group(2)
        if name in env:
            return env[name]
        missing.append(name)
        return m.group(0)

    return _VAR_RE.sub(sub, text), missing


def _find_unquoted(text: str, char: str, start: int = 0) -> int:
    quote = None
    i = start
    while i < len(text):
        c = text[i]
        if quote:
            if c == "\\" and quote == '"':
                i += 2
                continue
            if c == quote:
                quote = None
        elif c in "\"'":
            quote = c
        elif c == char:
            return i
        i += 1
    return -1


def _strip_comment(text: str) -> str:
    pos = _find_unquoted(text, "#")
    return text if pos < 0 else text[:pos]


def parse_attr_group(body: str, line: int) -> Tuple[List[AttrUse], Optional[str]]:
    """Parse the inside of one ``[...]`` group. Returns (uses, error)."""
    try:
        tokens = shlex.split(body, posix=True)
    except ValueError as exc:
        return [], "cannot read attributes: %s" % exc
    uses = []
    for tok in tokens:
        if tok.startswith("+") and len(tok) > 1:
            uses.append(AttrUse(tok[1:], True, line))
        elif tok.startswith("-") and len(tok) > 1:
            uses.append(AttrUse(tok[1:], False, line))
        elif "=" in tok:
            name, value = tok.split("=", 1)
            if not name:
                return uses, "attribute without a name: %r" % tok
            uses.append(AttrUse(name, value, line))
        else:
            uses.append(AttrUse(tok, True, line))
    return uses, None


def split_attr_groups(text: str) -> Tuple[List[str], str, Optional[str]]:
    """Take the leading ``[...]`` groups off a line."""
    groups = []
    rest = text.lstrip()
    while rest.startswith("["):
        close = _find_unquoted(rest, "]", 1)
        if close < 0:
            return groups, rest, "unclosed '[' attribute group"
        groups.append(rest[1:close])
        rest = rest[close + 1:].lstrip()
    return groups, rest, None


def _unquote(text: str) -> str:
    text = text.strip()
    if len(text) >= 2 and text[0] == text[-1] and text[0] in "\"'":
        return text[1:-1]
    return text


def _host_basename(name: str) -> str:
    """The file name of a host path; on Windows hosts '\\' also separates (C:\\dir\\prog)."""
    seps = "/\\" if os.name == "nt" or re.match(r"^[A-Za-z]:\\", name) else "/"
    trimmed = name.rstrip(seps)
    cut = max(trimmed.rfind(c) for c in seps)
    return trimmed[cut + 1:] or name


def target_path(name: str, prefix: str) -> str:
    if name.startswith("/"):
        return posixpath.normpath(name)
    prefix = prefix.strip("/")
    joined = "/" + (prefix + "/" if prefix else "") + name
    return posixpath.normpath(joined)


_NEWLINE_RE = re.compile(r"\r\n|\r|\n")


def split_lines(text: str) -> List[str]:
    """Split on \\r\\n, \\r or \\n only, as editors and `ifscheck fix` count lines
    (str.splitlines() would also break on \\f, \\v, \\x1c-\\x1e, \\x85 and U+2028)."""
    lines = _NEWLINE_RE.split(text)
    if lines and lines[-1] == "":
        lines.pop()
    return lines


def parse_buildfile(text: str, path: str = "<buildfile>",
                    env: Optional[Mapping[str, str]] = None) -> Buildfile:
    env = dict(os.environ) if env is None else dict(env)
    bf = Buildfile(path=path)
    lines = split_lines(text)

    for idx, raw in enumerate(lines, start=1):
        m = _IGNORE_RE.search(raw)
        if m and "#" in raw[:m.start()]:
            rules = m.group(1)
            bf.suppressions[idx] = None if not rules else {
                r.strip() for r in re.split(r"[ ,]+", rules) if r.strip()}

    defaults: Dict[str, AttrValue] = {}
    i = 0
    while i < len(lines):
        lineno = i + 1
        stripped = _strip_comment(lines[i]).strip()
        i += 1
        if not stripped:
            continue

        groups, rest, err = split_attr_groups(stripped)
        if err:
            bf.diagnostics.append(Diagnostic("IFS001", "error", err, lineno, path))
            continue
        line_attrs: Dict[str, AttrValue] = {}
        bad = False
        for g in groups:
            uses, gerr = parse_attr_group(g, lineno)
            if gerr:
                bf.diagnostics.append(Diagnostic("IFS001", "error", gerr, lineno, path))
                bad = True
                break
            bf.attr_uses.extend(uses)
            for u in uses:
                line_attrs[u.name] = u.value
        if bad:
            continue

        if not rest:
            defaults.update(line_attrs)
            continue

        attrs = dict(defaults)
        attrs.update(line_attrs)

        eq = _find_unquoted(rest, "=")
        if eq < 0:
            name, value = _unquote(rest), None
        else:
            name, value = _unquote(rest[:eq]), rest[eq + 1:].strip()
        if not name:
            bf.diagnostics.append(Diagnostic(
                "IFS001", "error", "file line without a target name", lineno, path))
            continue

        prefix = attrs.get("prefix", DEFAULT_PREFIX)
        prefix = prefix if isinstance(prefix, str) else DEFAULT_PREFIX
        ftype = attrs.get("type", "file")
        ftype = ftype if isinstance(ftype, str) else "file"
        # A bare host path (no '=') lands under the prefix by its basename, as mkifs places
        # it: `/home/me/x86_64/hello` becomes /proc/boot/hello. Directories keep their path.
        place = name if value is not None or ftype == "dir" else _host_basename(name)
        entry = Entry(name=name, target=target_path(place, prefix), kind="file",
                      line=lineno, attrs=attrs)

        if value is not None and value.startswith("{"):
            body = value[1:]
            depth = 1
            collected: List[str] = []
            first_content_line = lineno
            current = body
            closed = False
            while True:
                end_at = -1
                for pos, ch in enumerate(current):
                    if ch == "{":
                        depth += 1
                    elif ch == "}":
                        depth -= 1
                        if depth == 0:
                            end_at = pos
                            break
                if end_at >= 0:
                    collected.append(current[:end_at])
                    closed = True
                    break
                collected.append(current)
                if i >= len(lines):
                    break
                current = lines[i]
                i += 1
            if not closed:
                bf.diagnostics.append(Diagnostic(
                    "IFS001", "error",
                    "inline file %r is never closed with '}'" % name, lineno, path))
                continue
            # If the opening line carried no content, contents start on the next line.
            if collected and not collected[0].strip():
                collected = collected[1:]
                first_content_line = lineno + 1
            entry.kind = "inline"
            entry.content = "\n".join(collected)
            entry.content_line = first_content_line
        elif ftype == "link":
            entry.kind = "link"
            if value is None or not value:
                bf.diagnostics.append(Diagnostic(
                    "IFS001", "error", "link %r has no target (use name=target)" % name,
                    lineno, path))
                continue
            entry.link_target = _unquote(value)
        elif ftype in ("dir", "fifo"):
            entry.kind = ftype
        else:
            if ftype != "file":
                bf.diagnostics.append(Diagnostic(
                    "IFS040", "warning", "unknown file type %r" % ftype, lineno, path))
            entry.host_given = value is not None and value != ""
            host = _unquote(value) if entry.host_given else name
            host, missing = expand_vars(host, env)
            entry.host = host
            entry.unresolved_vars = missing
        bf.entries.append(entry)

    if not bf.entries and not bf.diagnostics:
        bf.diagnostics.append(Diagnostic(
            "IFS001", "error", "the buildfile defines nothing to put in the image", 1, path))
    bf.final_attrs = defaults
    return bf


def search_dirs_from_attr(value: AttrValue, env: Mapping[str, str]) -> List[str]:
    if not isinstance(value, str):
        return []
    expanded, _ = expand_vars(value, env)
    return [d for d in expanded.split(os.pathsep) if d]
