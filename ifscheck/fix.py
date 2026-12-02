"""Apply the safe edits that findings carry (Finding.fix) to the buildfile text."""

from __future__ import annotations

import difflib
import re
from typing import List, Tuple

from .rules import Finding


def _indent(line: str) -> str:
    return line[:len(line) - len(line.lstrip(" \t"))]


def safe_fix_text(text: str) -> bool:
    """A fix adds or swaps text on one line: never a line break or other control character."""
    return text.isprintable()


def apply_fixes(text: str, path: str, findings: List[Finding]) -> Tuple[str, List[Finding], List[Finding]]:
    """Return (new text, findings fixed, findings left for a person); see apply_fixes_renumbered."""
    new, fixed, left, _renumber = apply_fixes_renumbered(text, path, findings)
    return new, fixed, left


def apply_fixes_renumbered(text: str, path: str, findings: List[Finding]):
    """Return (new text, findings fixed, findings left for a person, renumber), where
    renumber(line) gives an old line's number in the new text.

    Only fixes on lines of `path` itself are applied. Edits run from the bottom of the file
    up, so earlier line numbers stay valid; a replace whose `old` text is no longer on its
    line is skipped and the finding is left for a person.
    """
    parts = re.split(r"(\r\n|\r|\n)", text)  # the parser's line boundaries (buildfile.split_lines)
    lines, seps = parts[0::2], parts[1::2] + [""]
    newline = seps[0] or "\n"
    fixed: List[Finding] = []
    left: List[Finding] = []
    todo = []
    for f in findings:
        if f.fix is None or f.path != path or not 1 <= f.fix.line <= len(lines) \
                or not safe_fix_text(f.fix.new):
            left.append(f)
        else:
            todo.append(f)
    # bottom-up; on one line, replaces before inserts, inserts in finding order
    todo.sort(key=lambda f: (-f.fix.line, 0 if f.fix.kind == "replace" else 1))
    inserts: dict = {}
    for f in todo:
        i = f.fix.line - 1
        if f.fix.kind == "replace":
            pat = re.compile(r"(?<![\w.-])%s(?![\w.-])" % re.escape(f.fix.old or ""))
            new, n = pat.subn(lambda _m: f.fix.new, lines[i], count=1)
            if n:
                lines[i] = new
                fixed.append(f)
            else:
                left.append(f)
        elif f.fix.kind == "insert":
            add = (_indent(lines[i]) + f.fix.new, seps[i] or newline)
            if add in inserts.get(i, []):
                fixed.append(f)  # the same line is already being added here
                continue
            inserts.setdefault(i, []).append(add)
            fixed.append(f)
        else:
            left.append(f)
    for i in sorted(inserts, reverse=True):
        lines[i:i] = [a for a, _sep in inserts[i]]
        seps[i:i] = [sep for _a, sep in inserts[i]]
    fixed.sort(key=lambda f: f.line)
    left.sort(key=lambda f: (f.path != path, f.path, f.line))
    added = sorted((i, len(v)) for i, v in inserts.items())

    def renumber(line: int) -> int:
        return line + sum(n for i, n in added if i < line)  # inserts go before line i + 1

    return "".join(a + b for a, b in zip(lines, seps)), fixed, left, renumber


def _keep_lines(text: str) -> List[str]:
    """Lines with their endings, split on \\r\\n, \\r or \\n only (as buildfile.split_lines)."""
    return re.findall(r"[^\r\n]*(?:\r\n|\r|\n)|[^\r\n]+\Z", text)


def unified_diff(old: str, new: str, path: str) -> str:
    return "".join(difflib.unified_diff(_keep_lines(old), _keep_lines(new),
                                        "a/" + path.lstrip("/"), "b/" + path.lstrip("/")))
