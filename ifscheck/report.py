"""Output formats: text, gcc (editor problem matchers), JSON and SARIF 2.1.0."""

from __future__ import annotations

import json
import os
import posixpath
import re
from typing import Dict, List, Optional, Set

from . import __version__
from .image import Image
from .rules import RULES, Finding, printable, unreferenced_libraries

REPO_URL = "https://github.com/sweekly-app/qnx-ifscheck"


def _rel(path: str) -> str:
    try:
        rel = os.path.relpath(path)
    except ValueError:
        return path
    return path if rel.startswith("..") else rel


def counts(findings: List[Finding]) -> Dict[str, int]:
    out = {"error": 0, "warning": 0, "note": 0}
    for f in findings:
        out[f.severity] = out.get(f.severity, 0) + 1
    return out


def format_text(findings: List[Finding], color: bool = False) -> str:
    colors = {"error": "\033[31m", "warning": "\033[33m", "note": "\033[36m"}
    reset = "\033[0m"
    lines: List[str] = []
    for f in findings:
        sev = f.severity
        if color:
            sev = colors.get(sev, "") + sev + reset
        lines.append("%s:%d: %s %s: %s" % (_rel(f.path), f.line, sev, f.rule, f.message))
        if f.hint:
            lines.append("    hint: %s" % f.hint)
    c = counts(findings)
    lines.append("%d error(s), %d warning(s), %d note(s)" % (c["error"], c["warning"], c["note"]))
    return "\n".join(lines)


def format_gcc(findings: List[Finding]) -> str:
    return "\n".join("%s:%d:1: %s: %s [%s]" % (_rel(f.path), f.line, f.severity, f.message, f.rule)
                     for f in findings)


def format_json(findings: List[Finding], image: Optional[Image] = None) -> str:
    doc = {
        "tool": "ifscheck",
        "version": __version__,
        "buildfile": image.buildfile.path if image else None,
        "cpu": image.cpu if image else None,
        "summary": counts(findings),
        "findings": [
            {"rule": f.rule, "severity": f.severity, "title": f.title, "message": f.message,
             "path": f.path, "line": f.line, "target": f.target, "hint": f.hint,
             "related": f.related, "fix": f.fix.as_dict() if f.fix else None}
            for f in findings
        ],
    }
    return json.dumps(doc, indent=2)


def format_sarif(findings: List[Finding]) -> str:
    used = sorted({f.rule for f in findings} | set(RULES))
    rules = [{
        "id": rid,
        "name": "".join(w[:1].upper() + w[1:] for w in re.findall(r"[A-Za-z0-9]+", RULES[rid]["title"])),
        "shortDescription": {"text": RULES[rid]["title"]},
        "fullDescription": {"text": RULES[rid]["help"]},
        "helpUri": "%s/blob/main/docs/rules.md#%s" % (REPO_URL, rid.lower()),
        "defaultConfiguration": {"level": RULES[rid]["severity"]},
    } for rid in used if rid in RULES]
    results = []
    for f in findings:
        msg = f.message + (" (hint: %s)" % f.hint if f.hint else "")
        results.append({
            "ruleId": f.rule,
            "level": f.severity,
            "message": {"text": msg},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": _rel(f.path).replace(os.sep, "/")},
                "region": {"startLine": max(f.line, 1)},
            }}],
        })
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "ifscheck", "version": __version__,
                                "informationUri": REPO_URL, "rules": rules}},
            "results": results,
        }],
    }
    return json.dumps(doc, indent=2)


# ----------------------------------------------------------------------
# Dependency views

def _provider(image: Image, soname: str) -> Optional[str]:
    entries = image.by_name.get(soname)
    if not entries:
        return None
    target = entries[0].target
    if posixpath.basename(target) != soname:
        alias = posixpath.join(posixpath.dirname(target), soname)
        if alias in image.aliases:
            return alias
    return target


def _elf_for_target(image: Image, target: str):
    seen: Set[str] = set()
    while target not in seen:
        seen.add(target)
        entries = image.paths.get(target)
        if not entries and target in image.aliases:
            entries = [image.aliases[target]]
        if not entries:
            return None
        e = entries[-1]
        if e.kind == "link" and e.link_target:
            dest = e.link_target
            if not dest.startswith("/"):
                dest = posixpath.normpath(posixpath.join(posixpath.dirname(target), dest))
            target = dest
            continue
        hf = image.host.get(id(e))
        return hf.elf if hf else None
    return None


def deps_tree(image: Image, target: str) -> str:
    target = posixpath.normpath(target if target.startswith("/") else "/proc/boot/" + target)
    elf = _elf_for_target(image, target)
    if elf is None:
        return printable("%s: not an ELF file in this image (or its host file was not found)" % target)
    lines = [target + ("  [interp %s%s]" % (elf.interp, "" if image.has_path(elf.interp)
                                             else ", MISSING") if elf.interp else "")]
    assumed = image.options.assume_present

    expanded: Set[str] = set()

    def walk(e, depth: int, stack: Set[str]) -> None:
        for lib in e.needed:
            where = _provider(image, lib)
            if where:
                tag = where
            elif lib in assumed:
                tag = "assumed present"
            else:
                tag = "MISSING"
            if where and lib in expanded and lib not in stack and _elf_for_target(image, where) \
                    and _elf_for_target(image, where).needed:
                tag += "  (dependencies listed above)"
                lines.append("%s%s => %s" % ("    " * depth, printable(lib), tag))
                continue
            lines.append("%s%s => %s" % ("    " * depth, printable(lib), tag))
            if where and lib not in stack:
                expanded.add(lib)
                sub = _elf_for_target(image, where)
                if sub is not None:
                    walk(sub, depth + 1, stack | {lib})

    walk(elf, 1, set())
    return "\n".join(printable(line) for line in lines)  # ELF strings come from files we did not build


def _dot_id(name: str) -> str:
    return printable(name).replace("\\", "\\\\").replace('"', '\\"')


def deps_dot(image: Image) -> str:
    out = ["digraph ifs {", "  rankdir=LR;", "  node [shape=box, fontname=monospace];"]
    for e, hf in image.elf_entries():
        src = posixpath.basename(e.target)
        for lib in hf.elf.needed:
            style = "" if _provider(image, lib) or lib in image.options.assume_present \
                else ' [color=red, fontcolor=red, label="missing"]'
            out.append('  "%s" -> "%s"%s;' % (_dot_id(src), _dot_id(lib), style))
    out.append("}")
    return "\n".join(out)


# ----------------------------------------------------------------------
# Size view

def human(n: int) -> str:
    size = float(n)
    for unit in ("B", "KiB", "MiB", "GiB"):
        if size < 1024 or unit == "GiB":
            return ("%d %s" % (size, unit)) if unit == "B" else ("%.1f %s" % (size, unit))
        size /= 1024
    return "%d B" % n


def size_report(image: Image, top: int = 10) -> Dict[str, object]:
    files = []
    for e in image.entries:
        if e.is_bootstrap:
            continue
        if e.kind == "inline":
            files.append((e.target, len((e.content or "").encode())))
        elif e.kind == "file":
            hf = image.host.get(id(e))
            if hf and hf.path:
                files.append((e.target, hf.size))
    for p in image.boot_programs:
        if p.host.path:
            files.append(("(bootstrap) " + posixpath.basename(p.name), p.host.size))
    by_dir: Dict[str, int] = {}
    for target, size in files:
        d = target.split(" ")[0] if target.startswith("(") else posixpath.dirname(target)
        by_dir[d] = by_dir.get(d, 0) + size
    total = sum(s for _t, s in files)
    unref = unreferenced_libraries(image)
    sizes = dict(files)
    return {
        "total": total,
        "files": len(files),
        "by_dir": sorted(by_dir.items(), key=lambda kv: -kv[1]),
        "largest": sorted(files, key=lambda kv: -kv[1])[:top],
        "unreferenced_libraries": [(t, sizes.get(t, 0)) for t in unref],
    }


def format_size(rep: Dict[str, object]) -> str:
    lines = ["Payload: %s in %d files (before mkifs headers, alignment and compression)"
             % (human(rep["total"]), rep["files"]), "", "By directory:"]
    for d, s in rep["by_dir"]:
        lines.append("  %10s  %s" % (human(s), d))
    lines += ["", "Largest files:"]
    for t, s in rep["largest"]:
        lines.append("  %10s  %s" % (human(s), t))
    unref = rep["unreferenced_libraries"]
    if unref:
        wasted = sum(s for _t, s in unref)
        lines += ["", "Libraries no binary lists in DT_NEEDED (%s; check for dlopen() before removing):"
                  % human(wasted)]
        for t, s in unref:
            lines.append("  %10s  %s" % (human(s), t))
    else:
        lines += ["", "Libraries no binary lists in DT_NEEDED: none"]
    return "\n".join(lines)
