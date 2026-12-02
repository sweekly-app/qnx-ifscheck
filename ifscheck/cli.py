"""Command line: ifscheck [check|fix|deps|size|rules|explain|mcp] ..."""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import List, Optional

from . import __version__
from .buildfile import parse_buildfile, split_lines
from .fix import apply_fixes_renumbered, unified_diff
from .image import Options, build_image
from .report import (deps_dot, deps_tree, format_gcc, format_json, format_sarif, format_size,
                     format_text, size_report)
from .rules import RULES, SEVERITIES, Finding, check, printable, unreferenced_libraries

COMMANDS = ("check", "fix", "deps", "size", "rules", "explain", "mcp")


def _common(p: argparse.ArgumentParser) -> None:
    p.add_argument("buildfile", help="the mkifs buildfile to read")
    p.add_argument("-s", "--search", action="append", default=[], metavar="DIR",
                   help="host directory to search for files (repeatable; like MKIFS_PATH)")
    p.add_argument("-r", "--root", action="append", default=[], metavar="DIR",
                   help="staging root laid out like a target tree: DIR/<cpu>/{bin,sbin,lib,usr/lib,...}")
    p.add_argument("-D", "--define", action="append", default=[], metavar="NAME=VALUE",
                   help="set a variable used as ${NAME} in the buildfile")
    p.add_argument("--assume-present", action="append", default=[], metavar="LIB",
                   help="a library provided at run time by a file system mounted later")
    p.add_argument("--external-libs", action="append", default=[], metavar="DIR",
                   help="a host copy of a file system mounted later; its libraries count as present")
    p.add_argument("--no-host", action="store_true",
                   help="check the buildfile text only; do not look for host files")


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="ifscheck",
        description="Catch broken QNX 8.0 boot images on the host, before you flash them.")
    p.add_argument("--version", action="version", version="ifscheck " + __version__)
    sub = p.add_subparsers(dest="command")

    c = sub.add_parser("check", help="check a buildfile and the files it pulls in (default)")
    _common(c)
    c.add_argument("-f", "--format", choices=("text", "gcc", "json", "sarif"), default="text")
    c.add_argument("-o", "--output", metavar="FILE", help="write the report to FILE")
    c.add_argument("--fail-on", choices=SEVERITIES + ("never",), default="error",
                   help="exit 1 when a finding of this severity or worse exists (default: error)")
    c.add_argument("--disable", action="append", default=[], metavar="RULE",
                   help="turn a rule off (repeatable)")
    c.add_argument("--report-unused", action="store_true",
                   help="also list libraries that no binary needs (IFS050)")
    c.add_argument("--color", choices=("auto", "always", "never"), default="auto")

    x = sub.add_parser("fix", help="apply the safe fixes; print them as a diff, or write them")
    _common(x)
    w = x.add_mutually_exclusive_group()
    w.add_argument("--write", action="store_true", help="change the buildfile in place")
    w.add_argument("-o", "--output", metavar="FILE", help="write the fixed buildfile to FILE")
    x.add_argument("--force", action="store_true", help="let -o replace an existing FILE")

    d = sub.add_parser("deps", help="show what a program needs, like ldd on the image")
    _common(d)
    d.add_argument("--target", metavar="PATH", help="program in the image (default: all executables)")
    d.add_argument("--dot", action="store_true", help="print a Graphviz graph of the whole image")

    z = sub.add_parser("size", help="what takes space in the image")
    _common(z)
    z.add_argument("--top", type=int, default=10)
    z.add_argument("--json", action="store_true")

    sub.add_parser("rules", help="list every rule")
    e = sub.add_parser("explain", help="explain one rule")
    e.add_argument("rule")
    sub.add_parser("mcp", help="serve check, fix and explain to an AI assistant (MCP on stdio)")
    return p


def _image(args):
    env = dict(os.environ)
    for d in args.define:
        if "=" not in d:
            print("ifscheck: -D needs NAME=VALUE, got %r" % d, file=sys.stderr)
            raise SystemExit(2)
        k, v = d.split("=", 1)
        env[k] = v
    try:
        with open(args.buildfile, "r", encoding="utf-8", errors="replace", newline="") as fh:
            text = fh.read()
    except OSError as exc:
        print("ifscheck: cannot read %s: %s" % (args.buildfile, exc.strerror), file=sys.stderr)
        raise SystemExit(2)
    bf = parse_buildfile(text, args.buildfile, env)
    roots = list(args.root)
    if not roots and not args.search and not env.get("MKIFS_PATH") and env.get("QNX_TARGET"):
        roots = [env["QNX_TARGET"]]  # like mkifs in an SDP shell
    opts = Options(search=args.search, roots=roots, assume_present=set(args.assume_present),
                   external_lib_dirs=args.external_libs, env=env, no_host=args.no_host)
    return build_image(bf, opts)


def _fails(findings: List[Finding], level: str) -> bool:
    if level == "never":
        return False
    order = {s: i for i, s in enumerate(SEVERITIES)}
    return any(order[f.severity] <= order[level] for f in findings)


def _write(path: str, text: str, errors: str = "strict") -> bool:
    try:
        with open(path, "w", encoding="utf-8", errors=errors, newline="") as fh:
            fh.write(text)
        return True
    except OSError as exc:
        print("ifscheck: cannot write %s: %s" % (path, exc.strerror or exc), file=sys.stderr)
        return False


def _same_file(a: str, b: str) -> bool:
    try:
        return os.path.samefile(a, b)
    except OSError:
        return False


def _fix(args, image) -> int:
    # surrogateescape: bytes that are not UTF-8 (a Latin-1 comment, say) are written back unchanged.
    with open(args.buildfile, "r", encoding="utf-8", errors="surrogateescape", newline="") as fh:
        text = fh.read()
    new, fixed, left, renumber = apply_fixes_renumbered(text, image.buildfile.path, check(image))
    written = False
    if args.write or args.output:
        out = args.buildfile if args.write else args.output
        if args.output and os.path.exists(args.output) and not args.force:
            print("ifscheck: %s exists; add --force to replace it" % args.output, file=sys.stderr)
            return 2
        if args.write and new == text:
            print("nothing to change; %s left as it was" % out)
        elif _write(out, new, errors="surrogateescape"):
            print("wrote %s" % out)
            written = True
        else:
            return 2
    else:
        for line in split_lines(unified_diff(text, new, args.buildfile)):
            print(printable(line, keep="\t"))
    print("%d fix(es) applied%s" % (len(fixed), "" if args.write or args.output else " in the diff above"))
    if left:
        print("%d finding(s) need a person:" % len(left))
        for f in left:
            # after a write, point at the line in the file as it is now
            line = renumber(f.line) if written and f.path == image.buildfile.path else f.line
            path = out if written and f.path == image.buildfile.path else f.path
            print("  %s:%d: %s %s: %s" % (path, line, f.severity, f.rule, f.message))
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    for stream in (sys.stdout, sys.stderr):
        try:  # a cp1252 console or log must not crash on a character it cannot show
            stream.reconfigure(errors="backslashreplace")
        except (AttributeError, ValueError):
            pass
    if argv and argv[0] not in COMMANDS and not argv[0].startswith("-"):
        argv.insert(0, "check")
    args = _parser().parse_args(argv)
    if args.command is None:
        _parser().print_help()
        return 2

    if args.command == "mcp":
        from .mcp import serve
        return serve()

    if args.command == "rules":
        for rid, r in RULES.items():
            print("%s  %-7s  %s" % (rid, r["severity"], r["title"]))
        return 0
    if args.command == "explain":
        r = RULES.get(args.rule.upper())
        if not r:
            print("ifscheck: no rule %s (try 'ifscheck rules')" % args.rule, file=sys.stderr)
            return 2
        print("%s (%s): %s\n\n%s" % (args.rule.upper(), r["severity"], r["title"], r["help"]))
        return 0

    image = _image(args)

    if args.command == "deps":
        if args.dot:
            print(deps_dot(image))
            return 0
        if args.target:
            print(deps_tree(image, args.target))
            return 0
        shown = 0
        for e, hf in image.elf_entries():
            if hf.elf.is_executable:
                if shown:
                    print()
                print(deps_tree(image, e.target))
                shown += 1
        if not shown:
            print("no ELF executables found (are the host files on the search path?)")
        return 0

    if args.command == "size":
        rep = size_report(image, args.top)
        if args.json:
            print(json.dumps(rep, indent=2))
        else:
            print(format_size(rep))
        return 0

    if args.command == "fix":
        return _fix(args, image)

    findings = [f for f in check(image) if f.rule not in {r.upper() for r in args.disable}]
    if args.report_unused:
        for t in unreferenced_libraries(image):
            e = image.paths[t][0]
            findings.append(Finding("IFS050", "note", "%s: no binary in the image needs it" % t,
                                    e.line, image.buildfile.path, target=t))
    if args.format == "json":
        text = format_json(findings, image)
    elif args.format == "sarif":
        text = format_sarif(findings)
    elif args.format == "gcc":
        text = format_gcc(findings)
    else:
        use_color = args.color == "always" or (
            args.color == "auto" and not args.output and sys.stdout.isatty())
        text = format_text(findings, color=use_color)
    if args.output:
        if _same_file(args.output, args.buildfile):
            print("ifscheck: -o %s is the buildfile itself; choose another file" % args.output,
                  file=sys.stderr)
            return 2
        if not _write(args.output, text + "\n"):
            return 2
    else:
        print(text)
    return 1 if _fails(findings, args.fail_on) else 0
