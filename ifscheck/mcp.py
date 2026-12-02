"""ifscheck mcp: a Model Context Protocol server on stdio, standard library only.

An AI coding assistant (any MCP client) can call three tools:
  check    the findings for a buildfile, as the same JSON as `ifscheck -f json`
  fix      the safe fixes as a unified diff, plus the findings that need a person;
           it never writes a file: the assistant shows the diff and a person applies it
  explain  one rule's help text

Messages are JSON-RPC 2.0, one per line (the MCP stdio transport).
"""

from __future__ import annotations

import json
import os
import sys
import stat
from typing import Any, BinaryIO, Dict, List, Optional

from . import __version__
from .buildfile import parse_buildfile
from .fix import apply_fixes_renumbered, unified_diff
from .image import Options, build_image
from .report import format_json
from .rules import RULES, check

PROTOCOL_VERSION = "2024-11-05"
BUILDFILE_SUFFIXES = (".build", ".bld")
MAX_BUILDFILE = 4 * 1024 * 1024

_PATHS = {"type": "array", "items": {"type": "string"}}
_IMAGE_ARGS = {
    "buildfile": {"type": "string", "description": "path of the mkifs buildfile"},
    "root": dict(_PATHS, description="staging roots laid out like a target tree (like --root)"),
    "search": dict(_PATHS, description="host directories to search for files (like --search)"),
    "define": {"type": "object", "additionalProperties": {"type": "string"},
               "description": "variables used as ${NAME} in the buildfile (like -D)"},
    "no_host": {"type": "boolean", "description": "check the buildfile text only"},
}

TOOLS = [
    {"name": "check",
     "description": "Check a QNX 8.0 mkifs buildfile and the files it pulls in. Returns every "
                    "finding (rule, severity, line, message) as JSON.",
     "inputSchema": {"type": "object", "properties": _IMAGE_ARGS, "required": ["buildfile"]}},
    {"name": "fix",
     "description": "The safe fixes for a buildfile as a unified diff, and the findings that "
                    "need a person. Never writes a file.",
     "inputSchema": {"type": "object", "properties": _IMAGE_ARGS, "required": ["buildfile"]}},
    {"name": "explain",
     "description": "Explain one ifscheck rule, for example IFS001.",
     "inputSchema": {"type": "object", "properties": {"rule": {"type": "string"}},
                     "required": ["rule"]}},
]


class ToolError(Exception):
    """A tool call that cannot run; reported to the client as an error result."""


def _strings(args: Dict[str, Any], key: str) -> List[str]:
    v = args.get(key) or []
    if not isinstance(v, list) or not all(isinstance(s, str) for s in v):
        raise ToolError("%s must be a list of strings" % key)
    return v


def _image(args: Dict[str, Any]):
    path = args.get("buildfile")
    if not isinstance(path, str) or not path:
        raise ToolError("buildfile must be a path")
    # The model picks the path here, not the user: read only buildfiles, so a tool call
    # cannot be used to read any other file back (findings quote buildfile lines).
    if not path.lower().endswith(BUILDFILE_SUFFIXES):
        raise ToolError("buildfile must end in %s" % " or ".join(BUILDFILE_SUFFIXES))
    no_host = args.get("no_host", False)
    if not isinstance(no_host, bool):
        raise ToolError("no_host must be true or false")
    define = args.get("define") or {}
    if not isinstance(define, dict) or not all(isinstance(k, str) and isinstance(v, str)
                                               for k, v in define.items()):
        raise ToolError("define must map names to strings")
    env = dict(os.environ)
    env.update(define)
    try:
        st = os.stat(path)
        if not stat.S_ISREG(st.st_mode):
            raise ToolError("%s is not a regular file" % path)
        if st.st_size > MAX_BUILDFILE:
            raise ToolError("%s is larger than %d MiB" % (path, MAX_BUILDFILE // (1024 * 1024)))
        with open(path, "r", encoding="utf-8", errors="surrogateescape", newline="") as fh:
            text = fh.read(MAX_BUILDFILE + 1)
    except OSError as exc:
        raise ToolError("cannot read %s: %s" % (path, exc.strerror or exc))
    roots = _strings(args, "root")
    search = _strings(args, "search")
    if not roots and not search and not env.get("MKIFS_PATH") and env.get("QNX_TARGET"):
        roots = [env["QNX_TARGET"]]
    opts = Options(search=search, roots=roots, assume_present=set(), external_lib_dirs=[],
                   env=env, no_host=no_host)
    return text, build_image(parse_buildfile(text, path, env), opts)


def call_tool(name: str, args: Dict[str, Any]) -> str:
    """Run one tool and return its text result; raises ToolError on bad input."""
    if not isinstance(args, dict):
        raise ToolError("arguments must be an object")
    if name == "explain":
        rule = args.get("rule")
        r = RULES.get(rule.upper()) if isinstance(rule, str) else None
        if not r:
            raise ToolError("no rule %r; the rules are %s" % (rule, ", ".join(RULES)))
        return "%s (%s): %s\n\n%s" % (rule.upper(), r["severity"], r["title"], r["help"])
    if name == "check":
        _, image = _image(args)
        return format_json(check(image), image)
    if name == "fix":
        text, image = _image(args)
        path = image.buildfile.path
        new, fixed, left, _ = apply_fixes_renumbered(text, path, check(image))
        return json.dumps({
            "diff": unified_diff(text, new, path).encode("utf-8", "replace").decode("utf-8"),
            "fixed": [{"rule": f.rule, "line": f.line, "message": f.message} for f in fixed],
            "need_a_person": [{"rule": f.rule, "severity": f.severity, "line": f.line,
                               "path": f.path, "message": f.message} for f in left],
            "written": False,
        }, indent=2)
    raise ToolError("no tool %r" % name)


def handle(msg: Any) -> Optional[Dict[str, Any]]:
    """Answer one JSON-RPC message; None for a notification."""
    if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0" or not isinstance(msg.get("method"), str):
        return {"jsonrpc": "2.0", "id": msg.get("id") if isinstance(msg, dict) else None,
                "error": {"code": -32600, "message": "invalid request"}}
    method, mid = msg["method"], msg.get("id")
    if "id" not in msg:
        return None  # notifications (initialized, cancelled) need no answer
    params = msg.get("params") or {}

    def ok(result):
        return {"jsonrpc": "2.0", "id": mid, "result": result}

    if method == "initialize":
        return ok({"protocolVersion": PROTOCOL_VERSION, "capabilities": {"tools": {}},
                   "serverInfo": {"name": "ifscheck", "version": __version__}})
    if method == "ping":
        return ok({})
    if method == "tools/list":
        return ok({"tools": TOOLS})
    if method == "tools/call":
        if not isinstance(params, dict):
            return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32602, "message": "params must be an object"}}
        try:
            text, is_error = call_tool(params.get("name"), params.get("arguments") or {}), False
        except ToolError as exc:
            text, is_error = str(exc), True
        except Exception as exc:  # one bad call must not stop the server
            text, is_error = "internal error: %s" % type(exc).__name__, True
        return ok({"content": [{"type": "text", "text": text}], "isError": is_error})
    return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "no method %s" % method}}


def _reply_to(raw: bytes) -> Optional[Dict[str, Any]]:
    try:
        msg = json.loads(raw.decode("utf-8"))
    except (ValueError, RecursionError):  # UnicodeDecodeError is a ValueError
        return {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error"}}
    return handle(msg)


def serve(stdin: Optional[BinaryIO] = None, stdout: Optional[BinaryIO] = None) -> int:
    """Read JSON-RPC lines as UTF-8 bytes and write ASCII JSON lines, whatever the locale
    (a Windows pipe would otherwise be decoded with the ANSI code page)."""
    stdin = stdin if stdin is not None else sys.stdin.buffer
    stdout = stdout if stdout is not None else sys.stdout.buffer
    for raw in stdin:
        if not raw.strip():
            continue
        reply = _reply_to(raw)
        if reply is not None:
            stdout.write(json.dumps(reply).encode("ascii") + b"\n")
            stdout.flush()
    return 0
