"""Plant ten common mistakes, one at a time, in a real QNX 8.0 buildfile and see which ifscheck catches.

    python examples/plant_public.py

Downloads QNX's public Raspberry Pi 4 hypervisor getting-started buildfile at a fixed commit (the
same file as check_public.py) into a temporary folder; it is not copied into this repository and
none of its lines are printed. The original is checked first, then ten copies, each with one
mistake planted, are checked with `ifscheck --no-host -f json`. A mistake counts as caught when
the expected rule fires and the original did not report it. Only the text checks run here; the
ELF checks need the SDP and BSP binaries the buildfile names.
"""

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.request

COMMIT = "46431d5f7870357dd3fbc4160a5a47b952f0b8a7"
URL = ("https://gitlab.com/qnx/hypervisor/getting-started/-/raw/%s/rpi4-hypervisor.build" % COMMIT)
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _index(lines, pattern, start=0):
    rx = re.compile(pattern)
    for i in range(start, len(lines)):
        if rx.search(lines[i]):
            return i
    raise LookupError(pattern)


def _delete(pattern):
    def edit(lines):
        del lines[_index(lines, pattern)]
    return edit


def _replace(pattern, old, new):
    def edit(lines):
        i = _index(lines, pattern)
        lines[i] = lines[i].replace(old, new, 1)
    return edit


def _append(pattern, text):
    def edit(lines):
        i = _index(lines, pattern)
        lines[i] = lines[i].rstrip() + text
    return edit


def _duplicate(pattern):
    def edit(lines):
        i = _index(lines, pattern)
        lines.insert(i + 1, lines[i])
    return edit


def _drop_script_end(lines):
    i = _index(lines, r"^\[\+script\]")
    del lines[_index(lines, r"^\}\s*$", i)]


# (what is planted, the rule that should catch it, the edit)
PLANTS = [
    ("the runtime linker file is left out of the image", "IFS020",
     _delete(r"^ldqnx-64\.so\.2=")),
    ("the runtime linker link names a wrong version", "IFS020",
     _replace(r"procmgr_symlink \.\./\.\./proc/boot/ldqnx-64\.so\.2", "ldqnx-64.so.2 ", "ldqnx-64.so.3 ")),
    ("the serial driver is started in the background before the console is reopened", "IFS031",
     _append(r"^\s+devc-ser\w+ ", " &")),
    ("a driver the startup script runs is left out of the image", "IFS030",
     _delete(r"^/sbin/pci-server=")),
    ("the kernel's name is misspelled in the bootstrap", "IFS032",
     _replace(r"procnto-smp-instr", "procnto-smp-instr", "procnto-smp-inst")),
    ("the board's startup program is left out of the bootstrap", "IFS032",
     _delete(r"^\s+startup-\S+")),
    ("the bootstrap names a 32-bit CPU", "IFS014",
     _replace(r"virtual=aarch64le", "aarch64le", "armle-v7")),
    ("an attribute name is mistyped", "IFS040",
     _replace(r"^\[perms=", "[perms=", "[prems=")),
    ("a library line is pasted twice", "IFS003",
     _duplicate(r"^/lib/libc\.so=")),
    ("the startup script's closing brace is deleted", "IFS001",
     _drop_script_end),
]


def check(path):
    out = subprocess.run([sys.executable, "-m", "ifscheck", path, "--no-host", "-f", "json",
                          "--fail-on", "never"], cwd=ROOT, capture_output=True, text=True, check=True)
    return json.loads(out.stdout)["findings"]


def main() -> int:
    tmp = tempfile.mkdtemp()
    try:
        with urllib.request.urlopen(URL, timeout=60) as resp:
            text = resp.read().decode("utf-8", errors="replace")
        print("planting mistakes in %s (%d lines)" % (URL, text.count("\n")))
        path = os.path.join(tmp, "planted.build")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
        base = check(path)
        base_rules = {f["rule"] for f in base}
        print("original: %d finding(s)" % len(base))
        caught = 0
        for n, (what, rule, edit) in enumerate(PLANTS, start=1):
            lines = text.split("\n")
            edit(lines)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("\n".join(lines))
            got = [f for f in check(path) if f["rule"] == rule and rule not in base_rules]
            if got:
                caught += 1
                print("%2d. %s: caught, %s on line %d" % (n, what, rule, got[0]["line"]))
            else:
                print("%2d. %s: MISSED (expected %s)" % (n, what, rule))
        print("%d of %d planted mistakes caught" % (caught, len(PLANTS)))
        return 0 if caught == len(PLANTS) and not base else 1
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
