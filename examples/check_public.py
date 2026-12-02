"""Check a real, public QNX 8.0 buildfile: QNX's Raspberry Pi 4 hypervisor getting-started image.

    python examples/check_public.py

Downloads the buildfile from QNX's public GitLab project at a fixed commit into a temporary
folder (it is not copied into this repository) and runs `ifscheck --no-host` on its text.
The ELF checks need the SDP and BSP binaries it names, which this project does not use.
"""

import os
import shutil
import subprocess
import sys
import tempfile
import urllib.request

COMMIT = "46431d5f7870357dd3fbc4160a5a47b952f0b8a7"
URL = ("https://gitlab.com/qnx/hypervisor/getting-started/-/raw/%s/rpi4-hypervisor.build" % COMMIT)
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def main() -> int:
    tmp = tempfile.mkdtemp()
    try:
        path = os.path.join(tmp, "rpi4-hypervisor.build")
        with urllib.request.urlopen(URL, timeout=60) as resp, open(path, "wb") as fh:
            fh.write(resp.read())
        with open(path, encoding="utf-8", errors="replace") as fh:
            lines = fh.read().count("\n")
        print("checking %s (%d lines)" % (URL, lines))
        sys.stdout.flush()
        return subprocess.call([sys.executable, "-m", "ifscheck", path, "--no-host"], cwd=ROOT)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
