"""Create the demo staging tree: aarch64 ELF files laid out like a QNX 8.0
target tree, carrying the ELF headers, program interpreter and
DT_NEEDED/DT_SONAME entries ifscheck reads.

    python examples/make_demo.py            # writes examples/out/stage
    python examples/make_demo.py --llvm     # the same tree, compiled with clang and ld.lld
    python examples/make_demo.py OUT        # another folder: new or empty, or made by this script

It refuses a folder that holds other files (say, a real QNX target directory) unless you add --force.

By default the files are synthetic: headers only, written by Python, so the
demo needs nothing but Python. With --llvm each file is real compiled code:
clang compiles a small C source for the target aarch64-unknown-nto-qnx800
(x86_64-pc-nto-qnx800 for the wrong-CPU file, aarch64-unknown-linux-gnu for the
host-toolchain one) and ld.lld links it with the same interpreter, SONAME and
DT_NEEDED entries. No QNX SDP file, header or library is used, so these files
do not run on QNX either: QNX's C library and startup code are not linked in.
"""

import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from ifscheck.fixtures import write_elf  # noqa: E402

MARKER = ".ifscheck-demo-stage"
LDQNX = "/usr/lib/ldqnx-64.so.2"
LINUX_LOADER = "/lib/ld-linux-aarch64.so.1"

# (path under aarch64le/, options); options: soname, needed, interp, machine, mode
FILES = [
    (("boot", "sys", "startup-demo-board"), {}),
    (("boot", "sys", "procnto-smp-instr"), {}),
    (("usr", "lib", "ldqnx-64.so.2"), {"soname": "ldqnx-64.so.2"}),
    (("lib", "libc.so.6"), {"soname": "libc.so.6"}),
    (("lib", "libgcc_s.so.1"), {"soname": "libgcc_s.so.1", "needed": ["libc.so.6"]}),
    (("usr", "lib", "libsensor.so.1"), {"soname": "libsensor.so.1", "needed": ["libc.so.6"]}),
    (("lib", "dll", "devi-demo-touch.so"), {"soname": "devi-demo-touch.so", "needed": ["libc.so.6"]}),
    (("bin", "ksh"), {"interp": LDQNX, "needed": ["libc.so.6"]}),
    (("sbin", "devc-serdemo"), {"interp": LDQNX, "needed": ["libc.so.6"]}),
    (("sbin", "i2c-demo"), {"interp": LDQNX, "needed": ["libc.so.6"]}),  # creates /dev/i2c1
    (("usr", "bin", "sensord"), {"interp": LDQNX,
                                 "needed": ["libsensor.so.1", "libgcc_s.so.1", "libc.so.6"]}),
    (("usr", "bin", "sensorctl"), {"interp": LDQNX, "needed": ["libsensor.so.1", "libc.so.6"]}),
    # Mistakes people really make:
    (("usr", "bin", "logger-hostbuild"), {"interp": LINUX_LOADER,
                                          "needed": ["libc.so.6"]}),  # built with the Linux toolchain
    (("usr", "bin", "telemetry-x86"), {"machine": "x86_64", "interp": LDQNX,
                                       "needed": ["libc.so.6"]}),     # wrong target CPU
]


def _target(opts):
    if opts.get("interp") == LINUX_LOADER:
        return "aarch64-unknown-linux-gnu"
    return "x86_64-pc-nto-qnx800" if opts.get("machine") == "x86_64" else "aarch64-unknown-nto-qnx800"


class LLVM:
    """Compiles and links one demo file with clang and ld.lld."""

    def __init__(self, work):
        self.work = work
        self.clang = shutil.which("clang")
        self.lld = shutil.which("ld.lld")
        if not (self.clang and self.lld):
            raise SystemExit("--llvm needs clang and ld.lld on the PATH (for example: apt install clang lld)")
        self.n = 0

    def _object(self, target, source):
        self.n += 1
        src = os.path.join(self.work, "f%d.c" % self.n)
        obj = src[:-2] + ".o"
        with open(src, "w") as fh:
            fh.write(source)
        # Freestanding, no system headers, compile only: nothing from a QNX SDP (or any C library) is read.
        subprocess.run([self.clang, "--target=" + target, "-O1", "-fPIC", "-ffreestanding", "-nostdinc",
                        "-nostdlib", "-fno-stack-protector", "-c", src, "-o", obj], check=True)
        return obj

    def _stub(self, target, soname):
        """A shared object with this SONAME, linked against so that ld.lld records DT_NEEDED."""
        path = os.path.join(self.work, target, soname)
        if not os.path.exists(path):
            os.makedirs(os.path.dirname(path), exist_ok=True)
            obj = self._object(target, "int stub_%d(void) { return 0; }\n" % self.n)
            subprocess.run([self.lld, "-shared", "-soname", soname, obj, "-o", path], check=True)
        return path

    # ld.lld is given only our own objects and stubs: no -L search path, no system library.
    def build(self, path, name, opts):
        target = _target(opts)
        stubs = [self._stub(target, lib) for lib in opts.get("needed", [])]
        if opts.get("soname"):
            obj = self._object(target, 'const char *demo_name(void) { return "%s"; }\n' % name)
            cmd = ["-shared", "-soname", opts["soname"], obj] + stubs
        elif opts.get("interp"):
            obj = self._object(target, 'int main(void) { static const char n[] = "%s"; return n[0] == 0; }\n' % name)
            cmd = ["-pie", "--dynamic-linker", opts["interp"], "-e", "main", obj] + stubs
        else:  # a bootstrap program: static, no interpreter
            obj = self._object(target, "void _start(void) { for (;;) { } }\n")
            cmd = ["-static", "-e", "_start", obj]
        os.makedirs(os.path.dirname(path), exist_ok=True)
        subprocess.run([self.lld] + cmd + ["-o", path], check=True)
        os.chmod(path, opts.get("mode", 0o755))


def build(stage: str, llvm: bool = False, force: bool = False) -> str:
    if os.path.isdir(stage) and os.listdir(stage) and not os.path.exists(os.path.join(stage, MARKER)) \
            and not force:
        raise SystemExit("make_demo: %s already holds files this script did not write (a real target "
                         "directory?); choose a new folder, or add --force to overwrite" % stage)
    os.makedirs(stage, exist_ok=True)
    with open(os.path.join(stage, MARKER), "w") as fh:
        fh.write("written by examples/make_demo.py; the files here are demo stand-ins, not QNX binaries\n")
    cpu = os.path.join(stage, "aarch64le")

    def p(*parts):
        return os.path.join(cpu, *parts)

    work = tempfile.mkdtemp() if llvm else None
    try:
        cc = LLVM(work) if llvm else None
        for parts, opts in FILES:
            if cc:
                cc.build(p(*parts), parts[-1], opts)
            else:
                write_elf(p(*parts), **opts)
    finally:
        if work:
            shutil.rmtree(work, ignore_errors=True)
    for link, dest in ((p("lib", "libc.so"), "libc.so.6"),
                       (p("usr", "lib", "libsensor.so"), "libsensor.so.1")):
        if os.path.lexists(link):
            os.remove(link)
        # A copy, not a symlink: symlinks need extra rights on Windows. mkifs and
        # ifscheck read the SONAME from the file either way.
        shutil.copyfile(os.path.join(os.path.dirname(link), dest), link)
    os.makedirs(p("usr", "bin"), exist_ok=True)
    with open(p("usr", "bin", "healthcheck.sh"), "w") as fh:
        fh.write("#!/bin/sh\necho ok\n")
    os.chmod(p("usr", "bin", "healthcheck.sh"), 0o755)
    return stage


def main(argv=None) -> int:
    import argparse  # noqa: PLC0415
    ap = argparse.ArgumentParser(prog="make_demo.py", description=__doc__.split("\n\n")[0])
    ap.add_argument("out", nargs="?", default=os.path.join(HERE, "out", "stage"),
                    help="folder to write (default: examples/out/stage)")
    ap.add_argument("--llvm", action="store_true", help="compile the files with clang and ld.lld")
    ap.add_argument("--force", action="store_true", help="write into a folder that holds other files")
    args = ap.parse_args(argv)
    print("wrote", build(args.out, llvm=args.llvm, force=args.force))
    return 0


if __name__ == "__main__":
    sys.exit(main())
