import io
import json
import re
import os
import random
import shutil
import struct
import sys
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)


def example(name):
    """The suite's own copy of an example buildfile (tests/data), so the codelab's
    `fix --write` on examples/ never turns the suite red."""
    return os.path.join(HERE, "data", name)
sys.path.insert(0, ROOT)

from ifscheck import cli  # noqa: E402
from ifscheck.buildfile import parse_buildfile  # noqa: E402
from ifscheck.elf import ElfError, parse_elf  # noqa: E402
from ifscheck.fix import apply_fixes  # noqa: E402
from ifscheck.fixtures import make_elf, write_elf  # noqa: E402
from ifscheck.image import Options, build_image  # noqa: E402
from ifscheck.report import deps_tree, format_sarif, format_size, size_report  # noqa: E402
from ifscheck import rules as rules_mod  # noqa: E402
from ifscheck.rules import check  # noqa: E402
from unittest import mock  # noqa: E402

LDQNX = "/usr/lib/ldqnx-64.so.2"

BOOT = """[virtual=aarch64le,raw] .bootstrap = {
    startup-board
    PATH=/proc/boot procnto-smp-instr
}
"""


class Stage:
    """A temporary host tree with synthetic ELF files."""

    def __init__(self):
        self.dir = tempfile.mkdtemp(prefix="ifscheck-")

    def elf(self, name, mode=0o755, **kw):
        return write_elf(os.path.join(self.dir, name), mode=mode, **kw)

    def text(self, name, content, mode=0o644):
        path = os.path.join(self.dir, name)
        with open(path, "w") as fh:
            fh.write(content)
        os.chmod(path, mode)
        return path

    def basics(self):
        self.elf("startup-board")
        self.elf("procnto-smp-instr")
        self.elf("ldqnx-64.so.2", soname="ldqnx-64.so.2")
        self.elf("libc.so.6", soname="libc.so.6")
        os.symlink("libc.so.6", os.path.join(self.dir, "libc.so"))
        self.elf("ksh", interp=LDQNX, needed=["libc.so.6"])
        return self

    def cleanup(self):
        shutil.rmtree(self.dir, ignore_errors=True)


def clang_targets_qnx800():
    """clang and ld.lld on PATH, and a clang new enough to know aarch64-unknown-nto-qnx800."""
    clang = shutil.which("clang")
    if not (clang and shutil.which("ld.lld")):
        return False
    r = subprocess.run([clang, "--target=aarch64-unknown-nto-qnx800", "-fsyntax-only", "-x", "c", "-"],
                       input=b"", capture_output=True, timeout=60)
    return r.returncode == 0


def run_check(text, stage=None, **opts):
    bf = parse_buildfile(text, os.path.join(stage.dir if stage else ROOT, "test.build"), env={})
    o = Options(search=[stage.dir] if stage else [], env={}, **opts)
    img = build_image(bf, o)
    return check(img), img


def rules_of(findings):
    return sorted(f.rule for f in findings)


GOOD = BOOT + """[+script] .script = {
    [+session] ksh &
}
/usr/lib/ldqnx-64.so.2=ldqnx-64.so.2
libc.so
ksh
"""


class ElfTests(unittest.TestCase):
    def test_reads_interp_needed_soname(self):
        data = make_elf(interp=LDQNX, needed=["libc.so.6", "libm.so.3"], runpath="/opt/lib:/x")
        e = parse_elf(data)
        self.assertEqual((e.bits, e.machine_name, e.little_endian), (64, "aarch64", True))
        self.assertEqual(e.interp, LDQNX)
        self.assertEqual(e.needed, ["libc.so.6", "libm.so.3"])
        self.assertEqual(e.rpath, ["/opt/lib", "/x"])
        self.assertTrue(e.is_executable)
        self.assertFalse(e.is_shared_library)

    def test_shared_library(self):
        e = parse_elf(make_elf(soname="libfoo.so.1", needed=["libc.so.6"]))
        self.assertEqual(e.soname, "libfoo.so.1")
        self.assertTrue(e.is_shared_library)

    def test_32bit_and_big_endian(self):
        e = parse_elf(make_elf(machine="arm", bits=32, interp="/usr/lib/ldqnx.so.2", needed=["libc.so.5"]))
        self.assertEqual((e.bits, e.machine_name, e.needed), (32, "arm", ["libc.so.5"]))
        e = parse_elf(make_elf(machine="aarch64", little=False, soname="libbe.so.1"))
        self.assertFalse(e.little_endian)
        self.assertEqual(e.soname, "libbe.so.1")

    def test_static_executable(self):
        e = parse_elf(make_elf())
        self.assertTrue(e.is_executable)
        self.assertEqual(e.needed, [])

    def test_rejects_garbage(self):
        for bad in (b"", b"\x7fEL", b"\x7fELF\x03\x01" + b"\0" * 60, b"MZ" + b"\0" * 100):
            with self.assertRaises(ElfError):
                parse_elf(bad)

    def test_truncation_never_crashes(self):
        data = make_elf(interp=LDQNX, needed=["libc.so.6"])
        for n in range(len(data)):
            try:
                parse_elf(data[:n])
            except ElfError:
                pass

    def test_random_corruption_never_crashes(self):
        rnd = random.Random(1234)
        base = bytearray(make_elf(interp=LDQNX, needed=["liba.so.1", "libb.so.2"], soname="x.so"))
        for _ in range(3000):
            data = bytearray(base)
            for _ in range(rnd.randint(1, 8)):
                data[rnd.randrange(len(data))] = rnd.randrange(256)
            try:
                parse_elf(bytes(data))
            except ElfError:
                pass

    def test_needed_strings_are_capped(self):
        # Many DT_NEEDED entries pointing at one long string must not blow up memory.
        e = parse_elf(make_elf(needed=["x" * 4000]))
        self.assertEqual(len(e.needed[0]), 4000)
        with self.assertRaises(ElfError):
            parse_elf(make_elf(needed=["x" * 5000]))
        with self.assertRaises(ElfError):
            parse_elf(make_elf(needed=["lib%d.so" % i for i in range(4097)]))

    def test_huge_table_counts_rejected(self):
        data = bytearray(make_elf(interp=LDQNX))
        struct.pack_into("<H", data, 56, 0xFFFF)  # e_phnum
        with self.assertRaises(ElfError):
            parse_elf(bytes(data))


class BuildfileTests(unittest.TestCase):
    def test_entries_and_targets(self):
        bf = parse_buildfile("""
# comment
[uid=0 gid=0]
libc.so
/usr/lib/ldqnx-64.so.2=ldqnx-64.so.2
[prefix=usr/bin] tool = host/tool   # trailing comment
[type=link] /bin/sh=/proc/boot/ksh
[type=dir] /tmp
""", "x.build", env={})
        self.assertEqual(bf.diagnostics, [])
        t = {e.target: e for e in bf.entries}
        self.assertEqual(sorted(t), ["/bin/sh", "/proc/boot/libc.so", "/tmp", "/usr/bin/tool",
                                     "/usr/lib/ldqnx-64.so.2"])
        self.assertEqual(t["/usr/bin/tool"].host, "host/tool")
        self.assertTrue(t["/usr/bin/tool"].host_given)
        self.assertEqual(t["/bin/sh"].kind, "link")
        self.assertEqual(t["/bin/sh"].link_target, "/proc/boot/ksh")
        self.assertEqual(t["/tmp"].kind, "dir")
        self.assertEqual(t["/proc/boot/libc.so"].attrs["uid"], "0")

    def test_standalone_attributes_are_sticky_line_attributes_are_not(self):
        bf = parse_buildfile("[perms=0700]\na\n[perms=0644] b\nc\n", "x", env={})
        perms = {e.name: e.attrs.get("perms") for e in bf.entries}
        self.assertEqual(perms, {"a": "0700", "b": "0644", "c": "0700"})

    def test_inline_files(self):
        bf = parse_buildfile("""[+script] .script = {
    display_msg hi   # a comment inside
    echo ${HOME}
}
/etc/one = { single line }
""", "x", env={})
        script, one = bf.entries
        self.assertEqual(script.kind, "inline")
        self.assertTrue(script.is_script)
        self.assertEqual(script.content_line, 2)
        self.assertIn("${HOME}", script.content)
        self.assertEqual(one.content.strip(), "single line")

    def test_unterminated_inline_and_bad_groups(self):
        bf = parse_buildfile(".script = {\n  x\n", "x", env={})
        self.assertEqual([d.rule for d in bf.diagnostics], ["IFS001"])
        bf = parse_buildfile("[perms=0755 foo\n", "x", env={})
        self.assertEqual([d.rule for d in bf.diagnostics], ["IFS001"])
        bf = parse_buildfile("[type=link] /a\n", "x", env={})
        self.assertEqual([d.rule for d in bf.diagnostics], ["IFS001"])

    def test_variables(self):
        bf = parse_buildfile("a=${STAGE}/bin/a\nb=$MISSING/b\n", "x", env={"STAGE": "/s"})
        a, b = bf.entries
        self.assertEqual(a.host, "/s/bin/a")
        self.assertEqual(b.unresolved_vars, ["MISSING"])

    def test_quoted_paths(self):
        bf = parse_buildfile('"/opt/my app"="host dir/app"\n[search="/a:/b"] x\n', "x", env={})
        self.assertEqual(bf.entries[0].target, "/opt/my app")
        self.assertEqual(bf.entries[0].host, "host dir/app")
        self.assertEqual(bf.entries[1].attrs["search"], "/a:/b")

    def test_suppression_comment(self):
        bf = parse_buildfile("a  # ifscheck: ignore IFS002\nb # ifscheck: ignore\n", "x", env={})
        self.assertTrue(bf.suppressed("IFS002", 1))
        self.assertFalse(bf.suppressed("IFS010", 1))
        self.assertTrue(bf.suppressed("IFS010", 2))


class RuleTests(unittest.TestCase):
    def setUp(self):
        self.s = Stage().basics()

    def tearDown(self):
        self.s.cleanup()

    def test_clean_image_has_no_findings(self):
        findings, _ = run_check(GOOD, self.s)
        self.assertEqual(findings, [])

    def test_soname_link_from_unversioned_name(self):
        # libc.so on the host is a link to libc.so.6; mkifs stores it under its SONAME.
        _, img = run_check(GOOD, self.s)
        self.assertTrue(img.has_path("/proc/boot/libc.so.6"))
        self.assertIn("/proc/boot/libc.so.6", deps_tree(img, "ksh"))

    def test_autolink_off_breaks_soname(self):
        findings, _ = run_check(GOOD.replace("libc.so\n", "[-autolink] libc.so\n"), self.s)
        self.assertEqual(rules_of(findings), ["IFS010"])

    def test_missing_library(self):
        self.s.elf("app", interp=LDQNX, needed=["libc.so.6", "libfoo.so.2"])
        findings, _ = run_check(GOOD + "app\n", self.s)
        self.assertEqual(rules_of(findings), ["IFS010"])
        self.assertIn("libfoo.so.2", findings[0].message)

    def test_missing_library_found_on_host_gives_hint(self):
        self.s.elf("app", interp=LDQNX, needed=["libfoo.so.2"])
        self.s.elf("libfoo.so.2", soname="libfoo.so.2")
        findings, _ = run_check(GOOD + "app\n", self.s)
        self.assertEqual(rules_of(findings), ["IFS010"])
        self.assertIn("found on the host", findings[0].hint)

    def test_autoso_add_downgrades_to_note(self):
        self.s.elf("app", interp=LDQNX, needed=["libfoo.so.2"])
        self.s.elf("libfoo.so.2", soname="libfoo.so.2")
        findings, _ = run_check(GOOD + "[autoso=add] app\n", self.s)
        self.assertEqual([(f.rule, f.severity) for f in findings], [("IFS010", "note")])

    def test_assume_present_and_external_dirs(self):
        self.s.elf("app", interp=LDQNX, needed=["libfoo.so.2", "libbar.so.1"])
        ext = tempfile.mkdtemp()
        try:
            write_elf(os.path.join(ext, "libbar.so.1"), soname="libbar.so.1")
            findings, _ = run_check(GOOD + "app\n", self.s, assume_present={"libfoo.so.2"},
                                    external_lib_dirs=[ext])
            self.assertEqual(findings, [])
        finally:
            shutil.rmtree(ext)

    def test_missing_runtime_linker(self):
        findings, _ = run_check(GOOD.replace("/usr/lib/ldqnx-64.so.2=ldqnx-64.so.2\n", ""), self.s)
        self.assertEqual(rules_of(findings), ["IFS011"])
        self.assertIn("/usr/lib/ldqnx-64.so.2=ldqnx-64.so.2", findings[0].hint)

    def test_linux_binary(self):
        self.s.elf("tool", interp="/lib/ld-linux-aarch64.so.1", needed=["libc.so.6"])
        findings, _ = run_check(GOOD + "tool\n", self.s)
        self.assertEqual(rules_of(findings), ["IFS012"])

    def test_wrong_architecture_and_32bit(self):
        self.s.elf("x86tool", machine="x86_64", interp=LDQNX, needed=["libc.so.6"])
        self.s.elf("armtool", machine="arm", bits=32)
        self.s.elf("betool", little=False)
        findings, _ = run_check(GOOD + "x86tool\narmtool\nbetool\n", self.s)
        self.assertEqual(rules_of(findings), ["IFS013", "IFS013", "IFS014"])

    def test_32bit_virtual(self):
        findings, _ = run_check(GOOD.replace("aarch64le", "armle-v7"), self.s)
        self.assertIn("IFS014", rules_of(findings))
        # the 64-bit aarch64 binaries no longer match the CPU
        self.assertIn("IFS013", rules_of(findings))

    def test_x86_64_image(self):
        s = Stage()
        try:
            for n in ("startup-board", "procnto-smp-instr"):
                s.elf(n, machine="x86_64")
            s.elf("ldqnx-64.so.2", machine="x86_64", soname="ldqnx-64.so.2")
            s.elf("libc.so.6", machine="x86_64", soname="libc.so.6")
            os.symlink("libc.so.6", os.path.join(s.dir, "libc.so"))
            s.elf("ksh", machine="x86_64", interp=LDQNX, needed=["libc.so.6"])
            findings, _ = run_check(GOOD.replace("aarch64le,raw", "x86_64,multiboot"), s)
            self.assertEqual(findings, [])
        finally:
            s.cleanup()

    def test_permissions(self):
        self.s.elf("app", interp=LDQNX, needed=["libc.so.6"])
        self.s.elf("app2", interp=LDQNX, needed=["libc.so.6"], mode=0o644)
        findings, _ = run_check(GOOD + "[perms=0644] app\napp2\n[perms=0755] app3=app2\n", self.s)
        # a Windows host has no mode bits, so app2's 0644 there is not seen (mkifs guesses 0755)
        self.assertEqual(rules_of(findings), ["IFS015"] * (2 if rules_mod.host_has_modes() else 1))
        # a library without x bits is fine
        findings, _ = run_check(GOOD + "[perms=0644] libc.so.6\n", self.s)
        self.assertNotIn("IFS015", rules_of(findings))

    def test_damaged_elf_and_shebang(self):
        with open(os.path.join(self.s.dir, "broken"), "wb") as fh:
            fh.write(b"\x7fELF\x02\x01\x01" + b"\0" * 9 + b"\xff" * 48)
        self.s.text("run.sh", "#!/bin/sh\necho hi\n", 0o755)
        findings, _ = run_check(GOOD + "broken\nrun.sh\n", self.s)
        self.assertEqual(rules_of(findings), ["IFS016", "IFS017"])
        findings, _ = run_check(GOOD + "run.sh\n[type=link] /bin/sh=/proc/boot/ksh\n", self.s)
        self.assertEqual(findings, [])

    def test_host_file_missing(self):
        findings, _ = run_check(GOOD + "nothere\n[+optional] maybe\nv=${NOPE}/x\n", self.s)
        self.assertEqual([(f.rule, f.severity) for f in findings],
                         [("IFS002", "error"), ("IFS002", "note"), ("IFS002", "error")])
        self.assertIn("$NOPE", findings[2].hint)

    def test_no_host_mode_skips_host_checks(self):
        findings, _ = run_check(GOOD + "nothere\n", None, no_host=True)
        self.assertEqual(findings, [])

    def test_duplicates(self):
        findings, _ = run_check(GOOD + "/proc/boot/ksh=ksh\n", self.s)
        self.assertEqual(rules_of(findings), ["IFS003"])

    def test_links(self):
        findings, _ = run_check(GOOD + "[type=link] /bin/sh=/proc/boot/kshh\n"
                                       "[type=link] /x/self=/x/self\n"
                                       "[type=link] /dev/shm=/dev/shmem\n"
                                       "[type=link] /proc/boot/sh=ksh\n", self.s)
        self.assertEqual(rules_of(findings), ["IFS020", "IFS020"])

    def test_bootstrap_checks(self):
        no_kernel = GOOD.replace("PATH=/proc/boot procnto-smp-instr", "")
        self.assertIn("IFS032", rules_of(run_check(no_kernel, self.s)[0]))
        no_script = BOOT + "/usr/lib/ldqnx-64.so.2=ldqnx-64.so.2\nlibc.so\n"
        self.assertEqual(rules_of(run_check(no_script, self.s)[0]), ["IFS033"])
        no_boot = "[+script] .script = {\n ksh\n}\nksh\nlibc.so\n/usr/lib/ldqnx-64.so.2=ldqnx-64.so.2\n"
        self.assertEqual(rules_of(run_check(no_boot, self.s)[0]), ["IFS032"])
        missing_boot_host = GOOD.replace("startup-board", "startup-other")
        self.assertEqual(rules_of(run_check(missing_boot_host, self.s)[0]), ["IFS002"])

    def test_script_commands(self):
        text = GOOD.replace("[+session] ksh &", """display_msg hello
    procmgr_symlink /proc/boot/ksh /bin/sh
    nothere -v &
    PATH=/proc/boot:/mnt/bin later-tool &
    /proc/boot/ksh -c true
    /proc/boot/gone
    /mnt/bin/other
    ksh""")
        findings, _ = run_check(text, self.s)
        got = [(f.rule, f.severity, f.line) for f in findings]
        self.assertEqual(got, [("IFS030", "error", 8), ("IFS030", "warning", 9),
                               ("IFS030", "error", 11)])

    def test_device_waits(self):
        text = GOOD.replace("[+session] ksh &", """devc-ser -e &
    reopen /dev/ser1
    ksh -c true /dev/null
    waitfor /dev/sd0
    ksh /dev/sd0t177
    ksh /dev/hd0""")
        self.s.elf("devc-ser", interp=LDQNX, needed=["libc.so.6"])
        findings, _ = run_check(text + "devc-ser\n", self.s)
        # /dev/sd0t177 is a partition of the waited /dev/sd0; /dev/hd0 is not waited for
        self.assertEqual([(f.rule, f.line) for f in findings], [("IFS031", 7), ("IFS031", 11)])

    def test_foreground_driver_does_not_race(self):
        text = GOOD.replace("[+session] ksh &", "devc-ser -e\n    reopen /dev/ser1\n    [+session] ksh &")
        self.s.elf("devc-ser", interp=LDQNX, needed=["libc.so.6"])
        self.assertEqual(run_check(text + "devc-ser\n", self.s)[0], [])
        # another driver in the background first still leaves /dev/ser1 ready
        self.assertEqual(run_check(text.replace("devc-ser -e\n", "ksh &\n    devc-ser -e\n")
                                   + "devc-ser\n", self.s)[0], [])
        text = text.replace("devc-ser -e\n", "devc-ser -e &\n")
        self.assertEqual([f.rule for f in run_check(text + "devc-ser\n", self.s)[0]], ["IFS031"])

    def test_waitfor_disk_covers_its_partitions(self):
        text = GOOD.replace("[+session] ksh &", """devb-sdmmc &
    waitfor /dev/hd0
    ksh /dev/hd0t177
    ksh /dev/hd0t178.1
    ksh /dev/hd01""")
        self.s.elf("devb-sdmmc", interp=LDQNX, needed=["libc.so.6"])
        findings, _ = run_check(text + "devb-sdmmc\n", self.s)
        # hd01 is another disk, not a partition of hd0
        self.assertEqual([(f.rule, f.line) for f in findings], [("IFS031", 10)])

    def test_pty_driver_does_not_make_serial_ready(self):
        text = GOOD.replace("[+session] ksh &", "devc-ser -e &\n    devc-pty\n    reopen /dev/ser1\n    [+session] ksh &")
        self.s.elf("devc-ser", interp=LDQNX, needed=["libc.so.6"])
        self.s.elf("devc-pty", interp=LDQNX, needed=["libc.so.6"])
        findings, _ = run_check(text + "devc-ser\ndevc-pty\n", self.s)
        self.assertEqual([(f.rule, f.line) for f in findings], [("IFS031", 8)])

    def test_misspelled_kernel(self):
        text = GOOD.replace("procnto-smp-instr", "procnto-smp-inst")
        findings, _ = run_check(text, self.s, no_host=True)
        self.assertEqual([(f.rule, f.line) for f in findings], [("IFS032", 3)])
        self.assertEqual(findings[0].hint, "did you mean procnto-smp-instr?")

    def test_reopen_after_waitfor_ok(self):
        text = GOOD.replace("[+session] ksh &", "ksh &\n    waitfor /dev/ser1 5\n    reopen /dev/ser1")
        self.assertEqual(run_check(text, self.s)[0], [])

    def test_windows_host_guesses_execute_bits(self):
        # Windows reports no x bits; mkifs there sets them for ELF executables.
        self.s.elf("app", interp=LDQNX, needed=["libc.so.6"], mode=0o644)
        with mock.patch.object(rules_mod, "host_has_modes", return_value=False):
            findings, _ = run_check(GOOD + "app\n", self.s)
            self.assertEqual(findings, [])
            findings, _ = run_check(GOOD + "[perms=0644] app\n", self.s)
            self.assertEqual(rules_of(findings), ["IFS015"])
        if rules_mod.host_has_modes():
            findings, _ = run_check(GOOD + "app\n", self.s)
            self.assertEqual(rules_of(findings), ["IFS015"])

    def test_procmgr_symlink_provides_paths(self):
        text = GOOD.replace("/usr/lib/ldqnx-64.so.2=ldqnx-64.so.2\n", "ldqnx-64.so.2\n").replace(
            "[+session] ksh &",
            "procmgr_symlink ../../proc/boot/ldqnx-64.so.2 /usr/lib/ldqnx-64.so.2\n"
            "    procmgr_symlink /proc/boot/ksh /bin/sh\n    /bin/sh -c true\n    [+session] ksh &")
        self.s.text("run.sh", "#!/bin/sh\necho hi\n", 0o755)
        findings, img = run_check(text + "run.sh\n", self.s)
        self.assertEqual(findings, [])
        self.assertTrue(img.has_path("/usr/lib/ldqnx-64.so.2"))
        self.assertIn("[interp /usr/lib/ldqnx-64.so.2]", deps_tree(img, "ksh"))

    def test_procmgr_symlink_to_a_missing_boot_file(self):
        text = GOOD.replace("/usr/lib/ldqnx-64.so.2=ldqnx-64.so.2\n", "").replace(
            "[+session] ksh &",
            "procmgr_symlink ../../proc/boot/ldqnx-64.so.2 /usr/lib/ldqnx-64.so.2\n    [+session] ksh &")
        findings, _ = run_check(text, self.s)
        got = [(f.rule, f.line) for f in findings]
        self.assertIn(("IFS020", 6), got)
        f020 = [f for f in findings if f.rule == "IFS020"][0]
        self.assertIn("/proc/boot/ldqnx-64.so.2", f020.message)
        self.assertEqual(f020.severity, "error")

    def test_library_fix_goes_with_the_libraries(self):
        self.s.elf("libfoo.so.2", soname="libfoo.so.2")
        self.s.elf("app", interp=LDQNX, needed=["libc.so.6", "libfoo.so.2"])
        findings, _ = run_check(GOOD + "app\n", self.s)
        f010 = [f for f in findings if f.rule == "IFS010"][0]
        self.assertEqual(f010.line, 11)       # reported on the binary that needs it
        self.assertEqual(f010.fix.line, 8)    # inserted with the libraries (runtime linker line)

    def test_links_to_directories_are_followed(self):
        base = GOOD.replace("/usr/lib/ldqnx-64.so.2=ldqnx-64.so.2\n", "ldqnx-64.so.2\n")
        findings, _ = run_check(base + "[type=link] /usr/lib=/proc/boot\n", self.s)
        self.assertEqual(findings, [])
        text = base.replace("[+session] ksh &", "procmgr_symlink ../../proc/boot /usr/lib\n    [+session] ksh &")
        findings, _ = run_check(text, self.s)
        self.assertEqual(findings, [])
        # a link loop ends and still reports the missing linker
        findings, _ = run_check(base + "[type=link] /usr/lib=/usr/lib2\n[type=link] /usr/lib2=/usr/lib\n",
                                self.s)
        self.assertEqual(rules_of(findings), ["IFS011"])

    def test_autoso_on_any_user_counts(self):
        self.s.elf("a1", interp=LDQNX, needed=["libfoo.so.2"])
        self.s.elf("a2", interp=LDQNX, needed=["libfoo.so.2"])
        self.s.elf("libfoo.so.2", soname="libfoo.so.2")
        findings, _ = run_check(GOOD + "a1\n[autoso=add] a2\n", self.s)
        self.assertEqual([(f.rule, f.severity) for f in findings], [("IFS010", "note")])

    def test_no_host_soname_link_is_not_dangling(self):
        text = GOOD.replace("/usr/lib/ldqnx-64.so.2=ldqnx-64.so.2\n", "") + \
            "[type=link] /usr/lib/ldqnx-64.so.2=/proc/boot/libc.so.6\n" \
            "[type=link] /bin/x=/proc/boot/libc.so.6x\n"
        findings, _ = run_check(text, None, no_host=True)
        self.assertEqual([(f.rule, f.line) for f in findings], [("IFS020", 11)])

    def test_attribute_typos(self):
        findings, _ = run_check(GOOD + "[prem=0755 +keeplink uid=0 +autoso] /etc/x = { y }\n", self.s)
        msgs = [f.message for f in findings]
        self.assertEqual(rules_of(findings), ["IFS040", "IFS040"])
        self.assertTrue(any("'perms'" in m for m in msgs))
        self.assertTrue(any("'keeplinked'" in m for m in msgs))

    def test_suppression(self):
        self.s.elf("app", interp=LDQNX, needed=["libnope.so.1"])
        findings, _ = run_check(GOOD + "app   # ifscheck: ignore IFS010\n", self.s)
        self.assertEqual(findings, [])

    def test_search_attribute_and_root_layout(self):
        root = tempfile.mkdtemp()
        try:
            write_elf(os.path.join(root, "aarch64le", "usr", "bin", "sensord"), interp=LDQNX,
                      needed=["libc.so.6"])
            text = GOOD + "sensord\n"
            findings, _ = run_check(text, self.s)
            self.assertEqual(rules_of(findings), ["IFS002"])
            bf = parse_buildfile(text, os.path.join(self.s.dir, "t.build"), env={})
            img = build_image(bf, Options(search=[self.s.dir], roots=[root], env={}))
            self.assertEqual(check(img), [])
            bf = parse_buildfile("[search=%s/aarch64le/usr/bin] sensord\n" % root.replace(os.sep, "/") + GOOD,
                                 os.path.join(self.s.dir, "t.build"), env={})
            img = build_image(bf, Options(search=[self.s.dir], env={}))
            self.assertEqual(check(img), [])
        finally:
            shutil.rmtree(root)

    def test_size_and_unused(self):
        self.s.elf("libunused.so.1", soname="libunused.so.1")
        _, img = run_check(GOOD + "libunused.so.1\n", self.s)
        rep = size_report(img)
        self.assertEqual([t for t, _ in rep["unreferenced_libraries"]], ["/proc/boot/libunused.so.1"])
        self.assertGreater(rep["total"], 0)

    def test_size_prints_none_when_no_unreferenced_library(self):
        _, img = run_check(GOOD, self.s)
        out = format_size(size_report(img))
        self.assertIn("Libraries no binary lists in DT_NEEDED: none", out)

    def test_empty_and_comment_only_buildfile_is_an_error(self):
        for text in ("", "\n\n", "# nothing here\n\n  # still nothing\n"):
            findings, _ = run_check(text, self.s)
            self.assertEqual([(f.rule, f.severity, f.line) for f in findings],
                             [("IFS001", "error", 1)], repr(text))
            self.assertIn("defines nothing", findings[0].message)


class CliTests(unittest.TestCase):
    def setUp(self):
        self.s = Stage().basics()
        self.build = self.s.text("img.build", GOOD)
        self.bad = self.s.text("bad.build", GOOD.replace("/usr/lib/ldqnx-64.so.2=ldqnx-64.so.2\n", ""))

    def tearDown(self):
        self.s.cleanup()

    def run_cli(self, *argv):
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = cli.main(list(argv))
        return code, buf.getvalue()

    def test_exit_codes(self):
        self.assertEqual(self.run_cli(self.build, "-s", self.s.dir)[0], 0)
        self.assertEqual(self.run_cli(self.bad, "-s", self.s.dir)[0], 1)
        self.assertEqual(self.run_cli("check", self.bad, "-s", self.s.dir, "--fail-on", "never")[0], 0)
        self.assertEqual(self.run_cli("check", self.bad, "-s", self.s.dir, "--disable", "IFS011")[0], 0)

    def test_json_and_sarif(self):
        code, out = self.run_cli("check", self.bad, "-s", self.s.dir, "-f", "json")
        doc = json.loads(out)
        self.assertEqual(doc["summary"]["error"], 1)
        self.assertEqual(doc["findings"][0]["rule"], "IFS011")
        code, out = self.run_cli("check", self.bad, "-s", self.s.dir, "-f", "sarif")
        sarif = json.loads(out)
        run = sarif["runs"][0]
        self.assertEqual(sarif["version"], "2.1.0")
        ids = {r["id"] for r in run["tool"]["driver"]["rules"]}
        self.assertIn("IFS011", ids)
        self.assertEqual(run["results"][0]["level"], "error")
        self.assertGreaterEqual(run["results"][0]["locations"][0]["physicalLocation"]["region"]["startLine"], 1)
        names = {r["id"]: r["name"] for r in run["tool"]["driver"]["rules"]}
        self.assertEqual(names["IFS001"], "BuildfileSyntaxError")

    def test_messages_never_carry_raw_control_bytes(self):
        path = os.path.join(self.s.dir, "junk.build")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("[virtual=aarch64le] .bootstrap = {\n startup-x\n procnto-smp-instr\n}\n"
                     "a\x1b[31m=x\na\x1b[31m=x\n")
        code, out = self.run_cli("check", path, "--no-host")
        self.assertIn("IFS003", out)
        self.assertNotIn("\x1b", out)
        self.assertIn("\\x1b", out)

    def test_gcc_format(self):
        _, out = self.run_cli("check", self.bad, "-s", self.s.dir, "-f", "gcc")
        self.assertRegex(out.strip(), r"^.+bad\.build:\d+:1: error: .+ \[IFS011\]$")

    def test_output_file(self):
        out_path = os.path.join(self.s.dir, "r.sarif")
        code, _ = self.run_cli("check", self.bad, "-s", self.s.dir, "-f", "sarif", "-o", out_path)
        self.assertEqual(code, 1)
        with open(out_path) as fh:
            json.load(fh)

    def test_deps_size_rules_explain(self):
        code, out = self.run_cli("deps", self.build, "-s", self.s.dir)
        self.assertIn("libc.so.6 => /proc/boot/libc.so.6", out)
        code, out = self.run_cli("deps", self.build, "-s", self.s.dir, "--dot")
        self.assertIn('"ksh" -> "libc.so.6"', out)
        code, out = self.run_cli("size", self.build, "-s", self.s.dir, "--json")
        self.assertIn("total", json.loads(out))
        code, out = self.run_cli("rules")
        self.assertIn("IFS010", out)
        code, out = self.run_cli("explain", "ifs011")
        self.assertIn("runtime linker", out.lower())
        self.assertEqual(self.run_cli("explain", "IFS999")[0], 2)

    def test_report_unused(self):
        self.s.elf("libunused.so.1", soname="libunused.so.1")
        path = self.s.text("u.build", GOOD + "libunused.so.1\n")
        code, out = self.run_cli("check", path, "-s", self.s.dir, "--report-unused")
        self.assertEqual(code, 0)
        self.assertIn("IFS050", out)

    def test_defines(self):
        path = self.s.text("d.build", GOOD + "app=${BIN}/ksh\n")
        self.assertEqual(self.run_cli(path, "-s", self.s.dir, "-D", "BIN=" + self.s.dir)[0], 0)

    def test_missing_buildfile_is_a_usage_error(self):
        with self.assertRaises(SystemExit) as cm:
            self.run_cli(os.path.join(self.s.dir, "nope.build"))
        self.assertEqual(cm.exception.code, 2)

    def test_qnx_target_is_the_default_root(self):
        root = tempfile.mkdtemp()
        try:
            write_elf(os.path.join(root, "aarch64le", "usr", "bin", "sensord"), interp=LDQNX,
                      needed=["libc.so.6"])
            path = self.s.text("q.build", GOOD + "sensord\n")
            with mock.patch.dict(os.environ, {"QNX_TARGET": root}):
                code, out = self.run_cli(path, "-s", self.s.dir)
            self.assertEqual(code, 1)  # -s given: QNX_TARGET is not added
            with mock.patch.dict(os.environ, {"QNX_TARGET": root}):
                code, out = self.run_cli(path, "-r", self.s.dir)
            self.assertEqual(code, 1)  # -r given: same
            stage_copy = os.path.join(root, "aarch64le", "boot", "sys")
            os.makedirs(stage_copy)
            for n in os.listdir(self.s.dir):
                src = os.path.join(self.s.dir, n)
                if os.path.isfile(src):
                    shutil.copy(src, os.path.join(stage_copy, n))
            with mock.patch.dict(os.environ, {"QNX_TARGET": root}):
                code, out = self.run_cli(path)
            self.assertEqual(code, 0, out)
        finally:
            shutil.rmtree(root)


class DemoTests(unittest.TestCase):
    """The examples shown in the README, the codelab and the video."""

    @classmethod
    def setUpClass(cls):
        sys.path.insert(0, os.path.join(ROOT, "examples"))
        import make_demo  # noqa: PLC0415
        cls.tmp = tempfile.mkdtemp()
        cls.stage = make_demo.build(os.path.join(cls.tmp, "stage"))

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def _check(self, name):
        path = example(name)
        with open(path) as fh:
            bf = parse_buildfile(fh.read(), path, env={})
        return check(build_image(bf, Options(roots=[self.stage], env={})))

    def test_broken_demo_finds_every_planted_mistake(self):
        self.assertEqual(rules_of(self._check("broken.build")),
                         sorted(["IFS010", "IFS011", "IFS012", "IFS013", "IFS015", "IFS020",
                                 "IFS030", "IFS031", "IFS031", "IFS040"]))

    def test_examples_match_the_suites_copies(self):
        for name in ("broken.build", "fixed.build"):
            with open(os.path.join(ROOT, "examples", name), "rb") as a, open(example(name), "rb") as b:
                if a.read().replace(b"\r\n", b"\n") != b.read().replace(b"\r\n", b"\n"):
                    self.skipTest("examples/%s was edited (the codelab's fix --write?); "
                                  "the suite uses tests/data/%s" % (name, name))

    def test_demo_stage_has_no_symlinks(self):
        for dirpath, _dirs, files in os.walk(self.stage):
            for f in files:
                self.assertFalse(os.path.islink(os.path.join(dirpath, f)), f)

    def test_fixed_demo_is_clean(self):
        self.assertEqual(self._check("fixed.build"), [])

    def test_sarif_of_demo(self):
        sarif = json.loads(format_sarif(self._check("broken.build")))
        self.assertEqual(len(sarif["runs"][0]["results"]), 10)

    @unittest.skipUnless(clang_targets_qnx800(), "needs clang with the nto-qnx800 target and ld.lld")
    def test_llvm_built_demo_gives_the_same_findings(self):
        import make_demo  # noqa: PLC0415
        real = make_demo.build(os.path.join(self.tmp, "llvm"), llvm=True)

        def findings(stage, name):
            path = example(name)
            with open(path) as fh:
                bf = parse_buildfile(fh.read(), path, env={})
            return [(f.rule, f.line, f.message) for f in check(build_image(bf, Options(roots=[stage], env={})))]

        for name in ("broken.build", "fixed.build"):
            self.assertEqual(findings(real, name), findings(self.stage, name), name)
        with open(os.path.join(real, "aarch64le", "usr", "bin", "sensord"), "rb") as fh:
            sensord = parse_elf(fh.read())
        self.assertEqual(sensord.interp, "/usr/lib/ldqnx-64.so.2")
        self.assertEqual(sensord.needed, ["libsensor.so.1", "libgcc_s.so.1", "libc.so.6"])
        self.assertGreater(os.path.getsize(os.path.join(real, "aarch64le", "usr", "bin", "sensord")), 1000)


class FixTests(unittest.TestCase):
    """ifscheck fix: safe edits only, and the re-check shows what is left for a person."""

    @classmethod
    def setUpClass(cls):
        sys.path.insert(0, os.path.join(ROOT, "examples"))
        import make_demo  # noqa: PLC0415
        cls.tmp = tempfile.mkdtemp()
        cls.stage = make_demo.build(os.path.join(cls.tmp, "stage"))

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def _copy(self, name):
        dst = os.path.join(self.tmp, "work-" + name)
        shutil.copyfile(example(name), dst)
        return dst

    def _cli(self, *argv):
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = cli.main(list(argv))
        return code, buf.getvalue()

    def test_fix_leaves_only_what_needs_a_person(self):
        path = self._copy("broken.build")
        code, out = self._cli("fix", path, "--root", self.stage, "--write")
        self.assertEqual(code, 0)
        self.assertIn("7 fix(es) applied", out)
        code, out = self._cli(path, "--root", self.stage, "-f", "json")
        self.assertEqual(code, 1)
        self.assertEqual(sorted(f["rule"] for f in json.loads(out)["findings"]),
                         ["IFS012", "IFS013", "IFS030"])

    def test_fix_write_names_the_lines_as_they_are_now(self):
        path = self._copy("broken.build")
        _code, out = self._cli("fix", path, "--root", self.stage, "--write")
        printed = sorted(re.findall(r"^  .*:(\d+): error (IFS\d+)", out, re.M), key=lambda t: t[1])
        _code, js = self._cli(path, "--root", self.stage, "-f", "json")
        now = sorted(((str(f["line"]), f["rule"]) for f in json.loads(js)["findings"]), key=lambda t: t[1])
        self.assertEqual(printed, now)
        self.assertEqual(len(now), 3)

    def test_fix_prints_a_diff_and_leaves_the_file(self):
        path = self._copy("broken.build")
        before = open(path).read()
        code, out = self._cli("fix", path, "--root", self.stage)
        self.assertEqual(code, 0)
        self.assertIn("+    waitfor /dev/ser1\n     reopen /dev/ser1", out)
        self.assertIn("\n-[prem=0644] /etc/motd = {\n", out)
        self.assertIn("\n+[perms=0644] /etc/motd = {\n", out)
        # new library lines land with the libraries, the runtime linker first
        self.assertIn("+/usr/lib/ldqnx-64.so.2=ldqnx-64.so.2\n+libsensor.so.1\n libc.so\n", out)
        self.assertIn("+[type=link] /bin/sh=/proc/boot/ksh\n", out)
        self.assertEqual(open(path).read(), before)

    def test_readme_vscode_matcher_matches_gcc_lines(self):
        readme = open(os.path.join(ROOT, "README.md"), encoding="utf-8").read()
        block = readme.split("## In VS Code", 1)[1].split("```json", 1)[1].split("```", 1)[0]
        pattern = json.loads(block)["tasks"][0]["problemMatcher"]["pattern"]["regexp"]
        code, out = self._cli(example("broken.build"), "--root", self.stage,
                              "-f", "gcc")
        lines = out.strip().splitlines()
        self.assertEqual(len(lines), 10)
        for line in lines:
            m = re.match(pattern, line)
            self.assertIsNotNone(m, line)
            self.assertTrue(m.group(6).startswith("IFS"))

    def test_fix_on_a_clean_file_changes_nothing(self):
        path = self._copy("fixed.build")
        code, out = self._cli("fix", path, "--root", self.stage)
        self.assertEqual((code, out), (0, "0 fix(es) applied in the diff above\n"))

    def test_output_refuses_an_existing_file_without_force(self):
        path = self._copy("broken.build")
        out_file = os.path.join(self.tmp, "exists.build")
        with open(out_file, "w") as fh:
            fh.write("mine\n")
        code, _ = self._cli("fix", path, "--root", self.stage, "-o", out_file)
        self.assertEqual((code, open(out_file).read()), (2, "mine\n"))
        code, _ = self._cli("fix", path, "--root", self.stage, "-o", out_file, "--force")
        self.assertEqual(code, 0)
        self.assertIn("waitfor /dev/ser1", open(out_file).read())

    def test_json_carries_the_edit(self):
        code, out = self._cli(example("broken.build"), "--root", self.stage,
                              "-f", "json")
        fixes = {f["rule"] + ":" + str(f["line"]): f["fix"] for f in json.loads(out)["findings"]}
        self.assertEqual(fixes["IFS031:13"], {"kind": "insert", "line": 13, "old": None,
                                              "new": "waitfor /dev/ser1"})
        self.assertEqual(fixes["IFS040:34"]["old"], "prem")
        self.assertIsNone(fixes["IFS012:29"])

    def test_sticky_perms_and_stale_text_are_not_fixed(self):
        s = Stage().basics()
        try:
            s.elf("tool", interp=LDQNX, needed=["libc.so.6"])
            text = GOOD + "[perms=0644]\ntool\n"
            findings, img = run_check(text, s)
            f015 = [f for f in findings if f.rule == "IFS015"]
            self.assertEqual(len(f015), 1)
            self.assertIsNone(f015[0].fix)  # perms comes from an earlier line: not ours to change
            stale = rules_mod.Finding("IFS040", "warning", "x", 1, img.buildfile.path,
                                      fix=rules_mod.Fix("replace", 1, "perms", old="prem"))
            new, fixed, left = apply_fixes("no such word\n", img.buildfile.path, [stale])
            self.assertEqual((new, fixed, [f.rule for f in left]), ("no such word\n", [], ["IFS040"]))
        finally:
            s.cleanup()



class HardeningTests(unittest.TestCase):
    """Hostile or unusual input: ELF strings we did not write, odd bytes and line breaks."""

    @classmethod
    def setUpClass(cls):
        sys.path.insert(0, os.path.join(ROOT, "examples"))
        import make_demo  # noqa: PLC0415
        cls.make_demo = make_demo
        cls.tmp = tempfile.mkdtemp()
        cls.stage = make_demo.build(os.path.join(cls.tmp, "stage"))

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def _cli(self, *argv):
        buf = io.StringIO()
        with redirect_stdout(buf), redirect_stderr(io.StringIO()):
            code = cli.main(list(argv))
        return code, buf.getvalue()

    def _demo(self, name, edit=None):
        with open(example(name), "rb") as fh:
            data = fh.read().replace(b"\r\n", b"\n")  # the same bytes on a CRLF (Windows) checkout
        if edit:
            data = edit(data)
        path = os.path.join(self.tmp, "%d-%s" % (random.randrange(10 ** 9), name))
        with open(path, "wb") as fh:
            fh.write(data)
        return path

    def _read(self, path):
        with open(path, "rb") as fh:
            return fh.read()

    def test_elf_strings_never_become_buildfile_lines(self):
        s = Stage().basics()
        try:
            outside = write_elf(os.path.join(s.dir, "elsewhere", "libz.so.1"), soname="libz.so.1")
            s.elf("evil", interp="/usr/lib/x\n/etc/hostname=/etc/hostname\n[+script] .evil={\nslay 1\n}\n"
                                 "#/ldqnx-64.so.2", needed=["libc.so.6"])
            s.elf("evil2", interp=LDQNX, needed=["libc.so.6", outside])
            path = s.text("img.build", GOOD + "evil\nevil2\n")
            before = self._read(path)
            self._cli("fix", path, "-s", s.dir, "--write")
            self.assertEqual(self._read(path), before)  # nothing from the ELF strings was written
            findings, _img = run_check(GOOD + "evil\nevil2\n", s, external_lib_dirs=[s.dir])
            self.assertIn("IFS010", rules_of(findings))  # an absolute DT_NEEDED never resolves outside
            self.assertTrue(all(f.fix is None for f in findings))
            unsafe = rules_mod.Finding("IFS011", "error", "m", 1, path,
                                       fix=rules_mod.Fix("insert", 1, "a\n[+script] .x={"))
            _new, fixed, left = apply_fixes("libc.so\n", path, [unsafe])
            self.assertEqual((fixed, len(left)), ([], 1))
        finally:
            s.cleanup()

    def test_fix_write_keeps_bytes_that_are_not_utf8(self):
        latin = lambda d: d.replace(b"[prem=0644] /etc/motd = {", b"# Bienvenue \xe0 bord.\n[prem=0644] /etc/motd = {")
        path = self._demo("fixed.build", lambda d: d + b"# Bienvenue \xe0 bord.\n")
        before = self._read(path)
        code, out = self._cli("fix", path, "--root", self.stage, "--write")
        self.assertEqual((code, self._read(path)), (0, before))
        self.assertIn("left as it was", out)
        path = self._demo("broken.build", latin)
        self._cli("fix", path, "--root", self.stage, "--write")
        data = self._read(path)
        self.assertIn(b"\xe0 bord", data)
        self.assertNotIn(b"\xef\xbf\xbd", data)

    def test_fix_counts_lines_like_the_checker(self):
        plain = self._demo("broken.build", lambda d: b"# page one\n" + d)
        odd = self._demo("broken.build", lambda d: b"# page\x0cone\x0bend\n" + d)
        lone_cr = self._demo("broken.build", lambda d: b"#\r" + d)
        for path in (plain, odd, lone_cr):
            self._cli("fix", path, "--root", self.stage, "--write")
        want = self._read(plain).split(b"\n", 1)[1]
        self.assertEqual(self._read(odd).split(b"\n", 1)[1], want)
        self.assertEqual(self._read(lone_cr)[2:], want)
        crlf = self._demo("broken.build", lambda d: d.replace(b"\n", b"\r\n"))
        self._cli("fix", crlf, "--root", self.stage, "--write")
        data = self._read(crlf)
        self.assertEqual(data.count(b"\n"), data.count(b"\r\n"))  # inserted lines keep CRLF
        self.assertEqual(data.replace(b"\r\n", b"\n"), want)
        path = self._demo("broken.build", lambda d: d.replace(b"i2c-demo &\n", b"i2c-demo &  # page\x0cone\n"))
        _code, diff = self._cli("fix", path, "--root", self.stage)
        self.assertIn("\n     i2c-demo &  # page\\x0cone\n", diff)  # \f stays inside its line in the diff

    def test_deps_dot_and_diff_escape_control_bytes(self):
        s = Stage().basics()
        try:
            s.elf("evil", interp=LDQNX, needed=["libc.so.6", 'lib\x1b[2J\x1b[31mevil".so'])
            path = s.text("img.build", GOOD + "evil\n")
            for argv in (("deps", path, "-s", s.dir, "--target", "evil"), ("deps", path, "-s", s.dir, "--dot"),
                         ("deps", path, "-s", s.dir)):
                _code, out = self._cli(*argv)
                self.assertIn("evil", out)
                self.assertNotIn("\x1b", out)
            _code, dot = self._cli("deps", path, "-s", s.dir, "--dot")
            self.assertIn('-> "lib\\\\x1b[2J\\\\x1b[31mevil\\".so"', dot)
        finally:
            s.cleanup()
        path = self._demo("broken.build", lambda d: d.replace(b"[prem=0644] /etc/motd = {",
                                                              b"[prem=0644] /etc/motd = { # \x1b[31m\xe0"))
        _code, diff = self._cli("fix", path, "--root", self.stage)
        self.assertIn("+[perms=0644] /etc/motd", diff)
        self.assertNotIn("\x1b", diff)

    def test_cp1252_output_does_not_crash(self):
        import subprocess  # noqa: PLC0415
        path = self._demo("fixed.build", lambda d: d + "日本-tool\n".encode("utf-8") + b"# \xe0\n")
        env = dict(os.environ, PYTHONIOENCODING="cp1252", PYTHONPATH=ROOT)
        for argv in ([path], ["fix", path], ["deps", path]):
            r = subprocess.run([sys.executable, "-m", "ifscheck"] + argv + ["--root", self.stage],
                               env=env, capture_output=True, cwd=ROOT)
            self.assertNotIn(b"Traceback", r.stderr, argv)
            self.assertIn(r.returncode, (0, 1), argv)

    def test_a_large_library_is_read_past_any_fixed_prefix(self):
        from ifscheck import image as image_mod  # noqa: PLC0415
        s = Stage().basics()
        try:
            s.elf("libbig.so.1", soname="libbig.so.1", needed=["libdep.so.1"])
            with mock.patch.object(image_mod, "ELF_READ_LIMIT", 100):
                findings, _img = run_check(GOOD + "libbig.so.1\n", s)
            self.assertEqual(rules_of(findings), ["IFS010"])  # the missing libdep, no false IFS016
        finally:
            s.cleanup()

    def test_make_demo_refuses_a_folder_it_did_not_write(self):
        target = os.path.join(self.tmp, "target")
        os.makedirs(target)
        with open(os.path.join(target, "libc.so.6"), "w") as fh:
            fh.write("real")
        with self.assertRaises(SystemExit):
            self.make_demo.build(target)
        self.assertEqual(os.listdir(target), ["libc.so.6"])
        self.make_demo.build(target, force=True)
        self.make_demo.build(target)  # its own folder: fine again
        for flag in ("--help", "--out"):  # an option is never taken for the output folder
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                self.make_demo.main([flag])
            self.assertFalse(os.path.exists(flag))

    def test_output_never_replaces_the_buildfile_and_bad_paths_exit_2(self):
        path = self._demo("fixed.build")
        before = self._read(path)
        self.assertEqual(self._cli(path, "--root", self.stage, "-o", path)[0], 2)
        self.assertEqual(self._read(path), before)
        missing = os.path.join(self.tmp, "no", "such", "dir", "x.sarif")
        self.assertEqual(self._cli(path, "--root", self.stage, "-f", "sarif", "-o", missing)[0], 2)


class HelloWorldWalkthroughTests(unittest.TestCase):
    """The first-image story in QNX's blog "QNX From The Board Up #3", with the post's
    buildfiles as written (only the host path points at stand-in ELF files): each boot
    found one problem; ifscheck reports every one of them on the host, before any boot,
    and the post's working buildfiles come out clean."""

    BOOT = "[virtual=x86_64,multiboot] boot = {\n startup-x86 -D 8250\n procnto-smp-instr\n}\n"
    BOOT_AUTO = "[virtual=multiboot] boot = {\n startup-x86 -D8250\n procnto-smp-instr\n}\n"
    INIT = "[+script] init = {\n%s /proc/boot/helloworld\n}\n"
    LINK = " procmgr_symlink /proc/boot/ldqnx-64.so.2 /usr/lib/ldqnx-64.so.2\n"
    LIBS = "libc.so.6\nlibgcc_s.so\n"

    def setUp(self):
        self.s = Stage()
        for n in ("startup-x86", "procnto-smp-instr"):
            self.s.elf(n, machine="x86_64")
        for lib in ("ldqnx-64.so.2", "libc.so.6", "libgcc_s.so.1"):
            self.s.elf(lib, machine="x86_64", soname=lib)
        self.s.elf("libgcc_s.so", machine="x86_64", soname="libgcc_s.so.1")
        os.makedirs(os.path.join(self.s.dir, "x86_64"))
        self.s.elf("x86_64/helloworld", machine="x86_64", interp=LDQNX,
                   needed=["libc.so.6", "libgcc_s.so.1"])
        # the post names the program by its absolute host path, with no '='
        # forward slashes: they work on every host (ifscheck does not yet keep '\\' in attributes)
        self.host = os.path.join(self.s.dir, "x86_64", "helloworld").replace(os.sep, "/") + "\n"

    def tearDown(self):
        self.s.cleanup()

    def found(self, text):
        findings, img = run_check(text, self.s)
        self.assertIn("/proc/boot/helloworld", img.paths)  # placed by basename, as mkifs does
        return sorted((f.rule, f.severity) for f in findings)

    def test_each_boot_failure_is_found_before_the_first_boot(self):
        self.assertEqual(self.found(self.BOOT + self.INIT % "" + self.host),
                         [("IFS010", "error"), ("IFS010", "error"), ("IFS011", "error")])
        self.assertEqual(self.found(self.BOOT + self.INIT % "" + self.LIBS + self.host),
                         [("IFS011", "error")])
        # the linker in /proc/boot is not enough: the ELF asks for /usr/lib/ldqnx-64.so.2
        self.assertEqual(self.found(self.BOOT + self.INIT % "" + self.LIBS + "ldqnx-64.so.2\n"
                                    + self.host), [("IFS011", "error")])
        # the post's working image
        self.assertEqual(self.found(self.BOOT + self.INIT % self.LINK + self.LIBS
                                    + "ldqnx-64.so.2\n" + self.host), [])

    def test_autoso_adds_libraries_but_not_the_linker(self):
        # mkifs's autoso follows DT_NEEDED only, so the symlink still points at nothing
        self.assertEqual(self.found(self.BOOT_AUTO + self.INIT % self.LINK + "[autoso=add]\n"
                                    + self.host),
                         [("IFS010", "note"), ("IFS010", "note"), ("IFS020", "error")])
        # the post's final buildfile, which boots
        self.assertEqual(self.found(self.BOOT_AUTO + self.INIT % self.LINK + "ldqnx-64.so.2\n"
                                    "[autoso=add]\n" + self.host),
                         [("IFS010", "note"), ("IFS010", "note")])

    def test_a_windows_host_path_lands_by_its_file_name(self):
        bf = parse_buildfile("C:\\work\\x86_64\\helloworld\nC:/work/x86_64/hello2\n", "t.build", env={})
        self.assertEqual([e.target for e in bf.entries], ["/proc/boot/helloworld", "/proc/boot/hello2"])

    def test_virtual_with_no_cpu_means_x86_64_or_processor(self):
        _, img = run_check(self.BOOT_AUTO + self.INIT % self.LINK, self.s)
        self.assertEqual(img.cpu, "x86_64")
        bf = parse_buildfile(self.BOOT_AUTO, os.path.join(self.s.dir, "t.build"), env={})
        img = build_image(bf, Options(env={"PROCESSOR": "aarch64le"}, no_host=True))
        self.assertEqual(img.cpu, "aarch64le")
        _, img = run_check("[virtual=aarch64le/raw] b = {\n procnto-smp-instr\n}\n", self.s)
        self.assertEqual(img.cpu, "aarch64le")


class McpTests(unittest.TestCase):
    """ifscheck mcp: the same check, fix and explain over MCP on stdio; fix never writes."""

    @classmethod
    def setUpClass(cls):
        sys.path.insert(0, os.path.join(ROOT, "examples"))
        import make_demo  # noqa: PLC0415
        cls.tmp = tempfile.mkdtemp()
        cls.stage = make_demo.build(os.path.join(cls.tmp, "stage"))

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def _session(self, *msgs):
        """Run the real `python -m ifscheck mcp` process over a pipe, one JSON line per message."""
        lines = "".join(json.dumps(m) + "\n" for m in msgs) + "not json\n"
        env = dict(os.environ, PYTHONPATH=ROOT + os.pathsep + os.environ.get("PYTHONPATH", ""))
        env.pop("QNX_TARGET", None)
        out = subprocess.run([sys.executable, "-m", "ifscheck", "mcp"], input=lines, env=env,
                             capture_output=True, text=True, timeout=60, check=True).stdout
        return [json.loads(line) for line in out.splitlines()]

    def _call(self, i, name, **arguments):
        return {"jsonrpc": "2.0", "id": i, "method": "tools/call",
                "params": {"name": name, "arguments": arguments}}

    def test_a_client_session_end_to_end(self):
        work = os.path.join(self.tmp, "work.build")
        shutil.copyfile(example("broken.build"), work)
        before = open(work, "rb").read()
        r = self._session(
            {"jsonrpc": "2.0", "id": 1, "method": "initialize",
             "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            self._call(3, "check", buildfile=work, root=[self.stage]),
            self._call(4, "fix", buildfile=work, root=[self.stage]),
            self._call(5, "explain", rule="ifs031"),
            self._call(6, "explain", rule="NOPE"),
            self._call(7, "check", buildfile=os.path.join(self.tmp, "missing.build")),
            self._call(8, "check", buildfile=work, root="not-a-list"),
            {"jsonrpc": "2.0", "id": 9, "method": "resources/list"},
        )
        by_id = {m.get("id"): m for m in r}
        self.assertEqual(len(r), 10)  # no answer to the notification; one parse error at the end
        self.assertEqual(by_id[1]["result"]["serverInfo"]["name"], "ifscheck")
        self.assertEqual([t["name"] for t in by_id[2]["result"]["tools"]], ["check", "fix", "explain"])
        report = json.loads(by_id[3]["result"]["content"][0]["text"])
        self.assertEqual(sorted(f["rule"] for f in report["findings"]),
                         sorted(["IFS010", "IFS011", "IFS012", "IFS013", "IFS015", "IFS020",
                                 "IFS030", "IFS031", "IFS031", "IFS040"]))
        fix = json.loads(by_id[4]["result"]["content"][0]["text"])
        self.assertFalse(fix["written"])
        self.assertIn("+    waitfor /dev/ser1", fix["diff"])
        self.assertTrue(fix["fixed"] and fix["need_a_person"])
        self.assertEqual(open(work, "rb").read(), before)  # fix never writes
        self.assertTrue(by_id[5]["result"]["content"][0]["text"].startswith("IFS031 ("))
        for i in (6, 7, 8):
            self.assertTrue(by_id[i]["result"]["isError"], i)
        self.assertEqual(by_id[9]["error"]["code"], -32601)
        self.assertEqual(by_id[None]["error"]["code"], -32700)

    def test_an_unexpected_error_is_an_error_result_not_a_crash(self):
        from ifscheck import mcp  # noqa: PLC0415
        work = os.path.join(self.tmp, "work2.build")
        shutil.copyfile(example("broken.build"), work)
        with mock.patch.object(mcp, "check", side_effect=RuntimeError("boom")):
            r = mcp.handle(self._call(1, "check", buildfile=work, root=[self.stage]))
        self.assertTrue(r["result"]["isError"])
        self.assertEqual(r["result"]["content"][0]["text"], "internal error: RuntimeError")
        self.assertEqual(mcp.handle([1, 2])["error"]["code"], -32600)

    def _raw_session(self, data, **env_extra):
        env = dict(os.environ, PYTHONPATH=ROOT + os.pathsep + os.environ.get("PYTHONPATH", ""),
                   **env_extra)
        env.pop("QNX_TARGET", None)
        out = subprocess.run([sys.executable, "-m", "ifscheck", "mcp"], input=data, env=env,
                             capture_output=True, timeout=60)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertEqual(out.stderr, b"")
        return [json.loads(line) for line in out.stdout.decode("ascii").splitlines()]

    def test_utf8_paths_and_bad_lines_under_a_windows_code_page(self):
        # PYTHONIOENCODING=cp1252 stands in for a Windows pipe; MCP clients send UTF-8
        folder = os.path.join(self.tmp, "M\u00fcller \u00c1")
        os.makedirs(folder, exist_ok=True)
        work = os.path.join(folder, "board.build")
        shutil.copyfile(example("broken.build"), work)
        data = (json.dumps(self._call(1, "check", buildfile=work, root=[self.stage]),
                           ensure_ascii=False).encode("utf-8") + b"\n"
                + b'{"jsonrpc": "2.0", "id": 2, "method": "ping", "x": "\x81\xff"}\n'
                + b"[" * 200000 + b"\n"
                + b'{"jsonrpc": "2.0", "id": 3, "method": "ping"}\n')
        r = self._raw_session(data, PYTHONIOENCODING="cp1252")
        self.assertFalse(r[0]["result"]["isError"], r[0])
        self.assertEqual(json.loads(r[0]["result"]["content"][0]["text"])["summary"]["error"], 7)
        self.assertEqual([m.get("error", {}).get("code") for m in r[1:3]], [-32700, -32700])
        self.assertEqual(r[3], {"jsonrpc": "2.0", "id": 3, "result": {}})

    def test_only_buildfiles_are_read_and_flags_are_real_booleans(self):
        from ifscheck import mcp  # noqa: PLC0415
        secret = os.path.join(self.tmp, "notes.txt")
        with open(secret, "w") as fh:
            fh.write("token=abc\n")
        work = os.path.join(self.tmp, "work3.build")
        shutil.copyfile(example("broken.build"), work)
        for args, text in (({"buildfile": secret}, "must end in .build or .bld"),
                           ({"buildfile": self.tmp + os.sep + "d.build"}, "cannot read"),
                           ({"buildfile": work, "no_host": "false"}, "no_host must be true or false")):
            if "d.build" in args["buildfile"]:
                os.makedirs(args["buildfile"], exist_ok=True)
                text = "is not a regular file"
            r = mcp.handle(self._call(1, "check", **args))
            self.assertTrue(r["result"]["isError"])
            self.assertIn(text, r["result"]["content"][0]["text"])
            self.assertNotIn("token=abc", r["result"]["content"][0]["text"])


if __name__ == "__main__":
    unittest.main()
