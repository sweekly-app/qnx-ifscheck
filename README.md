# ifscheck

**Catch broken QNX 8.0 boot images on the host, before you flash them.**

An image built with `mkifs` can be perfectly valid and still not boot into
anything useful: a program needs a library that never made it into the image,
the runtime linker path is missing, a binary was built with a host
toolchain or for the wrong CPU, the startup script reopens a serial port
before the driver has created it. Without a check, each of these shows up on the board,
one at a time, after a flash and a reboot.

`ifscheck` reads your buildfile and the host files it pulls in, and reports
all of them at once, with the buildfile line to fix. It runs anywhere Python
3.9+ runs (Linux, macOS, Windows), needs no target and no extra packages, and
fits in CI (SARIF for GitHub code scanning, JSON, gcc-style lines for editors).

```
$ ifscheck examples/broken.build --root examples/out/stage
examples/broken.build:13: warning IFS031: reopen /dev/ser1 without an earlier 'waitfor /dev/ser1'
    hint: add 'waitfor /dev/ser1' before this line
...
examples/broken.build:16: error IFS030: slog2info is not in the image (PATH=/proc/boot)
examples/broken.build:25: error IFS011: runtime linker /usr/lib/ldqnx-64.so.2 (asked for by /proc/boot/devc-serdemo and 4 more) is not in the image
    hint: add the line /usr/lib/ldqnx-64.so.2=ldqnx-64.so.2, or (the form QNX's board buildfiles use) add ldqnx-64.so.2 and, in the startup script, 'procmgr_symlink ../../proc/boot/ldqnx-64.so.2 /usr/lib/ldqnx-64.so.2'
examples/broken.build:27: error IFS010: libsensor.so.1 is needed by /proc/boot/sensord and 1 more but is not in the image
    hint: found on the host at examples/out/stage/aarch64le/usr/lib/libsensor.so.1: add it to the buildfile
...
examples/broken.build:29: error IFS012: /proc/boot/logger asks for a non-QNX loader /lib/ld-linux-aarch64.so.1: built with a host toolchain, not for QNX
examples/broken.build:30: error IFS013: /proc/boot/telemetry is x86_64 (little-endian) but the image is aarch64le
...
7 error(s), 3 warning(s), 0 note(s)
```

## Fix what is safe to fix

`ifscheck fix BUILDFILE --root ...` prints the edits as a unified diff and lists
the findings that need a person. `--write` changes the file in place; `-o FILE`
writes the fixed text elsewhere (it refuses an existing FILE without `--force`).
`fix` exits 0 whenever it could run, even with findings left; gate CI on
`ifscheck` itself, which exits 1 on an error.

```
$ ifscheck fix examples/broken.build --root examples/out/stage
--- a/examples/broken.build
+++ b/examples/broken.build
@@ -10,7 +10,9 @@
 [+script] .script = {
     i2c-demo &
     devc-serdemo -e -b115200 &
+    waitfor /dev/ser1
     reopen /dev/ser1
+    waitfor /dev/i2c1
     sensord -d /dev/i2c1 &
...
 # Libraries
+/usr/lib/ldqnx-64.so.2=ldqnx-64.so.2
+libsensor.so.1
 libc.so
...
-[perms=0644] sensorctl
+[perms=0755] sensorctl
...
-[type=link] /bin/sh=/proc/boot/kshh
-[prem=0644] /etc/motd = {
+[type=link] /bin/sh=/proc/boot/ksh
+[perms=0644] /etc/motd = {
 Welcome.
 }
7 fix(es) applied in the diff above
3 finding(s) need a person:
  examples/broken.build:16: error IFS030: slog2info is not in the image (PATH=/proc/boot)
  examples/broken.build:29: error IFS012: /proc/boot/logger asks for a non-QNX loader /lib/ld-linux-aarch64.so.1: built with a host toolchain, not for QNX
  examples/broken.build:30: error IFS013: /proc/boot/telemetry is x86_64 (little-endian) but the image is aarch64le
```

These rules carry a fix:

- IFS010: add the library, only when it is found on the host and the line is not `autoso`.
- IFS011: add the runtime linker line, only when the linker is found on the host.
- IFS015: set `perms=` with the execute bits, only when `perms=` is on that line.
- IFS020: point the link at the right `/proc/boot` file, only when exactly one file there is one edit away.
- IFS031: add the `waitfor` line.
- IFS040: correct the attribute name.

With `-f json` each finding carries `"fix": {"kind", "line", "old", "new"}` or
null, so a script or an AI coding assistant can apply the exact edit instead of
guessing from the message.

## Why this bites on QNX

A boot image is built on the host and only tested by booting it, so each
mistake costs a build, a flash and a reboot, and the board reports only the
first one. QNX's own blog shows it on a first QNX 8.0 image
([QNX From The Board Up #3](https://qnx.software/en/blog/2026/qnxe-ftbu-3)):
the boot says `Unable to start "/proc/boot/helloworld" (83)` ("Can't access
shared library") three times in a row while the libraries and then the runtime
linker are added, because the program asks for the linker "at the absolute
path /usr/lib/ldqnx-64.so.2" and `[autoso=add]` "only looks at the NEEDED
entries in the ELF; it does not look at the INTERPreters". A test in `tests/`
(`HelloWorldWalkthroughTests`) replays the blog's buildfile steps with stand-in
ELF files, no QNX binaries: ifscheck reports both libraries (IFS010) and the
linker path (IFS011) in one run, before any boot, and the post's working
buildfiles give no errors or warnings.

The same failures recur on the OpenQNX community forum: "ldd:FATAL:: Could not
load library libsocket.so.2" on a target where `/lib` was read-only
([2013](https://forums.openqnx.com/t/topic/7642)), a library a buildfile
link pointed to that never made it into the image
([2003](https://forums.openqnx.com/t/topic/314)), and a boot script whose
programs were not on its PATH, answered with "you should waitfor on the device /dev/hd1"
([2002](https://forums.openqnx.com/t/topic/35298)). QNX's 8.0 docs say why
`waitfor` matters: without it "the programs that follow may fail if they
don't find the resource they require"
([waitfor placement](https://qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.fastboot/topic/fb_consider_waitfor_placement.html)).

## Tried on a real QNX 8.0 buildfile

`python examples/check_public.py` downloads QNX's public Raspberry Pi 4
hypervisor getting-started buildfile (1,047 lines;
https://gitlab.com/qnx/hypervisor/getting-started, fixed commit 46431d5) into a
temporary folder, without copying it into this repository, and checks its text
with `--no-host`. The file belongs to QNX: both scripts here fetch it from QNX's
own GitLab project at run time, print its URL, and delete the temporary copy.
A dated run of both scripts is in
[examples/public-run.txt](examples/public-run.txt):

```
$ python examples/check_public.py
checking https://gitlab.com/qnx/hypervisor/getting-started/-/raw/46431d5f7870357dd3fbc4160a5a47b952f0b8a7/rpi4-hypervisor.build (1047 lines)
0 error(s), 0 warning(s), 0 note(s)
```

The ELF checks need the SDP and BSP binaries it names, which this project does not use. It is the only image buildfile in QNX's public GitLab group: a search of its 141
projects on 2 Dec 2026 found three `.build` files, this one and two disk-partition
layouts (also 0 findings).

`python examples/plant_public.py` then plants ten common mistakes in that file,
one at a time, in a temporary copy, and checks each copy the same way. It prints
only what was planted and the rule and line that caught it, never the file's
own lines:

```
$ python examples/plant_public.py
planting mistakes in https://gitlab.com/qnx/hypervisor/getting-started/-/raw/46431d5f7870357dd3fbc4160a5a47b952f0b8a7/rpi4-hypervisor.build (1047 lines)
original: 0 finding(s)
 1. the runtime linker file is left out of the image: caught, IFS020 on line 20
 2. the runtime linker link names a wrong version: caught, IFS020 on line 20
 3. the serial driver is started in the background before the console is reopened: caught, IFS031 on line 159
 4. a driver the startup script runs is left out of the image: caught, IFS030 on line 59
 5. the kernel's name is misspelled in the bootstrap: caught, IFS032 on line 12
 6. the board's startup program is left out of the bootstrap: caught, IFS032 on line 10
 7. the bootstrap names a 32-bit CPU: caught, IFS014 on line 10
 8. an attribute name is mistyped: caught, IFS040 on line 167
 9. a library line is pasted twice: caught, IFS003 on line 799
10. the startup script's closing brace is deleted: caught, IFS001 on line 15
10 of 10 planted mistakes caught
```

The first run caught 8. The two misses were real gaps, fixed since and covered
by tests: a foreground `devc-pty` made `/dev/ser1` count as ready, and a
misspelled kernel name passed because only the `procnto` prefix was checked.

ifscheck treats a driver started without `&` as having created its device by the
next line, so IFS031 flags only drivers started with `&`; QNX's buildfile above
starts its serial driver that way, and an earlier version of ifscheck wrongly
warned about its `reopen /dev/ser1`.

## How it compares (as of 19 Nov 2026)

| | ifscheck | [qnx-buildfile-lang](https://github.com/gvergine/qnx-buildfile-lang) | `mkifs` (QNX SDP 8.0) |
|---|---|---|---|
| Buildfile syntax | yes | yes ([Xtext grammar](https://github.com/gvergine/qnx-buildfile-lang)) | [`mkifs`](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/topic/m/mkifs.html) reads it while building |
| Missing host files | reported, all at once | — | [stops with an error](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/topic/m/mkifs.html) unless the file is `+optional` |
| Missing `DT_NEEDED` libraries | reported, with the line to add | — | [`autoso`](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.building/topic/buildfiles/autoso.html) lists or adds them during the build |
| Editor integration | gcc-style lines; a VS Code problem matcher (below) | [VS Code and Eclipse](https://gvergine.github.io/qnx-buildfile-lang) | — |
| Needs the SDP | no (Python 3.9+) | no (JRE 17+) | yes |

"—" means we found nothing about it in that tool's documentation. Neither
documentation describes the other ifscheck checks: the runtime linker
(`PT_INTERP`), wrong-OS, wrong-CPU and 32-bit binaries, execute permissions,
startup-script races and missing programs, safe fixes, or SARIF and JSON output.
qnx-buildfile-lang documents syntax validation, with messages on standard error.
After a build, [`dumpifs`](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/topic/d/dumpifs.html) lists what an
image contains.

## Build and run (QNX version, target, toolchain)

- **QNX version:** QNX 8.0 (SDP 8.0 image buildfiles and binaries).
- **Target:** ifscheck is a host tool; it checks images for the QNX 8.0 targets,
  aarch64le and x86_64 images. The demo image is an aarch64le board image.
- **Toolchain:** none needed to run ifscheck: Python 3.9 or later on Linux, macOS or
  Windows, no third-party packages. It checks buildfiles written for `mkifs` (QNX SDP 8.0) and the host files they name; it does not need the SDP. Its rules follow the public QNX 8.0 documentation (see [docs/rules.md](docs/rules.md)); the demo and tests use synthetic, headers-only ELF files made by `examples/make_demo.py` and the tests, not binaries from the SDP. `python examples/make_demo.py --llvm` builds the same demo files as real compiled code with LLVM's clang and ld.lld (target `aarch64-unknown-nto-qnx800`), with the same findings. They are test inputs for the checker and were not run on a QNX system.
- **Run the demo:** `python examples/make_demo.py` then
  `python -m ifscheck examples/broken.build --root examples/out/stage`.
- **Tests:** `python -m unittest discover -s tests`.

## Where the QNX 8.0 connection is

ifscheck runs on the host and exists to analyze QNX 8.0 boot images: every check
reads a QNX 8.0 buildfile or the ELF files it puts into a QNX 8.0 image. Besides
the demo buildfiles, `examples/check_public.py` and `examples/plant_public.py`
run it on QNX's own public QNX 8.0 board buildfile (above).

- `ifscheck/buildfile.py`: the mkifs buildfile format (attribute groups and their
  defaults, `prefix=`, `search=`, inline files, `[type=link]`, `[+script]`).
- `ifscheck/image.py`: QNX 8.0 target CPUs (`QNX8_CPUS`), the default `/proc/boot`
  placement, the SONAME links mkifs makes for shared objects (`aliases`), the
  bootstrap (`startup-*`, `procnto-smp-instr`) and the startup-script built-ins
  (`waitfor`, `reopen`, `display_msg`, `procmgr_symlink`).
- `ifscheck/rules.py`: the QNX-specific checks, such as the runtime linker at
  `/usr/lib/ldqnx-64.so.2` (IFS011), 64-bit-only QNX 8.0 targets (IFS014), Linux
  non-QNX loaders in QNX images (IFS012) and `waitfor` races in boot scripts (IFS031).
- `examples/broken.build`, `examples/fixed.build`: QNX 8.0 buildfiles, and the
  output of ifscheck on them (above, and in the codelab).

## Install

```
# from a clone of this repository
pip install .
ifscheck --version
```

Or run it in place: `python -m ifscheck ...`.

## Use

```
ifscheck BUILDFILE [--root STAGE]... [--search DIR]... [-D NAME=VALUE]...
```

- `--root STAGE`: a tree laid out like a QNX target tree. For an image whose
  bootstrap says `virtual=aarch64le,...`, files are looked up in
  `STAGE/aarch64le/{sbin,usr/sbin,bin,usr/bin,lib,usr/lib,lib/dll,boot/sys}`.
  Point it at your SDP's target directory and at your own staging tree.
- `--search DIR`: one more directory to search, like `MKIFS_PATH` (which is
  also honoured, as is the `search=` attribute). With none of these, and
  `QNX_TARGET` set (an SDP shell), `$QNX_TARGET` is used as the root.
- `-D NAME=VALUE`: a value for `${NAME}` in host paths (the environment is used too).
- `--assume-present LIB`, `--external-libs DIR`: libraries that a file system
  mounted after boot provides, so they are not reported as missing.
- `--no-host`: check the buildfile text only (syntax, script, links, attributes).
- `-f text|gcc|json|sarif`, `-o FILE`, `--fail-on error|warning|note|never`,
  `--disable RULE`, `--color auto|always|never` (the demo video uses `always`).

Other commands:

- `ifscheck deps BUILDFILE --target sensord`: `ldd` for the image: what a
  program needs and where in the image each library comes from. `--dot`
  prints a Graphviz graph of the whole image, missing edges in red.
- `ifscheck size BUILDFILE`: payload by directory, the largest files, and
  libraries that no binary lists in `DT_NEEDED`.
- `ifscheck rules`, `ifscheck explain IFS011`.

Silence one finding on its line with a comment:
`app   # ifscheck: ignore IFS010`.

## What it checks

| Rule | Severity | Finds |
|---|---|---|
| IFS001 | error | Buildfile syntax: unclosed `[` or `{`, a link without a target |
| IFS002 | error | A host file `mkifs` will not find (unset `${VARS}` named) |
| IFS003 | warning | The same image path defined twice |
| IFS010 | error | A `DT_NEEDED` library nothing in the image provides (SONAME links that `mkifs` makes are understood; `autoso=add` turns it into a note) |
| IFS011 | error | The program interpreter (`PT_INTERP`) path is missing from the image |
| IFS012 | error | A binary that asks for a non-QNX program loader: built with a host toolchain |
| IFS013 | error | ELF machine or byte order differs from the bootstrap's `virtual=` CPU |
| IFS014 | error | 32-bit binaries or a 32-bit `virtual=` CPU (QNX 8.0 targets are aarch64le and x86_64) |
| IFS015 | error | An executable whose image permissions have no execute bit |
| IFS016 | warning | An ELF file with damaged headers |
| IFS017 | warning | A `#!` script whose interpreter is not in the image |
| IFS020 | error | A `[type=link]` or `procmgr_symlink` into `/proc/boot` that points at nothing |
| IFS030 | error (warning when the program can only come from a directory mounted later) | The startup script runs a program that is not on its PATH in the image |
| IFS031 | warning | The startup script uses a `/dev` path before a `waitfor` for it |
| IFS032 | error (warning for a missing `startup-*` or a `virtual=` CPU that is not a QNX 8.0 target) | A bootstrap without the kernel (procnto) or without a `startup-*` program |
| IFS033 | warning | A bootstrap with no `[+script]` file |
| IFS040 | warning | An attribute that looks like a typo (`[prem=0755]`, `[+keeplink]`) |
| IFS050 | note | A library no binary needs (`--report-unused`; may be `dlopen()`ed) |

Details and fixes: [docs/rules.md](docs/rules.md).

## In CI

GitHub Actions, with results in the Security tab:

```yaml
- uses: actions/setup-python@v5
  with: { python-version: "3.12" }
# Install from a path to a clone of this repository
- run: pip install ./tools/ifscheck
- run: ifscheck images/board.build --root "$QNX_TARGET" --root stage -f sarif -o ifscheck.sarif
- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with: { sarif_file: ifscheck.sarif }
```

Any CI: `ifscheck images/board.build --root stage -f gcc` exits 1 on an error
(2 on a usage or file error).

## In VS Code

`-f gcc` lines become entries in the Problems panel, each linked to its
buildfile line, with this task in `.vscode/tasks.json`:

```json
{
  "version": "2.0.0",
  "tasks": [{
    "label": "ifscheck",
    "type": "shell",
    "command": "ifscheck images/board.build --root stage -f gcc",
    "problemMatcher": {
      "owner": "ifscheck",
      "fileLocation": ["relative", "${workspaceFolder}"],
      "pattern": {
        "regexp": "^(.*):(\\d+):(\\d+): (error|warning|note): (.*) \\[(IFS\\d+)\\]$",
        "file": 1, "line": 2, "column": 3, "severity": 4, "message": 5, "code": 6
      }
    }
  }]
}
```

Run it with *Terminal → Run Task… → ifscheck*. The test suite checks that this
pattern matches every `-f gcc` line of the demo.

A buildfile is trusted input, like a Makefile: ifscheck reads the host files it
names (as mkifs would), and their names can appear in the report.

## With an AI assistant (MCP)

`ifscheck mcp` serves three tools over the Model Context Protocol on stdio, so
an MCP client such as an AI coding assistant can call them: `check` (the
findings as the JSON of `-f json`), `fix` (the safe edits as a diff, plus the
findings that need a person) and `explain` (one rule). `fix` never writes a
file: it returns the diff, and applying it is up to you. Standard library only,
like the rest of the tool. A typical client entry:

```json
{ "mcpServers": { "ifscheck": { "command": "ifscheck", "args": ["mcp"] } } }
```

The tools read only the buildfile you name (a regular file ending in `.build`
or `.bld`, up to 4 MiB) and the files it pulls in, so a tool call cannot be
used to read other files back. The test suite drives a real `ifscheck mcp`
process through a whole session.

## Learn it in 20 minutes

[CODELAB.md](CODELAB.md) walks through a broken image, one finding at a time,
and ends with the check running in CI.

## How it works

- `ifscheck/buildfile.py` parses the buildfile: attribute groups (standalone
  lines set defaults for the lines after them; a group in front of a file line
  applies to that line), `target`, `target=host` and inline `{ ... }` files,
  `prefix=`, `search=` and `${VAR}` expansion.
- `ifscheck/elf.py` reads ELF headers, program headers and the dynamic
  section of each host file (32- and 64-bit, either byte order) with the
  Python standard library; damaged files are reported instead of crashing the tool.
- `ifscheck/image.py` places every file at its image path, adds the SONAME
  links `mkifs` creates for shared objects, and parses the bootstrap and the
  startup script.
- `ifscheck/rules.py` holds the checks; `ifscheck/report.py` the output formats.

The demo images in `examples/` use synthetic ELF files made by
`examples/make_demo.py` (headers only, written by Python), so the whole
repository can be tried without a QNX installation or a compiler. With clang
and ld.lld installed, `python examples/make_demo.py --llvm` builds the same tree
as real compiled code: clang compiles each file for the target
`aarch64-unknown-nto-qnx800` and ld.lld links it with the same interpreter,
SONAME and `DT_NEEDED` entries. No QNX SDP file, header or library is used, so
these files do not run on QNX either. They are test inputs for the checker and were not run on a QNX system. ifscheck reports the same findings on
both trees; a test checks that, and CI on Linux checks the LLVM tree. On real
projects, point `--root` at your QNX 8.0 target directory and staging tree.

## Limits

- `ifscheck` does not run `mkifs` and does not build the image; it checks what
  `mkifs` will put in it.
- Run-time library search (`LD_LIBRARY_PATH`, `DT_RUNPATH`) is not modelled:
  a library counts as present if the image has a file or link with its name.
- A library loaded with `dlopen()` (drivers, plug-ins) has no `DT_NEEDED` entry, so IFS050 is a note, not a warning.
- The startup-script checks cover the forms used in boot scripts (programs,
  `&`, `waitfor`, `reopen`, `display_msg`, `procmgr_symlink`, `[...]`
  modifiers); they do not interpret shell scripts started from it.

## Tests

```
python -m unittest discover -s tests
```

The tests use their own copies of the demo buildfiles (`tests/data/`), so the
codelab's edits to `examples/` do not affect them. After those edits the one test
that checks the shipped example itself skips (it shows in the `skipped=` count).

## Licence and trademarks

MIT, © 2026 Sweekly Apps LLC. QNX is a trademark of BlackBerry Limited; this
project is not affiliated with or endorsed by BlackBerry Limited or QNX.
Raspberry Pi is a trademark of Raspberry Pi Ltd.
