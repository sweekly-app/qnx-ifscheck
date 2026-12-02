# Codelab: catch a broken QNX 8.0 boot image before you flash it

**Time:** about 20 minutes · **You need:** Python 3.9 or later, git · **You don't need:** a board, an emulator or a QNX installation

## What you'll build

You will take a boot image buildfile for a 64-bit (aarch64le) board that "almost"
works, find every problem in it from your laptop, fix them one at a time, and
finish with a CI job that refuses a broken image before anyone flashes it.

## What you'll learn

- How a QNX boot image is put together: the bootstrap, the startup script and
  the files placed in `/proc/boot`.
- Why an image can build cleanly and still fail on the board: missing shared
  libraries, a missing runtime linker, binaries for the wrong OS or CPU, and
  boot-time races on `/dev` entries.
- How to read what a binary needs from its ELF headers.
- How to run the check in CI with SARIF output.

---

## Step 1. Get the code and the demo files (2 min)

```
git clone https://github.com/sweekly-app/qnx-ifscheck
cd qnx-ifscheck
pip install .
python examples/make_demo.py
cp examples/broken.build examples/broken.orig
```

The last line keeps a copy of the original buildfile: you will edit
`broken.build` by hand, and step 9 runs `ifscheck fix` on the original.
(Without git, download and unpack the repository instead of cloning it, then run
the same last three lines.) In Windows `cmd.exe`, the copy line is
`copy examples\broken.build examples\broken.orig` (PowerShell accepts `cp`).

`make_demo.py` creates `examples/out/stage/aarch64le/`, laid out like a QNX
target tree (`bin`, `sbin`, `lib`, `usr/lib`, `boot/sys`). The files in it are
synthetic: they carry real ELF headers (CPU, program interpreter, needed
libraries) but no code. That is all the checker reads, so you can follow the
whole codelab without the QNX SDP. On a real project, you point `--root` at
your QNX 8.0 target directory and your own staging tree instead.

If you have clang and ld.lld, `python examples/make_demo.py --llvm` builds the
same files as real compiled code (target `aarch64-unknown-nto-qnx800`, no QNX
SDP files); every finding in this codelab stays the same.

## Step 2. Read the buildfile (3 min)

Open `examples/broken.build`. It has three parts.

**The bootstrap** is the inline file with `virtual=`. `aarch64le` is the CPU;
`raw` is the image format. It runs the board's startup program, then the kernel:

```
[virtual=aarch64le,raw] .bootstrap = {
    startup-demo-board -v
    PATH=/proc/boot procnto-smp-instr -v
}
```

**The startup script** is the inline file with `[+script]`. After the kernel
is up, it runs these lines in order. `&` starts a program in the background:

```
[+script] .script = {
    i2c-demo &
    devc-serdemo -e -b115200 &
    reopen /dev/ser1
    ...
}
```

**The file list** says what goes into the image. A bare name such as `ksh`
is found on the host's search path and placed at `/proc/boot/ksh`;
`target=host` names both sides; `[type=link]` makes a symbolic link; an
attribute group in front of a line (`[perms=0644]`) applies to that line only.

Before reading on, try to spot the problems yourself. There are ten.

## Step 3. Run the check (1 min)

```
ifscheck examples/broken.build --root examples/out/stage
```

You get seven errors and three warnings, each with
the buildfile line. The exit status is 1, so a script or CI job stops here.

## Step 4. The runtime linker (IFS011) (2 min)

```
examples/broken.build:25: error IFS011: runtime linker /usr/lib/ldqnx-64.so.2 (asked for by /proc/boot/devc-serdemo and 4 more) is not in the image
```

A dynamically linked program names its loader in the ELF `PT_INTERP` header.
When the kernel starts the program, it loads that path first. If the path is
not in the image, *every* dynamic program fails, and the console usually shows
nothing more useful than a failed exec.

See it for yourself:

```
ifscheck deps examples/broken.build --root examples/out/stage --target sensord
```

```
/proc/boot/sensord  [interp /usr/lib/ldqnx-64.so.2, MISSING]
    libsensor.so.1 => MISSING
    libgcc_s.so.1 => /proc/boot/libgcc_s.so.1
        libc.so.6 => /proc/boot/libc.so.6
    libc.so.6 => /proc/boot/libc.so.6
```

**Fix:** add the linker under the path the programs ask for, next to the libraries:

```
/usr/lib/ldqnx-64.so.2=ldqnx-64.so.2
```

QNX's own board buildfiles do the same in two lines: `ldqnx-64.so.2` among
the boot files, and `procmgr_symlink ../../proc/boot/ldqnx-64.so.2 /usr/lib/ldqnx-64.so.2`
near the top of the startup script. ifscheck accepts either form; `ifscheck fix`
adds the one-line form.

Notice `libc.so.6 => /proc/boot/libc.so.6`, although the buildfile says
`libc.so`. When `mkifs` adds a shared object, it stores it under its SONAME
(here `libc.so.6`) and links the name you wrote to it. `ifscheck` reads the
SONAME from the host file and does the same, so it does not report a false
"missing libc".

## Step 5. A missing library (IFS010) (2 min)

```
examples/broken.build:27: error IFS010: libsensor.so.1 is needed by /proc/boot/sensord and 1 more but is not in the image
    hint: found on the host at examples/out/stage/aarch64le/usr/lib/libsensor.so.1: add it to the buildfile
```

`sensord` lists `libsensor.so.1` in its `DT_NEEDED` entries; nothing in the
image provides that name. On the board, `sensord` would fail at start-up with a
library-not-found error. The hint found the library on your search path.

**Fix:** add `libsensor.so.1` under `# Libraries`.

If the library is on a file system that is mounted later in the boot (a QNX6
partition, for example), tell the checker instead:
`--assume-present libsensor.so.1` or `--external-libs path/to/that/tree/lib`.

`mkifs` itself can add missing libraries with the `autoso` attribute;
`ifscheck` understands `[autoso=add]` and lowers the finding to a note when
the library is on the search path.

## Step 6. Wrong OS, wrong CPU, wrong permissions (IFS012, IFS013, IFS015) (3 min)

```
examples/broken.build:28: error IFS015: /proc/boot/sensorctl is an executable but has mode 0644 (perms=0644)
examples/broken.build:29: error IFS012: /proc/boot/logger asks for a non-QNX loader /lib/ld-linux-aarch64.so.1: built with a host toolchain, not for QNX
examples/broken.build:30: error IFS013: /proc/boot/telemetry is x86_64 (little-endian) but the image is aarch64le
```

- `logger` was built with a host (Linux) cross-compiler. It is an aarch64 binary, so a
  quick `file` check looks fine, but its loader is glibc's. Rebuild it with the
  QNX 8.0 toolchain.
- `telemetry` came from the x86_64 build directory. The checker compares every
  binary's ELF machine and byte order with the `virtual=` CPU.
- `sensorctl` is executable on the host, but `[perms=0644]` takes the execute
  bit away in the image.

**Fix:** remove `logger` and `telemetry` (or include the right builds), and
drop `[perms=0644]` from `sensorctl`.

QNX 8.0 targets are 64-bit only (aarch64le and x86_64). A 32-bit binary, or a
32-bit CPU in `virtual=`, is reported as IFS014.

## Step 7. The startup script (IFS030, IFS031) (3 min)

```
examples/broken.build:13: warning IFS031: reopen /dev/ser1 without an earlier 'waitfor /dev/ser1'
examples/broken.build:14: warning IFS031: sensord uses /dev/i2c1, but no earlier line waits for it
examples/broken.build:16: error IFS030: slog2info is not in the image (PATH=/proc/boot)
```

Drivers create their `/dev` entries a moment after they start. The script
does not wait by itself, so `reopen /dev/ser1` can run before `/dev/ser1`
exists. It can work on your desk and fail on a slower board, now and then.
`waitfor` blocks until the path exists (with an optional timeout in seconds):

```
    i2c-demo &
    devc-serdemo -e -b115200 &
    waitfor /dev/ser1
    reopen /dev/ser1
    waitfor /dev/i2c1
    sensord -d /dev/i2c1 &
```

`slog2info` is run by the script, but no file in the image provides it on the
script's PATH. Add it to the image or remove the line. Here, remove it, and
remove `telemetry &` with the binary from step 6.

## Step 8. Links and typos (IFS020, IFS040) (1 min)

```
examples/broken.build:33: error IFS020: link /bin/sh -> /proc/boot/kshh: the target is not in the image
examples/broken.build:34: warning IFS040: unknown attribute 'prem'; did you mean 'perms'?
```

**Fix:** `[type=link] /bin/sh=/proc/boot/ksh` and `[perms=0644] /etc/motd = {`.

## Step 9. Check again (1 min)

```
ifscheck examples/broken.build --root examples/out/stage
```

Fix whatever remains until you see `0 error(s), 0 warning(s), 0 note(s)`.
Compare your file with `examples/fixed.build`; the lines can sit in a
different order there (it groups the runtime linker with the libraries), and
both check clean.

**Or let ifscheck do the safe part.** Get the original file back first with
`cp examples/broken.orig examples/broken.build` (the copy from step 1). Then:

```
ifscheck fix examples/broken.build --root examples/out/stage
```

It prints the edits as a diff and ends with:

```
7 fix(es) applied in the diff above
3 finding(s) need a person:
  examples/broken.build:16: error IFS030: slog2info is not in the image (PATH=/proc/boot)
  examples/broken.build:29: error IFS012: /proc/boot/logger asks for a non-QNX loader /lib/ld-linux-aarch64.so.1: built with a host toolchain, not for QNX
  examples/broken.build:30: error IFS013: /proc/boot/telemetry is x86_64 (little-endian) but the image is aarch64le
```

Seven edits are safe because the right text is known: the `waitfor` lines, the
runtime linker line, the `libsensor.so.1` line, the execute permission, the
link target and the attribute name. The other three need a person: `logger`
and `telemetry` need a correct binary, and `slog2info` is a decision (add the
program or drop the line). `--write` applies the edits in place. `fix` exits
0 whenever it could run, even with findings left; in CI, gate on `ifscheck`
itself (exit 1 on an error).

While you are here, look at what the image carries:

```
ifscheck size examples/fixed.build --root examples/out/stage
```

The last section lists shared libraries no binary lists in `DT_NEEDED` ("none"
for `fixed.build`). Some are loaded with `dlopen()` (drivers and plug-ins), so
check before deleting; the rest is flash space you can win back.

## Step 10. Stop broken images in CI (2 min)

Add a job that runs on every change to your buildfiles. With GitHub Actions:

```yaml
name: boot-image
on: [pull_request]
jobs:
  ifscheck:
    runs-on: ubuntu-latest
    permissions: { contents: read, security-events: write }
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with: { python-version: "3.12" }
      - run: pip install git+https://github.com/sweekly-app/qnx-ifscheck
      - run: ifscheck images/board.build --root stage -f sarif -o ifscheck.sarif
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with: { sarif_file: ifscheck.sarif }
```

The job fails on any error, and each finding appears as an annotation on the
buildfile line in the pull request. In other CI systems, use `-f gcc` (one line
per finding, understood by most editors and CI log parsers) or `-f json`.

If your CI has no staging tree, `--no-host` still checks the buildfile itself:
syntax, the startup script, links and attributes.

## Recap

- A clean `mkifs` run says the image was assembled, not that it will boot.
- Most "it built but doesn't start" problems are visible in ELF headers and in
  the buildfile: interpreter paths, needed libraries, CPU, permissions,
  script order.
- `ifscheck` finds them in one pass on the host and points at the line.

## Next steps

- Run it on your own image: `ifscheck path/to/your.build --root "$QNX_TARGET" --root your/stage`.
- `ifscheck rules` and [docs/rules.md](docs/rules.md) list every check and its fix.
- Silence a finding you accept: `# ifscheck: ignore IFS010` at the end of its line.

---

QNX is a trademark of BlackBerry Limited; this project is not affiliated with
or endorsed by BlackBerry Limited or QNX.
