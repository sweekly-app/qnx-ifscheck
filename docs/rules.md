# Rules

Every rule, its default severity, what it means and how to fix it. Silence one finding with `# ifscheck: ignore IFSnnn` on its line, or turn a rule off with `--disable IFSnnn`.

## IFS001

**Buildfile syntax error** (error)

The line cannot be read as an attribute group, a file line or an inline file. A buildfile with no entries at all (only comments and blank lines) is also an error, reported on line 1: it defines nothing to put in the image.

**Fix:** Close the `[` or `{`; write links as `[type=link] /path=target`.

## IFS002

**Host file not found** (error)

mkifs will stop on this file. Check the search path (search=, MKIFS_PATH, --search or --root) or mark the file [+optional].

**Fix:** Fix the path, set the variable (`-D NAME=VALUE` or the environment), add the directory with `search=`/`--search`/`--root`, or mark the line `[+optional]`.

## IFS003

**Target path defined twice** (warning)

Two lines put something at the same path in the image; only one can win.

**Fix:** Keep one of the two lines.

## IFS010

**Shared library missing from the image** (error)

A binary in the image lists this library in DT_NEEDED, and nothing in the image provides it under that name (mkifs's automatic SONAME links are taken into account). The program fails to start at run time. Add the library (or a [type=link] with that name), or declare it with --assume-present / --external-libs if a file system mounted later provides it.

**Fix:** Add the library to the buildfile (the hint shows where it is on the host), or use `[autoso=add]`, or declare a library that a later-mounted file system provides with `--assume-present`/`--external-libs`.

**Automatic:** `ifscheck fix` adds the library line, only when the library is found on the host and the line is not `autoso`.

## IFS011

**Runtime linker path missing** (error)

Dynamically linked binaries ask the kernel for the program interpreter named in PT_INTERP. If that path does not exist in the image, every dynamic program fails to start. On QNX 8.0 the runtime linker is its own file: QNX's board buildfiles put ldqnx-64.so.2 in /proc/boot and link it from the startup script with `procmgr_symlink ../../proc/boot/ldqnx-64.so.2 /usr/lib/ldqnx-64.so.2`; a line such as `/usr/lib/ldqnx-64.so.2=ldqnx-64.so.2` works too.

**Fix:** Add the runtime linker at the path the binaries ask for: `/usr/lib/ldqnx-64.so.2=ldqnx-64.so.2`, or `ldqnx-64.so.2` plus the `procmgr_symlink` line in the startup script.

**Automatic:** `ifscheck fix` adds the `/usr/lib/ldqnx-64.so.2=ldqnx-64.so.2` style line, only when the linker is found on the host.

## IFS012

**Binary built for another operating system** (error)

The program interpreter is a non-QNX (Linux glibc or musl) loader: this binary was built with a host toolchain, not the QNX 8.0 toolchain.

**Fix:** Rebuild the program with the QNX 8.0 toolchain (`qcc`/`q++`, or a CMake toolchain file for QNX).

## IFS013

**Architecture does not match the image** (error)

The binary's ELF machine or byte order differs from the CPU in the bootstrap's virtual= attribute.

**Fix:** Rebuild for the image's CPU, or include the build for the right variant directory.

## IFS014

**32-bit target on QNX 8.0** (error)

QNX 8.0 targets are 64-bit (aarch64le and x86_64). 32-bit binaries and 32-bit virtual= CPUs belong to earlier releases.

**Fix:** Use an aarch64le or x86_64 build; QNX 8.0 has no 32-bit targets.

## IFS015

**Executable without execute permission** (error)

The file is an ELF executable but its image permissions have no execute bit.

**Fix:** Give the file `perms=0755` (or fix the host file's mode).

**Automatic:** `ifscheck fix` sets `perms=` with the execute bits added, only when `perms=` is on that line.

## IFS016

**ELF file cannot be read** (warning)

The file starts like an ELF file but its headers are damaged or truncated.

**Fix:** Rebuild or re-copy the file; it is probably truncated.

## IFS017

**Script interpreter not in the image** (warning)

A '#!' script names an interpreter path that the image does not contain.

**Fix:** Add the interpreter (or a link at that path, such as `[type=link] /bin/sh=/proc/boot/ksh`), or change the `#!` line.

## IFS020

**Link points to a missing boot file** (error)

A [type=link] entry, or a `procmgr_symlink` line in the startup script, points into /proc/boot at a name the image does not contain.

**Fix:** Point the link at a file the image contains (the hint names a close match).

**Automatic:** `ifscheck fix` points the link at the one `/proc/boot` file that is one edit away from the target, only when exactly one is.

## IFS030

**Boot script runs a program that is not in the image** (error)

The startup script starts a program that cannot be found on its PATH inside the image. It is a warning when the program can only come from a directory on the PATH that is mounted later.

**Fix:** Add the program to the image, fix its name, or put its directory on the script's PATH.

## IFS031

**Device used before it is waited for** (warning)

Drivers started in the background create their /dev entries a little later. A 'waitfor /dev/...' line before the first use avoids a boot-time race. ifscheck treats a driver started in the foreground (no `&`) as having created its device by the next line, so a foreground `devc-ser*` (`/dev/ser`), `devc-con*` (`/dev/con`), `devc-pty` (`/dev/pty`, `/dev/ttyp`), other `devc-` (`/dev/ser`, `/dev/con`, `/dev/tty`), `devb-` (`/dev/hd`, `/dev/sd`, `/dev/emmc`, `/dev/umass`, `/dev/cd`), `devf-` (`/dev/fs`), `devu-` or `io-usb` (`/dev/usb`) driver counts as ready for the devices of its family; only `&` starts a race. A `waitfor` on a disk also covers its partitions (`waitfor /dev/hd0` covers `/dev/hd0t177`).

**Fix:** Add `waitfor /dev/NAME` (optionally with a timeout in seconds) before the line.

**Automatic:** `ifscheck fix` inserts the `waitfor /dev/NAME` line before the use.

## IFS032

**Bootstrap is incomplete** (error)

A bootable image needs a startup program and the procnto kernel in its bootstrap (the inline file with virtual=). A kernel name that starts with `procnto` but is not `procnto`, `procnto-smp`, `procnto-instr` or `procnto-smp-instr` is an error too (a typo boots nothing). It is a warning for a missing `startup-*` program or a `virtual=` CPU that is not a QNX 8.0 target.

**Fix:** The bootstrap should start the board's `startup-*` program and end with the kernel, for example `PATH=/proc/boot procnto-smp-instr`.

## IFS033

**No startup script** (warning)

The image has a bootstrap but no [+script] file, so nothing is started after the kernel.

**Fix:** Add a `[+script] .script = { ... }` file, unless this is a secondary image.

## IFS040

**Unknown attribute (probable typo)** (warning)

The attribute is not one mkifs knows and is close to one it does.

**Fix:** Correct the attribute name.

**Automatic:** `ifscheck fix` replaces the attribute name with the suggested one.

## IFS050

**Library not referenced by any binary** (note)

Nothing in the image lists this library in DT_NEEDED. It may be loaded with dlopen() (drivers, plug-ins); otherwise it is dead weight.

**Fix:** If no program loads it with `dlopen()`, remove it to save space.

## Sources

The rules follow the public QNX 8.0 documentation (read 19 Nov 2026):

- [mkifs](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/topic/m/mkifs.html): buildfile syntax, attributes, search path, host files that cannot be found (IFS001, IFS002, IFS040).
- [autoso](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.building/topic/buildfiles/autoso.html): missing shared libraries detected at build time (IFS010).
- [waitfor](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/topic/w/waitfor.html): waits until a path exists, optional timeout in seconds (IFS031).
- [Partitions](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.sys_arch/topic/fsys_Partitions.html): partition names are the disk's name with the partition type appended (IFS031).
- [dumpifs](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/topic/d/dumpifs.html): lists the contents of a built image.
