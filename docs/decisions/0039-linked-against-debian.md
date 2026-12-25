# 0039 — Every program links Debian's libraries, dynamically

**Date:** 2026-10-19 · **Status:** amended; the host command line superseded
by [0045](0045-a-static-cli-and-image-programs-built-on-trixie.md), and
restored by [0069](0069-a-debian-package-for-debian-13.md); accepted, being
built — libzstd, liblzma, zlib, jemalloc and OpenSSL are linked, every
program is built for the GNU target, `atomos-init`'s initramfs carrying its
loader and libraries, and each program's libraries are checked, libdbus the
keyring's ([0041](0041-libdbus.md)) until [0150](0150-atomos-dbus.md) and
the compositor's since
([0116](0116-the-compositor-s-input-through-logind-and-libinput.md)); `ring`
goes with [Q-237](../QUESTIONS.md#settled) · **Paragraphs:** §3, §4, §5 ·
the owner's rule of 2026-10-18 (CONTRIBUTING §3), Q-192, Q-203 · **Amended
by:** [0045](0045-a-static-cli-and-image-programs-built-on-trixie.md);
[0069](0069-a-debian-package-for-debian-13.md); [0150](0150-atomos-dbus.md)
· **Amended by:** [0300](0300-the-exit-from-debian.md) (2026-12-23: atomos's
own build of each library from its official release, not Debian's; zlib and
bzip2 their Rust ports)

> **Amended 2026-12-23** by [decision 0300](0300-the-exit-from-debian.md)
> (the owner, voice, 02:06; ~02:30 for zlib and bzip2). The rule stays --
> dynamic linking, one copy of each library, nothing bundled -- and its
> source changes: **every program in an image links atomos's own build of
> each C library, made from its project's official release, unpatched,**
> for the base line the image is; fixes reach the programs as atomos patch
> versions of that line, not as Debian's security updates. libzstd,
> liblzma, jemalloc and OpenSSL are those builds. **zlib and bzip2 are
> their Rust ports**: Rust crates use zlib-rs and libbz2-rs, and C
> programs link the same releases through their C ABI, so one
> implementation at one version serves both; `deny.toml`'s ban of
> `zlib-rs` as "a zlib beside Debian's" goes in the block that switches
> (M24.18). "The image is Debian 13 too" reads: atomos's programs are built
> against the base's SDK (M24.8). The host command line keeps Debian 13's
> libraries, as its package is for a Debian host
> ([0069](0069-a-debian-package-for-debian-13.md) stands). Until the base's
> libraries are built (stages B3 and B4 of roadmap M24), the images link
> Debian's, as written below.

## Context

Until now atomos compiled the C it needed into its programs: libzstd from
`zstd-sys`'s bundled sources, jemalloc from `tikv-jemalloc-sys`'s, `ring`'s
assembly and C, and the four programs that go into an image — `atomos-init`,
`atomos-testd`, `atomos-keyring`, `atomos-dyndns` — static, so that each
carried a C library of its own. Every one of those copies is a copy
Debian's security updates do not reach: a flaw in libzstd is fixed in Debian
the day it is announced, and in atomos only when somebody notices, bumps a
crate and builds again.

The owner's rule (2026-10-18): **every C library is linked dynamically,
against the version Debian's official `-dev` package provides — everywhere.**
One way security updates arrive, and no second place to keep.

## Decision

**Every program is built for `x86_64-unknown-linux-gnu` and links the
libraries Debian ships, as shared objects:**

| Library | Debian package | Through | Was |
| --- | --- | --- | --- |
| The C library and the dynamic loader | `libc6` | the target | a static C library, for the image's programs |
| libzstd | `libzstd1` (`libzstd-dev`) | `zstd`, feature `pkg-config` | `zstd-sys`'s bundled sources |
| liblzma | `liblzma5` (`liblzma-dev`) | `liblzma`, which asks `pkg-config` | `lzma-rust2`, in Rust |
| zlib | `zlib1g` (`zlib1g-dev`) | `flate2`, feature `zlib` | `miniz_oxide`, in Rust |
| jemalloc | `libjemalloc2` (`libjemalloc-dev`) | the linker, for `atomos` alone | `tikv-jemalloc-sys`'s bundled sources |
| libcrypto, libssl | `libssl3t64` (`libssl-dev`) | `openssl` ([0040](0040-openssl-everywhere.md)) | `ring`, `rustls`, RustCrypto |
| libdbus | `libdbus-1-3` (`libdbus-1-dev`) | `dbus` ([0041](0041-libdbus.md)), the compositor's alone since [0150](0150-atomos-dbus.md) | `zbus`, in Rust; atomos's own `atomos-dbus` ([0150](0150-atomos-dbus.md)) |
| Linux-PAM | `libpam0g` (`libpam0g-dev`) | declared by hand in `atomos-syscall`'s `raw` module (desktop-quality DQ-12), `atomos-login`'s alone | -- |

- **The build machine is Debian 13** (§2), with `ci/host-setup.sh`'s packages:
  `atomos` runs against the libraries it was linked with, and so does every
  program it puts into an image, since the image is Debian 13 too and holds
  the same packages — each program's libraries are in the image because the
  program's module asks for their packages.
- **`atomos-init` runs before the root file system is there**, from the
  initramfs. The initramfs carries what it needs beside it: the dynamic
  loader its `PT_INTERP` names and each library its `DT_NEEDED` lists, copied
  from the image the same build made — Debian's files, updated whenever the
  image is.
- **Nothing falls back to a bundled copy.** `liblzma-sys` and `libz-sys`
  compile their own sources where `pkg-config` finds no library; each shipped
  program's test reads its `DT_NEEDED` and fails where a library named here
  is missing from it, so a fallback is a failure and not a silent copy.
- **Each program's module asks for its libraries' packages**, so that the
  image has them because somebody said so: `dyndns` for `atomos-dyndns`,
  `keyring` for `atomos-keyring`; `atomos-init` needs the C library alone,
  which every image has, and `atomos-testd` libssl and libcrypto beside it
  for its TLS checker (Q-249), which every image has as well: Debian's
  systemd depends on `libssl3t64`.

## The alternatives

- **Static, as before**: one file that runs anywhere — and a copy of every
  library that Debian's updates never touch. Ruled out by the rule.
- **Static for `atomos-init` alone**, which runs before the root is
  mounted: the one place a static program is simplest. Ruled out by the
  same rule — the owner wrote "everywhere" — and unnecessary: the loader and
  the C library are two files the image has anyway. Asked again as the
  simplification audit's E1 -- glibc's static-pie, 1.57 MB less in every
  UKI's initramfs -- and kept out by the owner on 2026-12-20: the rule
  stands ([0156](0156-simplification-audit-first-measured-cuts.md)).

## What it costs

- `atomos` runs on Debian 13 and nowhere else without rebuilding — which is
  what §2 already asks of a build machine.
- The initramfs grows by the loader and the C library, about 2.5 MiB before
  compression (measured with the change).
- jemalloc is Debian's 5.3.0 rather than the crate's 5.3.1: about 70 MB more
  at a build's peak, which is still about 90 MB less than glibc's allocator
  ([measurement 0047](../measurements/0047-the-allocator-again.md)). It is
  linked as the program's own library, ahead of the C library, so that
  `malloc` binds to it — a test asks the loader.
- libzstd is compiled for every x86-64 rather than for x86-64-v3: the
  squashfs writer's compression takes about 4 % longer, the output the same
  ([measurement 0046](../measurements/0046-debians-libzstd.md)).
- zlib replaces `miniz_oxide` for a VMDK's grains and a layer's gzip, and
  liblzma replaces `lzma-rust2` for the archive's indexes and the rescue
  shell's package.

## What checks it

The `deps` stage: no `vendored`, `bundled` or `static` feature of a `*-sys`
crate as cargo resolves the workspace, and `zstd-sys` asked for `pkg-config`.
Each shipped program's `tests/linked.rs` — `atomos`, `atomos-init`,
`atomos-testd`, `atomos-keyring`, `atomos-dyndns` — holds its `DT_NEEDED` to
exactly the libraries this table names for it. The build refuses an image
that lacks a library a program it carries needs; the acceptance tests boot
every one of them, `atomos-init` first.

**Since 2026-12-25 (M15.120, D-20261223-2358):** every C library a program
links is a row of `ci/c-libraries.tsv` -- the deps stage holds every `-sys`
crate with a build script to a row, and the clippy stage's `links` job every
library a build script links, linked as its row says -- and the engine's
audit refuses a finished image whose root or initramfs holds a static
program, another C library's loader or two files of one soname, but for the
rows of `crates/atomos-engine/data/linkage-exceptions.tsv`, and says each C
library compiled into a binary (CONTRIBUTING §3).

## Later

**2026-12-12.** libseccomp, which the build sandbox's owners emulation
brought in (decision 0050), left with it (decision 0055, M15.23): `atomos`
links against no `libseccomp.so.2`.
