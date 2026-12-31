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
[0069](0069-a-debian-package-for-debian-13.md); [0150](0150-atomos-dbus.md);
[below, 2026-12-24](#amended-2026-12-24-linux-pam-in-a-crate-of-its-own);
[below, 2027-01-01](#amended-2027-01-01-the-test-daemon-asks-pam-too)
· **Amended by:** [0300](0300-the-exit-from-debian.md) (2026-12-23: atomos's
own build of each library from its official release, not Debian's; zlib and
bzip2 their Rust ports); [0422](0422-one-standard-for-binding-a-c-library.md)
(2026-12-29: every library through a binding of atomos's own; zlib and
bzip2 through the one shared library, never compiled in)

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

> **Amended 2026-12-29** by
> [decision 0422](0422-one-standard-for-binding-a-c-library.md) (the
> owner's D-20261227-1953-5; block bindingstandard, roadmap M0.620), and
> its sentence on zlib and bzip2 corrected (the coordinator, 2026-12-28
> 05:37, on the study compressionports). Every C library a program links
> is reached through a binding of atomos's own -- one crate per library or
> family, its declarations generated from the release atomos ships, the
> library linked by that crate's build script alone, dynamically, one copy
> -- and never through a foreign `*-sys` crate or a build script that asks
> `pkg-config` or compiles a bundled copy; "found by `pkg-config`" below
> reads so for the foreign crates still on the locks, each a row of the
> debt list with the block that replaces it (01-xkbcommonbinding,
> 01-libinputbinding, 01-compressionports, 09-compressionbinding,
> 10-tssbinding). The sentence of the amendment above, "Rust crates use
> zlib-rs and libbz2-rs, and C programs link the same releases through
> their C ABI", reads as 0300 (plan, 2026-12-24) says it: atomos's Rust
> programs take zlib and bzip2 through the one shared library each the
> recipes install (`libz.so.1`, `libbz2.so.1.0`, built from those ports'
> C ABI), by a binding of atomos's own, and the ports are never compiled
> into them -- a Rust program carrying a port while the C programs map the
> shared library is the second copy D-20261223-2358 rules out (form A).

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
| zlib | `zlib1g` (`zlib1g-dev`) | `flate2`, feature `zlib`; `atomos-zlib`, its declarations generated from zlib's header, since 2026-12-31 ([0422](0422-one-standard-for-binding-a-c-library.md), roadmap M3.308) | `miniz_oxide`, in Rust |
| libbz2 | `libbz2-1.0` (`libbz2-dev`) | `bzip2`, feature `bzip2-sys`; `atomos-bzip2`, its declarations generated from libbzip2's header, since 2026-12-31 ([0422](0422-one-standard-for-binding-a-c-library.md), roadmap M3.308) | `libbz2-rs-sys`, in Rust |
| jemalloc | `libjemalloc2` (`libjemalloc-dev`) | the linker, for `atomos` alone | `tikv-jemalloc-sys`'s bundled sources |
| libcrypto, libssl | `libssl3t64` (`libssl-dev`) | `openssl` ([0040](0040-openssl-everywhere.md)) | `ring`, `rustls`, RustCrypto |
| libdbus | `libdbus-1-3` (`libdbus-1-dev`) | `dbus` ([0041](0041-libdbus.md)), the compositor's alone since [0150](0150-atomos-dbus.md) | `zbus`, in Rust; atomos's own `atomos-dbus` ([0150](0150-atomos-dbus.md)) |
| Linux-PAM | `libpam0g` (`libpam0g-dev`) | `atomos-pam`, its declarations generated from Linux-PAM's headers (desktop-quality DQ-12; [below](#amended-2026-12-24-linux-pam-in-a-crate-of-its-own)), `atomos-login`'s alone among the programs an image ships, and `atomos-testd`'s on test images ([below](#amended-2027-01-01-the-test-daemon-asks-pam-too)) | declared by hand in `atomos-syscall`'s `raw` module, until 2026-12-24 |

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
  shell's package. *(Amended 2026-12-24, D-20261224-1352: the boot image
  carries no rescue shell any more.)*

## What checks it

The `deps` stage: no `vendored`, `bundled` or `static` feature of a `*-sys`
crate as cargo resolves the workspace, and `zstd-sys` asked for `pkg-config`.
Each shipped program's `tests/linked.rs` — `atomos`, `atomos-init`,
`atomos-testd`, `atomos-keyring`, `atomos-dyndns` — holds its `DT_NEEDED` to
exactly the libraries this table names for it. The build refuses an image
that lacks a library a program it carries needs; the acceptance tests boot
every one of them, `atomos-init` first.

## Later

**2026-12-12.** libseccomp, which the build sandbox's owners emulation
brought in (decision 0050), left with it (decision 0055, M15.23): `atomos`
links against no `libseccomp.so.2`.

## Amended 2026-12-24: Linux-PAM in a crate of its own

**Why.** The table above has said since the login daemon came (DQ-12)
that Linux-PAM is `atomos-login`'s alone, and what a program needs at
run time held to it: `--as-needed` left `libpam.so.0` out of every
program's `DT_NEEDED` but the daemon's. At link time it did not hold. The
binding was a module of `atomos-syscall`, whose `#[link(name = "pam")]`
reaches every crate built on it -- 64, PID 1 among them -- so each of
their links asked for `-lpam` and failed where Linux-PAM's development
files were not installed: the router's fuzzing and mutation loops built
nothing for days (follow-ups R13-1), and the image programs' build
environment (`atomos_engine::programs::ENVIRONMENT`) had to carry
`libpam0g-dev` for programs that never call PAM (dependencyaudit, item
8). A Cargo feature cannot keep it out: Cargo unifies features across a
build, so one crate that turns it on turns it on for all.

**What.** The binding is `atomos-pam`, a crate of its own, which
`atomos-login` alone depends on (§5's direction table refuses the edge
from any other crate), so that no other program's link names the
library; what links it beyond the daemon is the daemon's own code under
test -- the fuzz target of its protocol, `read_login_call`, and the tests
of `atomos-cli` and the greeter that start the daemon -- which is why
`libpam0g-dev` stays among the packages of every stage that compiles
(`ci/tools.tsv`). It follows the pattern decision 0261 set for OpenSSL and the
owner's rule of 2026-12-22 for every C library (generated, one checked
wrapper, only what atomos uses): its declarations, `src/raw/ffi.rs`, are
bindgen's translation of Linux-PAM's headers for the symbols its
`bindings.list` names, generated by the one generator of every C
library's binding, `cargo xtask binding` (atomos-ci's `binding`, which
replaced atomos-openssl's script with the same output), and held to it by
the `deps` stage; its `raw` module keeps the calls and the conversation
under PAM-1 to PAM-6. CONTRIBUTING §3's exception for `atomos-syscall`
moves in part and grows by no call, as it did for `atomos-syscall-process`
(decision 0200): the same calls and the same `unsafe`, counted by that
crate's test of the sites over all three `raw` modules, which names the
one site more the generated declarations write -- the conversation
function's type, `unsafe extern "C" fn`, the type of the callback
Linux-PAM calls. The image programs' build environment drops
`libpam0g-dev`; `libdbus-1-dev`, which no program has linked since
decision 0150, had left it already.

**What checks it.** At link time, §5's direction table, which names
`atomos-pam` among `atomos-login`'s links alone, so that no other crate's
link is handed `-lpam`; and the image programs' build, whose environment
no longer holds the library. At run time, each program's
`tests/linked.rs`, as before, holds its `DT_NEEDED` (only
`atomos-login`'s names `libpam.so.0`) -- which `--as-needed` kept so
before the move too, and so says nothing of the link.

## Amended 2027-01-01: the test daemon asks PAM too

**Why.** The fallback service every image laid from Debian's packages
carries since roadmap M4.353 refuses each service without a stack of its
own; Debian's admitted an account whose password field is empty with an
empty password (`pam_unix nullok` of its `common-auth`). Only a
transaction that asks PAM's authentication, with an empty password,
through a service without a stack, on a booted image, shows that fall
closed (acts-r34's lane note to pamotherdeny; the coordinator's ruling of
2027-01-01 14:55 on archreview-r186 R186-1). No program an image carries
could ask it: the login daemon, the one that links Linux-PAM, asks with
`PAM_DISALLOW_NULL_AUTHTOK`, and every other client of the machine's asks
a service with a stack of its own.

**What** (the coordinator's ruling of 2027-01-01 17:05 on pamotherdeny's
question, option (a)). `atomos-testd` may depend on `atomos-pam`: a test
image's daemon, which a test lays in its own layer (Q-184) and no shipped
image carries, asks one transaction of the machine's own,
`atomos-testd pam-asks --service=NAME --account=NAME`, the password on
its standard input, and says the two statuses. §5's direction table
names `atomos-pam` among `atomos-testd`'s links, with why, and the rule
of the crate that binds a C library only named programs link
(`C-CRATES-2`) names both; `libpam0g-dev` stays among the packages of
every stage that compiles (`ci/tools.tsv`), for it as for the daemon --
the image programs' builder that dropped it went with decision 0045's on
2026-12-26, and the programs are built in the workspace. A test image
is made only of an image that keeps `libpam0g`, as of every library the
test daemon links (`atomos_test_image::LINKS`, REQ-TESTIMAGE-11): every
image laid from Debian's packages does, systemd depending on it. The
link goes with PAM (pamexit1 to pamexit3, D-20261226-1701), before any
image without Linux-PAM is tested.

**What checks it.** At link time, the direction table and `C-CRATES-2`,
which refuse the edge from any crate but the two. That no shipped image
carries the test daemon: no module runs it
(`atomos-modules`' contract test
`no_shipped_image_s_root_takes_the_test_daemon`, which holds every
module's programs and the Desktop's without it), so the build lays it in
no root (`programs_laid`). At run time, `atomos-testd`'s
`tests/linked.rs` holds its `DT_NEEDED` to `LINKS`, `libpam.so.0` among
them, and `atomos-login`'s holds its own.
