# 0045 -- A static command line, and image programs built on trixie

**Date:** 2026-12-05 · **Status:** superseded in part; accepted, not built;
the host command line and its release superseded by
[0069](0069-a-debian-package-for-debian-13.md) (2026-12-13): no static
program, no vendored libraries, no archive or installer, but a `.deb` for
Debian 13; what it says of the image programs' clean build was built (M2.2)
and, never called, removed on 2026-12-27 (block onerelease) under the
owner's one build (D-20261223-0852-2, [0318](0318-one-build-for-every-image.md)):
the image programs are built one way, `cargo xtask release programs`, until
the base line's cargo recipe builds them against its SDK
([0300](0300-the-exit-from-debian.md), M24.4, M24.8) ·
**Paragraphs:** §3, §4, §5 · [round 16](../planning/round-16.md#releases)
for the host command line · **Amends:**
[0039](0039-linked-against-debian.md) (its host command line, built static;
restored by 0069) · **Superseded in part by:**
[0069](0069-a-debian-package-for-debian-13.md)

## Context

[0039](0039-linked-against-debian.md) links every program against Debian's
libraries, dynamically. For the programs inside an image that is right: the
target is always Debian 13, and Debian's security updates reach them through
the archive. For the host command line it ties `atomos` to the machine it was
built on: today's binary needs `GLIBC_2.39` and `OPENSSL_3.2.0`, so it runs
on Debian 13 and few others. The owner wants nightly and tagged releases that
install on any Linux with one command (round 16).

## Decision

- **The host `atomos` binary is static.** *(Superseded by 0069: it is built
  for the GNU target against Debian 13's libraries, as 0039 says.)* OpenSSL, zstd, xz, zlib and jemalloc are built from source and linked in
  through their crates' vendored features (`openssl-src` and its peers).
  OpenSSL stays the one cryptography library ([0040](0040-openssl-everywhere.md));
  rustls is not reopened.
- **The image programs** -- `atomos-init`, `atomos-testd`, `atomos-keyring`,
  `atomos-dyndns` -- and the upstream software atomos compiles itself
  (Kanidm) **stay dynamic against Debian 13**, as 0039 says, and are **always
  built in a clean Debian 13 chroot** made in a user namespace
  (mmdebstrap's way, no VM), never against the host's libraries, and shipped
  prebuilt in the release.
- `cargo build` builds the command line; `cargo xtask` builds everything;
  `cargo xtask dist` makes the release: an archive and a one-command
  installer, with the configuration's JSON Schema in it. No `.deb`, no
  container image, for now.
- The Rust toolchain in the chroot is the Rust project's, held to its
  release key by fingerprint ([Q-283](../QUESTIONS.md#settled)).

## Consequences

- Security fixes in the vendored libraries reach the command line only by a
  new atomos release: the scan reports the vendored versions (RustSec and
  the libraries' advisories), and the nightly picks fixes up.
- The xtask crate is new and approved by the owner (round 16).
- The binary's size grows by the vendored libraries; measured when built.

## As built

The image programs' clean build (roadmap M2.2) is the build facility's
([0056](0056-the-build-sandbox-a-central-facility.md)), not a second
mechanism: its environment is Debian's root laid by the package module at
a lock list's state, with `build-essential` and the libraries' `-dev`
packages; the Rust project's toolchain under its release key, pinned by
the SHA-256 of its key packet; the crates `Cargo.lock` pins, each held to its checksum; and
cargo run once, `--locked --offline`, in the build sandbox, under
subordinate ids, refused where the sandbox would map the machine's root.
What each program links is checked against the environment it was built
in. What is built is the workspace's manifest, lock file and crates, of
the revision the tooling states ([0068](0068-every-program-names-its-commit.md)),
stated clean unless uncommitted changes are allowed, and no repository is
read; what of `.cargo/config.toml` reaches the compile is the processor's flags
and nothing else; and every path is the one scheme a release is built at
(`data/release-paths`), the same that `ci/release-flags.sh` remaps a build
machine's places to. `atomos_engine::programs::build` was the entry point;
with `cargo xtask dist` superseded ([0069](0069-a-debian-package-for-debian-13.md)),
nothing called it.

**Removed 2026-12-27** (block onerelease; the owner's one build,
D-20261223-0852-2, [0318](0318-one-build-for-every-image.md); the standing
review's R30-5, point 4): the clean build was a second way to build the
programs a release ships, beside the one every image and the release take
(`cargo xtask release programs`), on Debian's root, which the exit from
Debian removes, and its bytes were never compared with the first's. It
went whole -- the module, its tests, its fuzz targets of the lock and of
Rust's manifest and its page -- and with it what only it used: the writing of `.cargo/config.toml`
into cargo's home (`atomos-cargo`'s `Settings::written`), and Q-283's
check of the manifest Rust's project signs, which nothing else called:
the line's Rust toolchain (roadmap M24.5) takes Rust's releases under
that key with its own caller. The release paths' scheme moved to the one
build that reads it
(`crates/atomos-ci/data/release-paths`). The lasting form is the base
line's cargo recipe against its SDK, in the hermetic sandbox
([0300](0300-the-exit-from-debian.md), M24.4, M24.8, D-20261224-0027).
