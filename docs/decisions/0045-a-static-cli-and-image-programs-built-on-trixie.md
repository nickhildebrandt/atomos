# 0045 -- A static command line, and image programs built on trixie

**Date:** 2026-12-05 · **Status:** accepted, not built; the host command
line and its release superseded by
[0069](0069-a-debian-package-for-debian-13.md) (2026-12-13): no static
program, no vendored libraries, no archive or installer, but a `.deb` for Debian 13; what
it says of the image programs stands ·
**Paragraphs:** §3, §4, §5 · [round 16](../planning/round-16.md#releases);
supersedes [0039](0039-linked-against-debian.md) for the host command line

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
