# 0069 -- A Debian package for Debian 13: glibc, Debian's jemalloc, cargo-deb

**Date:** 2026-12-13 · **Status:** amended; accepted 2026-12-13, by the
owner; built
-- the package, its checks and its stage -- and waiting for stage 3 on the
test laptop · **Paragraphs:** §3, §4, §5, §10 ·  for the host command line
and its release; restores [0039](0039-linked-against-debian.md) and
[0020](0020-jemalloc.md) for it · **Supersedes in part:**
[0045](0045-a-static-cli-and-image-programs-built-on-trixie.md) (the host
command line and its release) · **Amends:**
[0039](0039-linked-against-debian.md) (its host command line restored) ·
**Amended by:** [0300](0300-the-exit-from-debian.md) (2026-12-23: a scope
note: it stands for the host command line's package; the image programs come
with the base line); the owner's decision of 2026-12-25 09:26
(D-20261225-0926-6: no `.deb` or `.rpm` of atomos; recorded 2026-12-27);
the owner's decision of 2026-12-27 19:12
(D-20261227-1912-7: atomos has no manual pages), built by roadmap M14.64 on
2026-12-28

> **Amended 2026-12-28** (the owner, 2026-12-27 19:12, D-20261227-1912-7:
> "there are no manual pages; --help is the only help in the terminal";
> built by roadmap M14.64): the package holds no manual pages. `atomos
> __manual`, `atomos_cli::man`, `clap_mangen` and `roff` are gone, and the
> package carries lintian's override for `no-manual-page` with its reason,
> as *Dropping it* below foresaw: `--help` is the help at a terminal, the
> manual the documentation. What this record says of the pages below is
> the plan of its day.

> **Scope note 2026-12-23** ([decision 0300](0300-the-exit-from-debian.md);
> the owner, voice, 02:06, 02:29): this record stands. The person's own
> computer is the command line's host and may run Debian; this package is
> for Debian 13 and links Debian 13's libraries, Debian's jemalloc
> included. It is not the product: the programs an image carries
> (`atomos-init`, `atomos-update` and the others) are built against the
> base line's SDK and come with the base line's artefacts, not from this
> package, once the image programs move (roadmap M24.4, M24.8).

> **Amended 2026-12-27** (the owner, in writing, 2026-12-25 09:26,
> D-20261225-0926-6; recorded by block onerelease): "we no longer build deb
> and rpm packages, that can be removed." atomos goes to every supported
> distribution as one archive (D-20261225-0414-9), installed and updated
> by atomos itself (`atomos self install`, roadmap M2.26), and what builds,
> checks and publishes this package is removed (brief packagesout, after
> hoststore). Whether a cargo plugin should make the archive was checked
> against their newest releases' documentation and code (2026-12-27):
> cargo-dist 0.34.0 installs only through a generated shell script, checks
> no signature of a project's own on Linux, puts libraries flat beside the
> program and keeps one version; cargo-binstall 1.31.0 checks standard
> signatures (minisign, OpenPGP, SSH, Sigstore) but installs the
> binaries alone, into one directory, keeps no versions and needs a
> crate's metadata on the person's computer. Neither carries the
> project's composite signature, the libraries beside the program, versions
> side by side and a store outside `~/.cargo` together, so the archive's
> installer stays atomos's own: one line on the web page loads the archive
> with curl, unpacks it with tar and starts `atomos self install`, with how
> to check the signature beside it. Until packagesout lands, this record
> describes what is still built.

## Context

[0045](0045-a-static-cli-and-image-programs-built-on-trixie.md) made the
host command line static, for `x86_64-unknown-linux-musl`, with OpenSSL,
zstd, xz, zlib and jemalloc compiled in, so that a release would "install on
any Linux with one command" (round 16): an archive and an installer made by
`cargo xtask dist`. It was accepted and not built (roadmap M2.1).

The research of 2026-12-13
(`atomos-coordination/research/musl-glibc-allocator.md`, measured on
develop at `1f0c9a63`, user and system CPU and peak memory from `wait4`)
found that musl was the wrong means to that end:

- **musl's allocator** (mallocng) serialises threads: 16 threads building
  and dropping path trees took 40.0 s against 6.5 s on glibc and 2.9 s on
  jemalloc; packing a squashfs took 25.9 s against 12.7 s, with three times
  the system time, a zstd context per block being a fresh `mmap`.
- **musl's string functions** have no vector code and no dispatch:
  `memcmp` is a loop over bytes, 4 to 9 times slower at every size, and
  every comparison of a path in a `BTreeMap<String, _>` is one; with
  jemalloc on both, the churn still cost 2.1 times glibc's CPU.
- **Defects under musl:** `atomos-https` retries a name only on glibc's
  wording of `EAI_AGAIN`, so the retry would never fire; there is no NSS
  (no `nss-resolve`, `mdns`, `sss`); `strerror` words differ, so the
  shipped program would say other messages than the tested one.
- **Any vendored OpenSSL** looks in its compiled-in `/usr/local/ssl` and
  trusts nothing, until a trust-store probe finds the machine's store.
- What musl does not change: verity (OpenSSL's SHA-256 assembly) and
  squashfs compression (libzstd) cost the same user CPU on every variant,
  and give the same bytes.
- **glibc's floor:** develop's binary needs `GLIBC_2.34` hard and 2.39
  only weakly; what ties it to Debian 13 is `OPENSSL_3.2.0` and Debian's
  `libjemalloc.so.2`.
- **The allocator, with glibc:** jemalloc cut a real build's peak by 30 %
  against glibc's malloc (921 MiB against 1317 MiB with jemalloc 5.4.0;
  998 MiB with Debian's 5.3.0, -24 %), at the same time; mimalloc 3.3.2,
  the version its crate bundles, cost 2.7 times the system time of a full
  build and is no longer "equal in time" as [0020](0020-jemalloc.md) found.
  jemalloc's upstream is maintained again (5.4.0, 2026-09-17).

The research recommended a glibc binary on an old baseline (Debian 11's
glibc 2.31) with the libraries vendored. The owner decided otherwise, and
simpler, on 2026-12-13.

## Decision

The owner's, binding:

- **musl is dropped.** The command line is built for
  `x86_64-unknown-linux-gnu` and linked dynamically against Debian 13's
  libraries, as every other atomos program is
  ([0039](0039-linked-against-debian.md), CONTRIBUTING §3): Debian's
  security updates reach it the way they reach the rest of the machine.
- **Its allocator is jemalloc, Debian's `libjemalloc2`**, linked
  dynamically by `crates/atomos-cli/build.rs` ([0020](0020-jemalloc.md)
  as it stands). For a program built for Debian alone that is the right
  form: the package depends on `libjemalloc2`, and Debian keeps it.
- **Until 1.0 only Debian 13 (trixie), amd64, is supported and tested.**
  Another distribution may build atomos from source; it is not supported
  and not tested. The release stage that booted Ubuntu and Fedora
  (`distros`) is in no tier until then (roadmap M15.8).
- **A release is a Debian package**, `atomos_<version>_amd64.deb`, with no
  installer script: `apt install ./atomos_<version>_amd64.deb` installs it,
  and apt resolves what it depends on.
- **It is made with cargo and a maintained plugin**: cargo-deb (below).
- **How a release is checked does not change:** `SHA256SUMS`, signed with
  the hybrid release key (Ed25519 and ML-DSA-87), checked with OpenSSL 3.5
  or newer ([releases](../releases.md)); the package is one of the files it
  lists.

How it is built (the builder's, within those):

- **The tool: cargo-deb 3.8.0**, from crates.io, pinned by version in
  `ci/release-package.sh` and installed with `cargo install --locked`
  (`ci/host-setup.sh`); Debian 13 does not package it. The evidence: its
  3.x line has had a release every month or two since July 2025, 3.8.0 on
  2026-09-01, 312,000 downloads of 3.8.0 alone; its repository active (its
  last push the day of 3.8.0) and not archived; MIT.
  For reproducibility it takes every time in the package from
  `SOURCE_DATE_EPOCH`, writes every entry owned by 0/0 with the mode it is
  declared with, in the order the assets are declared, and compresses with
  liblzma's multi-threaded encoder, whose output does not depend on the
  number of threads; `$auto` asks dpkg-shlibdeps which of Debian's packages
  hold the libraries the ELF names. **The alternatives:** debhelper with
  dh-cargo is Debian's own way, but builds against Debian's packaged crates,
  which do not hold this workspace's lock, or needs the lock vendored into a
  source package -- a second build system for one binary package;
  `dpkg-deb --build --root-owner-group` over a tree staged by a script is
  reproducible too, but it is not a cargo plugin and every field and asset
  would be ours to keep; nfpm is Go's; cargo-dist makes archives and
  installers, no `.deb`; cargo-generate-rpm makes RPMs.
- **What it holds:** the command line in `/usr/lib/atomos/atomos`, with
  `/usr/bin/atomos` a link to it, and the programs atomos puts into images
  (`atomos-init`, `atomos-testd`, `atomos-keyring`, `atomos-dyndns`,
  `atomos-pools`, `atomos-update`) beside it, where it has always looked
  for them (Q-042): no code changes for it, and `current_exe` names the
  file the link points to. Those six are files for images, not programs for this machine, and
  are installed 0644: their libraries -- `libdbus-1-3` is the keyring's --
  are then none of the package's dependencies, which are the command line's
  alone. Its manual pages, one a command, made from the parser
  (`atomos __manual`, below); its completion scripts for bash, zsh and
  fish, made from the parser as `atomos completions` makes them; the
  changelog; lintian's overrides, each with its reason; and the copyright
  file, below. No maintainer script. The manual pages show every operand a
  command takes, with what it is, where `--help` leaves out the operands its
  usage line names already. There is one generator of manual pages,
  `atomos __manual`, which writes `atomos_cli::man`'s pages, the manual's
  too, dated by the day of the program's commit ([0071](0071-the-command-reference-from-the-grammar.md),
  [0070](0070-the-manual-built-by-mdbook-as-a-library.md)).
- **Depends**, read from the command line's ELF: `libc6 (>= 2.39)`,
  `libjemalloc2`, `liblzma5`, `libssl3t64 (>= 3.2.0)`, `libzstd1`,
  `zlib1g`. cargo-deb leaves out `libgcc-s1`, which `libc6` depends on.
- **The copyright file** is Debian's machine-readable format (DEP-5), made
  from the lock by `ci/debian-copyright.py`: atomos under Apache-2.0, and a
  paragraph for every crate the shipped programs are built from (normal
  dependencies, through the resolve for the target), where
  `cargo vendor --versioned-dirs` would lay it, its holders as its licence
  files name them, its SPDX licence in DEP-5's syntax, and the text of each
  licence file it ships, as it ships it; the Apache License's text itself
  is referred to in `/usr/share/common-licenses`, as Debian's policy says,
  and what a file carries before and after it -- a notice, the LLVM
  exception -- is kept. Rust's standard library, compiled into every
  program as well, has a paragraph for each of its crates the toolchain
  ships for the target and a program links, at the version the library's
  own lock names, from the toolchain's `rust-src` component (a component of
  `rust-toolchain.toml` for it): the crates from outside the Rust project as
  vendored there, with their licence files; the Rust project's own -- `std`
  and what it names by path, `compiler_builtins` with compiler-rt's LLVM
  exception among them -- under the licence their manifests name, the texts
  the toolchain's; the Unicode tables in `core` under Unicode-3.0, as the
  Rust project states it. SPDX's `-only` and `-or-later` are written as
  DEP-5 writes them (`GPL-2+`).
- **The version:** the release's, with the first hyphen a tilde, so that a
  nightly sorts before its release (`0.1.0~nightly.20261213`), and the
  package's revision 1.
- **The maintainer** is the project, `atomos <info@ts13.de>`, the one
  address it is reached at (the owner, F43), in the metadata; the
  changelog's trailer names it as the control file does.
- **The programs are the tested ones:** the package is made of the effect
  stage's programs. `ci/release-package.sh` asks cargo for them with the
  effect stage's command and flags and refuses to make the package where
  cargo would compile any unit; the check takes their hashes before the
  package is made and holds the package's programs to them.
- **Reproducible:** the same commit gives the same bytes. The `package`
  stage makes a second package from a second checkout -- the same commit,
  and the same uncommitted changes where there are any, at another path --
  compiled anew into a target directory of its own on half the cores, under
  another file mask, zone and locale (which the packaging script resets,
  and is held to resetting), and compares the two byte for byte, naming the
  member and the program that differ. That covers the programs themselves,
  their build paths remapped (`ci/release-flags.sh`), and not the package
  alone. What it does not vary is the machine, the toolchain's place and
  the account: that is M2.8's and M2.10's. Its first run found what the
  earlier check could not: with the toolchain's `rust-src` component
  installed, rustc names the standard library's inlined code by the
  component's path rather than `/rustc/<commit>`, and every program was
  other bytes; `ci/release-flags.sh` now remaps that path to the Rust
  project's own.
- **The version checked is the version published:** `ci/package-check.sh
  [<directory> [<version>]]` makes and checks the package of the release's
  version -- by default the nightly of the day, so that the tilde and the
  changelog of a nightly are what is checked -- and leaves the checked file
  in `<directory>`, which the release step publishes as it is; it never
  makes the package a second time to publish it. Debian's version is held
  to `dpkg --validate-version`. The changelog names the commit, and says so
  where the checkout carries changes not committed.
- **Checked** by the `package` stage of the release tier
  (`ci/package-check.sh`, the machine's part `ci/package-machine.sh`): its
  fields, the maintainer the metadata names, its dependencies, every
  entry's owner, date (`SOURCE_DATE_EPOCH`, the caller's or the commit's)
  and mode, the changelog's entry; installed with `apt` on a new Debian 13
  that mmdebstrap lays in a user namespace, where atomos says its version,
  checks `examples/ci` and refuses it broken (a breaker), and is purged with
  what it brought, the machine's list of files then the one before it was
  installed -- a check shown, each run, to find a file planted where the
  package was; and lintian's normal profile, no error and no warning. Every
  check in the machine is a command of its own under `set -e`. The release
  step installs it again on Debian's own cloud image, as `INSTALL.txt` says
  (`ci/release-install.sh`).
- **No `md5sums`:** cargo-deb 3.8.0 writes no `md5sums` control file, so
  `dpkg --verify atomos` has nothing to compare with (lintian's
  `no-md5sums-control-file`, an information). Its integrity is the signed
  `SHA256SUMS` of the release; the check allows the file the day cargo-deb
  writes it, and adding it ourselves would mean writing the archive
  ourselves, which is what cargo-deb is for.

### The dependency: clap_mangen

- **What it does:** writes a manual page in roff for a `clap` command and
  each of its commands.
- **Why this one:** it is clap's own, from the same project as
  `clap_complete` ([0023](0023-the-command-line-shows-and-says.md)), and like the
  completion scripts the pages are made from the parser itself, so that a
  page never describes what the parser does not take. Its one dependency,
  `roff`, is small and under the same licences, and writes the sections
  clap_mangen does not (EXIT STATUS, SEE ALSO; decision 0071).
- **The alternative:** `help2man` at packaging time, which reads `--help`
  and writes one page for the top command alone; or pages written by hand,
  which drift from the parser the day a flag changes.
- **Dropping it** costs the manual pages: the package would then carry a
  lintian override for `no-manual-page`, and the documentation would be
  `--help` and `docs/cli.md` alone.

## Consequences

- 0045 stands only for what it says of the image programs (built in a
  clean Debian 13 chroot, M2.2). Its musl target, its vendored libraries,
  its archive and installer and `cargo xtask dist` are gone; so is the
  trust-store probe's reason to exist for a vendored OpenSSL, though
  `atomos-https` keeps the probe ([downloads](../downloads.md)).
- The command line needs `GLIBC_2.39` and `OPENSSL_3.2.0`: Debian 13, as
  supported. A distribution with an older glibc or OpenSSL builds from
  source, unsupported.
- **AppArmor is out of the package, decided:** `packaging/apparmor/atomos`
  is not in it. Debian 13 does not restrict unprivileged user namespaces,
  so atomos needs no profile there; loading one would need a maintainer
  script, and the package has none, by the owner's decision; the profile
  was tested only on Ubuntu, by the stage that waits for 1.0 (M15.32).
- `atomos-init` is now stripped like every other program: cargo gave its
  package profile the default `strip` rather than the release profile's,
  and it carried its symbol table into every initramfs (511,016 bytes,
  now 416,472).
