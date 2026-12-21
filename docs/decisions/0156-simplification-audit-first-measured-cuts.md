# 0156 -- The simplification audit's first measured cuts: clap's colour, `secrecy`, the installer stub and the JUnit oracle

**Date:** 2026-12-20 · **Status:** accepted (the coordinator's, under the
owner's standing "always get every optimisation out", 2026-12-20; E1 the
owner's, by voice, 2026-12-20: dropped) · **Paragraphs:** §3, §4, §5, §6b,
§7 · roadmap M0.90 to M0.94 · amends
[0012](0012-the-vault-format.md) (`secrecy`),
[0028](0028-one-way-of-speaking.md) (`atomos-tui`'s secret) and
[Q-054](../QUESTIONS.md#settled) (the installer's crate) · the
simplification audit of 2026-12-20 (`atomos-coordination/research/simplification-audit.md`,
findings E1, E8 D3/D8, X10/I5 and C9)

## Context

The simplification audit of 2026-12-20 read every dependency, host tool,
test mechanism and shipped program of `develop` for what could be simpler,
faster or without a dependency, and measured what it could. Five of its
findings were decided at once; each keeps what the thing was for and drops a
second way of doing it:

- **D3.** `clap` was taken with its default features. Its `color` feature
  gives the `atomos` program a second colour policy -- anstream's, which
  reads `NO_COLOR`, `CLICOLOR` and `CLICOLOR_FORCE` -- beside atomos-output's,
  which reads `NO_COLOR` and `TERM=dumb` (§6b: one way of showing), and six
  crates (anstream, anstyle-parse, anstyle-query, colorchoice, utf8parse,
  is_terminal_polyfill).
- **D8.** `secrecy` (204 lines, one maintainer, last released 2024-10) was
  re-exported by `atomos-cryptography` and imported directly by seven more
  manifests: two paths to one type, and a crate whose whole substance is a
  `Box`, a `Drop` that calls `zeroize` and a `Debug` that prints nothing.
- **X10/I5.** `atomos-installer` was a 45-line program that said
  "atomos-installer is not built yet" and failed. It was built, its
  `--version` checked through an exception of its own in the pipeline, and no
  image or package placed it. The installer is atomos Setup, profile `@1` of
  every image's UKI (roadmap M8.24, the owner's of 2026-12-18), and the
  command line's `atomos install` and `atomos installer write`.
- **C9.** The JUnit report `atomos test` writes was held, in an oracle, to
  Python's ElementTree. The plain tests check its substrings and its
  escaping, not that the whole document is XML a CI reads; the oracle does
  prove that, so it stays -- but which reader proves it was arbitrary.
- **E1/I1.** `atomos-init` linked as glibc's static-pie would leave no
  `PT_INTERP` and carry no loader, C library or libgcc_s into the
  initramfs: measured 1,325,776 bytes against 493,560 plus 2,403,744, 1.57 MB
  (54 %) less in every UKI.

## Decision

1. **clap without `color`, workspace-wide** (M0.90). The workspace's
   requirement turns its defaults off and names the features the grammar
   uses: `std`, `help`, `usage`, `error-context` and `suggestions`; the
   members add `derive`. `--help` and a usage error are plain text, and
   atomos-output alone decides whether a terminal is coloured.
   *Held by* the deps stage's `check_one_colour_policy`, which asks
   `cargo tree` for `clap_builder`'s features in the graph of the programs a
   release ships (ci/release-flags.sh's one list) and fails on `color`. A
   test build may unify the feature back -- libtest-mimic, the desktop
   harness, asks for clap's defaults -- and that is accepted: a test's output
   is no terminal, and the graph held is the one that ships. clap's API
   offers no way to say "never" without the feature itself
   (`Command::color` and `Command::styles` are behind it), so the feature's
   absence is the policy.
2. **`secrecy` folded into `atomos-cryptography`** (M0.91).
   `atomos_cryptography::secret::SecretBox<S>` is atomos's own: the secret on
   the heap, so that it is never moved and copied by value; wiped by
   `zeroize`'s volatile writes when it goes; read only through
   `expose_secret` and written in place through `expose_secret_mut`, which
   are inherent methods -- no trait to import, and every read found by its
   word; made inside its box by `init_with_mut`; `Debug` saying the type and
   `withheld`; no `Display`, and no `Clone` but for `SecretString`, a text a
   caller hands on. A `String` becomes a `SecretString` in its own buffer
   only where the buffer holds it exactly; one with room to spare is copied
   into a box of the text's size and wiped whole, since shrinking it may
   move the bytes and free the old place unwiped -- a leak `secrecy` 0.10.3
   left open. `Key`, `Bytes` and `SecretString` are its aliases. Every
   crate takes it from that one path, and nothing re-exports it at the
   crate's root. `zeroize` stays: it holds the volatile writes, and
   `Zeroizing` for a buffer that never leaves a function.
   `atomos-tui`, which asks a person for a secret, now depends on
   `atomos-cryptography` for the box -- and through it on `atomos-journal`
   and OpenSSL (CONTRIBUTING §5 says so, and the pipeline's table of edges
   permits it).
3. **The installer stub removed** (M0.92), with its test, its row in the
   table of crate edges, its exception in the version check and its row in
   `docs/test-kinds.md`. Q-054's reason stands -- a program with a person in
   front of it is not in the crate of the file format it writes -- and
   applies to atomos Setup when M8.24 builds it, in a crate of its own named
   then. The workspace has sixty-one crates.
4. **The JUnit oracle on libxml2's `xmllint`** (M0.93), the reference parser
   the Clocks' oracle group already needs: `--noout` holds the report to be
   well-formed, and `--xpath` asks what a CI's reader asks -- the suite's
   counts, each case's outcome by its class and name, and the last case's
   message given back as it was written, through every escape. A breaker
   (an ampersand left unescaped) fails it. `libxml2-utils` is installed by
   `ci/host-setup.sh`; python3 leaves this test.
5. **E1 dropped** (M0.94). The owner kept CONTRIBUTING §3's rule of
   2026-10-18 -- every C library linked dynamically against Debian's,
   `atomos-init`'s initramfs carrying the image's own loader and C library
   -- on 2026-12-20. Nothing of it was built.

## Alternatives

- **D3, colour kept and told to follow atomos-output** -- `Command::color`
  set from atomos-output's decision. One policy in effect, but anstream and
  its five crates still in the program, and two places that decide. Not
  taken: the simpler program says nothing coloured that the help does not
  need.
- **D8, keeping `secrecy`'s traits** (`ExposeSecret`, `ExposeSecretMut`).
  The same names, a smaller diff; but a trait imported in sixty files for
  one implementation is ceremony, and inherent methods read the same at the
  call. Not taken.
- **D8, `atomos-tui` handing back a `Zeroizing<String>`** to keep it off
  `atomos-cryptography`. A second secret type in a public interface, against
  the point of the fold. Not taken.
- **C9, dropping the oracle** (the CI strand's first proposal). The plain
  tests do not prove the document is well-formed XML; the oracle does.
  Not taken.
- **C9, `xmllint --noout` alone** (the audit's wording). It proves the
  form, not that a reader finds the counts and outcomes ElementTree was
  asked for; `--xpath` keeps the oracle as strong as it was. Taken with it.

## What it costs

- `--help` and clap's usage errors lose their colour on a terminal.
- Code that read a secret wrote `secrecy::ExposeSecret::expose_secret(&x)`
  or imported the trait; it writes `x.expose_secret()`.
- An oracle host needs `libxml2-utils` (installed by `ci/host-setup.sh`).
- `atomos-tui` reaches OpenSSL through `atomos-cryptography`. Every program
  that asks a person through it -- `atomos` -- links OpenSSL already.

## Records corrected with it

The owner's wish of 2026-12-20, "atomos should need no musl at all", holds
in code since [0069](0069-a-debian-package-for-debian-13.md): no target,
configuration, script or lock entry names it. Records that still described
musl as current were corrected in place: decisions 0032 (`zbus`), 0038 (how
`atomos-dyndns` is built), 0039 (what the image's programs were, and the
static `atomos-init` it ruled out, asked again as E1), 0045 (the host
binary, superseded by 0069) and the decisions' index, and measurement 0012's
two statements of what is compiled. Measurement transcripts that name the
musl target -- the commands a measurement ran then -- stay as they ran.

## What is left

- **C11** -- one `oracle::needs()` per test instead of the oracle group
  table in `ci/run-all.sh` -- touches that table throughout, and waits for
  the move of `ci/run-all.sh` to `ci/legacy.sh` (lane ci1).
