# 0437 -- Tools that are not shipped may use what large projects use

**Date:** 2026-12-28 · **Status:** accepted, the record of the owner's
decision D-20261227-1953-7 (Nick, dictated in chat, 2026-12-27 19:53:
"Tools that are not shipped may use what large projects use: mdbook and
its followers, regex, toml, syn, quote, proc-macro2, afl stay; proptest
stays in tests."), written by the block doubledebts2 on the coordinator's
ruling of 2026-12-28 10:08 · **Stands beside:** D-20261227-1953 (the
foreign Rust libraries a shipped program links: harfrust, jiff, libc,
memchr, serde and skrifa stay, the rest goes),
[0007](0007-initial-dependencies.md) (afl for the fuzz targets),
[0070](0070-the-manual-built-by-mdbook-as-a-library.md) (the manual built
by mdBook as a library), [0200](0200-the-ci-in-rust.md) and its
amendment of 2026-12-22 (the conformance rules in Rust, `toml` the reader
of Cargo's manifests), [0052](0052-tempfile.md) (REQ-DEP-11, a package
of the tests alone) · **Grant:** Q-720 (regex's debt in
`ci/dependencies.tsv` dropped) · **Paragraphs:** CONTRIBUTING §4, §5
(C-CRATES-4) · roadmap M3.272, M3.309

## Context

The owner's decisions of 2026-12-27 take out of atomos the foreign Rust
libraries whose work atomos does itself, so that a shipped program carries
one implementation of each technique and that one is atomos's
(D-20261227-1953, D-20261226-2153). The development tools -- the
conformance rules, the CI's driver, the manual's build, the fuzz targets
and the tests -- ship to no machine: what they link is never on an image,
never reached by an attacker's input on a machine, and never a second
implementation a person's program runs. Large projects build their tools
from the ecosystem's common libraries, and so may atomos.

`regex` was the one such library no record decided:
`ci/dependencies.tsv` carried it as a debt of M3.272 ("no record in force
decides regex"). It is the Rust project's own regular expressions, used by
the conformance rules and by `atomos-secret-patterns`, the secrets scan of
the CI and the test kit, and by mdBook's crates beneath the manual's
build. It is not on every shipped program's path today, but it is on one:
`tss-esapi`, the TPM binding of `atomos-cryptography`'s feature `tpm`,
depends on it, and `tss-esapi` is itself replaced by atomos's own TPM
commands (M3.309).

## Decision

1. **A tool that is not shipped may depend on what large projects use**:
   mdBook and the crates of its family, `regex`, `toml`, `syn`, `quote`,
   `proc-macro2` and `afl`; `proptest` in the tests. Each stays a
   dependency of the development tools, the manual's build, the fuzz
   targets and the tests, judged in `ci/dependencies.tsv` as every
   dependency is, and none is taken out for being foreign.
2. **What a shipped program links is held to it by the graph, never by a
   word of a row.** A package of this list that a shipped program has no
   need of is refused in the graph of every program the release ships,
   as Cargo resolves it for the release -- cargo-deny's `[bans]` of
   `ci/deny-shipped.toml`, which the `deps` stage runs on each program
   (`atomos_ci::deps::shipped`) -- or by C-CRATES-4's closure of the
   release set, as `toml` already is (decision 0200's amendment of
   2026-12-28).
3. **`regex` is refused in every shipped program's graph** but beneath
   `tss-esapi`, its one wrapper there today, which leaves with M3.309.
   A second crate that brings `regex` into a shipped program -- a member
   or a foreign crate -- turns the `deps` stage red. When `tss-esapi`
   leaves, nothing shipped links `regex`, and its wrapper goes with it.
4. **Not here:** `syn`, `quote` and `proc-macro2` run in the compiler as
   the derives' procedural macros and are linked into no program; mdBook's
   family and `afl` are no dependency of any member a release ships; the
   graph's rows for them (`closure: never shipped`) are 03-dependencypolicy's,
   which generates `ci/deny-shipped.toml` from the technology table and
   takes this refusal into it. `proptest` as a package of the tests alone
   is REQ-DEP-11's (`atomos_ci::deps::development`), whose one
   development-only package is still `tempfile` until the block
   owntestparts takes `tempfile` out and names `proptest` there.

## Consequences

- `regex`'s judgement in `ci/dependencies.tsv` is decided by this record:
  its debt of M3.272 -- kept beside decision 0200, which names `regex`
  without deciding it, and so the owner's to drop -- is dropped by the
  owner's grant Q-720, which records these words and nothing wider, in a
  change after the one that lands this record and the grant (C-DEPS-1 and
  C-LISTS-2 read records and grants from a change's base).
- The refusal of point 3, written into `ci/deny-shipped.toml` by the block
  doubledebts2, is a rule stricter than before -- before it, nothing held
  where `regex` went -- and states what is true today; it loosens nothing.
