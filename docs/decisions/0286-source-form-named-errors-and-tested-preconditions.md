# 0286 -- One source form, errors named where they are returned, and every `unsafe` precondition held by a test

**Date:** 2026-12-22 · **Status:** proposed (the standardssyntax block, from the standardsgate research;
accepted at the coordinator's intake) · **Extends:** [0200](0200-the-ci-in-rust.md) (read-only rules are
`atomos-conformance` rules of stage 1, its Q1), the standardsgate design (decision 0279, in flight: stable rule ids
and check classes) · **Paragraphs:** CONTRIBUTING §3, §5d rules 2, 6 and 22, §8 · **Standards:** STD-UNI-13,
STD-RUST-04 (its alias part), STD-TEST-55 and STD-RUST-01's test half · **Roadmap:** M0.174

## Context

The standardsgate research (2026-12-22) listed the written rules no check held. Four of them have a positive form a
pure function over the index can hold:

- §5d rule 2's "keys sorted within each as the Rust Style Guide's Cargo.toml conventions says": the `deps` stage's
  manifest check holds the order of the sections and of a dependency table's names, not the keys inside the tables.
  On develop 73472ece6, 76 tables of 50 manifests stood otherwise: 41 inline tables of a dependency with
  `workspace` before `features` or `optional`, 29 `[[test]]` tables with `name` before `harness`, four `[package]`
  tables, one `[features]` and `[package.metadata.deb]`.
- §5d rule 6, the crate root's order, which also said both "`#![warn(missing_docs)]` in every crate root" and "the
  levels live in `[workspace.lints]`". `missing_docs = "warn"` already stands in `[workspace.lints.rust]` and every
  member inherits it (`[lints] workspace = true`), so 143 roots set the same level a second time.
- §5d rule 22's "there is no `type Result` alias": no crate defines one, but 912 signatures wrote a `Result` of one
  parameter or none -- 553 in atomos-cli (539 of them anyhow's alias), 332 `io::Result` or `std::io::Result`
  elsewhere, 15 `std::thread::Result` and 12 `fmt::Result` outside a trait's implementation -- beside 9 that wrote
  `Result<T, io::Error>`: two forms of one type.
- §3's "no `unsafe` without a test that pins the precondition": the six exception crates define 55 numbered
  preconditions (SC, PAM, GR, TD, MP, GI); of 461 `SAFETY:` comments, about 65 named none, and no test said which
  precondition it pinned, so nothing could tell a precondition no test holds.

## Decision

Four conformance rules of stage 1, each with a stable id of decision 0279's form in `Rule.paragraph` (the rule
registry, M0.2, has not landed) and its class:

1. **C-FORM-1, a member manifest's keys** (P). Every member manifest is read by the `toml` crate, Cargo's own
   reader, whose spans say where each key is written; a key written in a header (`[package.metadata.deb]` adds
   `metadata` to `[package]`) is no key of the table's body. `[package]`'s keys stand `name`, `version`, the rest
   version-sorted, `description`; every other table's -- an inline table and each table of an array of tables among
   them -- version-sorted, by the Style Guide's own "Sorting" algorithm, held to the guide's example list. The names
   a dependency table lists, and the sections' order, are the shape rule's (M0.83 ports it); this rule reads the
   tables inside them: one rule for each property. A finding names the order the rule computed.
2. **C-FORM-2, a crate root** (P). Every crate root Cargo compiles -- `src/lib.rs`, `src/main.rs`, `build.rs`, each
   file of `tests/`, `benches/` and `examples/` -- says its `//!`, then §3's `unsafe_code` attribute, then what else
   applies to the whole crate (a test target's `cfg`), and sets no other lint level. **`missing_docs` lives in
   `[workspace.lints]` alone**: the 143 crate-root lines are removed and rule 6 is worded so. Which `unsafe_code`
   level a root carries stays §3's rule (the `unsafe` stage).
3. **C-ERROR-1, errors named where they are returned** (P). In every signature the workspace's code writes -- a
   function's, an inherent method's, a trait's declared method, of any visibility, outside the tests -- a `Result`
   carries both its parameters. An implementation of a foreign trait writes its trait's signature and is read for
   the items in its bodies alone; the workspace's own traits are written in one form, declaration and
   implementations alike. Which trait an implementation names is read from its module's own items, as the
   compiler resolves a path: a path through the workspace (`crate::`, `atomos_*`) or through a module the file
   declares, and a name a `use` takes from the workspace, are the workspace's; a name taken from another crate
   (`use std::io::Read`) or the prelude's is not, whatever a trait of the workspace is called. A bare `Result` is the
   one its module takes, and the finding names that module's error (`use std::io::Result` makes it
   `std::io::Error`). anyhow's alias is no exception: atomos-cli writes `Result<T, Error>` with anyhow's `Error`
   imported, as every crate writes its own error, and `anyhow::Error` where a file names another `Error`. Every
   site was rewritten mechanically to the form the finding names (`Result<T, std::io::Error>`, `Result<(),
   fmt::Error>`, `Result<T, Box<dyn std::any::Any + Send>>`, `Result<T, Error>`) -- on fba2e3ecf, 605 uses of
   anyhow's alias in 58 files of atomos-cli, its bodies and tests among them, and anyhow's `Result` dropped from
   their imports: the same types, so no caller changed. The rule makes a crate's own alias useless rather than
   scanning for its name.
4. **C-UNSAFE-2, every precondition held by a test** (T). A precondition is defined once in its crate's `raw`
   module documentation (`- **SC-2** ...`); every `// SAFETY:` comment there names at least one of its crate's and
   none it does not define; every precondition is held by a `#[test]` function of its crate, not ignored, whose
   documentation says `Verifies: SC-2`, a paragraph of its own -- decision 0259's one trace line by which a test
   says what it proves (0259 in flight; archreview-r8, R8-4). A precondition no running test can hold yet is a row
   of `ci/unpinned-preconditions.tsv`, a list of exceptions in the lists' form: its crate, its id, the decision or
   question it stands on, `until:`, `row:` and why. C-UNSAFE-2 reads a row's crate and id alone, and refuses a row
   that names no precondition and one whose precondition a running test holds; the row's form, its last day and its
   roadmap row are the lists' rule's, C-LISTS-1 (the standardsdebt block, in flight), one owner for the last day of
   every list's rows, and from its landing on it holds these rows as it holds every list's. The comments that named none name one now, and three new preconditions say
   what they rest on: **SC-16** (atomos-syscall and atomos-syscall-process) and **GR-17** for calls that hand the
   callee no memory of the process (GR-16 is the DRM node's, decision 0113), **SC-17** for a function declared by hand as its header declares it (Linux-PAM,
   `pidfd_spawn`), **SC-18** for a slice the kernel only reads, told its length. Every precondition but the list's
   rows names its tests, two of them new (GR-17 in atomos-graphics, SC-5 in atomos-syscall-process); GR-10 and GR-13,
   held only by the render-node test of `tests/gbm.rs` that no build machine can run, are two of the list's rows
   (M0.180), and atomos-openssl's OS-1 to OS-11, which that crate brought without a test that names them (decision
   0261), its other eleven (M0.269).

Each rule reads the Rust files it takes as the repository's other rules read theirs, through one reader
(`syntax::parsed`): the files of its places it takes as Rust, each a syntax tree, or a finding of that rule where
the parser cannot read it. The rules share the reader, not one parse: a shared parse waits until the rules'
reading time asks for one.

Each rule says its class: the three rules develop brought meanwhile too -- `§5d.48`, the secrets printed, S (a
security invariant, the rule's own words); `§8`, an index's ids, and `§9`, the conflict markers, P (each a positive
statement of what the file is). The `Class` enumeration is cirust3's, word for word, until that block lands.

## Alternatives not taken

- **`Tested by: <crate>::<path>` on each `SAFETY:` comment** (the brief's form): 470 lines naming tests, the same
  test written a hundred times, and a renamed test breaking comments far from it. The precondition is what a test
  pins (§3's own example); naming it once on the test keeps each fact in one place and reaches every comment through
  the id it already cites.
- **C-ERROR-1 on public signatures only** (the brief's wording): a private function could still use an alias, and the
  property "the error is read where it is returned" holds for a reader of any function; the extra 180 private sites
  were the same mechanical rewrite.
- **anyhow's alias granted in atomos-cli** (§6 puts anyhow at the command line's boundary, whose error is one
  opaque type): rule 22 has no exception, and the grant was asked for by how lines wrap -- the longer signatures
  of the QEMU-only harness moved uncovered-line figures of `ci/coverage-gaps.tsv` -- not by the design: two
  spellings of a `Result` would stand in the workspace, and the grant's own reading was approximate.
- **C-UNSAFE-2 holding its rows' last day itself**: a second owner of one property beside the lists' rule, and a
  rule of stage 1 that reads the clock; the rows' day waits for C-LISTS-1 instead.
- **Each rule parsing its own files** (as the first rules did): one unreadable file was three or four findings, one
  for each rule that read it, and stage 1 parsed a file up to four times.
- **Std's aliases accepted** (`io::Result<T>` names its module): two forms of one type would stay, against "one
  way for one thing" (Q-339); and a crate's own module named `io` cannot be told from std's by a reading of the
  syntax. How the error's own path is written (`io::Error` or `std::io::Error`) is the file's imports' matter, as
  for any type.
- **The manifest re-serialised and compared whole** (the standardsgate report's sketch): the manifests' comments,
  which give each dependency its reason (§4), would not survive a serialiser; key order read from spans holds the
  same property and leaves the text as written.
- **`toml_edit`**: a second TOML reader beside the `toml` crate the CI's driver takes for the manifests and locks
  (M0.83); `toml`'s `DeTable` keeps every key's span, which is all this rule needs.

## Consequences

- `toml` (1.2.3, the reader Cargo uses, already in the lock through mdBook and system-deps) is a direct dependency of
  `atomos-conformance`, with the same line M0.83 writes in the root manifest; `syn` gains its `printing` feature
  there, for the place of a type a finding quotes. fuzz/Cargo.lock is refreshed, every shared crate at the
  workspace's version; the `check_conformance` fuzz target puts its input as a source, a member's manifest, a crate root and a
  `raw` module, so that every rule reads it.
- Stage 1 reads all of `crates/` from the index for these rules, and parses each Rust file a rule reads once.
- §5d rule 4's second half (a program's `src/lib.rs` named by what links it) waits for the interface crates
  (archreview-r5, C-7): its set is the rule's own -- fuzz targets, the crate's integration tests,
  `atomos-manual-build` and the workspace's tasks -- not today's dependents.

## Left

- **C-LISTS-1** (standardsdebt, in flight) holds `ci/unpinned-preconditions.tsv`'s rows -- their last day, a real
  day no more than 92 days ahead, and a roadmap row that holds them -- from its landing on; until then no check
  holds the rows' `until: 2027-03-22`.
- Decisions 0259 (the trace line) and 0279 (rule ids, classes), measurement 0182 (the classification) and cirust3's
  `Class` are in flight; the rule ids move into the registry when M0.2 lands.
