# 0052 -- `tempfile` for a test's directory

**Date:** 2026-12-10 · **Status:** accepted 2026-12-10, under Q-339 (item 4
of [code-structure.md](../planning/code-structure.md)'s "Decided under
Q-339") · **Paragraphs:** §4, §5d rule 31, §10 · finding S27, slice 8

## Context

Every test that needed a directory made one by hand: 180 calls to
`std::env::temp_dir()` in 102 files of 14 crates, each named
`atomos-<topic>-<pid>`, emptied first and taken away at the end -- by a line
the test reached only when it passed, or by one of the 16 types written to
remove it on drop (`Workspace` twelve times, `Scratch` four). A test that
failed left its directory behind in `/tmp`, which is memory on the build
machine (§10); a helper that returned the path of the directory it made could
not say when it was done with; and only four tests made theirs under
`CARGO_TARGET_TMPDIR`, which Cargo sets for an integration test since 1.54.

## Decision

**`tempfile` 3, a development dependency only**, of the 16 crates whose tests
make a directory or a file, named once in the root's
`[workspace.dependencies]`.

- **An integration test's directory** is
  `tempfile::Builder::new().prefix("atomos-<topic>-").tempdir_in(env!("CARGO_TARGET_TMPDIR"))`:
  under `target/tmp`, on the disk the build is on, never in a `/tmp` that is
  memory. **A unit test's** is made the same way with `tempdir()`, as Cargo
  sets that variable for integration tests alone. A file on its own is a
  `NamedTempFile`.
- **The directory goes when its `TempDir` does**, whether the test passed or
  not. A helper returns the `TempDir`, or a type of its own that wraps one to
  add methods; nobody writes a `Drop` for it.
- **Where a path must stay short**, it is said beside it. A socket the test
  binds itself is bound through the directory's open descriptor,
  `/proc/self/fd/N/<name>`, as since 5e4a35c2. A socket another program binds
  by its path -- `dbus-daemon`'s, PostgreSQL's -- and a path a test reads
  back whole from a summary that cuts a line at its width keep their
  directory under the system's temporary directory, `tempdir()`, with a
  comment saying why.
- **What is not a test's own directory stays where it is**: the acceptance
  tests' workspaces under `/var/tmp` (§10), kept where a test fails, and the
  prober and the downloads every acceptance test of a run shares, under
  `CARGO_TARGET_TMPDIR` by name and kept from run to run.
- **The guard**: `disallowed-methods` in `clippy.toml` refuses
  `std::env::temp_dir` everywhere. Code outside the tests that needs the
  system's temporary directory says why in an `expect`: the testkit's
  workspace, where a machine has no `/var/tmp`.

## The alternatives

- **A helper of our own in `atomos-testkit`**: one type instead of sixteen,
  but a seventeenth for what the ecosystem has, with its random names, its
  exclusive creation and its cleanup to get right again; and an edge to the
  testkit from every crate whose tests make a directory, where only
  `atomos-cli` and `atomos-modules` have one today -- and none from
  `atomos-image`, which the testkit depends on itself (§5).
- **The standard library**: it has no temporary directory that removes
  itself.
- **`tempdir`**, its predecessor, is deprecated in favour of `tempfile`;
  **`temp-dir`** does less and is used far less.

## What it costs

- Two crates more in `Cargo.lock`, `tempfile` 3.27.0 and `fastrand` 2.5.0;
  the rest it needs -- `rustix`, `getrandom`, `once_cell` -- were there.
  Both are Apache-2.0 or MIT. Being a development dependency, it is in no
  program and no image, and the fuzz project's lock does not change.
- Dropping it is mechanical: the sixteen types written again, each with its
  `Drop`.

## What checks it

`cargo clippy` with `disallowed-methods` on every target, which a counter-
example showed refusing a `std::env::temp_dir()` planted in a test; the
`deps` stage's §4 check, which finds this record; `cargo-deny` for the
licences and advisories of both crates.
