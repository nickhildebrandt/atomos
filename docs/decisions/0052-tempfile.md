# 0052 -- `tempfile` for a test's directory

**Date:** 2026-12-10 · **Status:** accepted 2026-12-10, under Q-339 (item 4
of [code-structure.md](../planning/code-structure.md)'s "Decided under
Q-339"); amended 2026-12-24, 2026-12-27 and 2026-12-28 (below; the last by the owner's D-20261227-1953) · **Paragraphs:** §4,
§5d rules 31 and 52, §10 · finding S27, slice 8; archreview-r1 A9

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

> **Amended 2026-12-24** (recordsconform), as the manifests are on this
> date: `tempfile` is no longer a development dependency only. Six crates
> take it as a normal dependency: `atomos-archive-manager-model` and
> `atomos-files-model`, to write a new archive or a copied file beside its
> destination and rename it over the name only once it is whole (an atomic
> write; the former's manifest names decision 0114 for it, itself
> proposed); `atomos-archive-manager`, for the
> folder a member is opened from, removed with its window; `atomos-testkit`
> (below, 2026-12-21) and `atomos-desktop-testkit`, test code, for the
> directories they make; and `atomos-ci`, for the directory the deps
> stage's files are written to. The first three are in programs an image
> ships -- atomos Files and the archive manager -- so what this record and
> its costs below say of no program and no image holds no longer for them.
> Every other crate still takes it for its tests alone. No later record
> decided the change; it is named here as found.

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
  *Amended 2026-12-21:* `CARGO_TARGET_TMPDIR` is as long as the checkout's
  path, and seven of `atomos-update`'s tests bound their socket there (four
  failed in a worktree whose name was 17 characters long, all seven in one
  86 bytes deep). A socket reached by its path, and a path read back whole,
  lie in `atomos_testkit::shallow::directory`: `atomos-<topic>-XXXXXX` in
  the system's temporary directory, mode 0700, a `TempDir` with 32 bytes
  left for a socket's name, refused with its length said where `TMPDIR`
  lies too deep for them. The testkit takes `tempfile` as a dependency of
  its own for it; every crate but the fuzz targets and the desktop's
  harness, itself test code, has the testkit as a development dependency,
  so `tempfile` is still in no program an image ships. The coverage stage
  builds in a directory whose `tmp/` alone is longer than an address, so
  that a socket bound under `CARGO_TARGET_TMPDIR` fails in every checkout;
  the mutation stage's temporary directory, once in the build directory, is
  a short one of its own under `/var/tmp`. `tempfile::env::temp_dir` is
  refused by `disallowed-methods` beside `std::env::temp_dir` (CONTRIBUTING.md
  §5d rule 31).
- **What is not a test's own directory stays where it is**: the acceptance
  tests' workspaces under `/var/tmp` (§10), kept where a test fails, and the
  prober and the downloads every acceptance test of a run shares, under
  `CARGO_TARGET_TMPDIR` by name and kept from run to run.
  *Amended 2026-12-23:* GIO puts a file in the home trash only from the
  home's file system, and one from elsewhere in its mount's trash or in
  none, as the machine and its user decide: the Sound Recorder's deletion
  for good was reached on a gate tree, under a bind mount GIO keeps no
  trash on, and not where the build machine's owner could make a
  `.Trash-$uid` at the mount's top. A target of window tests whose app
  puts files in the trash therefore makes its tests' directories under the
  harness's home, which is in the system's temporary directory, memory on
  a build machine: its recordings are tenths of a second long, a few
  kilobytes each. A test of a deletion where no trash is kept makes its
  directory under `/dev/shm`, a mount GIO counts as the system's own, and
  asserts GIO's answer there first (CONTRIBUTING.md §5d rule 31).
  *Amended 2026-12-27:* a test that needs a second file system for
  atomos's own judgement -- a move across file systems, a file refused for
  lying on another than the trash -- makes its directory under `/dev/shm`
  as well and asserts first that its device differs from the directory it
  is compared with: neither `CARGO_TARGET_TMPDIR` nor the system's
  temporary directory is another file system for certain, since the
  release host keeps both on one disk on purpose, and the tests that took
  the second for one failed there in stage 3 (archreview-r70 R70-13,
  archreview-r78 R78-4; CONTRIBUTING.md §5d rule 31).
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
  *Amended 2026-12-24* (recordsconform): it is in atomos Files and the
  archive manager since they write atomically through it (above, under
  *Decision*).
- Dropping it is mechanical: the sixteen types written again, each with its
  `Drop`.

## What checks it

`cargo clippy` with `disallowed-methods` on every target, which a counter-
example showed refusing a `std::env::temp_dir()` planted in a test; the
`deps` stage's §4 check, which finds this record; `cargo-deny` for the
licences and advisories of both crates.

## Amendment of 2026-12-24: a development dependency, held over the graph

The decision said "a development dependency only", and by 2026-12-22 three
crates of the desktop had `tempfile` as a dependency of their own --
atomos-archive-manager, atomos-archive-manager-model and
atomos-files-model -- and used it outside their tests: the Archive
Manager's folders members are opened from, its new archive written beside
its target and `persist`ed over it, and Files' list of starred files
(archreview-r1 A9). That carried `tempfile`, and rustix under it, into
programs an image ships, against [decision
0125](0125-atomos-syscall.md)'s intent.

- **What a program needs instead is `atomos-syscall-process`'s:** a
  file's new content is written by
  `atomos_syscall_process::replacement::replace` (or `Replacement`),
  unnamed in its directory, synced, named, and the directory synced
  (CONTRIBUTING §5d rule 52), and a program's temporary directory is
  `atomos_syscall_process::temporary::TemporaryDirectory` -- its owner's
  alone, named at random, removed with what it holds. The three crates
  moved onto them.
- **The rule is held over the graph, not the manifests' text**
  (REQ-DEP-11, archreview-r8's ruling: a dependency-graph rule): the
  `deps` stage's graph job walks what Cargo resolved, every feature on,
  and fails each member that builds `tempfile` in -- by a dependency of
  its own, of a build script, or through a member in between -- but the
  test kits, the CI's driver and the manual's build (`atomos-testkit`,
  `atomos-desktop-testkit`, `atomos-ci`, `atomos-xtask`,
  `atomos-manual-build`, whose mdBook driver builds it in), which no image
  ships. A development
  dependency, which only a member's tests build, passes.
- **`tempfile`'s `persist` and `persist_noclobber` are refused by clippy**
  beside `std::fs::rename`: in a test, a file is laid by
  `atomos_syscall_process::replacement::moved`, the one move.

## Amendment of 2026-12-28: the test's directory is atomos's own

The owner, 2026-12-27 (D-20261227-1953): what the list proposed to drop is
dropped, `tempfile` among the tests' foreign parts -- "atomos can make that
itself" -- with the tests held to the highest standard. A program's
temporary directory was atomos's own already, `TemporaryDirectory`; a test's
was a second maker of the same thing.

- **A test's directory is `atomos_syscall_process::temporary::TemporaryDirectory`**,
  the one type, made for a test: named by the test -- the first 32 bytes
  of its function's name, read from the thread its harness runs it on
  (libtest's, and atomos-test-harness's, which now runs each trial on a
  thread named by it as libtest does) or, for a test run on the process's
  own thread, whose name `main` names none, from the name its harness says
  (`temporary::RunningTest`, which atomos-test-harness's `Threads::Main`
  and the desktop harness say; a test of the kit refuses a target that
  runs such tests by a loop of its own), short enough that a socket in a
  unit test's directory still fits an address -- in the test's place, mode
  `0700`, and removed with what it holds
  when it is dropped. `atomos_testkit::directory!()` gives the place --
  under the test crate's `CARGO_TARGET_TMPDIR`, which the macro reads where
  the test is compiled, or in the system's temporary directory in a unit
  test, where Cargo sets none; `atomos_testkit::directory::within` one in a
  directory the test has, `directory::shared_memory` one under `/dev/shm`,
  and `atomos_testkit::shallow::directory` the short one for a socket
  reached by its path. A crate the kit depends on makes it by
  `TemporaryDirectory::for_test` itself (§5d rule 30). A file of no name
  is `temporary::unnamed_file`, `O_TMPFILE`.
- **Removed after a panic too, and a leftover fails the test.** The
  directory goes while the test's panic unwinds, as the harness catches
  every test's panic on the test's own thread (the test
  `a_test_s_directory_goes_while_its_panic_unwinds` holds it). What its
  removal cannot take fails the test, as Go's `testing.T.TempDir` fails
  it; a directory a test made unwritable is made writable once and
  removed again, as pytest removes its `tmp_path`. `tempfile` left a
  failed removal unsaid. A program's directory still leaves what it cannot
  remove, as a crash would.
- **`tempfile` is a dependency of no member.** cargo-deny's bans refuse it
  to every crate but `mdbook-driver`, through which the manual's build
  takes it (mdBook stays, D-20261227-1953-7); it leaves `fuzz/Cargo.lock`.
  Clippy's rows on its `persist`, `persist_noclobber` and `env::temp_dir`
  go with it: they would resolve nowhere. `std::env::temp_dir` stays
  refused but in `temporary`, the one way to the system's temporary
  directory (`TemporaryDirectory::system_place`), which a row of its own
  grants to the kit's `directory` module alone: the shallow directory and
  the QEMU tests' workspace take it through that module. The `deps` stage's rule
  of the 2026-12-24 amendment (REQ-DEP-11) holds `proptest` instead, which
  stays in the tests (D-20261227-1953-7).
- **What a crate's tests keep on purpose** -- a download, a cache, an
  administrator's key the tests share, a program linked once for a test
  process -- lies in `atomos_testkit::kept_directory!(name)`, made at
  `0700` under the same place and removed by no test; no test names a
  directory under `CARGO_TARGET_TMPDIR` by hand.
- **The QEMU tests' workspace** stays `atomos_testkit::qemu::workspace()`,
  a directory of another kind: locked, named by digits of the test, kept
  where the test fails.

