# 0495 — The test programs' debug information

**Date:** 2026-12-28
**Question:** A build directory holding the workspace's test programs took
121 GB on a build machine, and two thirds of a test program were its debug
sections (study qualityconcept, strand C, §3.3). That is what keeps an
ordinary machine of 512 GB from building atomos, and what the build
machines prune. Which debug information should a test build keep, and in
which form: what does each way take on disk, in processor time from nothing
and after an edit of a crate every program links, and does a panic's
backtrace still name our lines?
**Answer:** **Every crate keeps its line tables, and the linker compresses
every program's debug sections with zlib: 60.5 GB instead of 119.4, half,
with every line kept, the dependencies' included.** It takes as much of the
processor from nothing (4,948 s against 4,715, +5 %) and a sixth more after
an edit of `atomos-error`, which relinks every program (2,392 s against
2,083, +15 %), in the same wall time. Taking the dependencies' debug
information away saves 16.6 GB, split debug information 28.6 GB, and both
39.2 GB; each costs a little less of the processor, but taking the
dependencies' information away takes their lines out of a backtrace, and
split debug information makes 2.7 times the files. Compression with zstd would save 62.4 GB, but the
standard library's backtrace does not read zstd's sections: a panic's
backtrace then names no line at all.

---

## Input

The tree of develop 0e1ce673f80 with this block's test of the backtrace
(`atomos-conformance`'s `profile` module), on Rust 1.101.0 (LLVM 23.1.8),
the linker rust-lld, the dev profile at `debug = "line-tables-only"` and
`target-cpu=x86-64-v3`. Each variant is today's profile with one change,
given on cargo's command line:

| Variant | Given |
| --- | --- |
| today | nothing |
| deps | `--config 'profile.dev.package."*".debug=false'` |
| split | `--config 'profile.dev.split-debuginfo="unpacked"'` |
| both | deps and split |
| zlib | `--config 'target.x86_64-unknown-linux-gnu.rustflags=["-C","link-arg=-Wl,--compress-debug-sections=zlib"]'`, joined to the file's flags |
| zlib and deps | zlib and deps |
| zstd | as zlib, `=zstd` |

Each run, in a build directory of its own under the slot's work directory:

1. `cargo test --workspace --locked --no-run` from an empty directory --
   its processor time (user and system of every process it waited for,
   `/usr/bin/time`), its wall time, and the directory's bytes and files
   after it (`du -sb`, `find -type f`); the programs' sizes as cargo's JSON
   messages name them; the sections of `atomos-config`'s library test
   program (`readelf -SW`), and how many directory entries of its line
   tables name a crate of crates.io's (`readelf --debug-dump=rawline`);
2. the backtrace: `atomos-conformance`'s library test program started with
   `RUST_BACKTRACE=1` for its test that panics, and the test itself, which
   holds the backtrace's frame of the function that panicked to name its
   file and line;
3. an edit every program links: a line `const _: u64 = <the time>;`
   appended to `crates/atomos-error/src/lib.rs` (170 crates depend on it)
   and the same `cargo test` again -- 1,834 units built anew each time --
   then the file put back.

Three rounds of every variant, interleaved in a rotating order: the first
run today, deps and split; the third today, both, zlib, and zlib and deps;
the second, stopped after its first round, today, both and zstd (zstd's
build from nothing its one figure, since the backtrace had ruled it out).

## Hardware and software

Azure build machines of 64 vCPUs of an AMD EPYC 9V45, 251 GiB, Debian 13
(`6.12` cloud kernels), `/srv/work` on NVMe; cargo with 48 jobs. The first
run on atomos-build11, the second on atomos-build16, the third on
atomos-build8. The machines were shared with other lanes: a load of 60 to
250 on 64 processors during the runs, so the processor times are the
figures to compare -- and only within a run, against its own today --
the wall times only roughly.

## Disk

Each figure the same in every round, to the kilobyte; the differences in
the text are taken of the bytes, not of the rounded figures:

| Variant | Build directory | Programs (1,660) | Median program | Files | `atomos-config`'s test program, of it debug sections |
| --- | --- | --- | --- | --- | --- |
| today | 119.4 GB | 91.8 GB | 45.9 MB | 221,559 | 122.6 MB, 78.6 |
| deps | 102.8 GB | | | 221,555 | 111.4 MB, 67.4 |
| split | 90.8 GB | | | 609,810 | 90.0 MB, 46.1 |
| both | 80.1 GB | 53.1 GB | 24.4 MB | 608,865 | 83.0 MB, 39.0 |
| zlib | **60.5 GB** | 33.2 GB | 14.5 MB | 221,559 | 61.9 MB, 17.9 |
| zlib and deps | 56.8 GB | 29.8 GB | 12.0 MB | 221,555 | 59.4 MB, 15.4 |
| zstd | 56.9 GB | 29.7 GB | 12.4 MB | 221,559 | 58.5 MB, 14.4 |

Of the 119.4 GB, 95.9 are cargo's units and 23.7 the incremental states
of the workspace's crates, which no variant changes. The programs of the
deps and split variants were not counted: the first run looked for them in
`debug/deps`, which cargo's new layout no longer has
([measurement 0096](0096-the-build-directory-in-cargo-s-new-layout.md)).

What a test program's debug sections are, `atomos-config`'s library test:

| Variant | `.debug_line` | `.debug_info` | `.debug_str` | Directory entries naming crates.io's crates |
| --- | --- | --- | --- | --- |
| today | 25.4 MB | 14.8 MB | 27.2 MB | 1,947 |
| deps | 20.9 MB | 13.1 MB | 24.2 MB | |
| split | 25.4 MB | 2.3 MB | 4.0 MB | |
| both | 20.9 MB | 2.3 MB | 4.0 MB | 946 |
| zlib | 6.6 MB | 5.1 MB | 4.8 MB | 1,947 |
| zlib and deps | 5.4 MB | 4.6 MB | 4.3 MB | 943 |

Line tables are what a backtrace reads, and they stay in the program under
split debug information; what it moves out are the descriptions of the
functions that were inlined, and their names. With the dependencies'
information off, half of their entries stay all the same: the generic
code of a dependency is compiled into the crate that uses it, at that
crate's setting. And of the 14.8 MB of `.debug_info`, 2.3 MB stayed under
split debug information: the standard library's, which comes built, is
that much, not the 12.6 MB [measurement 0035](0035-the-build-directory.md)
put down to it.

Under split debug information each program's descriptions lie beside its
crate's units in `.dwo` files, 1.5 GB of them, and an edit adds more:
after the one edit of `atomos-error`, 2.3 GB and 793,277 files.

## Processor time

Medians of three rounds, in processor seconds; each run's today beside its
variants:

| Run | Variant | From nothing | After the edit of `atomos-error` |
| --- | --- | --- | --- |
| first | today | 4,970 | 2,116 |
| first | deps | 4,770 (−4 %) | 2,021 (−4 %) |
| first | split | 4,502 (−9 %) | 1,920 (−9 %) |
| third | today | 4,715 | 2,083 |
| third | both | 4,472 (−5 %) | 2,000 (−4 %) |
| third | zlib | 4,948 (+5 %) | 2,392 (+15 %) |
| third | zlib and deps | 4,735 (+0 %) | 2,377 (+14 %) |
| second | today | 5,111 | 2,275 |
| second | zstd | 6,365 (one run) | |

The rounds of a variant spread by 2 to 10 %. The wall times of zlib's
builds were today's or less: 130 s from nothing against 129, 64 s after the
edit against 65. Compressing costs the linker's processors and saves the
disk's writes, and the system time, most of which is writing, fell from
1,168 s to 881 from nothing, and from 782 to 617 after the edit.

## The backtrace

The test held its backtrace in every round of every variant but zstd. With
zstd the frames are named and no line is:

```text
   2: atomos_conformance::profile::tests::panics
   3: atomos_conformance::profile::tests::a_panic_in_a_test_of_the_workspace_names_its_file_and_line
```

where every other variant says, of the module as it was measured (its
panic on line 22 then):

```text
   2: atomos_conformance::profile::tests::panics
             at ./src/profile.rs:22:9
```

The standard library's symbolizer decompresses zlib's sections and not
zstd's; gdb, lldb and perf read both.

## A fuzz target's crash

Added 2026-12-29, for the fuzz targets' manifest, which takes the same
`debug = "line-tables-only"`: a scratch target, laid into a build machine's
copy of the tree for the run alone, that indexes past an empty vector on an
input beginning `crash`, built as the `replay` stage builds the targets
(`cargo build --manifest-path fuzz/Cargo.toml`) and as the `fuzz` stage
builds them for AFL (`cargo afl build`), each run on that input with
`RUST_BACKTRACE=1`. The replay build's `.debug_line` and `.debug_info`
carry the flag `C`, compressed; the frame of the target and of the
harness name their lines:

```text
   6: exercise
             at ./fuzz/targets/ddi_crash.rs:6:21
   7: call_mut<fn(&[u8]), (&[u8])>
             at .../library/core/src/ops/function.rs:166:5
   8: entry<fn(&[u8])>
             at ./fuzz/src/lib.rs:124:5
```

The AFL build ends in AFL's abort (exit 134) after the same backtrace, a
dependency's frame included (`afl-0.18.2/src/lib.rs:324:13`). Its sections
are not compressed: `cargo afl` gives rustc its flags through `RUSTFLAGS`,
which Cargo takes in place of `.cargo/config.toml`'s, as it does for the
processor's level there; the AFL build is the fuzz stage's alone, in a
directory of its own.

## Conclusion

- **The linker compresses every program's debug sections with zlib**
  (`-C link-arg=-Wl,--compress-debug-sections=zlib` in
  `.cargo/config.toml`), and every crate keeps its line tables
  (`[profile.dev] debug = "line-tables-only"`, as before): half the disk,
  every line of every frame kept, a dependency's included, for about a
  sixth more of the processor where an edit relinks every program, and as
  much wall time. The flag reaches the release profile too, whose programs
  are stripped of their debug sections and so have nothing to compress.
- **Not the dependencies' information off:** on top of zlib it saves 3.6
  GB more, 6 %, and takes the lines of a dependency's own frames out of a
  backtrace.
- **Not split debug information:** less than half zlib's saving, 2.7 times
  the files, growing with every edit, and a program moved off the machine
  that built it loses the names of its inlined frames.
- **Not zstd:** the backtrace loses every line.
- **Not measured here:** the coverage build's directory, which
  `cargo llvm-cov` builds with flags of its own; the link alone, apart from
  the compile; and zlib at another level than the linker's own: an
  explicit level is given by `--compress-sections`, which refuses rustc's
  `.debug_gdb_scripts`, a section the program loads, under `.debug_*`.
