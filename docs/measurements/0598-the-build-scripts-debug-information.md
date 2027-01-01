# 0598 -- The build scripts' debug information, and one package selection for docbuild

**Date:** 2027-01-01
**Question:** Two questions of the block stage2split (roadmap M0.344). First:
does a `[profile.dev.build-override]` row that keeps the debug profile's
lines (`debug = "line-tables-only"`) for what runs while the workspace is
built -- build scripts, procedural macros and the crates they link -- stop
Cargo from building a crate twice, once for a test program and once for a
procedural macro, and what does it cost a build from nothing? Second (item 4
of the brief): would the docbuild stage's `-p` builds -- the command line's
examples, its transcripts, the version identity's programs, the manual's
examples -- be cheaper as one `--workspace` selection, and would that change
what the programs it checks are built with? And, for the plan's need of the
manual's look in a browser: how much memory does that look take?
**Answer:** **The row removes every second build of a shared crate: after the
workspace's build, the command line's program and its tests compile 364
packages instead of 448 (84 fewer, in each of three samples), and after the
command line's tests its program compiles 124 instead of 200. A build from
nothing compiles the same 264 packages with or without it, in 2 to 6 %
less wall time and about the same processor time, and is 82 MB larger.** No resolved feature moves
(`cargo xtask derive` changes the `inputs` line alone). **The `--workspace`
selection would be faster -- 487 packages instead of 663, 195 to 223 s
instead of 252 to 294 s -- but it builds the programs a release ships with
the workspace's features, not the release's: eight of the release's crates
would be built with other features, `getrandom`'s `std,sys_rng` among them.
It is not taken.** The manual's look in Chromium peaked at 789 to 909 MiB.

## Input

The block's tree (stage2split, on the line tip 1e482aeb1c7, `git write-tree`
64e35dd8221840127a3af0d09291f597e54d8b56), its root manifest with the row
("with") and the same manifest with the row taken out ("without"), swapped
in the checkout before each sequence and put back after it. Every sequence
built in a target directory of its own, empty at its start
(`CARGO_TARGET_DIR=target/m0598/<sequence>-<variant>-<sample>`), removed at
its end once the list of what each step compiled was kept.

The sequences:

- **S3**, a cold build of the command line's program:
  `cargo build -p atomos-cli --bin atomos`.
- **S1**, the driver's order of a stage that builds the workspace first:
  `cargo build --workspace`, then `cargo build -p atomos-cli`, then
  `cargo test --no-run -p atomos-cli --tests`.
- **S2**, four steps a person runs in turn: `cargo test -p atomos-cli
  --no-run`, `cargo build -p atomos-cli --bin atomos`, `cargo test -p
  atomos-engine --no-run`, `cargo test -p atomos-config --no-run`.
- **P** (item 4, today's form), docbuild's builds: `cargo build -p
  atomos-cli` (examples), `cargo test -p atomos-cli --test documented
  --no-run` (transcripts), `cargo build -p atomos-cli -p atomos-backup ...
  -p atomos-update` (the version identity's twenty packages), `cargo test
  -p atomos-cli --test manual --no-run` (the manual's examples).
- **W** (item 4, the one selection): the same four with `--workspace`, the
  programs named by `--bin`, the tests by `--test`.

Both P and W also ran `cargo test --doc --workspace --no-run`, which cargo
refuses ("can't skip running doc tests with --no-run"); those rows are left
out. They are the same command in both and build nothing.

## Hardware

Azure build VMs of the project, each 64 cores and 239 GiB of memory, Debian 13, cargo 1.101.0 (6b5fa4792 2026-12-16),
`CARGO_BUILD_JOBS=48` (three quarters of the cores, as vm-run.sh sets it),
shared with other lanes' work: the load at each step's end is in the raw
rows. The three samples ran on three VMs at once, each sample pairing "with"
and "without" on its own VM in alternating order (with first in samples 1
and 3, without first in sample 2; P first in samples 1 and 3, W first in
sample 2):

| Sample | Row sequences (S3, S1, S2) | Selection sequences (P, W) |
| --- | --- | --- |
| 1 | atomos-build19 | atomos-build5 |
| 2 | atomos-build13 | atomos-build2 |
| 3 | atomos-build11 (load 500 to 640 on 64 cores) | atomos-build21 |

Sample 3 of the row ran on a VM loaded eight to ten times over; its
compiled counts hold, its seconds are said but weigh nothing.

## Command lines

Each step, in the block's checkout on the VM, by
`~/tcc/atomos-coordination/vm-run.sh <worktree> -- bash -c <script>`:

```
CARGO_TARGET_DIR=<dir> /usr/bin/time -f "%e %U %S %M" -o <step>.time cargo --locked <step's arguments> > <step>.out 2> <step>.err
grep -c "^ *Compiling " <step>.err
du -sb <dir>
```

The features: `cargo run --locked --quiet --profile tooling --package
atomos-xtask -- derive`, then `git diff` of
`crates/atomos-epoch/data/resolved-features.tsv`.

The browser: `bash ci/manual-diagrams.sh target`, `cargo --locked xtask
manual check`, then three times

```
systemd-run --user --scope --quiet --collect -p MemoryAccounting=yes bash -c 'python3 -I ci/manual-layout.py target/manual/check/first; cat /sys/fs/cgroup$(cut -d: -f3 /proc/self/cgroup)/memory.peak'
```

## Raw numbers

Wall and processor (user plus system) in seconds; size of the target
directory at the step's end in GB.

### The row

| Sequence | Step | Variant | Sample | Compiled | Wall | Processor | Size | Load |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| S3 | program | with | 1 | 264 | 58.00 | 458.1 | 5.46 | 59.8 |
| S3 | program | without | 1 | 264 | 59.13 | 444.0 | 5.38 | 52.4 |
| S3 | program | without | 2 | 264 | 66.71 | 501.8 | 5.38 | 81.3 |
| S3 | program | with | 2 | 264 | 63.58 | 501.8 | 5.46 | 70.3 |
| S3 | program | with | 3 | 264 | 112.20 | 538.6 | 5.46 | 636.8 |
| S3 | program | without | 3 | 264 | 118.92 | 553.9 | 5.38 | 625.3 |
| S1 | workspace | with | 1 | 696 | 157.84 | 1814.0 | 15.26 | 52.4 |
| S1 | program | with | 1 | 201 | 55.45 | 403.9 | 20.53 | 50.3 |
| S1 | tests | with | 1 | 163 | 136.65 | 964.1 | 30.35 | 32.0 |
| S1 | workspace | without | 1 | 696 | 178.47 | 1814.1 | 15.14 | 75.9 |
| S1 | program | without | 1 | 219 | 74.82 | 488.2 | 20.37 | 94.8 |
| S1 | tests | without | 1 | 229 | 232.10 | 1362.4 | 30.99 | 81.6 |
| S1 | workspace | without | 2 | 696 | 139.90 | 1643.1 | 15.14 | 55.6 |
| S1 | program | without | 2 | 219 | 50.77 | 404.2 | 20.37 | 39.3 |
| S1 | tests | without | 2 | 229 | 161.36 | 1145.8 | 30.99 | 50.6 |
| S1 | workspace | with | 2 | 696 | 140.27 | 1691.7 | 15.26 | 58.3 |
| S1 | program | with | 2 | 201 | 63.17 | 478.3 | 20.53 | 53.6 |
| S1 | tests | with | 2 | 163 | 150.81 | 1027.0 | 30.35 | 45.6 |
| S1 | workspace | with | 3 | 696 | 330.65 | 1874.5 | 15.26 | 528.4 |
| S1 | program | with | 3 | 201 | 104.32 | 479.8 | 20.53 | 500.9 |
| S1 | tests | with | 3 | 163 | 220.70 | 1055.3 | 30.35 | 494.9 |
| S1 | workspace | without | 3 | 696 | 230.69 | 1800.8 | 15.14 | 552.6 |
| S1 | program | without | 3 | 219 | 79.63 | 436.8 | 20.37 | 555.5 |
| S1 | tests | without | 3 | 229 | 224.26 | 1192.4 | 30.99 | 572.3 |
| S2 | tests | with | 1 | 326 | 254.54 | 1425.8 | 10.96 | 127.1 |
| S2 | program | with | 1 | 124 | 76.34 | 328.5 | 15.35 | 113.9 |
| S2 | engine tests | with | 1 | 139 | 111.22 | 593.6 | 23.11 | 144.4 |
| S2 | config tests | with | 1 | 66 | 83.29 | 499.8 | 29.70 | 124.8 |
| S2 | tests | without | 1 | 326 | 176.05 | 1293.2 | 10.88 | 59.5 |
| S2 | program | without | 1 | 200 | 58.26 | 446.9 | 16.07 | 50.0 |
| S2 | engine tests | without | 1 | 144 | 62.21 | 502.9 | 23.82 | 52.9 |
| S2 | config tests | without | 1 | 67 | 73.04 | 477.8 | 30.42 | 95.8 |
| S2 | tests | without | 2 | 326 | 208.97 | 1449.5 | 10.88 | 84.2 |
| S2 | program | without | 2 | 200 | 46.90 | 375.2 | 16.07 | 62.1 |
| S2 | engine tests | without | 2 | 144 | 55.79 | 489.4 | 23.82 | 50.4 |
| S2 | config tests | without | 2 | 67 | 63.71 | 430.1 | 30.42 | 67.1 |
| S2 | tests | with | 2 | 326 | 155.70 | 1195.4 | 10.96 | 60.6 |
| S2 | program | with | 2 | 124 | 47.48 | 249.0 | 15.35 | 46.1 |
| S2 | engine tests | with | 2 | 139 | 64.97 | 529.0 | 23.11 | 49.0 |
| S2 | config tests | with | 2 | 66 | 70.26 | 516.4 | 29.70 | 68.0 |
| S2 | tests | with | 3 | 326 | 208.11 | 1191.4 | 10.96 | 547.9 |
| S2 | program | with | 3 | 124 | 53.93 | 267.9 | 15.35 | 537.5 |
| S2 | engine tests | with | 3 | 139 | 82.46 | 504.3 | 23.11 | 527.8 |
| S2 | config tests | with | 3 | 66 | 69.85 | 413.9 | 29.70 | 543.2 |
| S2 | tests | without | 3 | 326 | 216.50 | 1263.4 | 10.88 | 555.0 |
| S2 | program | without | 3 | 200 | 78.51 | 442.1 | 16.07 | 563.8 |
| S2 | engine tests | without | 3 | 144 | 89.15 | 505.9 | 23.82 | 574.0 |
| S2 | config tests | without | 3 | 67 | 68.25 | 406.9 | 30.42 | 737.7 |

Summed by sequence, samples 1, 2 and 3 (S1 without the workspace's build,
the same 696 packages in each): S1 with the row 364 packages, 192.1, 214.0
and 325.0 s, 1368.0, 1505.3 and 1535.1 processor seconds; without it 448
packages, 306.9, 212.1 and 303.9 s, 1850.6, 1550.0 and 1629.2 processor
seconds. S2 with the row 655 packages, 525.4, 338.4 and 414.4 s, 2847.7,
2489.8 and 2377.5 processor seconds; without it 737 packages, 369.6, 375.4
and 452.4 s, 2720.8, 2744.2 and 2618.3 processor seconds. The packages
fall in every sample; the seconds go with the VMs' load as much as with the
row: on the quieter VMs the row's S1 cost 1368 against 1851 and 1505
against 1550 processor seconds, its S2 2848 against 2721 and 2490 against
2744.

The crates the row keeps from a second build, sample 1 of S1 (the same in
every sample): after the workspace's build, the program compiles 18 more
without the row -- `bzip2`, `bzip2-sys`, `cc`, `equivalent`, `jobserver`,
`liblzma`, `liblzma-sys`, `libz-sys`, `serde_spanned`, `shlex`,
`toml_datetime`, `toml_parser`, `toml_writer`, `unicode-ident`, `winnow`,
`zstd`, `zstd-safe`, `zstd-sys` -- and its tests 66 more; with the row
neither compiles a crate the other variant does not.

### One selection

| Sequence | Step | Sample | Compiled | Wall | Processor | Size | Load |
| --- | --- | --- | --- | --- | --- | --- | --- |
| P | examples | 1 | 264 | 62.56 | 499.9 | 5.46 | 52.1 |
| P | transcripts | 1 | 189 | 151.35 | 863.6 | 11.88 | 49.0 |
| P | identity | 1 | 209 | 49.65 | 451.2 | 17.90 | 37.0 |
| P | manual | 1 | 1 | 2.34 | 5.9 | 18.00 | 35.6 |
| W | examples | 1 | 274 | 52.40 | 463.1 | 5.55 | 31.7 |
| W | transcripts | 1 | 167 | 148.60 | 843.8 | 11.91 | 44.1 |
| W | identity | 1 | 45 | 18.61 | 71.4 | 12.84 | 39.2 |
| W | manual | 1 | 1 | 2.35 | 6.2 | 12.94 | 39.2 |
| W | examples | 2 | 274 | 65.07 | 515.6 | 5.55 | 67.4 |
| W | transcripts | 2 | 167 | 110.31 | 721.3 | 11.91 | 25.1 |
| W | identity | 2 | 45 | 17.12 | 67.1 | 12.84 | 25.5 |
| W | manual | 2 | 1 | 2.40 | 6.2 | 12.94 | 25.5 |
| P | examples | 2 | 264 | 58.87 | 497.4 | 5.46 | 38.3 |
| P | transcripts | 2 | 189 | 131.65 | 749.7 | 11.88 | 49.6 |
| P | identity | 2 | 209 | 58.04 | 478.0 | 17.90 | 96.9 |
| P | manual | 2 | 1 | 3.75 | 6.8 | 18.00 | 102.5 |
| P | examples | 3 | 264 | 78.83 | 567.5 | 5.46 | 119.5 |
| P | transcripts | 3 | 189 | 163.32 | 861.9 | 11.88 | 107.5 |
| P | identity | 3 | 209 | 49.07 | 429.6 | 17.90 | 69.2 |
| P | manual | 3 | 1 | 2.98 | 6.9 | 18.00 | 67.1 |
| W | examples | 3 | 274 | 72.27 | 552.4 | 5.55 | 70.6 |
| W | transcripts | 3 | 167 | 129.72 | 803.6 | 11.91 | 32.6 |
| W | identity | 3 | 45 | 17.85 | 68.9 | 12.84 | 29.2 |
| W | manual | 3 | 1 | 2.76 | 7.0 | 12.94 | 28.4 |

Summed over the four steps: P 663 packages, 265.9, 252.3 and 294.2 s,
1820.6, 1731.9 and 1865.9 processor seconds; W 487 packages, 222.0, 194.9
and 222.6 s, 1384.5, 1310.2 and 1431.9 processor seconds.

What W's examples build compiles that P's does not: `adler2`,
`alloc-no-stdlib`, `brotli`, `brotli-decompressor`, `miniz_oxide`,
`quick-xml`, `rand_core`, `simd-adler32`, `wayland-client`,
`wayland-scanner` -- crates the workspace's other members turn on in the
command line's dependencies. The release builds its programs in one cargo
invocation of the release set (`resolved-features.tsv`, root `release`);
against that root, the workspace's root (`workspace`) gives eight of the
release's 536 crates other features: `atomos-dbus` (`event-loop`),
`atomos-secret-patterns` (`scan`), `atomos-wayland-protocols` (`default`),
`bytemuck` (`extern_crate_alloc`), `getrandom` (`std,sys_rng`),
`hashbrown` (`default-hasher`), `slab` (`default`), `syn` (`printing,visit`).

### The features and the browser

`cargo xtask derive` with the row, on the measured tree
(64e35dd8221840127a3af0d09291f597e54d8b56, whose root manifest's comment
on the row still cited simpler-r62's figures): exit 0; the only line of
`resolved-features.tsv` that moved is `inputs`, from the base's
1f4117c5f9c9b3f9 to that tree's ae877317fe567639, as every change to a
manifest moves it. The comment was then given this measurement's figures,
which moves the hash again: the block's final tree carries
a12d7ad8def918d1, computed over its index by the same hash the derivation
writes (crates/atomos-epoch), and held by stage 1's `deps/derived`, which
passed on that tree.

The manual's look in Chromium (`ci/manual-layout.py`), atomos-build5:
`memory.peak` 952643584, 827453440 and 952541184 bytes -- 909, 789 and 908
MiB; each exit 0.

## Conclusion

- The row is taken in both manifests (`Cargo.toml`, `fuzz/Cargo.toml`) and
  held by C-PROFILE-1: what the debug profile's build of a test program and
  of a build script share is built once. A build from nothing costs the
  same packages and about the same seconds; the directory is 82 MB larger.
  The tooling profile inherits the debug profile, so the driver's own
  build (`cargo xtask`) keeps the lines too; S3's figures are that cost.
- Item 4 is closed without the change. The `--workspace` form would save
  about a minute and 430 processor seconds of a cold docbuild, 5 GB of its
  directory, mostly by not building the version identity's programs a
  second time with their own features. But those are the programs a
  release ships, and the identity job asks them as built: with the
  workspace's features it would ask programs the release does not ship.
  The examples, the transcripts and the manual's examples build the
  command line's program alone today, as a person's `cargo build -p
  atomos-cli` does; under the workspace they would build it with ten
  crates more.
- The manual's look in a browser is planned with two gibibytes, about twice
  its highest peak here.

This would be re-measured when Cargo's default for `build-override`'s debug
information changes, when the docbuild stage's steps change, or when the
release's programs are built otherwise than in one invocation.
