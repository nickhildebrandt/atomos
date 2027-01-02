# 0096 — The build directory in cargo's new layout: what is used, and what goes

**Date:** 2026-12-14
**Question:** Cargo 1.100 lays a build directory out anew, and the sweep of
[measurement 0035](0035-the-build-directory.md) removed nothing from it:
every worktree's `target/` grew by tens of gigabytes a day, and the disk
filled to 94 % twice on 2026-12-14. What does cargo now write, what tells a
unit a build still uses from one it never will again, and what does a sweep
on that basis free, without breaking a build or a run beside it?
**Answer:** **Each unit is a directory of its own, `build/<package>/<hash>/`,
and the sweep keyed on `.fingerprint/` and `deps/`, which are gone.** Used is
still what cargo read -- every build reads the fingerprints of each unit it
names, fresh or not -- and a sweep that *arms* each fingerprint it keeps
notes the first read after every sweep; so the first sweep after a unit's
noted read bounds its last use. A workspace member's unit last used more
than an hour ago, whose slot was compiled anew after that, is superseded; an
incremental state goes with the unit it belongs to. **Cargo's lock does not
cover the programs it builds**: `cargo test` and `cargo run` let go of it
before they run them, so every run of the pipeline holds a lock of its own,
and a sweep keeps away from runs, from cargo commands working in the
worktree and from programs of its build directories. **On this worktree's
`target/debug`, after one dependency's version moved and back -- what a
landing on develop does -- a sweep an hour after the old graph's last use
removed 132 superseded units and the 110 incremental states that belonged to
them, 8.4 GB of 37.6 GB, in 4.5 s**, and the workspace's tests, built again
straight after, compiled nothing.

---

## Input and hardware

AMD Ryzen 7 PRO 8700G (Zen 4, 8 cores, 16 threads), 60 GB of memory, NVMe
SSD with btrfs (`relatime`), Linux 6.12.121+deb13-amd64. Toolchain rustc
1.100.1 (20ddd0171 2026-11-25), cargo 1.100.1 (3acc79c0c 2026-11-05). The
repository at develop 46a2735c with this change.

## What cargo 1.100 writes

A unit -- a target of a package, for one profile, feature set and dependency
graph -- is `target/<profile>/build/<package>/<hash>/`, with its outputs
under `out/` and its fingerprints under `fingerprint/`: for each target,
`<kind>-<target>`, the fingerprint's hash, `<kind>-<target>.json`, what it
was computed from, `dep-<kind>-<target>` and `output-<kind>-<target>`; and
`invoked.timestamp`, written when cargo invokes the compiler (a build
script's run has none). A unit holds one target, but for one: rustdoc's unit
of a package with a library and a program holds both fingerprints
(`build/atomos-cli/ac319d0a44c539b3/fingerprint/` held `doc-lib-atomos_cli`
and `doc-bin-atomos`). There is no `deps/` and no `.fingerprint/`. What
cargo 1.99 laid out is left where it was, and cargo 1.100 reads none of it.
Incremental states stay `incremental/<crate>-<id>/`. The program a build
names is copied up beside `build/`, as before.

In one worktree's `target/debug` after a morning's work (atomos-kea, 34 GB),
the package `atomos-cli` had 73 units: 27 targets, each in the feature sets
`[]` and `["qemu"]`, some in two or three units of one feature set -- the
dependency graph unified differently by `-p atomos-cli` than by
`--workspace`, or changed since.

## Used is what was read, armed

Measurement 0035 found that a build reads the fingerprint of every unit it
needs. On a crate of its own, built with cargo 1.100.1, after its two units'
fingerprints were armed (`os.utime(path, ns=(atime, mtime))`, the change
time moved on) and the access time set after the modification time: `cargo
build` and `cargo check`, which compiled nothing, set `lib-probe`,
`dep-lib-probe` and `output-lib-probe` of both units to the time they ran;
`invoked.timestamp` and the JSON kept theirs.

Relatime notes a read when the noted one is older than the file's change
time or its modification time, or a day old. Arming leaves the change time
after the access time, so the first read after a sweep is noted, and no
other: the time a fingerprint says is the *first* read after the sweep
before it, not the last. What bounds the last use is therefore the first
sweep after that read -- it armed the unit, and no read has been noted since
-- and the read plus a day. A sweep asks this of the file system first: a
probe file left exactly as arming leaves a fingerprint, read an hour ago,
written two hours ago, changed now, so that only the change-time rule can
note a read, must note one; read with `O_NOATIME`, it must not.

## Cargo's lock, and what it does not cover

Every cargo 1.100 command holds `target/<profile>/.cargo-lock` while it
builds, by `flock(2)`. With `flock -x target/debug/.cargo-lock` held, `cargo
build`, `cargo check`, `cargo test --no-run` and `cargo doc` each said
`Blocking waiting for file lock on artifact directory` and were stopped by
`timeout 6` (exit 124); with `.cargo-artifact-lock` held instead, `cargo
check` finished. The sweep takes `.cargo-lock` the same way and waits, in
all, a minute for builds that hold profile directories; one still held is
left for the next run.

But on a crate whose test and program sleep eight seconds, `flock -n
target/debug/.cargo-lock true` succeeded three seconds into `cargo test`
and into `cargo run`: cargo lets go of the lock once it has built, and runs
the programs without it -- one after another, so a program removed before
its turn would not start. The pipeline does the same: the effect stage runs
the test programs cargo named, coverage links them into a run directory and
reads them in its report, and the QEMU tests boot what was built. So:

- every run of `ci/run-all.sh` holds `target/.atomos-run-lock` shared from
  its start to its end, through a process of its own (`build-sweep.py hold`,
  which ends when the run's shell ends, seen through a pidfd), so that no
  program the run starts inherits the lock and keeps it past the run;
- a sweep takes that lock exclusively, without waiting, or sweeps nothing;
- a sweep also sweeps nothing while a cargo process works in the worktree
  (its working directory, an argument, or `CARGO_TARGET_DIR`,
  `CARGO_BUILD_TARGET_DIR` or `CARGO_BUILD_BUILD_DIR` in its environment) or
  a program of the build directories runs. On the probe crate during `cargo
  test`, `/proc` showed the toolchain's `cargo` (rustup's proxy executes it)
  working there and the test program running from
  `build/probe/<hash>/out/`.

With `ci/run-all.sh contract` running, a sweep said `not swept: a run of
ci/run-all.sh in this worktree holds target/.atomos-run-lock`, and
`/proc/locks` showed the holder's shared lock; after the run, none.

## Incremental states, by unit

Rustc names a state after the crate and its stable crate id, which it
derives from the unit's own `-C metadata`; so a crate's library, test
harness, programs, check and clippy units and each feature set's have states
of their own, and a state belongs to exactly one unit. Nothing in a state
names its unit, but its times do: its newest finished session is named
after the microsecond it began (`s-<begun>-<random>-<svh>`), which is when
cargo invoked the compiler (`invoked.timestamp`), and was last written when
cargo wrote the unit's fingerprint. On this worktree's `target/debug`, every
one of 541 states had a unit of its crate whose fingerprint was written 0 to
0.34 s after the session ended (median 0.008 s), and whose invocation lay
within 1.1 s of the session's beginning.

The sweep takes a state's unit as the one unit of its crate within 10 s of
the beginning and 2 s before to 120 s after the end; a state goes with its
unit and stays as long as it does. A state with no such unit or with more
than one -- a crate's library and test harness started in the same moment
-- or with an unfinished session after its finished one, or of a crate one
of whose units' last build failed (cargo empties the fingerprint before it
compiles), is judged by age alone: not compiled into for three days. On
`target/debug` at 10:50, of 882 states 429 had one unit, 227 had several
and 226 had none (their units removed by earlier sweeps and by hand), and
none were unfinished or of a failed build.

## Which signal

| Source | Sees | Why not, or why |
| --- | --- | --- |
| A unit's age | every unit | several units of one package are valid at once; removing one by age broke a running build (2026-12-14) |
| This run's cargo JSON messages | the units one cargo command named | a tier runs dozens of commands, each with its own features and graph; the developer's, rust-analyzer's and the other tiers' builds name units no run recorded |
| `cargo clean gc`, `-Zgc` | the global caches | no build directories on stable cargo 1.100 |
| The fingerprint's access time, armed | every unit every cargo command named, whoever ran it | cargo's own read, noted by the kernel; asked of the file system first, so that `noatime` removes nothing for being unread |

## Workspace members, by cargo

A slot is a package, its targets and their kinds, the features, the compile
kind and the flags -- the fingerprints' records without their graph,
compiler and profile hash (amended 2027-01-01, below). Only a workspace
member's unit is judged superseded: of a dependency, several units of one
slot stay valid at once, and its next use compiles it from scratch. The
fingerprint does not say which is which: cargo 1.100 records `CheckDepInfo`
for 1,586 units of registry packages in atomos-kea's `target/debug`, as for
951 of the workspace's. So the members are what `cargo metadata --no-deps`
names, of both workspaces. A unit whose record cannot be read has no slot
and is never superseded.

## The clock, the bound, links

The sweeps' records hold the clock's time, the boot's identity and the time
since boot (`CLOCK_BOOTTIME`). A sweep removes nothing, arms what it keeps
and records itself anew, when a recorded sweep lies after now -- the clock
went back, or an earlier sweep ran on a clock gone forward, and that record
is dropped -- or when, in the same boot, the clock moved by more than a
minute (and a thousandth of the time elapsed) against the time since boot.
A forward jump across a reboot cannot be seen without a time source; the
runs, cargo commands and programs the sweep keeps away from are safe from
it, and what it costs is a rebuild. Lock waits and a hard bound of 600 s on
a sweep are measured by the monotonic clock; past the bound nothing more is
removed, and the pipeline's `timeout 900` is the bound beyond that. No link
is followed: a link where a package, a unit, a state, the fingerprints or
cargo 1.99's parts should be is left as it is, files are opened with
`O_NOFOLLOW`, times are set with `follow_symlinks=False`, and a unit is
removed fingerprints first, so that a removal cut short leaves a unit cargo
builds anew.

## The sweep and its breakers

`ci/build-sweep.py`, its rules in its module documentation. Before every
sweep, and in the `contract` stage, it sweeps planted directories and fails
unless exactly the right entries go and stay: superseded units of members
(a build script's run, rustdoc's unit of two fingerprints among them), an
unused dependency's, a stopped build's, the states of superseded units and
of no unit; the current unit, a newer unit differing in each slot field and
in the target alone, an alternative read after its sibling was compiled, a
unit whose last use the first sweep after its read puts within the hour, a
unit read at the very time of a sweep, a dependency's units and one whose
read plus a day is within the days, a unit whose record cannot be read, a
unit a build is making, a state whose unit is kept though compiled four days
ago, a state matching two units, one of a crate with a failed build, one
with an unfinished session, links and what they point to; everything when
cargo's lock is held, a run holds the run lock, a cargo command works in or
points at the repository, a program of the build directory runs, the clock
jumped in any of three ways, or the bound is reached; only stopped builds,
and no sweep recorded, where no read is noted; and arming that changes no fingerprint's access or
modification time but every kept one's change time. `hold` must hold the
run lock while the process lives and let go when it ends, and `/proc` must
show a process's program, directory, arguments and build directory as they
are.

Each rule was broken in a copy, one at a time -- 35 mutants: each slot
field, the target, the probe, links, one fingerprint per unit, the state's
unit taken from any match, each of the state guards, a read at a sweep's
time, the last use taken as the noted read, the grace, the member rule,
states of kept units aged, the clock check, future records, the bound,
arming, the keep-away and each of its four sources, the run lock, `hold`,
cargo's lock, the noatime branch and its record, cargo 1.99's parts,
relatime's day. The
cases caught every one.

### The breakers beside a reader of written files (2026-12-18)

On the Azure build VMs the breakers failed now and then, under load in a
gate and never in 20 idle runs: 14 lines at once, every unit planted as
read hours ago kept, `counted {'incomplete': 2, 'unused incremental': 1}`.
Microsoft Defender for Endpoint runs there by policy, passive, its
real-time protection off and its engine not loaded; its EDR sensor
(`sensorSdkBridge`, `fanotify_sensor` in its log) nonetheless marks every
mount, `/tmp` and `/srv/work` among them, for `FAN_CLOSE_WRITE` (mask 8)
about once an hour, for 20 s to 9 minutes (on atomos-build on 2026-12-17
and 18: added 21:17, 22:23, 23:28, 00:34, 01:41, 02:49, 04:25, 05:31, 06:37,
07:45, 08:55, 10:03, 11:09, 12:15, 13:21 and 14:26 UTC; each time removed
again when its resource manager mutes close-write events), and reads each
file closed after writing. A planted fingerprint was written, closed, and
then given its old times. Setting a time moves the change time on, so
relatime notes the next read, and `/tmp`, which systemd mounts
`strictatime`, notes every read; the sensor's read, when it came after,
turned "read five hours ago" into "read now". The busier the machine, the
later the read. Outside the windows nothing reads: 800 files planted the
same way on tmpfs and XFS, idle and beside a 64-job build, kept their
times, and 40 runs of the breakers passed.

The breakers test the sweep's rules; whether the kernel notes cargo's reads
is `reads_noted`'s question at every sweep. So the rules read every time --
a fingerprint's access and modification, the invocation stamp's, a state's
and its sessions', a tree's newest, cargo 1.99's parts -- through one
function, `times`, beside `noted` and `clock`: the sweep's answers what the
file's status says, the breakers' (`Planting`) the times planted, recorded
as they were set and forgotten where a planted file is replaced by a link.
Arming writes the file's own times, never `times`' answer. A case of their
own proves it: every time on disk made now after planting, the sweep must
remove and keep exactly the same, and arm with the times on disk; the build
directories of `sweep` are disturbed the same way, so that `times` must
reach the rules through it. Arming's check reads the files themselves, so
fingerprints are planted with `mknod` and `truncate`, never opened for
writing, and no reader of written files reads them; `reads_noted`'s probe is
made with `mknod` too, empty (a read of an empty file is noted on tmpfs,
Btrfs and XFS alike). An access time set ahead of the change time would be
no shelter: relatime leaves it, but `strictatime` sets it back to now on the
next read.

Measured: on the development host, a reader that reads each file closed
after writing 0.3 s later (`inotifywait -e close_write`) failed the former
breakers in 20 of 20 runs (66 lines each) and these in 0 of 20. On
atomos-build, both alternately, beside a 64-job `cargo build` started anew
each time it finished (load 27 to 56): in the sensor's two windows, 13:21:18
to 13:21:49 and 14:26:48 to 14:27:17 UTC, the former failed in 7 of 64 runs
-- three times the 14 lines above, four times a limit case keeping what must
go -- and these in 0 of 65; outside them, the former in 0 of 1,503 and these
in 0 of 1,499. Mutants of the change, one at a time: the seam bypassed at
each of its seven places and at a fingerprint's access or modification time
alone, `file_times` answering in the wrong order, the planting recording
nothing, answering the disk's times or answering for a file a link replaced,
arming writing now, the modification time or `times`' answer, `times`
dropped by `sweep` or `sweep_root` -- 18, each caught. A mutant that writes
the fingerprints rather than making them is caught only where a reader of
written files runs, as above.

**The same reader under atomos-syscall's tests (2026-12-24, atimetest,
roadmap M0.302).** `fs::tests::a_file_s_times_are_set_to_the_nanosecond`
wrote a regular file, closed it, set its times and asked them back; it
failed in 2 of 80 runs of the crate's tests on atomos-build13 on
2026-12-23, 16 s apart, the access time read back the moment of the run.
A test's own read of the file after the call fails it the same way on
`/tmp` and on `/srv/work`. A probe on atomos-build13 on 2026-12-24, one
file written, closed and given its old times every 2 s for an hour, saw
five consecutive files' access times moved to the moment they were
written, 03:08:19 to 03:08:31 UTC, and no other of its 1,800; its inotify
watch saw no read of them, as a fanotify listener's reads raise no event
and only a privileged listener marks a whole mount. Outside such a window
nothing moved: 22,000 probe files on all eleven lane VMs and 6,480 runs of
the test, 02:20 to 02:40 UTC. That is consistent with the sensor above,
not proven to be it: the sensor's log, which dated its windows here, is
readable by its group alone, and a lane's user is not in it. The test and
`fs::status::tests::a_file_s_status_is_the_one_the_standard_library_reads`
now ask the times of a named pipe made by `mknodat`, as the fingerprints
above are made: never closed after writing, and its access time noted only
when a read takes bytes out of it.

## On this worktree's target

In the order a day's work takes (sweeps by `ci/build-sweep.py sweep` and by
whole runs of the pipeline; the records of the earlier sweep, in its older
format, are no sweep to this one):

```console
$ cargo update -p log --precise 0.4.29 --offline   # a dependency moved
$ cargo test --workspace --all-features --no-run   # 09:41:42, the old graph
$ python3 -I ci/build-sweep.py sweep ...           # 09:41:49, sweep S1
$ git checkout -- Cargo.lock                       # and back
$ cargo test --workspace --all-features --no-run   # 09:42, 16 units compiled
$ ci/run-all.sh                                    # 09:45:29, sweep S2
$ cargo update -p log --precise 0.4.32 --offline   # moved again
$ cargo test --workspace --all-features --no-run   # 10:13, 32 units compiled
$ git checkout -- Cargo.lock
$ ci/run-all.sh --tier feature                     # 10:14:33, sweep S3
```

The old graph's units (of `log` 0.4.29, also read by a build of 0.4.27 at
09:41:56) were last read before S2, and their slots compiled anew at 10:13:
their last use is bounded by S2, and an hour after it they go. At 10:46:31:

```console
$ du -s --block-size=1M target
35864
$ time python3 -I ci/build-sweep.py sweep "$PWD" 3 100 "$PWD/target" \
      "$PWD/fuzz/target" "$PWD/fuzz/target-afl"
NOTE    target: 29.2 GB, after removing 8.4 GB: 132 superseded unit(s) of the workspace's crates, 110 incremental state(s) of superseded units
NOTE    fuzz/target: 4.4 GB, after removing 0.0 GB
real    0m4,463s
$ du -s --block-size=1M target
27875
$ time cargo test --workspace --all-features --no-run 2>&1 | grep -cE '^ +Compiling'
0
real    0m2,9s
```

`target/debug` went from 1,896 units and 959 states to 1,764 and 849. Every
unit the units of 10:13 and the pipeline read after S2 stayed.

Two things limit this record. At about 10:30, while the disk was full, the
coordinator removed units by age from every worktree, this one included:
`target/llvm-cov-target` went from 24 to 8 GB before the sweep, so the
coverage build's superseded units are not in it. And after the sweep, the
commands run next with other flags than the pipeline's -- `cargo clippy` and
`cargo doc` with none, `cargo build --workspace` -- compiled 32, 36 and 95
units, and the pipeline's own `clippy` and `docbuild` after them 32 each:
cargo builds a unit anew, in its own directory, when only its flags changed.
Of the 172 unit directories these made, 158 had never existed here, and 14
had existed at 09:46: eleven rustdoc units the pipeline's `docbuild` read at
about 10:05 and 10:18, after S2, which the sweep's rules keep, and three
library units of the default feature set, a slot none of the day's builds
(all `--all-features`) compiled anew; so, as far as the record shows, they
went in the prune by hand, not in the sweep. A clean repetition of the
pipeline's own commands straight after a sweep is left for the next block
that measures the build directory.

## Conclusion

- **Cargo's read, armed, is the signal, and the first sweep after it bounds
  the last use.** It is what each build names, for every build of the
  directory, noted to the sweep rather than to the day.
- **Superseded is decided by time, not by a guess at the graph.** A member's
  unit whose slot was compiled anew after its last use is dead or out of
  date; its next use compiles it either way. A dependency's units go by age
  alone.
- **An incremental state is a unit's, not a crate's.** It goes with its
  unit where its times name one unit, and by age where they do not.
- **Cargo's lock covers builds, not the programs built.** The pipeline
  holds its own for a run's whole length, and a sweep keeps away from
  cargo commands and programs outside it.
- **What is left is a day's work, not three.** Superseded units go an hour
  after their last use, at the next run that sweeps -- a whole run, or one
  that builds into the build directories (amended 2027-01-01, below); what
  the three-day rule keeps is the dependencies' old units, the variants not
  built since and the states whose unit is not certain.

## Amendment of 2027-01-01: the run's own reaper, and which runs sweep (block sweepruns)

**What went wrong.** Since 2026-12-21 a run of the CI is two processes
(decision 0200, the reaper): `cargo xtask test`, the program cargo built into
`target/tooling/atomos-xtask`, is the reaper, which starts itself again as
the driver. The keep-away above left out the driver's own process alone, so
a sweep found the reaper, a program of the build directories -- every sweep
the records were read for, and likely every one since the driver's sweep
came, 2026-12-23 -- and said `not swept: programs may use units after cargo
let go of its lock: <the reaper's ID> runs
<tree>/target/tooling/atomos-xtask`: of the gate runs of 2026-12-28 to
2027-01-01 that wrote a sweep line, 5,411 of 5,411 (915, 1,352, 1,277,
1,184 and 683 a day; study buildspeed-r61, H3). And only a whole run swept:
QA's trees, which run named stages -- `affected`, `coverage`, `docbuild` --
kept every run's test build of a new landed head beside the last (between
two such runs 13 of about 1,800 test programs kept their unit), and one
reached 687 GB on 2027-01-01.

**What holds now.** The run's own processes are the driver's and its
reaper's, the ID the driver is started with in `ATOMOS_CI_REAPER` and has
checked is its parent's; a sweep keeps away from neither, and from every
other process as before, another run's driver and an orphan handed to the
reaper among them (`sweep::users`, handed the run's IDs). A whole run
sweeps as it starts and as it ends, and so does every run one of whose jobs
builds into the build directories (`Plan::sweeps`: a job whose need names a
build directory), each time under the run lock taken alone before anything
is read or removed -- at the end once the run let go of its own hold, and
not where it was asked to end; a run of stages that build nothing leaves
them as the last run found them. The run says what each sweep took. The end
is what keeps a directory at one build of a slot between runs: a run's
units were last read before its own end's sweep, which bounds their last
use, and the next run that compiles their slots anew and ends more than an
hour later removes them; with sweeps at the start alone, the units of the
run before last went, and two builds stayed.

**What guards a run that holds no run lock.** `vm-qemu.sh`'s phases, a
lane's `cargo llvm-cov -p` and `cargo xtask first-answer` by `vm-run.sh`
take no run lock; no sweep runs beside them, as the VM tools hold one lock
a directory for a run's whole length (a gate's directory, a block's), and a
sweep comes only with a run of the CI in that directory. Outside the tools
-- a person's own worktree -- the keep-away sees a cargo command or a
program of the build directories while one runs, and between one step and
the next the rules keep what was read within the hour and the newest unit
of each slot: what a step built or read is never superseded within an hour
of it, nor unused within days.

**Which slot a landing's unit fills.** Measured on atomos-build17 on
2027-01-01 on one tree taken over three heads of `develop` more than an
hour apart (d2e9486d5de, 3bf724a9e80, 0c22042ea20), the driver's test build
(`affected`'s one `cargo test --no-run` of the workspace) at each, with
this block's change from the second on: the second head's sweep found 92.5
GB and removed nothing, as it should. Under the slot of then, at the third
head a run's sweeps removed 7 superseded units, 668 kB, of a 178 GB
directory, and after the third build another run's 7, 680 kB, of a 274 GB
one. Of 2,129 pairs of a unit of the first head and one of the second of
one package and stem, 2,079 differed in nothing of the slot but the
record's `profile`: cargo folds the profile's settings and the workspace's
lint table into that hash, and the workspace's lints changed between each
two of the heads, as 28 landings of 2026-12-18 to 2027-01-01 changed them
or a profile table, up to five a day. So a member's unit of one head was
never superseded by the next's and waited for the unused rule's days. The
profile's hash is out of the slot now (`sweep::units::SLOT_FIELDS`). In one
build of the workspace's tests no two units differed in it and nothing else
(none of 4,964 slots); but the hash holds the unit's compile mode as well,
and one directory holds a check and a build of one target under one stem --
clippy's and the tests' in a block's `target/debug`, 174 targets of them in
this block's own on atomos-build14 -- so the slot says instead whether the
unit's `out/` holds metadata alone (`sweep::units::metadata_only`): a check
never supersedes a build, nor a build a check. The hash holds a library's
link-time optimization and `cargo rustc`'s extra arguments too, which no
file tells apart: where one directory builds a member's library for the
release programs and, more than an hour later, for the password lists'
`cargo test --release`, one build of it may go and be compiled again once a
head. Where builds of one directory read two units of one slot in turn,
both are read between sweeps and kept, as before.

**The slot of 2027-01-01, measured** (atomos-build14 and atomos-build11,
2027-01-01 evening, the tree at 0c22042ea20 with this block's change, the
test set as above). A landing was laid as landings make it: the workspace's
version anew, so each member's units in directories of their own, and one
line more in the workspace's lint table, so a new profile hash in each
member's record. The first head's set was 98.1 GB; the next head's beside
it made 194.5 GB, two units of each member's target (atomos-ci's 44 where
22 were). The third run, over an hour after the next head's first sweeps,
removed 93.7 GB of 211 GB in 22.5 s -- 2,547 superseded units of the
workspace's crates, the 2,124 incremental states that belonged to them and
309 units a stopped build had left -- and left one set, 101.4 GB,
atomos-ci's 22 units. A landing that changes a lint and nothing else makes
no second set: the lint table is in the record's hash and not in the unit's
directory, and cargo compiled every member's unit again in place (98.1 GB
before and after). A check beside a build: in one `target/debug`, the tests
of atomos-ci and atomos-json built, and clippy's check of the same targets
compiled over an hour after the builds' last read, held 22 builds and 22
checks of atomos-ci's targets and 21 and 17 of atomos-json's. The next
run's sweep removed 6.5 GB of 115 GB in 12.3 s; of these, it kept all 22
and 22 of atomos-ci's, all 17 of atomos-json's checks and 19 of its 21
builds. Under a slot blind to the mode every build with a check beside it
would have gone, all of atomos-ci's among them. Two of atomos-json's builds
went, as superseded units or as the two units a stopped build left, which
the same sweep counted; the rule that took them was not traced.

**What it costs, and what a set is.** The sweep took 1.5 s on a lane's
stage-1 target of 8.9 GB (its first sweep, at atomos-build16), 5 s on 92.5
GB, 13 to 15 s on 176 to 178 GB and 20 s on 274 GB, at a load of 35 to 90
on 64 cores: no rule that skips a sweep within an hour of the last is asked
for. One set of the driver's test build is 82.4 GB cold (238.8 s), of which
the incremental states are 29.7 GB, 36 %; built anew over the last head it
added 83 and 95 GB (330.8 and 322.5 s). With `CARGO_INCREMENTAL=0` the cold
set was 51.4 GB (251.5 s at a higher load) and the next head added 60.5 GB
(307.5 s), with 28 % less written; a lane's edit of one constant in
atomos-ci rebuilt its tests in 31 s without incremental states and in 24 to
33 s with them.
