# 0224 -- The workspace's mutants, and what a full pass costs

**Date:** 2026-12-23
**Question:** The owner wants mutation testing over all of atomos, toward
100 % (decision 0059 as amended 2026-12-23, D-20261223-0803). How many
mutants does the workspace have, crate by crate and by risk; what does a
mutant cost on the router's VM and on a build VM; how many hours does a
full pass take, and how long until every crate has had one?
**Answer:** **98,822 mutants in 143 crates**, once the 4,694 of the
protocols' generated code are left out; 21,104 of them in the 14 crates
that hold a file of the core. A mutant costs **12 to 57 seconds of a
processor** (the lightest and the heaviest crate sampled), about 30 in the
mean, so **a full pass is about 820 processor-hours** (330 to 1,560). The
desktop's apps are bound by the clock more than by the processor: their
window tests wait on the display, 197 s a mutant a copy for the Text
Editor -- so a part holds at most 100 mutants, 5.5 h at one copy.
- **Until every crate has had a pass: seven weeks to four months, on the
  router's VM alone** -- the one machine the job runs on today. Its disk
  holds room for one copy beside its fuzzing (below), and at one copy a
  mutant takes 16 s of its clock (atomos-cache) to 127 s (atomos-config,
  its first part, 2026-12-23): 98,822 mutants at a mean of 45 to 100 s.
  The core, a fifth of the mutants but the heaviest crates, takes about
  a month of that; atomos-config alone, 6,235 mutants at about two
  minutes, nine to ten days.
- Were every gate machine to run a share at idle priority -- not yet
  deployed -- at the idle share measured on a busy morning (154
  processors free within the eight copies a machine runs, six machines'
  worth of copies): about half a day to a day a pass.
- After the first pass only the crates whose key moved run again: a move
  of a crate low in the graph (`atomos-error`, `atomos-syscall`) moves
  the keys of most crates, one of a desktop app's model its own alone.
- Of the first parts tested, the core's crates scored 82 %
  (atomos-cache, both parts, its first pass on the router's VM), 87 %
  (atomos-config, part 0 of 60) and 94 % (atomos-dhcp, part 0 of 8);
  atomos-compositor 76 % (part 0 of 40), atomos-text-editor 71 % (part 0
  of 18), atomos-vault 100 %. 100 % is far, and the survivors are tasks.

---

## Input

- The tree of the block mutationeverywhere on `b2fa1eda2`
  (`refs/qa/line-j-2f600e96d` with serverfinds' two commits), cargo-mutants
  27.1.0, `.cargo/mutants.toml` with its `exclude_re` and the new
  `exclude_globs`.
- The router's VM: 6 vCPUs, 44 GiB of memory, a 50 GiB disk, its fuzzing
  job beside (load 4 to 5.5).
- Build VMs `atomos-build14` and `atomos-build15`: 64 vCPUs (AMD EPYC
  9V45), 251 GiB, `/var/tmp` on the 3.5 TB NVMe array; loaded by gates.

## Method

1. `cargo mutants --list --workspace` on build14, counted by crate.
2. The risk classes of the job's plan (`atomos_ci::continuous::mutate`),
   computed from `cargo metadata` of the workspace and of the fuzz
   workspace and from `ci/core-paths.tsv`.
3. Samples: shard 0 of a crate cut into parts of about 100 mutants, run
   with `cargo mutants -p <crate> --shard 0/<n> -j 6` on build14 under GNU
   `time`; the processor time is user plus system. The samples shared one
   target directory (`CARGO_TARGET_DIR` of the lane's runner), so their
   copies waited on its lock and built each other's crates again: their
   processor time is high, an upper bound. The job itself builds each copy
   in its own directory (`atomos_ci::mutation::mutated`).
4. The job itself on the router's VM: `cargo xtask continuous mutate`,
   its first part (atomos-cache, 0/2), its scope's `CPUUsageNSec` read
   from systemd.
5. The size of a copy: `cargo test --no-run -p <crate>` into a fresh
   target directory on build15, `du -sb`; and a copy of the job's on the
   router.
6. The gate machines' idle processors: `/proc/loadavg` of each of the 13
   gate VMs at 08:45 CET, 15-minute mean, each capped at its 64 vCPUs and
   at the 24 the job's eight copies take.

## Results

### The mutants, by risk

| Class | Crates | Mutants |
| --- | --- | --- |
| The core (a file of `ci/core-paths.tsv`) | 14 | 21,104 |
| Cryptography and its dependents | 34 | 27,807 |
| The fuzz targets' crates (the readers of what comes from outside) | 65 | 38,927 |
| The rest | 30 | 10,984 |
| **The workspace** | **143** | **98,822** |

The largest: atomos-config 6,235, atomos-engine 4,244, atomos-compositor
4,083, atomos-cli 3,802, atomos-ci 3,214, atomos-image 3,194,
atomos-jinja 2,908, atomos-testd 2,858. The protocols' generated code
held 4,694 more (`crates/atomos-wayland-protocols/src/generated/`), which
`exclude_globs` now leaves out: the protocols are mutated in their
generator. The core's 115 files hold 7,793 mutants (measurement 0062
counted 4,576 in its 87 files). The fourteen crates with window tests
(`tests/window*`) other than the compositor -- the desktop's apps, the
shell, the console -- hold 9,024; at the Text Editor's 197 s a mutant a
copy they take about 500 hours of a copy's clock.

### A mutant's cost

| Crate | Where | Mutants | Caught | Missed | Timeout | Unviable | Clock | Processor | Per mutant |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| atomos-cache | router, the job, 2 copies | 201 | 139 | 25 | 13 | 24 | 13 min 49 s | 2,382 s | 12 s |
| atomos-config | router, the job, 1 copy | 99 (part 0 of 63) | 75 | 6 | 0 | 18 | 3 h 30 min | -- | 127 s of the clock |
| atomos-dhcp | build14, -j 6 | 95 | 87 | 6 | 0 | 2 | 71 s | 319 s | 3.4 s |
| atomos-vault | build14, -j 6 | 104 | 60 | 0 | 0 | 44 | 277 s | 1,725 s | 17 s |
| atomos-config | build14, -j 6 | 104 | 79 | 12 | 0 | 13 | 1,010 s | 4,647 s | 45 s |
| atomos-compositor | build14, -j 6 | 103 | 74 | 17 | 6 | 6 | 438 s | 2,472 s | 24 s |
| atomos-text-editor | build14, -j 6 | 100 | 66 | 21 | 6 | 7 | 3,279 s | 5,734 s | 57 s |
| stage 2: the core's lines of 24f5835765 (atomos-config, atomos-modules) | build10, the job, 8 copies | 40 | 33 | 6 | 0 | 1 | 11 min | -- | -- |

atomos-compositor's tests take about 22 s, so a mutant that hangs them
runs 111 s before it is taken as caught (five times the baseline). The
stage-2 trial took the core's lines of the journal's commit 24f5835765
(base b7103bfa3a): its baseline, every test of the two crates, took 156 s,
and six mutants of `Config::backed_up` (`schema/storage.rs:652`, `:655`)
survived atomos-config's own tests -- the job failed, naming each. atomos-cli's
sample could not start: its tests read the checkout's Git configuration,
and the sampler's copy had none (`--copy-vcs=false`); the job copies Git's
directory.

The router's earlier loop (2026-12-09 to 2026-12-13) tested about 17,800
mutants in 80 h 33 min at two copies of the whole workspace, 221 an hour;
the job's copies build one crate and its dependencies, not the workspace.

### A copy's size

| | Bytes |
| --- | --- |
| atomos-cli's tests built (the most dependencies) | 4.95 GB (4.6 GiB) |
| atomos-compositor's tests built | 2.78 GB (2.6 GiB) |
| A copy of the router's job, atomos-cache, sources and build | 2.8 GiB |

So a copy is bounded at 8 GiB (`DISK_PER_COPY`): its build directory, its
sources and what a mutant's builds add. The router's VM has 9 GiB free
beside its fuzzing job's 28 GiB of campaigns: room for one copy. A gate
machine's `/var/tmp` has 2.2 TB.

### The stage's own copies against cargo-mutants'

On build15 (2026-12-23, 16:00 CET, the block's tree as it was copied to
the build machine), the same mutants in cargo-mutants' own copies
(`--jobs 3`) and in three copies the stage's way (`cp -a --reflink=auto`
of the tree, builds left out, then
`cargo mutants --in-place --shard k/3 --sharding round-robin` in each),
each with `--timeout-multiplier 5`:

| Mutants | Listed | Former: clock | Own copies: clock (copying) | Caught, missed, timed out, unviable (both) |
| --- | --- | --- | --- | --- |
| atomos-modules, `src/backup/**` | 69 | 699 s | 689 s (5 s) | 62, 2, 0, 5 |
| atomos-engine, `src/miss.rs` | 21 | 203 s | 197 s (6 s) | 17, 2, 0, 2 |

The three shards' union is the list, each mutant once, and the
survivors are the same mutants. The copying costs seconds; the clock is
the same. In this tree -- without Git's directory, which the copy to the
build machine does not send -- cargo-mutants' copies kept the fixtures'
executable bit and the baseline passed; the loss seen in the gate's tree
(item 24 of the block's first report, with `--copy-vcs`) was not made
again here. The
stage's copies keep every mode by `cp -a` whatever cargo-mutants' copying
does, which a test holds (`a_copy_takes_the_tree_with_its_modes_and_leaves_the_builds_out`).

### The gate machines' idle processors

At 08:45 CET, the 15-minute load of the 13 gate VMs summed to 606 of 832
vCPUs; capped at the 24 a machine's eight copies take, 154 processors were
free -- seven machines fully busy, three fully free. A busy morning; the
night is freer.

## Conclusion

A full pass is about 820 processor-hours, and the window apps' mutants
some 500 hours of a copy's clock besides. The router's VM alone, at the
one copy its disk holds, takes seven weeks to four months a pass, a
mutant there 16 s to 127 s of the clock; the gate machines' idle
processors would take it in about half a day to a day. The job
is therefore built to run on both: on the router's VM, which is always
there, and on every gate machine at idle priority with a share of the
crates (`continuous mutate <results> <i>/<n>`), a gate always first. The
router's VM runs it since 2026-12-23; the gate machines' shares wait for
their results to be gathered into the router's, which the import reads.

Until every crate has had a pass: **seven weeks to four months**, on the
router's VM alone, which is where the job runs today; the core first, in
about a month, atomos-config nine to ten days of it. With the gate machines'
shares, once deployed, about a day.

The window apps wait more than they compute: a machine could run more of
their copies than its processors take at three a copy. Not measured.

What is not answered here:
- the mean cost: the samples are six crates, two of them light, and the
  build VM's were taken with a shared target directory; the job's own
  records (`mutation.tsv`, its parts' clock times) give it as it runs;
- the router's disk: 20 GiB more would give it a second copy, and halve
  the router's figure;
- the mean at one copy on the router: two crates measured, the lightest
  and among the heaviest; the job's records give it as the parts end.
