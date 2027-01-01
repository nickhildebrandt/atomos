# 0592 -- A mutation copy's compilers held to its share of the processors

**Date:** 2026-12-31 and 2027-01-01 (22:31Z to 01:15Z)
**Question:** The mutation stage and the continuous job start each copy of
the checkout in a scope of 6 GiB at most, held back above 4 GiB, with
`CARGO_BUILD_JOBS=3` (`crates/atomos-ci/src/mutation/mod.rs`). On build20
two copies of atomos-config sat at their high mark for hours, the kernel's
reclaim taking their time (buildspeed-r50, finding r50-3). Is the cause the
copy's parallelism, does bounding cargo-mutants' jobserver to the copy's
share keep it within its marks, and where do the marks stand then for the
crates the continuous job reaches that need the most?
**Answer:** **The parallelism. At cargo-mutants' default a copy runs up
to 51 compilers at once on a machine of 64 processors, whatever
`CARGO_BUILD_JOBS` says. It then spends 57 to 77 % of its time stalled at
its high mark, and its baseline is still unbuilt after 25 minutes. With
`--jobserver-tasks 2` it runs at most three compilers. On the same host
and tree it builds and tests atomos-config's baseline and one mutant in
223 s, its memory stall 0.16 s.** The cargo cargo-mutants starts counts
one token as its own beside the jobserver's: three tokens gave four
compilers at once, two gave three. Held to its share, a copy compiles in
at most 2.3 GB of anonymous memory. What can reach the high mark then is
atomos-cli's tests, not its build: 4.31 GB of anonymous memory with no
compiler running on one host, held there for 19 s of stall in 1,013 s;
3.23 GB at most on another. Every copy stays below its 6 GiB, so the
marks stay where they are.

## Input

The tree at 2e09ef8e6bc (develop, cut 5's last commit), cloned as the
stage clones it (`git clone --shared --no-checkout`,
`git checkout --force --detach HEAD`) into a directory of its own below
the block's `target/`. Each run took the crate's first mutant alone
(`--shard 0/<count>`, round-robin, no shuffle). The counts were what
`cargo mutants --list --package <crate>` gave on the tree: atomos-config
9,979, atomos-engine 6,166, atomos-cli 5,494. So a run is the copy's
baseline (its build and the crate's tests, unmutated) and one mutant.
The baseline is the build the stall was seen in: every integration test
of the crate built at once.

## Hardware

Azure build VMs, each with 64 processors (AMD EPYC 9V45), 251 GiB of
memory, no swap (`/proc/swaps` empty) and systemd 257:

- atomos-build19 (Linux 6.12.122+deb13-amd64): atomos-config, before and
  after (three tokens);
- atomos-build11 (6.12.123+deb13-amd64): atomos-cli, before and after
  (three tokens);
- atomos-build13 (6.12.122+deb13-cloud-amd64): atomos-engine, before and
  after (three tokens); all three crates at two tokens; and atomos-config
  before and at two tokens in one run;
- atomos-build21 (6.12.122+deb13-amd64): atomos-cli before and at two
  tokens in one run.

The pairs that compare the bound shipped, two tokens, with the default
on one host and one tree are the last two (`measure4.sh`) and
atomos-engine's on atomos-build13. Two earlier tries of atomos-cli's
pair, on atomos-build19 and atomos-build11, ended with their host: each
shut down in order during the before-run (00:15:39Z and 00:30:19Z), its
journal naming no cause, and came back as vm-lib.sh's timer restarts an
evicted Spot VM; the run was taken again on atomos-build21.

The toolchain was Rust 1.101.0 (`rust-toolchain.toml`) and cargo-mutants
27.1.0 (`ci/tools.tsv`). Its `--help` reads: "`--jobserver-tasks
<JOBSERVER_TASKS>`: Allow this many jobserver tasks in parallel, across
all child processes. By default, NCPUS."

## Command lines

Each run went through `vm-run.sh` in the lane's own unit, under its
`nice -n 19`. In the copy:

```
env -u CARGO_TARGET_DIR CARGO_BUILD_JOBS=3 TMPDIR=<dir> \
  systemd-run --user --scope --quiet --collect --unit=<unit> \
    -p MemoryHigh=4G -p MemoryMax=6G -p MemorySwapMax=0 \
    -p OOMPolicy=continue -p CPUWeight=100 -- \
  timeout <cap> cargo mutants --in-place --package <crate> \
    --shard 0/<count> --sharding round-robin --no-shuffle \
    --timeout-multiplier 5 --output <copy>/out [--jobserver-tasks <n>]
```

- **Before:** no `--jobserver-tasks`, with a cap of 1,500 s.
- **After:** `--jobserver-tasks 3`, and then `2`, with a cap of 3,600 s.

Every 2 s the scope's cgroup was sampled for:

- `memory.current` and `memory.peak`;
- `anon` and `file` of `memory.stat`, with the time of the highest `anon`;
- the processes in `cgroup.procs` whose `comm` is `rustc`, or a linker
  (`cc`, `ld`, `collect2`, `ld.lld`, `mold`).

`memory.events` and `memory.pressure` were read at the end. The service
manager's own stop line ("memory peak", "CPU time") came from the user
journal.

The runs at three tokens first kept `TMPDIR` below the copy, 90 bytes
deep. That failed one test of each of atomos-engine's and atomos-cli's
baselines, which refuse a directory where a socket's path would pass the
107 bytes an address holds (`atomos-engine/src/tree.rs:110`). The
stage's own `TMPDIR` is 34 bytes, in `/var/tmp`. Those two crates were
therefore run again at two tokens with a directory made by
`mktemp -d /var/tmp/mj-XXXXXX`. Their compiler and memory figures at
three tokens stand, but their wall times stop at the failed baseline.

The scripts and the whole logs are kept, outside the repository, in
`~/tcc/offload-logs/mutationjobs-measure/` (`measure.sh`, `measure2.sh`,
`measure3.sh` and their logs).

## Results

Before: cargo-mutants' default jobserver, which has a token for each of
the machine's 64 processors. All three runs were ended at the cap of
1,500 s, and in none did the baseline finish building.

| Crate | Most rustc at once | memory.peak | anon / file at the peak | high events | full stall (total) | Processor time |
| --- | --- | --- | --- | --- | --- | --- |
| atomos-config | 51 | 4,517,564,416 B | 4.36 / 0.05 GB | 9,869,734 | 1,137.6 s of 1,519 s | 7 h 2 min |
| atomos-engine | 42 | 4,577,689,600 B | 4.43 / 0.05 GB | 7,590,452 | 1,063.7 s of 1,503 s | 6 h 13 min |
| atomos-cli | 37 | 4,548,587,520 B | 4.41 / 0.04 GB | 5,435,277 | 967.7 s of 1,503 s | 4 h 8 min |

None reached `max` (0 events): each sat just above its high mark, its
processor time spent in reclaim. That is build20's state: memory.events
`high 40415120`, `full avg300=95.67`, `system_usec` a thousand times
`user_usec`.

After, three tokens (on the same host as each crate's before-run):

| Crate | Most rustc at once | Wall | memory.peak | anon / file at the peak | high events | full stall (total) | Outcome |
| --- | --- | --- | --- | --- | --- | --- | --- |
| atomos-config | 4 | 311 s | 4,300,120,064 B | 1.24 / 2.65 GB | 21,288 | 3.0 s | baseline 166 s build + 80 s test; 1 caught |
| atomos-engine | 4 | 145 s | 4,300,320,768 B | 1.78 / 2.41 GB | 10,269 | 0.07 s | baseline failed (`TMPDIR` too deep) |
| atomos-cli | 4 | 409 s | 4,320,083,968 B | 1.83 / 2.29 GB | 24,940 | 3.4 s | baseline failed (`TMPDIR` too deep) |

After, two tokens (atomos-build13; atomos-engine and atomos-cli with a
short `TMPDIR`):

| Crate | Most rustc at once | Wall | Most anon, and when | memory.peak | high events | full stall (total) | Outcome |
| --- | --- | --- | --- | --- | --- | --- | --- |
| atomos-config | 3 | 300 s | 2,275,057,664 B | 4,299,182,080 B | 16,045 | 0.98 s | baseline 169 s build + 80 s test; 1 caught |
| atomos-engine | 3 | 310 s | 2,295,771,136 B at 91 s, 3 rustc running | 4,303,921,152 B | 19,216 | 0.49 s | baseline 130 s build + 118 s test; 1 caught |
| atomos-cli | 3 | 1,013 s | 4,307,181,568 B at 467 s, no rustc running (its tests, 80 tasks) | 4,401,115,136 B | 220,297 | 19.2 s | baseline 443 s build + 539 s test; 1 unviable |

Before and two tokens in one run, on one host and the same tree
(2e09ef8e6bc, short `TMPDIR`); the before-run ended at its cap of
1,500 s, its baseline unbuilt:

| Crate (host) | Run | Most rustc at once | Wall | Most anon, and when | memory.peak | high events | full stall (total) | Processor time | Outcome |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| atomos-config (build13) | before | 51 | 1,504 s | 4,376,526,848 B at 1,502 s, 24 rustc running | 4,630,740,992 B | 7,633,766 | 1,151.0 s | 11 h 27 min | baseline unbuilt |
| atomos-config (build13) | two tokens | 3 | 223 s | 2,252,275,712 B at 118 s, 3 rustc running | 4,299,804,672 B | 20,207 | 0.16 s | 11 min 17 s | baseline 135 s build + 57 s test; 1 caught |
| atomos-cli (build21) | before | 45 | 1,500 s | 4,212,625,408 B at 1,494 s, 37 rustc running | 4,385,591,296 B | 10,494,768 | 853.4 s | 8 h 12 min | baseline unbuilt |
| atomos-cli (build21) | two tokens | 3 | 713 s | 3,230,851,072 B at 254 s, 1 rustc running | 4,310,687,744 B | 30,195 | 1.4 s | 50 min 34 s | baseline 292 s build + 411 s test; 1 unviable |

atomos-engine's pair is the rows above of atomos-build13: 42 rustc,
1,063.7 s stalled of 1,503 s before; three compilers, 310 s and 0.49 s
stalled at two tokens.

## Conclusions

- The copy's cargo does not keep to `CARGO_BUILD_JOBS` when it inherits
  cargo-mutants' jobserver; the jobserver's tokens decide how many
  compilers it runs. The cargo counts one more as its own, as make counts
  a recipe's. A copy's share of three cores is therefore
  `--jobserver-tasks 2`.
- With that bound a copy compiles in at most 2.3 GB of anonymous memory.
  Its memory then reaches the 4 GiB mark by file cache, which the kernel
  takes back cheaply: at most 1.4 s of stall in a run, where the unbounded
  copy spent 57 to 77 % of its time stalled. The mark stays at 4 GiB.
- atomos-cli's tests, not its build, can fill a copy to the high mark:
  4.31 GB anonymous on atomos-build13, with no compiler running; on
  atomos-build21 its copy held 3.23 GB at most. They run on the test
  harness's own threads (80 tasks in the copy), which no jobserver bounds.
  They stay below `MemoryMax`, 6 GiB, and stalled 19 s in 17 minutes. This
  bound holds them to nothing; what they would take with the mark lifted
  was not measured. A copy's test threads held to its share is a question
  of its own (mutationjobs' report).
- A frozen copy keeps what it holds when it is frozen. A copy frozen in
  its build holds about 2.3 GB of anonymous memory; one frozen in
  atomos-cli's tests holds up to the mark, 4.3 GB. Only the file cache
  can be taken back from it.
