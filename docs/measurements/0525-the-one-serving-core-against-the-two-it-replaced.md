# 0525 -- The one serving core against the two it replaced: the reactor's race, case A, and a small Unix service

**Date:** 2026-12-29
**Question:** The block oneserving makes atomos-serving the lower layer
and atomos-reactor its many-thread drive (D-20261226-2153): the
reactor's per-source census moves into atomos-serving (`Census<Prefix>`,
the same count-min table), its connections become `Generic` sources
with a holder's end in place of `Duplex`, its deadlines move from its
own millisecond wheel to the event loop's one store
(`atomos_event_loop::Deadlines`, a 4-ary indexed heap of exact
`Instant`s), its worker's state machine is restructured, and a failed
step counts; the serving loop gains the census (an 8 KiB table a
listening socket) and every `Generic` an `Rc`. Does the reactor serve
case A of measurement 0395 as fast and as cheaply as before, and what
does a small Unix service on atomos-serving cost in size, start time
and memory, before and after?
**Answer:** **The reactor's race is unchanged within its spread, on the snapshot first and again on the final tree (req/CPU s 65,844 against 66,006, each median inside the other's range). The
small service, as the block first stood, started about 19 to 27 us
later and held about 52 kB more, nearly all of it std's first
`RandomState` drawing its keys through glibc's `getrandom`; with the
block's census drawing its keys by the raw system call (the final
tree), it starts about 6 us later than on the base and holds the same
memory, and its program is 4,464 bytes smaller.** *(Amended 2026-12-30,
coretech-r83 item 10: the census keys its rows by std's `RandomState`
again, the one keyed hash of std, so the small service starts as the
block first stood -- about 19 to 27 us later than on the base, about
52 kB more -- and the raw call is gone.)*
On the final tree, 200 starts interleaved with the base's: from `main`
to ready 78.2 us (quartiles 72.0-89.7) against 72.3 (66.4-85.9), VmRSS
at ready 2,232 against 2,236 kB; `Serving::new` 5.8 us against 1.3,
the census's 8 KiB table and the raw call, 8 kB anonymous and nothing
file-backed.
Seven runs of the harness each, interleaved on one build VM: the
reactor's requests a processor second, median of the runs' medians,
62,075 on the tree against 62,044 on the base (+0.05 %); the base's
runs ranged 59,176 to 63,203, the tree's 61,182 to 64,045. Against the
bare loop the tree's runs ranged -6.83 to -1.85 % (median -3.93 %), the
base's -7.87 to -2.97 % (median -5.50 %); 12 of the 14 runs failed the
harness's 3 % bar on this machine, under a load of 0.5 to 2.2 a core.
The small service's stripped program is 2,120 bytes smaller on the
tree (394,192 against 396,312). Its time from `main` to ready, the
median of 200 interleaved starts: 117.3 us on the base, 144.4 us on the
tree; VmRSS at ready 2,156 against 2,208 kB. Broken down by phase,
`Serving::new` takes 2.4 us on the base, 31.2 us on the tree and 8.7 us
on a trial tree whose census draws its keys by the raw
`getrandom(2)` system call: about 22.5 us of the 29 are glibc's
`getrandom` setting up its vDSO state on its first call, and 16 kB
anonymous and 64 kB file-backed of resident memory come with
`Serving::new` on the tree, 8 kB anonymous and none file-backed on the
trial. The harness reports no latency.
**Decision:** [0381](../decisions/0381-atomos-reactor-the-one-i-o-engine.md).

## Setup

atomos-build7, Azure Standard_D64ads_v7 Spot: AMD EPYC 9V45, 64
processors, 251.7 GiB of memory (`MemTotal` 263914184 kB), Debian's
kernel 6.12.122+deb13-cloud-amd64, transparent huge pages `always`,
`/srv/work` on XFS over a software RAID of local NVMe disks. Every run
of this record was on it, each command run there under `nice -n 19`. No
build VM had a low load: at 10:2x CET the slot hosts stood at 31 to 198
on 64 processors (1-minute load), build7 at 51; it was the lowest steady
one. Its load, read at each run's start and end, is in the tables; the
other lanes' compilers there ran at nice 19 too.

Trees, each laid out apart in a trials directory outside the
repository:

- **base**: develop 0028ffb7161, `git archive`.
- **tree**: the oneserving worktree's files (tracked and untracked,
  as `git ls-files -co --exclude-standard` names them) as they stood
  at 2026-12-29 10:20:07 CET. The worktree has changed since (35 files
  by 10:58, among them atomos-reactor's `worker.rs` and `sockets.rs`,
  atomos-serving's `accepting.rs` and atomos-event-loop's
  `event_loop.rs`, `generic.rs`, `poll.rs`, `timer.rs` and
  `deadlines.rs`, mostly their tests); those changes are not measured
  here.
- **tree-raw** (a trial for the breakdown only, never proposed as it
  stands): the tree with `Census::new` drawing 32 bytes by
  `syscall(SYS_getrandom, ..)` (a trial function beside
  atomos-syscall-process's `random::fill`, which calls glibc's
  `getrandom`), keying two SipHash-1-3 hashers (std's `DefaultHasher`
  with the two key words written first) in place of two
  `RandomState::new()`.

Builds: the workspace's `[profile.release]` (opt-level 3, fat LTO, one
codegen unit, `panic = "abort"`, `strip = "symbols"`,
`overflow-checks = true`) and `target-cpu=x86-64-v3`, toolchain
1.101.0; each tree with its own `CARGO_TARGET_DIR` below the
measurement's block on the VM's work disk.

### The race, case A

The harness of measurement 0395, `crates/atomos-reactor/tests/measure.rs`
(on the base the same file with the older API: `Config::new` of an
address and `connected` of a `SocketAddr`; on the tree
`Listening::Bound` and `&Peer`): the reactor and a bare
level-triggered epoll loop, each four threads on processors 0-3, TLS
1.3, 64 blocking TLS clients in the same process on processors 4-63,
one request in flight each, 10 seconds a round, five rounds a run with
the variants interleaved, the median of each kept; processor time of
the server's threads from their `stat` in procfs. Run in each tree as

```text
cargo test --locked --release -p atomos-reactor --test measure -- --ignored --nocapture --test-threads=1
```

Runs alternated base and tree as ABBA pairs: batch 1 four pairs
(10:26 to 10:39 CET), batch 2 three pairs (10:43 to 10:54). The harness
asserts the 3 % bar after printing, so a run below it exits 101; its
table is complete all the same. It prints each variant's medians, not
its rounds, and no latency.

### The small Unix service

A scratch package of its own (`[workspace]`), depending on
atomos-serving, atomos-event-loop and atomos-journal by `path =` into a
tree, with that tree's `Cargo.lock`: it binds a Unix socket, makes
`Service::<Vec<Connection>>::new(&[])` and inserts
`Serving::new(listener, "socket", Caps::new(1, 1))` as the crate doc's
example does (the same source for every tree: the API is the same),
then prints its time from `main`'s first statement (`Instant`) to
after the insert, VmRSS and VmHWM, serves until it holds one
connection, prints VmRSS and VmHWM again and exits. A runner (std
alone) starts the trees' programs in turn, one start of each first
uncounted, and measures from `spawn` to the ready line (fork, exec,
loading and `main`), connects, and checks the exit. The second build
also marks the end of each phase (bind, `Service::new`,
`Serving::new`, insert) and, in a mode of its own whose times are not
used, reads RssAnon, RssFile and the minor faults at each phase. A key
probe (std and libc) times, in a fresh process each, two
`RandomState::new()` against one `syscall(SYS_getrandom)` of 32 bytes.
`strace -qq -tt -T` followed one start of each.

## Results

### The race, case A

Each run's medians (requests a second, processor seconds a hundred
thousand requests, requests a processor second); load is the VM's
1-minute load at the run's start and end, and a core's share of it:

| run | tree | load | bare req/s | bare CPU s/100k | bare req/CPU s | reactor req/s | reactor CPU s/100k | reactor req/CPU s | against the bare loop | exit |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1.1 | base | 34-35 (0.53-0.54) | 254,364 | 1.5624 | 64,005 | 247,365 | 1.6102 | 62,105 | -2.97 % | 0 |
| 1.2 | tree | 35-36 (0.54-0.57) | 256,740 | 1.5464 | 64,667 | 244,171 | 1.6345 | 61,182 | -5.39 % | 101 |
| 1.3 | tree | 36-40 (0.57-0.62) | 261,067 | 1.5272 | 65,481 | 251,192 | 1.5896 | 62,907 | -3.93 % | 101 |
| 1.4 | base | 40-55 (0.62-0.86) | 262,514 | 1.5211 | 65,742 | 250,113 | 1.5965 | 62,636 | -4.72 % | 101 |
| 1.5 | base | 55-40 (0.86-0.62) | 260,282 | 1.5337 | 65,201 | 252,302 | 1.5822 | 63,203 | -3.06 % | 101 |
| 1.6 | tree | 40-87 (0.62-1.36) | 261,959 | 1.5077 | 66,325 | 249,862 | 1.5614 | 64,045 | -3.44 % | 101 |
| 1.7 | tree | 87-83 (1.36-1.30) | 253,804 | 1.5313 | 65,304 | 237,990 | 1.6194 | 61,751 | -5.44 % | 101 |
| 1.8 | base | 83-68 (1.30-1.06) | 259,511 | 1.5204 | 65,772 | 241,012 | 1.6272 | 61,454 | -6.56 % | 101 |
| 2.1 | base | 96-48 (1.50-0.75) | 259,441 | 1.5232 | 65,652 | 240,907 | 1.6117 | 62,044 | -5.50 % | 101 |
| 2.2 | tree | 48-85 (0.75-1.33) | 247,715 | 1.5812 | 63,243 | 247,132 | 1.6110 | 62,075 | -1.85 % | 0 |
| 2.3 | tree | 85-142 (1.33-2.22) | 221,016 | 1.5475 | 64,622 | 236,051 | 1.5955 | 62,676 | -3.01 % | 101 |
| 2.4 | base | 142-121 (2.22-1.89) | 236,042 | 1.5554 | 64,291 | 220,153 | 1.6608 | 60,212 | -6.34 % | 101 |
| 2.5 | base | 121-73 (1.89-1.14) | 246,198 | 1.5569 | 64,231 | 235,929 | 1.6899 | 59,176 | -7.87 % | 101 |
| 2.6 | tree | 73-64 (1.14-1.00) | 262,190 | 1.5180 | 65,875 | 244,682 | 1.6293 | 61,375 | -6.83 % | 101 |

Medians of the runs, with their range:

| runs | tree | reactor req/s | reactor CPU s/100k | reactor req/CPU s | bare req/CPU s | against the bare loop |
| --- | --- | --- | --- | --- | --- | --- |
| batch 1, 4 | base | 248,739 (241,012-252,302) | 1.6034 (1.5822-1.6272) | 62,370 (61,454-63,203) | 65,472 (64,005-65,772) | -3.89 % (-6.56 to -2.97) |
| batch 1, 4 | tree | 247,017 (237,990-251,192) | 1.6045 (1.5614-1.6345) | 62,329 (61,182-64,045) | 65,392 (64,667-66,325) | -4.66 % (-5.44 to -3.44) |
| batch 2, 3 | base | 235,929 (220,153-240,907) | 1.6608 (1.6117-1.6899) | 60,212 (59,176-62,044) | 64,291 (64,231-65,652) | -6.34 % (-7.87 to -5.50) |
| batch 2, 3 | tree | 244,682 (236,051-247,132) | 1.6110 (1.5955-1.6293) | 62,075 (61,375-62,676) | 64,622 (63,243-65,875) | -3.01 % (-6.83 to -1.85) |
| all, 7 | base | 241,012 (220,153-252,302) | 1.6117 (1.5822-1.6899) | 62,044 (59,176-63,203) | 65,201 (64,005-65,772) | -5.50 % (-7.87 to -2.97) |
| all, 7 | tree | 244,682 (236,051-251,192) | 1.6110 (1.5614-1.6345) | 62,075 (61,182-64,045) | 65,304 (63,243-66,325) | -3.93 % (-6.83 to -1.85) |

Every median of the tree lies within the base's range and every median
of the base within the tree's: on this machine, under this load, the
two cannot be told apart. The runs' spread -- 7 % in the reactor's
requests a processor second, 6 points against the bare loop -- is
larger than any difference between the medians; a difference below
about 3 % would need a quiet machine. Requests a second moved with the
load more than requests a processor second (run 2.3's bare loop:
221,016 a second at 64,622 a processor second). Measurement 0395's run
6 on a quieter build15 (0.63-0.91 a core) had the reactor at 67,114
requests a processor second and -4.00 %; this machine's figures are
lower for both variants.

### The small Unix service

Program size (`stat -c %s`; `strip` of a copy changed nothing, the
profile strips symbols already):

| build | base | tree | tree-raw |
| --- | --- | --- | --- |
| first (the program of the 20 and 200 starts) | 396,312 | 394,192 | |
| second (with the phase marks) | 403,896 | 401,504 | 399,320 |

Starts, interleaved base and tree, the first program: medians, with
the quartiles and the range:

| starts | load | tree | spawn to ready, us | main to ready, us | VmRSS at ready, kB | VmHWM at exit, kB |
| --- | --- | --- | --- | --- | --- | --- |
| 20 | 81.0 (1.27) | base | 1,640.0 (1,442.3-1,991.3; 1,119.0-3,990.5) | 138.6 (109.7-151.4; 81.0-174.1) | 2,162 (2,136-2,189; 2,056-2,252) | 2,168 (2,056-2,316) |
| 20 | | tree | 1,615.0 (1,467.8-3,769.0; 1,229.4-8,500.0) | 164.1 (147.8-175.2; 99.6-2,638.8) | 2,210 (2,184-2,219; 2,116-2,264) | 2,232 (2,132-2,324) |
| 200 | 111.5 (1.74) | base | 1,654.5 (1,414.7-1,978.1; 984.2-6,266.5) | 117.3 (96.6-142.8; 57.0-572.9) | 2,156 (2,100-2,192; 1,944-2,268) | 2,168 (2,008-2,316) |
| 200 | | tree | 1,625.4 (1,456.0-2,049.8; 1,002.0-7,742.3) | 144.4 (128.1-167.3; 84.8-3,195.0) | 2,208 (2,172-2,236; 2,068-2,276) | 2,220 (2,128-2,340) |
| 200, final run | 52.6-53.1 (0.83) | base | 836.9 (788.4-891.0) | 72.3 (66.4-85.9) | 2,236 (2,178-2,260) | 2,236 (2,178-2,260) at ready |
| 200, final run | | final | 817.3 (792.8-855.6) | 78.2 (72.0-89.7) | 2,232 (2,193-2,264) | 2,232 (2,193-2,264) at ready |

The final run is the second program (with the phase marks), base, final,
tree and tree-raw interleaved; its rows give the quartiles, and its
VmHWM is read at ready (the section below).

The time from spawn to ready -- most of it exec and loading -- does
not tell the trees apart: its spread is milliseconds. The time from
`main` to ready is about 27 us longer on the tree, and the resident
memory about 52 kB larger, both outside the other's quartiles.

### Where the tree's start goes

The second program, 200 starts of each of the three trees interleaved
(load 99.1 at the start, 1.55 a core): each phase's time, median and
quartiles, in us, and in the memory mode (200 more starts) what each
phase adds:

| phase | base | tree | tree-raw | memory added, base / tree / tree-raw |
| --- | --- | --- | --- | --- |
| bind | 97.8 (82.3-111.1) | 95.0 (78.2-107.7) | 90.1 (77.5-107.1) | anon 4 / 4 / 4 kB, file 64 / 64 / 64 kB |
| `Service::new` | 40.0 (37.5-42.7) | 35.5 (32.9-37.5) | 34.1 (32.2-36.5) | none |
| `Serving::new` | 2.4 (2.0-2.7) | 31.2 (28.6-33.2) | 8.7 (8.1-9.2) | anon 0 / 16 / 8 kB, file 0 / 64 / 0 kB, minor faults 1 / 7 / 3 |
| insert | 3.1 (2.9-3.4) | 3.4 (3.2-3.6) | 3.1 (2.9-3.4) | anon 4 / 4 / 4 kB |
| main to ready | 146.6 | 165.6 | 138.0 | |
| VmRSS at ready | 2,228 kB | 2,280 kB | 2,228 kB | |

The key probe, 200 fresh processes of each, alternated: two
`RandomState::new()` 21.6 us (19.5-24.2), +12 kB anonymous, +128 kB
file-backed (64-128), +6 minor faults; one `syscall(SYS_getrandom)` of
32 bytes 1.1 us (1.0-1.3), +4 kB anonymous, +64 kB file-backed (64-84),
+2 minor faults (the probe's own first touches).

The system calls from `main` to ready differ in one place: at the
insert's `Serving::new`, the tree makes five calls the base does not --
`rt_sigprocmask` to block every signal, `mmap` of one page
`MAP_DROPPABLE` and one of a page of its own, `rt_sigprocmask` back, and
`getrandom` of 32 bytes: glibc's `getrandom` setting up its per-thread
vDSO state on its first call and seeding it (137 calls in all against
132). Otherwise the order and the calls are the same.

Reading: of `Serving::new`'s 29 us more, about 22.5 us (31.2 - 8.7) are
glibc's first `getrandom` -- in the probe 21.6 us alone -- and about 6
us (8.7 - 2.4) the census's table: 8 KiB zeroed, two pages first
touched, and the raw call's 1 us. Of the 52 kB, the tree's
`Serving::new` adds 16 kB anonymous -- the census's two 4 KiB rows, and
glibc's two state pages -- and 64 kB file-backed: libc's pages first
touched, by the kernel's fault-around 16 pages at once, shared with
every process that maps libc, so the service's own share (its PSS) is
smaller than its RSS says. With the raw call only the table's 8 kB
remain. `Service::new` was about 4.5 us faster on the tree and on the
trial than on the base, the quartiles apart; the event loop's change is
the likely cause, not measured further. These figures are a start's
cost: std draws its keys once a thread, so a second census on the same
thread pays only the table.

### The block's keys by the raw call (final)

After the breakdown the block changed how the census draws its keys:
atomos-syscall-process's `random::fill` now makes the raw
`syscall(SYS_getrandom)` for every caller, past glibc's `getrandom`,
and `Census::new` keys `Keyed` -- std's `DefaultHasher` led by two drawn
words -- from it, failing with the call's error (`Serving::new` gives
it as its `io::Error`). **final** is the worktree's files as they stood
at 2026-12-29 11:14:37 CET, laid out and built as the tree was; the
small service's source needed no change. 200 starts of each of base,
final, tree and tree-raw interleaved on atomos-build7 at a load of
52.6 to 53.1 (0.83 a core), and 200 more in the memory mode; medians
and quartiles:

| phase | base | final | tree | tree-raw |
| --- | --- | --- | --- | --- |
| bind | 49.3 (44.7-58.7) | 48.8 (43.7-57.9) | 48.6 (44.1-56.6) | 49.7 (44.5-56.4) |
| `Service::new` | 19.1 (18.1-20.6) | 21.0 (19.6-22.6) | 24.4 (22.7-26.1) | 24.3 (21.8-26.0) |
| `Serving::new` | 1.3 (1.2-1.4) | 5.8 (5.7-6.1) | 22.0 (19.9-22.7) | 5.9 (5.7-6.1) |
| insert | 2.1 (1.9-2.3) | 2.3 (2.1-2.5) | 2.2 (2.0-2.4) | 2.2 (2.0-2.4) |
| main to ready, us | 72.3 (66.4-85.9) | 78.2 (72.0-89.7) | 96.5 (90.2-108.0) | 82.4 (75.1-91.3) |
| VmRSS at ready, kB | 2,236 | 2,232 | 2,280 | 2,228 |
| RssAnon / RssFile at ready, kB | 132 / 2,104 | 136 / 2,092 | 148 / 2,132 | 136 / 2,092 |
| `Serving::new` adds (memory mode) | anon 0, file 0, 1 fault | anon 8, file 0, 3 faults | anon 16, file 64, 7 faults | anon 8, file 0, 3 faults |
| stripped program, bytes | 403,896 | 399,432 | 401,504 | 399,320 |

On the final tree the start costs `Serving::new` about 4.5 us more than
on the base -- the census's 8 KiB table, two pages first touched, and
the one system call -- and the time from `main` to ready lies within
the base's quartiles (a median 5.9 us above it); its resident memory
at ready is the base's within 4 kB, its anonymous memory 4 kB more at
the median. The run's times are lower than the earlier runs' for every
tree alike: the machine was less loaded. `Service::new` was again a few
microseconds slower or faster from run to run across the trees (here
1.9 us slower on final than on the base); it is not judged.

### The race again, on the final tree

The race above ran on a snapshot of 10:20; the reactor's worker changed
after it (the review's fixes: one membership of the pool's list, the
shut before the handler is told, a peer not named and a lingering read's
failure severed by their causes) and so did the census's keys. The race
was run again on the staged tree as it lands -- `git checkout-index` of
the index at 16:36, tree 65330b9c, file fingerprint 6f09e9a1 -- against
the base, the same harness (`--exact` case A alone, as the final tree's
`measure.rs` holds a second ignored test), 7 runs each ABBA in batches of
4 and 3 pairs, on atomos-build3 (64 processors, the lowest steady load of
the build machines at 16:47; one-minute load 32 to 118, 0.50 to 1.85 a
core), 2026-12-29 16:52 to 17:31; every vm-run exited 0. Medians of the
runs, ranges in brackets:

| | base | final |
| --- | --- | --- |
| reactor req/s | 257,064 (232,287-264,366) | 254,043 (244,744-263,314) |
| reactor CPU s/100k | 1.5150 (1.4937-1.5502) | 1.5187 (1.4976-1.5610) |
| reactor req/CPU s | 66,006 (64,507-66,948) | 65,844 (64,061-66,772) |
| bare req/CPU s | 68,798 (67,962-69,656) | 69,184 (68,072-70,437) |
| against the bare loop | -3.86 % (-7.39 to -1.93) | -5.82 % (-6.51 to -3.27) |

Reading: the reactor's requests a processor second differ by 0.25 %,
each tree's median inside the other's range; the two percentages against
the bare loop lie two points apart chiefly as the bare loop ran higher
in the final tree's runs. The final tree's throughput holds within the
base's spread. Twelve of the fourteen runs failed the harness's 3 % bar
on this loaded machine, as above. Build3 reads about 6 % higher than
build7, so the figures compare within this set alone. The harness still
reports no latency. Every run's figures:
[race2-table.md](0525-the-one-serving-core-against-the-two-it-replaced/race2-table.md),
made by
[race2-table.py](0525-the-one-serving-core-against-the-two-it-replaced/race2-table.py)
from `race2-1.log` and `race2-2.log` (under Raw numbers).

### A given socket's connections past a busy thread

The reactor's threads wait on a socket given to it (`Listening::Given`)
exclusively (`EPOLLEXCLUSIVE`, decision 0381's amendment of 2026-12-29).
The review of the block asked whether a thread kept from its loop holds
connections waiting behind it; the coordinator's bar: no more than half
of them. `a_given_socket_s_connections_pass_a_busy_thread_by` in
`crates/atomos-reactor/tests/measure.rs` gives four threads a TCP
listening socket on the loopback, keeps thread 0 working for 3 s inside
its first connection's `connected` (its loop waits for nothing then),
opens a burst of 256 connections, each sending a byte, and reads each
echo: a connection answered only once thread 0 is back waited behind it.
Three runs, release build, atomos-build11 (64 processors, one-minute load
61 at the start and 84 at the end, 1.0 to 1.3 a core), 2026-12-29 at about 16:30:

| run | waited behind thread 0 | taken by threads 0, 1, 2, 3 | last answer after |
| --- | --- | --- | --- |
| 1 | 0 of 256 | 0, 52, 155, 49 | 207 ms |
| 2 | 0 of 256 | 0, 234, 7, 16 | 169 ms |
| 3 | 0 of 256 | 0, 223, 10, 23 | 265 ms |

Reading: no connection waited for the busy thread. The kernel's
exclusive wake-up passes over an epoll instance no thread waits on
(`ep_poll_callback` counts a wake only where a waiter was woken), so a
thread away from its loop is skipped. The others take the burst
unevenly: one of the three idle threads took 61 to 91 % of it, the first
waiter the kernel finds. The bar holds; the spread among idle threads is
the kernel's, and is what a group (`SO_REUSEPORT`, by its hash) would
spread evenly where one can be made.

## Raw numbers

Every run's log has each start's line (`run` and `raw` rows).
[service1.log](0525-the-one-serving-core-against-the-two-it-replaced/service1.log),
[service2.log](0525-the-one-serving-core-against-the-two-it-replaced/service2.log),
[calls.log](0525-the-one-serving-core-against-the-two-it-replaced/calls.log)
and
[ssbuild.log](0525-the-one-serving-core-against-the-two-it-replaced/ssbuild.log)
are in the record's lab; the others were kept in the trials directory on
the workstation and are not in the repository (bytes, SHA-256):
`build.log` 20087
`d4aab7ae0516eb5f13a22610468105098f69362fbf19b54bb5edc64de2bc7518`;
`race1.log` 71934
`9febba1709cd96fc9b1d8f9876d9323e96151ddb634cb7483c1f85cbf22e8a09`;
`race2.log` 53661
`bea873f671c89c92e69530c14be25fef20b7f9a9e95e96441ce57f3db2d91417`;
`race2-1.log` 71600
`5d769ff2236e3f123b38c81eee1b3f722112ce02a33f613850f95abee5211f74`;
`race2-2.log` 54480
`5490a2827311b8adde6576332a85aa787c7b152cd9e0b47f719cd3e105e1bda0`;
`breakdown1.log` 348377
`e74dc6c76519df8e66263c9870dbdcfdc43e46c5c402b6fc25e67b6eb39a09bf`;
`final1.log` 430057
`62394f0d64efb29a9b669005d01259d4aed411483e97020b2bb2f571d1959f08`. The
scratch programs lie in the record's lab as text, the lab's as they
ran, each file's name with `.txt` added so that no rule of the
workspace reads them as its code:
[small-service/](0525-the-one-serving-core-against-the-two-it-replaced/small-service/)
holds the sources `src/service.rs.txt`, `src/runner.rs.txt` and
`src/keys.rs.txt`, one package a tree -- `base/`, `tree/`, `tree-raw/`
and `final/`, each `Cargo.toml.txt` naming its tree's atomos-serving,
atomos-event-loop and atomos-journal by `path =` -- and `keys/`, the key
probe's. The steps are
[measure.sh](0525-the-one-serving-core-against-the-two-it-replaced/measure.sh)
(`build`, `race <pairs>`, `service <starts>`, `ssbuild`, `keys
<starts>`, `calls`), the lab's as it ran, with the coordination's tool's
name and the trials directory's path taken out of its comment. Each
command's exit was 0; the race's runs exited as the table says.

Repeating it: copy `small-service/` and `measure.sh` into a directory on
the build machine, dropping the `.txt` from each name
(`small-service/src/service.rs`, `small-service/base/Cargo.toml`, and
so on), and lay the two trees beside them as `base/` and `tree/` (and
`tree-raw/` and `final/` for the breakdown and the final run), where
each package's `path = "../../<tree>/crates/..."` finds them; then, in
it, `bash measure.sh build`, `... race 4`, `... service 200`; on a
quiet machine of 16 processors or more.
