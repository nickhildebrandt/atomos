# 0492 -- The instructions `atomos validate` executes over the reference project

**Date:** 2026-12-28
**Question:** What bound holds `atomos validate`'s work over the schema's
reference project, `docs/schema/reference`, where roadmap M15.144 brought
it, so that each of M15.144's three mends taken back fails it -- the
project's file read again for every machine's check against the vault
(`vault::made_by`), the accounts' tables scanned again for every name
(`accounts::maker`), atomos's own names narrowed again for every machine
(`threats::passed`) -- while the count's noise never does? The bound is
the row `validate-instructions-reference` of `ci/budgets.tsv`, a count
gate (STD-PERF-03), judged by the bench's own instrument,
`cargo xtask bench --count-validate` (`atomos_ci::bench::instructions`).
**Answer:** **3,138,000,000 instructions, `<= 3138000000`.** The tree of
M15.144 counts 3,119.4 M to 3,121.9 M in four runs of one build, 0.08 %
apart, and a build of the release's programs counts within them; the
bound is 0.5 % above the first run, six times the noise. Each mend taken
back goes past it, and the instrument exits 1: the vault's check reading
the project again 3,301.2 M (+5.7 %), the accounts scanned for every name
3,159.2 M (+1.2 %), the names narrowed for every machine 3,227.4 M
(+3.4 %). The bound is above develop's count still -- the line's new
checks of a configuration, run for every machine of the project, are the
rest (M15.118) -- which roadmap M3.283 (resolveonce) takes below develop's;
the row is tightened when it lands.

## Input

The tree of block validatecost, fix round 1, on the pin
`refs/qa/joint1-7ea5a9275` (7ea5a92752). Four trees, each a copy of it:
`full`, the tree itself; `no1`, with the pin's `crates/atomos-cli/src/vault.rs`,
`reading.rs` and `build.rs` (mend 1 taken back); `no2`, with the pin's
`crates/atomos-config/src/accounts.rs` (mend 2); `no3`, with the pin's
`crates/atomos-config/src/threats.rs` (mend 3). Each built as a release
builds `atomos` (`cargo build --locked --release -p atomos-cli --bin
atomos`, the workspace's release profile: fat LTO, one codegen unit), into a
target of its own; and the tree's whole release set, `cargo xtask release
programs --target-dir <dir>`, the build the `bench` stage judges (`rp`):
its `atomos` is other bytes than the plain build's -- the set's features
unified, the revision stated, the paths written neutrally -- and counts the
same within the noise.

## Hardware

An Azure build VM: AMD EPYC 9V45, 64 logical processors, 251 GiB of
memory, Debian 13, kernel 6.12.122+deb13-cloud-amd64, Valgrind 3.24.0
(Debian 13's). The load average was 54 to 71 when the run began; a count of
instructions does not read the machine's load.

## Command lines

Each count, from the block's directory, the driver in its `tooling`
profile:

```sh
cargo xtask bench --count-validate <tree> --into <dir>
```

which copies `<tree>/docs/schema/reference` into `<dir>/reference`, runs
`/usr/bin/valgrind --tool=callgrind --callgrind-out-file=<dir>/callgrind.out
<tree>/target/release/atomos validate <dir>/reference` there, reads the
file's `summary:` line, and judges it by `<tree>/ci/budgets.tsv`'s row. The
first counts were judged by a provisional bound of 3,200,000,000; then the
bound, 0.5 % above `full`'s first count rounded up to a million, was written
into each tree's row and every tree counted and judged again (`judged`).

## Results

| Tree | Run | Instructions | Exit |
| --- | --- | --- | --- |
| full | 1 | 3,121,906,008 | 0 |
| full | 2 | 3,119,536,314 | 0 |
| full | 3 | 3,119,391,668 | 0 |
| full | judged | 3,120,661,285 | 0 |
| rp | 1 | 3,121,719,772 | 0 |
| rp | judged | 3,120,797,200 | 0 |
| no1 | 1 | 3,300,563,300 | 1 |
| no1 | judged | 3,301,242,771 | 1 |
| no2 | 1 | 3,158,072,091 | 0 (provisional bound) |
| no2 | judged | 3,159,155,420 | 1 |
| no3 | 1 | 3,229,417,296 | 1 |
| no3 | judged | 3,227,390,961 | 1 |

The earlier counts of the block (fix round 0, the same VM type, `atomos
validate` run by hand under callgrind in a network namespace of its own, a
build with its symbols; the reference, and the reference grown by 64 desks
of one class):

| Version | Reference | Reference + 64 desks |
| --- | --- | --- |
| develop 8e9f68344f | 2,994 M | 19,832 M |
| joint tip 1's sixth commit 47fb8a11ab | 3,013 M | 19,832 M |
| its seventh, 28ec9addd9 | 3,193 M | 21,885 M |
| the pin 7ea5a92752 | 3,423 M | 23,154 M |
| the pin with mend 1 | 3,237 M | 21,110 M |
| the pin with mends 1 to 3 | 3,092 M | 16,997 M |
| train R3's line before resolveonce, 4fb73f0eb7 | 4,474 M | 25,986 M |
| with resolveonce, 26631976f0 | 3,609 M | 9,081 M |
| with resolveonce and mends 2 and 3 | 3,521 M | 8,952 M |

The two ways count alike within 1 %: the instrument's run differs in its
environment and paths, not in the work.

## Reading

A count of instructions is the work itself: the same build counts within
0.08 % from run to run, where the processor time varies with the machine's
load by far more than any of the three mends. Each mend taken back is
seen, the smallest, the accounts' scans, at 21 M instructions past the
bound, eight times the noise. The bound holds `validate` where M15.144
brought it, not where develop was: the rest is the work the line added for
every machine of the project, which resolving the project once for a
command (M3.283) takes away -- on train R3's line it took the reference
from 4,474 M to 3,609 M, and the 64 desks from 25,986 M to 9,081 M. When it
lands, the row is counted again and its bound set below develop's.
Train R3's line counts 3,521 M with mends 2 and 3: above this bound, by
its first commits' new proof of the firewall's reach and a plan derived
twice (+1.05 G over its base); the bench's stage fails it there until
that is mended or the owner grants it (C-BUDGETS-2).

## Addendum (2026-12-30): which part of a count repeats

A count is the sum of what every object of the process executes: `atomos`'s
own code, the allocator (jemalloc), the C library's copies (`__memcpy`,
`__memmove`) and the other libraries (OpenSSL's libcrypto among them). Of
these only `atomos`'s own part repeats from run to run; the rest moves by
one to two million instructions with the same program and the same input.
So a rise of a few million in the total is judged by its own part: one
there is the work the change added, one in the rest alone is the run's
spread.

**Input.** Two pairs, each the same program over the same reference:
develop 246ed522347, built twice as a release builds it (`cargo xtask
release programs`) on one host and counted after each build; and train
T3's line f1c090e1f32 (pin `refs/lanes/foldtraint3-p1aon246-f1c090e1f3`),
one build counted twice. With them, the second pair's build over the
reference whose `time.servers` is set back from the line's seven servers
of four operators to develop's six of three, counted twice between the
others.

**Hardware.** Two of the build VMs, atomos-build19 (the first pair) and
atomos-build11 (the second), 64 logical processors each.

**Command lines.** `cargo xtask bench --count-validate <tree> --into <dir>`,
then `callgrind_annotate --threshold=99.95 <dir>/callgrind.out`, each
function's count summed by the object it is in: `target/release/atomos` is
the own part; `libjemalloc.so.2` the allocator; a function named
`__memcpy*` or `__memmove*` the copies; every other object the libraries;
what the threshold leaves out, about 1.36 M, is not listed.

| Program | Run | Total | Own | Allocator | Libraries | Copies |
| --- | --- | --- | --- | --- | --- | --- |
| 246ed522347 | build 1 | 2,713,517,488 | 1,413,232,310 | 1,079,197,789 | 118,134,220 | 101,597,201 |
| 246ed522347 | build 2 | 2,715,273,622 | 1,413,237,495 | 1,077,980,859 | 119,184,949 | 103,514,674 |
| f1c090e1f32 | 1 | 2,720,602,105 | 1,416,744,374 | 1,079,905,437 | 119,614,607 | 102,978,427 |
| f1c090e1f32 | 2 | 2,718,812,970 | 1,416,745,115 | 1,079,526,615 | 119,480,559 | 101,701,769 |
| f1c090e1f32, six servers | 1 | 2,716,300,835 | 1,414,456,557 | 1,079,166,284 | 119,215,956 | 102,105,626 |
| f1c090e1f32, six servers | 2 | 2,716,125,918 | 1,414,456,931 | 1,079,173,740 | 119,214,116 | 101,925,183 |

**Reading.** The totals of one program lie 1.76 M and 1.79 M apart; its
own part 5,185 instructions apart over two builds and 741 over one. The
allocator's part moves by up to 1.22 M, the libraries' by 1.05 M, the
copies' by 1.92 M: where the heap and the copies fall, not what is done.
The line's seventh server and fourth operator are 2,288 k of own work in
both rounds (2,287,817 and 2,288,184), `validate`'s checks of one more
server; the totals alone said 4.30 M once and 2.69 M the other time. Over
the 22 commits from 246ed522347 to f1c090e1f32 the own part rose by
3.51 M, from two of them alone, each counted before and after it: that
server (+2.30 M) and the update receiver's sockets on each named network,
a new claim (+1.20 M); no other commit moved it by more than 40 k, while
the totals of the two programs lie 3.54 M to 7.08 M apart by which runs
are paired.
