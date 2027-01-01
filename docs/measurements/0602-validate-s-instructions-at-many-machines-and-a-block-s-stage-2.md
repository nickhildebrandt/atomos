# 0602 -- `atomos validate`'s instructions at many machines, and what counting them costs a block's stage 2

**Date:** 2027-01-01
**Question:** What bounds hold the count of `atomos validate` over the
schema's reference grown by 64 classes of desks (71 machines), and what
a machine more costs, as two count gates of `ci/budgets.tsv` beside the
reference's (archreview-r163 R163-10 and archreview-r170 R170-8, the
coordinator's rulings of 2026-12-31 12:2x and 21:3x; roadmap M15.144,
REQ-CI-6273)? And what would counting them add to a block's stage 2,
where the change reaches the program `atomos` (the brief countinstage2:
at most two minutes, or the block stops and says so)?
**Answer:** **`validate-instructions-many <= 8365000000` and
`validate-instructions-a-machine <= 105350000`**, each 0.5 % above the
highest of three builds of cut 7's top 1e482aeb1c7 (8,322,418,913
instructions at 71 machines; 104,818,054 a machine); the three builds
lie 0.11 % and 0.12 % apart, two counts of one build 0.04 %. develop
2e09ef8e6bc counts 4.1 % and 4.2 % less. The tree the block lands on,
develop 695cd572984 (cut 7's top and ten commits, three of which change
library code `atomos` is built from) with the block, counts at most
0.01 % above the bounds' base (8,322,439,482 and 104,828,204): within
the builds' spread, so the bounds stand.
Counting them in a block's stage 2 would add **5 to 8 minutes**: the
count needs `atomos` built as a release builds it -- the release set
323 to 377 s from nothing (develop's 323 s, the three blocks' 354 to
377 s) and 333 to 419 s again after a block's change;
`atomos` alone, the release profile's one build narrowed to it and the
release's own bytes, 258 s from nothing and 266 s after a change of
`atomos-config` -- and both counts 43 to 70 s more; stage 2's jobs that
build wait for each other in its one target directory, so the time adds
whole. More than the brief's two minutes in every block measured, and
in the least build that can make the program: the brief's part that
would run the count in stage 2 stops here (roadmap M15.159).

## Input

Four trees, each a clone of its own (`git clone --shared`) with a target
of its own below the lane's block on the build VM, its sysroot laid
first as a run lays it before its first job:

| Tree | Commit | Base | Paths changed from the base |
| --- | --- | --- | --- |
| develop | 2e09ef8e6bc | -- | -- |
| clustertrigger | 42f309338d4 (2 commits) | cut 7's top 1e482aeb1c7 | 45 |
| requiredunits | 5057983149c (1 commit) | 1e482aeb1c7 | 42 |
| lockedsessionend | 24061f824ae (1 commit) | 1e482aeb1c7 | 47 |

Each of the three blocks changes `atomos-config` and `atomos-cli`, so
that affected's graph (`ci/affected.py`) puts `atomos-cli`, the crate of
the program `atomos`, among the crates it selects: a change that reaches
`validate`'s path. needsonce (D-20261230-0330, about -58 % at 71
machines) is in none of the four trees.

How often a block reaches it, read from the manifests (`Cargo.toml`
files, normal, build and dev dependencies, as `ci/affected.py` follows
them): 207 of the workspace's 355 crates put `atomos-cli` among the
crates affected, 48 of them by dev dependencies alone, where the program
does not change; 238 of develop's last 300 commits would have (64 of
them by the manifest or the lock, which affects every crate).

## Hardware

atomos-build16 (the four trees) and atomos-build10 (the least build):
AMD EPYC 9V45, 64 logical processors, 251 GiB, Debian 13 with its kernel
6.12.122+deb13-amd64, the work disk `/srv/work` a RAID of local NVMe
(`/dev/md127`, 3.5 TB), rustc 1.101.0, Valgrind 3.24.0 (Debian 13's).
The load average from 15 to 82 while the builds ran (other lanes' work
beside them): a build's time is the clock's under that load, as a stage
2's is; a count of instructions does not read the load.

## Command lines

In each clone, in turn (the lane's script, the times by `date +%s`
around each command):

```sh
cargo --locked xtask sysroot lay            # not timed against the count: a run does it first
cargo --locked xtask release programs       # the release set, cold
cargo --locked xtask bench --count-validate . --into <scratch>/<tree>-c1
git checkout --detach 1e482aeb1c7           # the blocks alone: their base
cargo --locked xtask release programs       # again, over the block's build
cargo --locked xtask bench --count-validate . --into <scratch>/<tree>-cb
```

develop counted twice (`-c1`, `-c2`), its base no other. `<scratch>` is
`/srv/work/blocks/atomos-countinstage2/target/countmeasure-20270101T043517`;
the paths counted into have equally long names within each tree, and
the count moves with that length (docs/ci.md, "Reading the count").

The least build, in a fifth clone of develop 2e09ef8e6bc on
atomos-build10: the release profile's one cargo build as `release
programs` runs it -- its 47 packages of `release-set.tsv` named, so that
cargo resolves their features together, the revision stated and the
paths remapped as the driver states and remaps them -- narrowed to the
one program:

```sh
cargo build --locked --profile release \
  --config env.ATOMOS_COMMIT=\"2e09ef8e6bc63b2a7528a98c7614ee6a9f83ce3b\" \
  --config env.ATOMOS_COMMIT_DATE=\"2026-12-31\" \
  --config env.ATOMOS_TOOLCHAIN=\"1.101.0 4fe83d837d4fb63f0c49e9bf5c74ea07cb8ced25\" \
  --config 'target.x86_64-unknown-linux-gnu.rustflags=["--remap-path-prefix=<clone>=/atomos", ...]' \
  -p atomos-cli -p atomos-connection-table ... --bin atomos
```

then `cargo xtask release programs` over the same target, the program's
digest and time of linking before and after; then
`crates/atomos-config/src/lib.rs` touched and the narrowed build again,
as a block's change of the configuration's crate makes it.

## Results

The counts, instructions (the bench's own lines):

| Tree | Reference | Many (71 machines) | A machine | `atomos`'s own, reference | `atomos`'s own, many |
| --- | --- | --- | --- | --- | --- |
| develop, 1 | 1,560,725,482 | 8,019,174,084 | 100,913,259 | 796,650,781 | 4,020,617,077 |
| develop, 2 | 1,559,980,954 | 8,015,870,904 | 100,873,280 | 796,639,853 | 4,020,611,750 |
| clustertrigger | 1,613,626,127 | 8,320,449,635 | 104,794,117 | 827,607,336 | 4,248,699,441 |
| 1e482aeb1c7, its build | 1,613,252,132 | 8,313,531,905 | 104,691,871 | 827,592,668 | 4,248,695,893 |
| requiredunits | 1,623,858,512 | 8,337,383,527 | 104,898,828 | 833,805,978 | 4,254,913,630 |
| 1e482aeb1c7, its build | 1,615,355,211 | 8,322,418,913 | 104,797,870 | 827,573,061 | 4,248,617,107 |
| lockedsessionend | 1,613,780,626 | 8,339,994,411 | 105,097,090 | 827,929,256 | 4,257,415,216 |
| 1e482aeb1c7, its build | 1,613,715,078 | 8,322,070,538 | 104,818,054 | 827,630,545 | 4,248,758,808 |
| 695cd572984 with the block, 1 | 1,613,434,363 | 8,322,439,482 | 104,828,204 | 827,368,925 | 4,247,950,354 |
| 695cd572984 with the block, 2 | 1,612,962,262 | 8,317,946,155 | 104,765,373 | 827,368,550 | 4,247,948,864 |

The times, seconds on the clock (the load average at each command's
end):

| Tree | Release set, cold | Both counts | Release set, again over the block's build | Both counts, base |
| --- | --- | --- | --- | --- |
| develop | 323 (52) | 67 (47), 43 (32) | -- | -- |
| clustertrigger | 377 (33) | 46 (22) | 333 (49) | 67 (34) |
| requiredunits | 369 (17) | 70 (31) | 340 (21) | 63 (43) |
| lockedsessionend | 354 (74) | 53 (39) | 419 (46) | 53 (29) |

The least build, develop on atomos-build10: `atomos` alone 258 s from
nothing (load 26), the rest of the set over it 283 s, `atomos` not
linked again (its time of linking 1798781749 before and after) and its
digest the same, `28539b241e0e402b99f3a2e380a15427503b6fe00ac68b21270f228f89bb5b42`:
the release's own bytes. After `atomos-config` touched, `atomos` alone
again 266 s (load 25), the rest of the set over it 271 s, and both
counts of that build 60 s (load 43): 1,560,101,536 instructions at the
reference, 8,012,728,679 at 71 machines and 100,822,299 a machine,
0.04 %, 0.08 % and 0.09 % below develop's first count on atomos-build16,
another build in a clone of another path.

The release set is 48 programs on develop and 50 on cut 7, with the
Desktop's tree and the Manual; its target holds 9.9 GiB on develop and
11 GiB on cut 7.

## Reading

**The bounds.** The rule the reference's row was set by (measurement
0492): the count measured on the tree, the bound 0.5 % above the
highest, rounded up -- to the million for the count of many machines,
to ten thousand for a machine's cost, whose 0.5 % is half a million.
Three builds of one tree differ more than two counts of one build: cut
7's top counted 8,313.5 M, 8,322.1 M and 8,322.4 M at 71 machines in
three builds (0.11 %), and 1,613.3 M to 1,615.4 M at the reference
(0.13 %), where `atomos`'s own part agreed within 57 k and the calls of
`memcpy` within 51: the C library's copy moves with each build's layout
(docs/ci.md, "Reading the count"). The margin is that spread four times
over, and the spread of two counts of one build (0.04 %) twelve times.
What a machine costs is the difference of two counts shared by 64, and
its spread is the two counts' together. The rows are set on cut 7's top:
the block's own base, develop 2e09ef8e6bc, counts 4.1 % less at 71
machines and 4.2 % less a machine, which rows set there would have failed
once cut 7 landed (develop fast-forwarded to 695cd572984 on 2027-01-01,
cut 7's top and ten commits above it). Three of the ten change library
code `atomos` is built from: 85504779c49 (atomos-config), b2f20600b17
(atomos-qemu) and f07803e3e92 (atomos-config, atomos-journal,
atomos-modules). Affected's graph (`ci/affected.py` of the block's base,
the graph the stage-2 question below is measured by, its refusal of
`crates/atomos-ci/src/listing.rs:693` passed over) puts atomos-cli among
the affected crates for seven of the ten: those three, the three that
change atomos-cli's tests (9fce52a63eb, ece3a4bded7, 695cd572984) and
87c7e4b675f (atomos-testd); the other three change docs/QUESTIONS.md
alone. So the tree the
block lands on, develop 695cd572984 with the block's `ci/` and `crates/`
applied, was built once (`cargo xtask release programs`, 315 s,
atomos-build5) and counted twice by the block's own bench, which judged
all three rows held: 8,322,439,482 and 8,317,946,155 at 71 machines,
104,828,204 and 104,765,373 a machine, at most 0.0002 % and 0.0097 %
above the bounds' base, within the builds' spread (0.11 %, 0.12 %);
`atomos`'s own part 0.02 % less than on cut 7's top. The bounds stand
as set. needsonce, at cut 8's
front, takes the count of many machines down by about 58 %; the joiner
sets the rows on the cut's last tree as it sets the reference's (the
coordinator's ruling of 2026-12-31 23:1x, `rulings-1230-1600.md`:663).

**Why two rows.** The grown count is the reference's and 64 machines'
more: `many = reference + 64 x a machine`. Holding `many` alone lets a
change make each machine dearer where it makes the project's own work
(the reference's part that is no machine's) cheaper by more: a machine
2 % dearer, 2 M instructions, and the project 102 M cheaper keeps the
count of many machines within 0.5 % and the reference below its own
bound, while a project of 500 machines pays about 0.9 G more. The row
of a machine's cost sees it. Were the reference's row 0.5 % above its
count too (1,623.5 M on cut 7), it and the machine's row would bound the
count of many machines all but as its own row does (1,623.5 M + 64 x
105.35 M = 8,365.9 M against 8,365 M); the reference's row stands at
1,971 M, 22 % above cut 7's count, so the count's own row is the
tighter, and it judges the figure as counted, with no difference taken.

**What the blocks cost, by their own parts.** requiredunits makes
`atomos`'s own work 6.23 M instructions dearer at the reference (+0.75
%) and 6.30 M at 71 machines, a machine 0.10 M; lockedsessionend 0.30 M
at the reference and 8.66 M at 71 machines, a machine 0.28 M;
clustertrigger moves neither beyond the runs' spread. The landing judges
a block by that part from 0.3 M (the coordinator's ruling of 2026-12-29,
"Reading the count"): two of the three would be asked. Every count of
the reference stays 18 % below its row's bound, 1,971 M, which judges
none of it.

**What the count would cost a block's stage 2.** The count runs
`target/release/atomos` built as a release builds it (decision 0318);
no other job of stage 2 builds it -- the contract, clippy and docbuild
build the checks' profile. The least build that makes it is the release
profile's one build narrowed to the program, which gives the release's
own bytes: 258 s from nothing and 266 s after a change of the
configuration's crate, as the program is linked anew with fat LTO and
one codegen unit whatever changed beneath it. The release set, the
driver's one way to build it, takes 323 to 377 s from nothing (develop's
323 s, the three blocks' 354 to 377 s) and 333 to 419 s over a block's
change. A block's stage 2 ran 1,954 s in the median
of the 313 block runs of 2026-12-31 and 2027-01-01 that ended 0, its
jobs that build one after another in the one target directory
(`plan::Need::build`: two builds there wait for each other), so the
build and the counts add whole: 5 to 8 minutes a block, for four blocks
in five. A directory of its own would let the build run beside
docbuild's 22 minutes and add no minute of the clock, at the cost of a
second release build a block, 10 to 11 GiB of disk and its processor
time, which that rule refuses today ("never only to spare a wait").

## The rows on the landing tree (2027-01-01, foldtrainb82)

The block was laid on cut 8's closed tree 3ee34bd7e3f, which holds
needsonce (about -52 % at 71 machines) and the rule that a row's bound
follows its count, no more than twice the bench's margin above it
(archreview-r139 R139-12): the bounds above would lie 109 % and 133 %
above the counts there and judge nothing (archreview-r184 R184-2 (b)).
The block changes the driver alone, not the program counted, so the
landing tree counts as cut 8's closed tree does. Counted on it by
`cargo xtask budget verify validate-instructions-reference`, one
release build on atomos-build3, twice, and once by cut 8's closing
commit on atomos-build12:

| Count | At the reference | At 71 machines | A machine |
| --- | ---: | ---: | ---: |
| atomos-build3, first | 1,101,768,205 | 3,996,792,123 | 45,234,748 |
| atomos-build3, second | 1,101,979,111 | 4,000,355,778 | 45,287,135 |
| atomos-build12 (cut 8's close) | 1,102,135,318 | 3,999,830,269 | 45,276,483 |

The rows are set 0.5 % above linejoin's count in cut 8's closing
commit, as the rule of following sets a bound from its figure:
`validate-instructions-many <= 4019829421` and
`validate-instructions-a-machine <= 45502866`. The two counts of
atomos-build3 lie within both, the lowest 0.57 % and 0.59 % below them,
within twice the margin. The counts hold the growth of `validate` on
cut 8's front, +87.05 M at the reference (f3b605cf63a 1,010.1 M to
31653bb2a31 1,097.1 M), that the speed line places (R184-2 (a)); the
rows are set anew from the count in each cut's closing commit.

## What validate holds at once (2027-01-01, linejoin; archreview-r181 R181-6 (a))

needsonce keeps every machine's derived claims and proofs for the
command, so the heap `atomos validate` holds grows with a project's
machines where its instructions fell (archreview-r181: 0.772 MB a
machine on lj-cut8, 59.88 MB at 71 against develop's 10.3 MB). The
bench now asks Valgrind's DHAT for the most bytes of the heap held at
once, its `At t-gmax` line, over the grown reference, and holds it to
its own row, `validate-peak-many`. Measured on atomos-build20 over one
release build of cut 10's first group with R181-6 (d) (11aadaa1448),
the project made by the count itself
(`~/tcc/offload-logs/linejoin-c10-r181a-dhat.log`):

| Run | At 71 machines | At the reference (7) |
| --- | ---: | ---: |
| DHAT, first | 61,191,710 | -- |
| DHAT, second | 61,191,514 | -- |
| DHAT, third | 61,191,514 | 11,318,170 |
| DHAT without the allocator's synonyms | 61,191,514 | -- |

The peak is a count as the instructions are: the same in every run of
a build to within 196 bytes in 61 million, so it is held as a count
gate, its bound the bench's margin above the most,
`validate-peak-many <= 61497669`, and set anew with the instruction
rows in each cut's closing commit. DHAT counts jemalloc's allocations
as the C library's without being told its name, so the bench asks it
plainly. (61,191,710 - 11,318,170) / 64 = 779 KB a machine added.

## Conclusion

The two rows stand on cut 8's closed tree with the bounds of the
section above, judged by every count (`cargo xtask budget verify
validate-instructions-reference`, the release tier's `bench` stage). The
count itself does not enter a block's stage 2: it needs `atomos` built
as a release builds it, minutes of linking no other job of stage 2
makes, and adds more than two minutes to every block whose change
reaches the program, in the least build as in the set. Roadmap M15.159
carries the question of where it runs instead.
