# 0133 — Where stage 2's time goes

**Date:** 2026-12-20
**Question:** Stage 2, `ci/run-all.sh contract clippy docbuild coverage
affected`, took 40 to 55 minutes on a build VM of 64 cores, and every block
waits for it: the landing rate of the whole project is bound by it. Where
does the time go -- compiling or running, which tests, idle cores, serial
sections -- and what makes it faster without dropping anything it checks?
**Answer:** **Into waiting, one program after another, on a machine kept a
twentieth busy.** The compiling is minutes at most: a cold instrumented
build of the workspace took about 100 s, a warm one a few. Running is the
rest, and it ran in a line: cargo starts a step's 402 test programs one
after another, each when the one before has ended, so `affected`'s 8,326
tests took 508 s of which the slowest program was 49 s, and coverage's 675 s
of which the slowest was 131 s -- with 2.5 and 12.9 of the 64 cores busy on
average. The hundred and thirty-seven oracle groups, each a `cargo test` of
its own, took 1,064 s one after another for 744 s of tests, the slowest
195 s. The contract stage's 57 checks, each a few seconds of one core, took
177 s one after another. Run side by side -- the programs as cargo starts
them, the slowest first, each admitted by the cores it was measured to keep
busy; the checks a core each -- the same 144 steps and 8,895 tests take
**567 to 660 s instead of 2,420 to 2,516 s**, a quarter: `contract` 27 to
37 s from 177 to 226 s, `coverage` 228 to 259 s from 714 to 770 s, and
`affected` 275 to 350 s from 1,472 to 1,549 s. A test broken on purpose,
failing, panicking or hanging, fails the gate before and after alike. Not
quicker, as first built: a tree's first run, whose programs were not
measured yet, which ran them one at a time, as before -- the history was
each tree's; it is the machine's now, shared by every tree, and a new tree
on a machine that has one took about 250 s for `coverage` and 691 s for
`affected`, its builds cold, against 730 to 941 s and 1,717 to 2,100 s;
a machine's first run of a stage is no quicker than before (addendum).
Two of the five counted runs side by side failed on a desktop test that
waits on time rather than on its event, as one of the four counted runs in
cargo's order, and a warm-up before them, failed on other tests of that
kind; those two are mended, and the review's runs mended three more of
`develop`'s tests and found two that are others' to mend (addendum).

---

## Input

The tree at `develop` 6fa85eb5c (the before) and the same tree with this
block's `ci/` (the after), each stage 2 run as `cargo xtask ci` on a build
machine runs it, from a checkout of the tree, with
`ATOMOS_AFFECTED_BASE=826e091a5`, which makes `affected` every crate (the
lockfile changed): the largest scope, and what most gates of the day had.
The per-program numbers were taken at 826e091a5, the commit before.

The history: `target/test-times/<machine>/stages.tsv` and `steps.tsv` of
the 21 trees gated on `atomos-build` on 2026-12-20.

## Hardware

- `atomos-build5`: Azure Standard D64ads v7, 64 vCPUs of an AMD EPYC 9V45,
  251 GiB, Debian 13, Linux 6.12.122+deb13-cloud-amd64, `/srv/work` XFS
  on four local NVMe drives in RAID 0. Shared with the other lanes' gates:
  its load is said beside each run.
- `atomos-build3`: the same size and processor, 251 GiB, for the first pair
  of runs and the runs with tests broken on purpose; evicted during the
  second pair, which build5 ran instead.
- `atomos-build` for the history: Standard D64alds v7, the same processor,
  125 GiB.
- Rust 1.100.1, cargo-llvm-cov 0.9.1, Python 3.13.5, GNU bash 5.2.37.

## Method

1. **Where each program's time goes.** `ci/run-all.sh coverage affected`
   in the before tree, every test program started through a runner of the
   measurement's own (`CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER`) that
   adds libtest's `--report-time` and keeps each program's wall time and
   the CPU time of its process tree (`wait4`'s rusage); every line of the
   run's output time-stamped; the machine's busy share and runnable threads
   sampled every 2 s. The runner also reached `cargo xtask oracles lay`,
   which refused its flag, so in that run the 20 pinned oracle groups failed
   at once: their times are the history's.
2. **The same programs side by side.** Each step's programs recorded as
   `ci/test-programs.py record` records them (cargo as the runner of
   itself, starting nothing), then run by `ci/test-programs.py run` at
   1, 4, 8, 16, 32 and 64 at a time, without and then with the admission
   by room (below), the tests counted from libtest's own result lines.
3. **The contract's checks, each timed**: `stage_contract` with a time
   stamp before each check.
4. **Before and after, whole**: stage 2 in each tree, in turn (before,
   after, before, ...), each tree warmed by a run of its own that is not
   counted, on the build machines: one pair on `atomos-build3`, which was
   then evicted, and three before and four after on `atomos-build5`.
5. **Equivalence**: the steps and the tests each passed, by name, before
   and after; and three tests broken on purpose in `atomos-testd` -- a unit
   test that fails, an oracle that panics, an oracle that sleeps an hour --
   through `affected` and `coverage` alone, in a before tree and an after
   tree with nothing measured yet.

## Raw numbers

### The history (atomos-build, 2026-12-20, warm targets, every crate)

| Stage | Seconds, low -- high (runs) |
| --- | --- |
| `contract` | 165 -- 275 (20) |
| `clippy` | 1 -- 46 (14) |
| `docbuild` | 15 -- 106 (14) |
| `coverage` | 597 -- 1,027 (14) |
| `affected` | 1,576 -- 2,171 (14) |

Of an `affected` run (atomos-tarzip, 1,618.7 s): the L1--L2 run 538.3 s,
then 137 oracle steps from its end to the stage's, 1,049 s, whose tests
took 912 s together.

### Each program (build5, before, warm)

| Step | Programs | Tests | Wall, one after another | CPU | Cores busy, mean | Slowest program |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| coverage's run | 402 | 8,009 | 675 s (682 s span) | 8,722 s | 12.9 | `atomos-replication` `tests/model.rs`, 131 s, 6,674 CPU-s |
| L1--L2 (`affected`) | 402 | 8,326 | 508 s | 1,289 s | 2.5 | `atomos-cli` `tests/variants.rs`, 49 s, one core |
| oracle groups (117 of 137) | 3,117 | -- | 744 s (1,064 s span) | 1,141 s | 1.5 | `atomos-vault` `journalctl_agrees_`, 195 s |

The coverage stage was 698 s: the build some 5 s, the run 682 s, the report
12 s. The `affected` stage's build of the tests took some 40 s. Of the
oracle groups' 3,117 programs, 3,076 ran under a second each (28 s in all):
a named group starts every test program of its crate, and all but one find
nothing to run. Coverage's slowest ten programs:

| Program | Wall | CPU | Cores |
| --- | ---: | ---: | ---: |
| atomos-replication `model` | 130.9 | 6,674.1 | 51.0 |
| atomos-config `edit` | 49.4 | 49.5 | 1.0 |
| atomos-cli `variants` | 49.0 | 50.4 | 1.0 |
| atomos-cli `admin` | 42.8 | 383.8 | 9.0 |
| atomos-cli `atomos` | 37.5 | 670.5 | 17.9 |
| atomos-sound-recorder `window` | 33.8 | 4.2 | 0.1 |
| atomos-testkit (unit) | 30.1 | 6.2 | 0.2 |
| atomos-calculator `window` | 19.2 | 8.3 | 0.4 |
| atomos-engine `offline` | 19.1 | 7.4 | 0.4 |
| atomos-cli `vault` | 18.2 | 228.3 | 12.5 |

The oracle groups' slowest: `atomos-vault`'s journal against journalctl
195.4 s, `atomos-jinja` against Jinja2 112.7 s, `atomos-dyndns`'s
namespace 63.5 s, chrony 40.5 s, the testd's flood 38.3 s, then nothing
over 25 s.

### The same programs side by side (build5, before tree)

Recording a step's programs took 10 to 16 s and compiled nothing. Without
the admission by room:

| Programs at once | L1--L2: wall | failed | coverage's run: wall | failed |
| ---: | ---: | ---: | ---: | ---: |
| 1 | 635.5 s | 0 | -- | -- |
| 4 | 138.3 s | 0 | -- | -- |
| 8 | 78.9 s | 0 | 186.8 s | 6 |
| 16 | 65.4 s | 0 | 141.7 s | 1 |
| 32 | 68.8 s | 1 | 141.6 s | 6 |
| 64 | -- | -- | 151.8 s | 3 |

Every failure was a desktop app's window or application test
(`atomos-calculator`, `atomos-sound-recorder`, `atomos-archive-manager`):
a wait on the window within its timeout, lost while the machine had 100 to
170 runnable threads on 64 cores -- the replication model alone keeps 44
to 56 of them busy for two minutes. With the admission by room, 16 at most:

| Run | L1--L2: wall | failed | coverage's run: wall | failed |
| --- | ---: | ---: | ---: | ---: |
| 1 | 73.7 s | 0 | 195.7 s | 1 (`publish::store`'s lock test, below) |
| 2 | 68.6 s | 1 (`atomos-syscall`'s socket options, below) | 179.1 s | 0 |
| 3 | -- | -- | 181.4 s | 0 |

Neither failure is the programs' order. `publish::store::tests::one_command_uses_a_store_at_a_time_and_another_is_told_which_lock_holds_it`
failed as well in a run of cargo's own, one program after another, before
anything here was changed: a lock not let go in time, within one program.
`net::sockopt::tests::the_boolean_options_and_linger_are_taken` bound an
IPv4 port an IPv6-only socket had been given, which any other test's server
may hold (`EADDRINUSE`): the flake measurement 0123 found and `develop`
6fa85eb5c mended, in the tree at 826e091a5 these runs were made in.

### The contract's checks (build5, before tree)

177 s one after another. The slowest: `check_language` 24.0 s,
`check_identifier_words` 8.7, `check_license_headers` 7.8,
`check_no_external_commands` 7.3, `check_parser_names` 6.7, and 52 more of
2 to 7 s.

### Before and after (stage 2 whole, every crate)

Seconds; the load is the VM's one-, five- and fifteen-minute load average
as the run ended, the other lanes' gates with it.

| Run | VM | Tree | Wall | `contract` | `coverage` | `affected` | Exit | Load after |
| --- | --- | --- | ---: | ---: | ---: | ---: | --- | --- |
| b1 | build3 | before | 2,483 | 217.0 | 730.3 | 1,514.2 | 0 | 79 / 41 / 35 |
| a1 | build3 | after | 567 | 36.5 | 234.4 | 274.5 | 0 | 11 / 37 / 40 |
| b-5-1 | build5 | before | 2,420 | 182.8 | 743.2 | 1,472.2 | 0 | 9 / 8 / 19 |
| a-5-1 | build5 | after | 600 | 27.3 | 227.9 | 321.8 | 0 | 14 / 30 / 30 |
| b-5-2 | build5 | before | 2,436 | 225.7 | 714.0 | (failed) | 1 | 3 / 4 / 10 |
| a-5-2 | build5 | after | 260 | 28.0 | (failed) | -- | 1 | 46 / 38 / 23 |
| b-5-3 | build5 | before | 2,516 | 176.8 | 769.6 | 1,548.5 | 0 | 28 / 18 / 35 |
| a-5-3 | build5 | after | 660 | 27.9 | 258.7 | 350.3 | 0 | 27 / 43 / 45 |
| a-5-4 | build5 | after | 322 | 30.8 | (failed) | -- | 1 | 72 / 95 / 69 |

`clippy` took under a second and `docbuild` 13 to 16 s in every warm run.
The failures, each a test of its own and none of them the gate's:

- b-5-2: `atomos-testd`'s oracle `a_flood_of_made_up_clients_is_sent_and_its_offers_counted`
  (`tests/starvation.rs:114`, `made-up: 50002 50003 50006`), cargo running
  its programs one after another; and in the warm-up before it, at a load
  of 100, `atomos-keyring`'s
  `the_early_unit_gives_the_key_and_the_passphrase_once_each_and_ends`.
- a-5-2: `atomos-calculator`'s window test
  `the_display_s_completion_proposes_and_completes_keywords_functions_and_variables`
  (`tests/window/display.rs:716`) found no completion, and three tests after
  it found its window left. Its `settled()` iterates the main context until
  nothing is pending at that instant, while the completion's list is filled
  on the frame clock's next tick: a race that a busier machine loses.
- a-5-4: `atomos-sound-recorder`'s `src/player/mod.rs` had 3 lines no test
  reached, at a load of 70 to 95: arms of the playbin's bus watch that a
  test reaches only when GStreamer's messages come before it ends.

The first run of a tree with this block's `ci/`, nothing measured: build3
`coverage` 730 s, `affected` 1,717 s; build5 941 s and 2,100 s, at a load
of 100 from the other lanes. In both, `L1-L2 tests ran first, built again
as recorded: atomos-calculator oracle tests built a binary they start
anew` -- the one crate whose `-p` build links its binary otherwise than
the workspace's, of those `affected` runs.

### Equivalence

- Every counted pair passed the same 144 steps with the same 8,895 tests,
  name by name, and skipped none.
- The tests broken on purpose, through `affected` (atomos-testd and the
  crates it reaches, 40 steps passing in each, the same by name): before
  and after alike, `L1-L2 tests ... failed` with
  `tests::a_test_broken_on_purpose_fails_the_gate ... FAILED`;
  `DEADLINE: atomos-testd oracle tests (the_page_is_asked) ran past its
  deadline of 1800 s, still running
  probe::pages::tests::the_page_is_asked_as_curl_answers_it`; and
  `atomos-testd oracle tests (the_certificate_is_asked) failed`, the panic
  at `src/probe/tls.rs:517` shown. Through `coverage`, before and after
  alike: `---- tests::a_test_broken_on_purpose_fails_the_gate stdout ----`
  and `a test failed while coverage was measured`. Before, cargo named the
  program by `-p atomos-testd --bin atomos-testd`; after, by its file.
  2,313 s before and 2,365 s after: the hung oracle's half hour each, as
  nothing was measured in either tree.

## What it means

- **The builds are not where the time goes.** A cold instrumented build of
  the workspace took about 100 s on build5, a warm one a few seconds, and
  the `affected` stage's test build about 40 s. A compiler cache would buy
  little; decision 0144 does not take one.
- **The programs waited for each other.** Coverage's 8,722 CPU-seconds
  fit in 136 s of 64 cores, and its slowest program, the replication model,
  takes 131 s: some 180 s is what its run can come to, and 180 s is what it
  came to side by side, from 682 s. The L1--L2 run's floor is its slowest
  program, 49 to 65 s; side by side it took 69 to 74 s, from 508 s.
- **Side by side needs room, not a number.** Every failure of the runs
  without the room rule was a desktop app's window test that lost the race
  with its own timeout on a machine asked for more cores than it had. With
  each program admitted by the cores it was measured to keep busy, and the
  machine's runnable threads as the floor, two of five runs still lost a
  desktop test's race -- a wait that ends between frames, and coverage that
  depends on when GStreamer's messages come -- while one of four counted
  runs with cargo's order lost one of `atomos-testd`'s, and a warm-up one of
  `atomos-keyring`'s. Each
  is a test that waits on time rather than on the event it needs (§5d's
  rules 36 and 37); side by side makes the desktop's lose more often, and
  ending them is those tests' own mending, not a slower gate.
- **A crate's binary is one path for every build of it.** Built by the
  workspace and by `-p` with other features, it is linked in turn to
  `target/debug/<name>`, which its tests start: run side by side, the
  steps of the two builds would test each other's binary. The runner notes
  the file and keeps the two apart (decision 0144, point 2); in `affected`
  it ran the L1-L2 programs first, once, at a cost of their recording again,
  some 15 s.
- **The oracle groups are bound by two tests.** Side by side, their 1,064 s
  come down to the slowest group, `atomos-vault`'s journal against
  journalctl (195 s) and `atomos-jinja` against Jinja2 (113 s). Splitting
  the journal's test into parts that run side by side is the next step
  there; it is a test of `atomos-vault`'s, not of the pipeline, and is left
  to it.
- **The contract's checks need a core each.** Side by side, the stage is
  its slowest check, `check_language` at 24 s, and what the machine has
  room for: 27 to 37 s.
- **A tree's first run was not quicker.** Its programs were not measured,
  so each needed the whole machine and ran alone, as cargo ran them; the
  history was the tree's, in its own `target/`, and a block's first gate is
  in a new tree. The history is the machine's since the review of
  2026-12-21 (decision 0144, point 3), shared by every tree gated there: a
  new tree's run costs its cold builds, not a run one program at a time;
  a machine's first run of a stage is no quicker than before, nor, by the
  same rule and not measured, the first after its history is lost
  (addendum) -- until the addendum of 2026-12-23, which gives a program
  never measured its share of the machine.

## What is not measured here

- Stage 1 and stage 3.
- How often each of the desktop's timing-bound tests fails side by side, and
  one after another, over many runs.
- Merging coverage's run and `affected`'s into one instrumented run:
  see decision 0144 for why it is not taken.

## Addendum (2026-12-21): the machine's history, measured

The tree after the review's fixes (decision 0144 as amended: the programs'
history is the machine's, a program's deadline the tree's), each stage 2
run as `cargo xtask ci` runs it on `atomos-build2` -- a Standard D64ads
v7, 64 vCPUs of an AMD EPYC 9V45, 251 GiB, Linux 6.12.122+deb13-cloud-amd64,
shared with the other lanes' gates. Seconds; "every crate" is
`ATOMOS_AFFECTED_BASE` before a change of the lockfile, as above.

| Run | Tree | Wall | `contract` | `clippy` | `docbuild` | `coverage` | `affected` | Exit |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| 6 | 50 crates, build2's first `affected` | 2,581 | 87.0 | 0.7 | 13.1 | 227.4 | 2,241.3 | 0 |
| 7 | 50 crates, warm | 658 | 45.4 | 0.7 | 13.7 | 224.3 | 363.2 | 0 |
| 8 | every crate, 21 crates new to build2 | 846 | 44.4 | 0.7 | 14.1 | 217.5 | 557.5 | 0 |
| 9 | every crate, warm | 643 | 44.2 | 1.5 | 15.4 | 221.0 | 350.3 | 0 |
| 10 | every crate, `target/` removed | 413 | 46.1 | 33.3 | 73.8 | about 250 | (not run) | 1 |
| 12 | every crate, rebased, after 10 | 1,657 | 75.6 | 37.9 | 351.6 | 490.7 | 690.6 | 0 |

- **Warm, the history makes no difference:** 643 s, within the counted
  runs' 567 to 660 s.
- **A machine's first run of a stage is as slow as before.** Run 6's
  `affected` was build2's first: nothing measured, every program run alone,
  2,241 s -- no quicker than a tree's first run before, 1,717 to 2,100 s.
- **A new tree on a machine that has a history is not.** Run 10 removed the
  tree's `target/`, history and builds: `coverage`, its instrumented build
  cold, took about 250 s (the wall, 413 s, less the other stages' 153 s and
  some 10 s of the gate tool's own), all its programs side by side, against
  730 s and 941 s for a new tree before. Run 12, on
  that tree after a rebase, ran `affected` with nothing of it built and no
  history of the tree: 691 s, of which the L1--L2 step, build and 477
  programs, ended after 263 s and the oracle groups, each its own cold `-p`
  build, took the rest -- against 1,717 s and 2,100 s. Its `docbuild` and
  `coverage` rebuilt what the rebase changed, at a load of 60 to 70.
- **Failures on the way, none the runner's.** Of the review's runs 1 to 5,
  four failed on tests of `develop` -- one that bound a socket past
  `SUN_LEN` in a longer worktree's coverage directory, two lines covered
  only where another test ran the main loop or installed the log's
  listener, and the Text Editor's `the_window_speaks_german`, drawn and
  then found undrawn at a load of 105 -- and one, run 3, on a test of the
  review's own that ran the global main context; each but the Text
  Editor's is mended (decision 0144). Run 10 failed on
  `atomos-confinement`'s `the_layers_are_laid_within_the_start_budget`, a
  wall-clock budget of 3 ms at the 95th percentile of 40 starts: 7 of its
  40 took 1.9 to 6.9 ms, and the program had 0.72 cores for 8.8 s. Its 13
  other runs on build2 all passed: 12 had 1.03 to 1.12 cores for 5.0 to
  5.4 s, and run 8's had 0.76 for 7.5 s. Run alone 40 times, alone on two CPUs
  beside four spinning processes 40 times, and its whole program 20 times
  alone and 20 times on two CPUs, it never failed; the lane that mends
  `develop`'s tests failed it 2 times in 72 at three times its cores in
  demand, without this runner. It fails where the machine has no core for
  it, whoever takes the cores; side by side, the gate's own programs are
  among them.


## Addendum (2026-12-23): a machine that measured none of a step's programs

QA's feature tier of line E2 (ee493af5d, `atomos-build9`, 2026-12-22
22:46) ended in `coverage` at its bound of 1,800 s, "still in" the program
test of `atomos-wake`, and was taken for a hang of that program (roadmap
M0.232). It was none.

- **The signature of the ends at the bound.** Of the five kept logs of
  coverage runs that ended so (lanes adoptedwatch twice, motionstandard,
  oneunitbuilder twice, 2026-12-22) and of QA's excerpt, each shows the
  programs not started as the tail of cargo's order (55 to 116 of 755 to
  832), the one program before it cut short with no libtest warning of a
  minute pending -- it had run for less than a minute -- and the finished
  programs' own times adding up to 1,708 to 1,725 s: one program at a time,
  in cargo's order. That is decision 0144's point 3 where the history holds
  none of them: each needed the whole machine, and the order had nothing to
  sort by. The step's bound named the program the order had reached.
- **Whose history.** The history is the machine's for the user who gates
  and for the tier: since 2026-12-22 each lane is a user of its own on the
  build VMs. One lane's user had coverage's programs measured in the
  feature tier on 3 of 11 VMs, 4 of them on a fourth, and none on the
  other 7. That each user has a history of its own is a departure of the
  coordination's VM tools, which are to share each VM's history between
  its users (roadmap M0.181; decision 0144's history "shared by every
  tree"), and half the cause; it is reported to the coordinator, whose
  tools they are. The share of decision 0144's amendment stays where they
  share it: a new VM, or a history lost, still has none.
- **One at a time costs past the bound.** That user's history on
  `atomos-build10` holds 841 coverage programs; their median times add up
  to 2,443 s, against 1,800 s for a step never measured.
- **The wake program does not hang.** Built as coverage builds it
  (continuous counters, `-runtime-counter-relocation`, the deep build
  directory), its test program ran 341,007 times on `atomos-build10`, 48 at
  once, at loads up to 143 on 64 vCPUs: every run passed, in 0.16 s at the
  median, 0.22 s at the 99th percentile and 0.86 s at the most. In the 11
  coverage logs it finished in, it took 0.15 to 0.17 s.
- **The share of the machine.** Since then a program never measured needs
  the cores over the most programs at once (`shared_out`, 4 of 64 at 16
  at once), and starts once the one never measured before it has ended or
  run for half a second (`settled`). Coverage in the feature tier, by a
  user with no feature-tier history of its programs on the VM, on the tree
  of 0442d3ba5 with the runner of each row, its build included:

| Run | VM | A program never measured | Coverage | Programs | Their time | CPU time | Slowest |
| --- | --- | --- | --- | ---: | ---: | ---: | ---: |
| a | `atomos-build13` | the whole machine | 2,204 s | 854 | 2,105 s | 11,567 s | 164 s |
| b | `atomos-build3` | its share | 601 s | 854 | 2,627 s | 10,229 s | 259 s |
| c | `atomos-build5` | its share, once the last settled | 594 s | 854 | 2,238 s | 10,682 s | 209 s |

  Run a's programs ran one at a time, seen so from outside every 25 s for
  four minutes; its step's bound there came from that user's earlier runs
  of the step (1,964 to 2,850 s, one of them ended at 1,799.6 s), so it was
  not ended, and its tests all passed. In run b and run c too every test
  passed; runs a and c each failed on one line that coverage reaches in
  some runs and not in others (`atomos-ci`'s `reaper.rs`, the Secret
  Service's `unlock.rs`), both known since 2026-12-22 to vary so.
  Settling costs nothing to be seen: what run b started at once, run c
  started as the machine's threads showed room. A model of the admission
  over build10's 841 programs, their threads seen half a second after
  their start and without settling, had the busy cores above 64 for some
  95 s at a share of 4, at most 102; settling is what keeps a first run
  within what the machine has, as a measured one is.
