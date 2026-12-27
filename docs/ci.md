# The CI

atomos's continuous integration is one program of the workspace's own,
`cargo xtask ci` ([decision 0200](decisions/0200-the-ci-in-rust.md)). It
runs on any Debian 13 machine set up as [Building atomos](building.md#3-the-host)
says, the same way on a developer's machine and on a build VM: there is
no hosted CI, and no check lives anywhere but here
([CONTRIBUTING §10](../CONTRIBUTING.md#10-ci-and-quality-tooling)). This
page explains how a run is planned, how it shares the machine and how it
can be trusted; §10 is the rule.

## The commands

```sh
cargo xtask setup --check        # what this machine lacks of ci/tools.tsv
cargo xtask setup                # ... installed; sudo only for what needs root
cargo xtask setup --for package  # ... only what the stages named need
cargo xtask ci                   # stage 1, the commit tier
cargo xtask ci --tier feature    # stage 2, a finished block
cargo xtask ci --tier release    # stage 3, everything
cargo xtask ci clippy docbuild   # those stages alone
cargo xtask ci --plan --tier feature   # what a run would do, nothing started
cargo xtask ci --list            # the stages and the tiers that run each
cargo xtask judge --replay <history> <tier>   # the judge of times over a history
cargo xtask coverage <exports> <host|machines>  # a coverage run's exports judged against the lists
cargo xtask job lint/rules       # a job of the driver's own, as a run starts it
cargo xtask judge <history> <tier> <records> <phases>   # a run's times judged, the phase that grew named
cargo xtask fold rows docs/QUESTIONS.md        # a conflicted index merged row by row
cargo xtask fold check --onto HEAD~1 <commit>  # the stack after a block's commit was picked
cargo xtask bless atomos-calculator translations   # a test's goldens written, and listed
cargo xtask generate             # every file ci/generated.tsv names written again by its command
cargo xtask generate --check wayland   # one generator's files compared, nothing written
cargo xtask ci coverage --write-gaps   # ci/coverage-gaps.tsv written from what was measured
cargo xtask deadlines <history> <tier> <floor> <unmeasured> <counted>  # the deadline of each name on standard input
cargo xtask deadlines --replay <history>...  # stage histories replayed against the deadlines of the jobs
cargo xtask suites list          # every test in its suite and the stages that run it
cargo xtask suites network atomos-modules  # a suite's targets, as the stages run them
cargo xtask release build main <builds>       # a release built anew, listed and attested
cargo xtask release compare <first> <second>  # two builders' releases compared byte for byte
cargo xtask adopted check .      # adopted code's record, as the deps stage judges it
cargo xtask conservation <run> <lcov> <tools> # a coverage run's profiles evaluated alone
cargo xtask shares <shares> <run>             # the machines' records read off their shares
cargo xtask bench --before <checkout> --candidate <checkout> --into <dir>
                                 # builds and tests measured, two versions in turn
```

`--strict` makes a skipped stage a failure. The exit code says the outcome:
0 everything passed, 2 something was skipped, 1 a stage failed or the
machine lacks a tool, 3 a usage error, `128 + n` the run ended by signal
`n`.

## From a request to a run

A run is planned before anything starts:

```text
  tier + stages named           ci/tools.tsv
          |                          |
          v                          v
     the plan: jobs  ---------> the preflight: every row the
     in order, each                planned stages need, looked at;
     with its needs                one missing stops the run at once
          |
          v
     the allotment: cores and memory measured on this machine,
     one jobserver token a core, one job with test programs at a time
          |
          v
     the jobs, each a process group of its own, side by side as they fit
          |
          v
     what each said, shown in the plan's order and kept in target/ci/<run>/;
     each stage's time kept and judged; one outcome, one exit code
```

**The plan.** Each stage the tier runs, or each stage named, becomes jobs.
A job says what it needs of the machine -- cores, memory, whether it runs
test programs -- and why it runs; `--plan` prints exactly this and starts
nothing, the same on every run with the same request on the same machine.
A stage not yet written in Rust is one job, `bash ci/legacy.sh <stage>`,
the shell script's stage as it always ran; the stages move into Rust slice
by slice (roadmap M0.79 to M0.89), each shown to find what the script found
before the script's part is deleted. Beside them run the driver's own jobs.
Stage 1's are the driver's own since CI-3 (M0.82): `commit/messages` judges
the commit messages and the languages a change drops
(`atomos_conformance::commits`, read with git), `format/rustfmt` is
`cargo fmt --all -- --check`, `lint/rules`, `unsafe/rules` and `docs/rules`
hold the index to the repository's rules, each stage its own set of them
-- `lint`'s and `deps`' since CI-5c (M0.86) also the rules of the
`contract` stage that read only the tree, the manifests read from the index
rather than by `cargo metadata` over the working tree --
`secrets/scan` reads the scope's files and every version its commits wrote,
and `docs/style` runs Vale over the manual. Since CI-5a (M0.84) the
`lint` stage's set holds the contract stage's rules of errors and tests
too, each read from the index: the owner's answer Q1 of decision 0200 moves
every rule that only reads the tree into stage 1, where a violation is
caught at the commit. What a construction holds instead of a scan (decision
0259 §14) is held where the construction is: `unwrap` and `expect` outside
the tests by the clippy stage, whose pass over the product's code alone
-- every library and program compiled without its tests, the two test
kits excepted -- denies its two lints, and nothing lifting them (the
`lint` stage holds the attributes), and `anyhow` outside the command line
by cargo-deny's `wrappers` in the `deps` stage. The oracle
groups the mechanism stage runs are `ci/oracles.tsv`, which the `lint`
stage holds every ignored oracle test to. The docbuild stage's doc tests,
`cargo test --locked --doc --workspace`, are a cargo the driver starts
itself; the replay stage's one job builds the fuzz targets and replays
their corpora (below); and beside the contract stage's script,
`contract/cryptography` holds atomos-cryptography to be the one crate that
chooses cryptography (CONTRIBUTING §4) on what `cargo metadata` resolved
for both workspaces, and `contract/toolchain` holds the index's
`rust-toolchain.toml` to the current stable release the toolchain snapshot
names (§2), since CI-5c (M0.86). Every job is a program in a process group
of its own, the driver's own work among them -- the driver's own program,
`cargo xtask job <stage>/<name>`, as the run's plan names the job -- so
that every job can be ended, and what every job spent of the processor is
its own (below, "Times, kept and judged").

**The machine, measured.** The driver reads the cores the scheduler gives
it and the memory `/proc/meminfo` and the cgroup's `memory.max` allow,
keeps four gigabytes back -- half of a small machine -- and plans within
the rest. `CARGO_BUILD_JOBS` lowers the cores; `ATOMOS_CI_CORES` sets them.
No host name and no machine's size is written in the CI: a laptop of 8
cores and 16 GiB and a build VM of 64 cores and 128 GiB run the same stages,
side by side as far as each has room.

**One jobserver for the whole run.** The driver creates a GNU make
jobserver with a token per core, and every cargo it starts inherits it. A
running job holds one token, and its cargo draws more from the same pool
for its compilers; two builds side by side therefore share the cores rather
than each taking all of them -- the protocol make and cargo have used for
decades.

**The allotment.** A job starts, in the plan's order, where its cores and
memory fit beside the running ones, no other job is running test
programs -- the test runners of today each admit their programs by the
whole machine's load, and two side by side would each take the machine for
their own -- and no other job builds into its build directory. Two builds
into one directory would wait for each other on cargo's lock and overwrite
each other's programs, so the second waits in the allotment, its cores free
for another job; `--plan` says where each job builds. A stage whose own
checks run side by side -- the contract's, `checks_side_by_side` (decision
0144) -- runs them on the cores the allotment granted it, which the driver
tells it in `ATOMOS_CI_JOB_CORES`: one budget for the stages and their
checks, never a second scheduler beside the driver's.

**No test reaches the machine's system bus.** Every job is given
`DBUS_SYSTEM_BUS_ADDRESS` at an address where nothing listens, over
whatever the driver was started with (CONTRIBUTING §7), and every program
the job starts -- cargo, each test, what a test starts -- inherits it: a
test that asks the machine's systemd or polkit as an unprivileged user is
refused at once rather than putting polkit's password prompt on the
desktop. It is set in one place, the job environment the driver builds,
which every program a job starts for its work is started with -- a stage
of `ci/legacy.sh`, cargo (rustfmt among it), the fuzz targets the replay
runs; the Git, Vale and sha256sum a job of the driver's own process starts
are the driver's, and ask no bus. A test of the driver stands
in a listening system bus and holds that a job never reaches it. contract, clippy,
docbuild, affected, mechanism, flakes, effect and package build in cargo's
target directory; coverage, replay (`fuzz/target`), fuzz (`fuzz/target-afl`)
and mutation each in one of their own; the rest build nothing. The release tier's coverage, which boots the machines
of `ci/coverage-machines.tsv`, and the flakes stage, which runs test
programs a quarter of the processors at a time, each take the whole
machine, as the acceptance tests do. A second target directory is never given to spare the wait:
that would be a second build of everything. One job always runs, so one
larger than the machine runs alone.

**Supervision.** Every program the CI starts is started by one module,
`atomos_ci::process` (CONTRIBUTING §15.15): in a process group of its own,
standard input closed, `LC_ALL=C.UTF-8` and `TZ=UTC` over the caller's
locale, without the variables `cargo run` set for the driver and its
`LD_LIBRARY_PATH`, mask `022`, its output to its job's log, and a deadline
after which its group is sent TERM and then KILL. A program's end is learnt
before it is reaped, so that its group is signalled while its ID is still
its own. A signal to the driver ends every job's group -- and ends at once
whatever the driver waits for before its first job, the sweep or the hold.

**Every job has a deadline.** It is drawn as the job starts, by the CI's
one rule ([decision 0144](decisions/0144-test-programs-side-by-side.md),
point 4, `atomos_ci::deadline`) over its stage's times on this machine in
the run's tier: three times the most its last five runs took, the
stage's floor at the least, the stage's bound of the never measured where
it has no run yet; a run that hung raises it no further than that bound,
or three times the most a run that did not hang took. Each stage declares
its two bounds, sized from what the stages took on the build machines
([measurement 0194](measurements/0194-stage-durations-and-the-bounds-of-a-job.md)):

| Stages | Floor | Never measured |
|---|---|---|
| commit, format, lint, secrets, docs, outstanding | 5 min | 30 min |
| unsafe, deps | 15 min | 30 min |
| contract, clippy, docbuild, replay | 30 min | 1 h |
| package | 30 min | 2 h |
| readme | 1 h | 2 h |
| coverage | 1 h 15 min | 2 h |
| affected, mechanism | 2 h | 4 h |
| flakes | 1 h | 8 h, times the rounds asked over the default 42 |
| mutation | 1 h; 4 days for every file's mutants | 8 h; a week for every file's mutants |
| effect, measurements | 9 h | 10 h |
| bench | 12 h, as no run of it was measured yet: twice measurement 0191's six hours | 1 day |
| fuzz | 30 min and the campaign | 1 h and the campaign |

A floor is about twice the slowest passing run measured on any build
machine, so that a slow run after five fast ones is not ended. Where a
stage's tests hold deadlines of their own -- each step of affected and
mechanism, each acceptance test of effect, up to eight hours never
measured in the release tier -- those are the first line, and the
stage's deadline is the backstop: its floor lies above theirs, so that a
hung test that started early is named by its own deadline first. One that
started later -- an acceptance test whose slot was freed after the first
hour of effect, a step late in a wide affected run -- may be ended by the
stage's deadline first, and the finding then names the stage and its
log, in which the test is the one that never ended. More work asked
raises its stage's bounds, and no history of the default cuts it short:
the fuzzing campaign `ATOMOS_FUZZ_SECONDS` asks, the rounds of
`ATOMOS_FLAKES_ROUNDS`, every file's mutants by
`ATOMOS_MUTATION_SCOPE=all`. Past its deadline a job's
group is asked to end, TERM, and ended ten seconds later, KILL; the
replay, asked so, ends the program it waits for first. A program a job started in a group of its
own -- `timeout` makes one for each acceptance test and for the test
programs' runner -- is asked to end by the job's own trap, and what is
left of it once the job ended is the reaper's to end as the run ends,
which a failure starts at once. Either way the job failed: the failure says
its deadline and what that was drawn from, how long it ran and its log,
`events.jsonl` says each job's deadline as it started, and the stage's
time is kept as `hung` -- so that a stage that grew on purpose fails once
and is given three times as long the next time, and one that hangs for
good costs its bound. The script's test steps and acceptance tests are
held to the same rule, which they ask the driver for
(`cargo xtask deadlines`). Whether the bounds still fit is checked by
replaying the machines' stage histories against them,
`cargo xtask deadlines --replay <stages.tsv>...`: what each history's
deadlines would have ended, and the least room each stage's passing runs
had; it fails where one of them would have been ended.

**No job outlives the run.** The process `cargo xtask ci` starts is the
run's reaper: it starts the driver beneath it, hands it every signal, and
takes in whatever a job leaves when its parent ends
(`PR_SET_CHILD_SUBREAPER`). Once the driver ended -- however, `SIGKILL`
included -- the reaper ends every process left with its group, TERM and
then KILL, and ends with the driver's status. The driver in turn hears the
reaper's end as TERM (`PR_SET_PDEATHSIG`), and ends its jobs. The driver
leads a process group of its own, so that what ends the reaper's group --
`kill -KILL -- -<group>`, `timeout -k` -- ends the reaper alone, and the
driver ends the jobs. What this does not cover: the reaper and the driver
both `SIGKILL`ed, each by a signal of its own, before the driver heard the
reaper's end -- then no process of the run is left to end the jobs, and
they run on beneath the init process.

**How a job came out.** A job the driver ended -- on a signal to the run,
or after another job failed -- is cancelled; the replay, a job of the
driver's own process, is asked to end by a flag its waits for cargo and for
the targets watch, ends the group of the program it waits for, and says it
was cancelled; a job ended by any other
signal, the kernel's out-of-memory killer or a person's `kill`, failed. A
run in which a job was cancelled or never ran, with no signal and no
failure, does not pass.

**What a run leaves.** `target/ci/<run>/` holds the plan, each job's log
and `events.jsonl`, each job's start and end with its outcome, in
`atomos-pictures/<process>/` the pictures of every window test's
comparison that failed -- the picture drawn, its reference and where they
differ ([CONTRIBUTING §5d rule 32](../CONTRIBUTING.md)) --, and each
failing case a property test kept during the run, by its file, which the
run's output says too (CONTRIBUTING §5d rule 51) -- and each place under
`crates/` the run could not read for them, which fails the run once
every job's outcome is shown; every job is given the directory as
`ATOMOS_CI_RUN`. The newest
fifty runs are kept, the older removed as a run starts. A failure ends the
jobs still running, every job that ran is shown whole at the end, and the
failure names the command that runs it alone. `--keep-going` ends no job
on another's failure: every job runs to its end, every failure is said at
the end, and the run still fails -- the one way to a whole verdict, so
that a run of the feature tier, stage 2, a lane's as a landing's, keeps
going whether asked or not (archreview-r48 R48-5, the coordinator,
2026-12-24 07:05); the plan's jobs depend on none of each other, so no job is left
unrun by another's failure.

**Each test of a test job, judged** (decision 0259 §9, Q-643; roadmap
M0.134). As a job that runs the workspace's test programs ends --
`affected`, `mechanism`, `coverage`; an acceptance test is never run
again -- the driver reads its log, and for the coverage stage the whole run it
keeps: every test it names, its crate, its program and the program's file,
its name and how it came out. It keeps no record of each test: the record
of a test run, with the conditions each ran under, is 02-testrecord's one
record (archreview-r48 R48-6); the judging says in the job's log how many
tests it named, how many it ran again and in how many seconds.
The judging is a program, as every job is: the driver's own,
`cargo xtask verdict`, started as the job's program ends, writing what the
run reads of it -- whether the stage's log found something, and the tests
in quarantine it said -- beside the job's log (`<job>.verdict.json`),
held to what is left of the job's deadline and ended with its group, what
its repetitions spend of the processor counted as the job's; a judging
that fails, or writes no verdict that reads, fails its job.
Every test that failed -- the first eight of a job -- is run again, alone,
four times more, within a quarter of the job's deadline from its program's
end (`JUDGING_SHARE`: a test the share does not reach stays `unrepeated`,
one it ends among keeps the runs it had), each repetition's time recorded
(`repeated_for`), under the start cargo gave its program, which
`ci/legacy.sh` keeps in the run's `programs/` -- its own name exactly,
ignored or not, in libtest's own format; a repetition passes only where
libtest says the test passed, and a property's failure, its input's, is
not run again. A failure its program's own `--list` does not name is the
output of a child the test ran -- a cargo, a driver -- printed beside it,
no test of that program: it is passed over, neither recorded nor counted.
The repetitions classify and turn nothing green: failing every time it is
`broken`, sometimes
`flaky`, and a program that failed without naming a test is `unnamed`, a
class of its own. A flaky test `ci/quarantine.tsv` holds in force, every
run of it failing of the row's cause -- its signature, the panic's site and
message in their normal form, matched without the site's line, so that an
edit that moves the test makes no new cause -- is `quarantined`; only a row the run's base
holds alike is honoured, so that no change quarantines its own reds, and
of those only one whose proof's commit (`captured:`) is of the base's
history -- a tree without the change -- and that its registry class
admits: no test of a security property (`quarantine::admit`, decision
0358). A row passed over is said in the job's log. A job
whose every failure is such a test, whose stage found nothing but failed
tests, as many as it counted, and none of whose programs ran past its
deadline comes out **quarantined**, counted apart from a skip, and the run
exits 2, never 0 (1 with `--strict`). A test in quarantine that passed is
run as often all the same, and its every outcome counted: failing in its
repetitions, it leaves a job whose stage found nothing quarantined too, never
passed; a job that failed with nothing found stays failed; a job that
passed but for an allowed skip comes out quarantined, each skip said beside
its test. `cargo xtask rerun <run> <test> [--program <name>] [--times <n>]`
runs a test of a run's record again as its stage ran it -- its program
whole, its sibling tests beside it, as cargo started it in that run, under
the run's mask -- and reads the test's own result line; 300 passes in a
row mend a test in quarantine, and the summary says that the stage's load
is no part of what it reproduces.

## What stops a landing

CONTRIBUTING §10 ("What stops a landing") is the rule, by the owner's
decisions of 2026-12-25 ([decision
0358](decisions/0358-what-stops-a-landing.md)); this is how the driver
holds it.

```text
  stage 2, a landing                     after it, on develop
  ------------------                     --------------------
  coverage: the lines the change         coverage: the whole tree, held
  adds or alters against its base,       to the lists (stage 3, and the
  each covered or granted                job `coverage` every 24 hours)
          |                                       |
  times: twice the level in a            a loss: named by its file, an
  second run of the same tree            owner, mended within a day
          |
  reds: a listed test, proven on
  the base, run again, named: exit 2
```

**Coverage** (`atomos_ci::coverage`, `cargo xtask coverage`, which the
coverage stage starts on its lcov exports). In the feature tier, a
landing's, the scope is the change: the lines `git diff --unified=0
--find-renames` names as added or altered under `crates/` against the
base the driver names (`ATOMOS_AFFECTED_BASE`, as the affected stage
reads it), every line of a file not yet tracked among them. Of those, the
lines the host's measure counts -- code, an item marked `#[cfg(test)]` and
a test file aside -- are each covered, or granted by
`ci/coverage-exceptions.tsv` (a whole file, or its `lines:`) or, where
the host's tests ran alone, by `ci/coverage-machines.tsv`; any other
fails, named by its file and its lines. A row of `ci/coverage-gaps.tsv`
grants nothing to them, and a file the change did not touch is not
judged; a row of a file it touches, short by fewer lines than it allows,
is said, never failed -- unless a test reaches the file by its timing
(`varies:`), when it is not said at all: what the host's tests measured of
a file at a landing is no whole count, and a row lowered by it would fail
the daily run as a loss where a machine's line or a test's timing was
missing. A source of the change no program held is named; a measure that
names no file at all fails. A change that deletes or narrows a test so
loses the lines it no longer reaches unseen at its landing: they are no
lines of its own, and the daily run finds them, a day later. In the
release tier, and where the stage is named alone, the scope is the whole
tree, as before: each file's uncovered lines held to its row, a loss
failing with its file named, a row short by fewer said -- a gain is no
loss -- and lowered from that run's measure by `ATOMOS_COVERAGE_GAPS=write`.
`ATOMOS_COVERAGE_SCOPE=change|whole` names either. The lists are held in
both scopes -- each there and read whole, the core naming a file at
least, no core path on a list, no file on two, no row of the exceptions or
the machines naming no file -- and
`ATOMOS_COVERAGE_GAPS=write` writes the gaps' list from a whole measure.

**Times** (`atomos_ci::judge`, below): a test or a stage more than twice
its level, whatever its spread, is `slow`, said -- below a second only
where it is also more than its margin above it, three of its runs'
spreads in seconds, at least three tenths and at most a second, since
a time kept in tenths and a job's start make twice a few tenths no
slowness (decision 0358, amended 2026-12-25); again on the same tree,
`slow-again`, a failure -- judged before three runs that agree move the
level, so that a slowness seen twice is never taken for the test's own.
The second run is the gate's own: a stage that compiles nothing, `slow` in
a run whose jobs all passed, is run again at once on the same tree -- its
jobs alone, in the run's directory `again/` (`atomos_ci::times::again`) --
and an acceptance test so by `acceptance_again` of `ci/legacy.sh`, each
judged with its first run kept before it, both times said.

**Chance reds** (`ci/quarantine.tsv`, the verdict above): the one list a
gate honours; a red not on it, or on a row past its last day, fails.

## The stages

`cargo xtask ci --list` says every stage, in the order a run starts them,
and the tiers that run it -- the table of [CONTRIBUTING
§10](../CONTRIBUTING.md#10-ci-and-quality-tooling) says what each does:

```text
stages, in execution order, and the tiers that run them:
  commit       commit feature release
  format       commit feature release
  lint         commit feature release
  unsafe       commit feature release
  deps         commit feature release
  secrets      commit feature release
  docs         commit feature release
  contract     feature release
  clippy       feature release
  docbuild     feature release
  replay       feature release
  affected     feature
  mechanism    release
  coverage     feature release
  flakes       release
  fuzz         none: the router's VM runs it, by its name
  effect       release
  package      release
  readme       release
  bench        release
  outstanding  release
  measurements release
  mutation     none: the router's VM runs it, by its name
```

Of the fuzz targets, the gates run the `replay` stage: every target built as
cargo builds it, `--locked` against the fuzz workspace's own lock, and run
once, through its standard-input entry point and without AFL, over every
input its corpus holds in the index. A crash, an input past 20 s of the
processor -- the kernel's `RLIMIT_CPU`, which util-linux's `prlimit(1)` sets
for each target, with 4 GiB of address space (`RLIMIT_AS`), past which an
allocation fails as a crash -- or past 120 s of the clock, a target without
a committed corpus and a corpus of no target each fail it, said with how to
run the input again. A target past a bound is not run on its later inputs --
the finding says how many -- so that a loop every input drives it into costs
the job one bound, not one an input. It is an ordinary regression test, never fuzzing: fuzzing is the
router's, the `fuzz` stage, in no tier
([decision 0059](decisions/0059-the-test-strategy.md)).

## The host's tools, checked first

[`ci/tools.tsv`](../ci/tools.tsv) lists everything a stage needs of the
machine -- [the host's tools](host-tools.md) is the list as a page. Before
its first job, a run looks at every row the planned stages need: a Debian
package installed, a cargo tool or a program along `PATH` that says its
pinned version, a device it may open, a setting of the kernel. One missing
stops the run before anything starts, naming each item, what was found, and
`cargo xtask setup`. Adding a tool to a stage is adding its row, with the
stages and why, in the same change.

The oracle groups of [`ci/oracles.tsv`](../ci/oracles.tsv) name the
programs their tests ask, and a group whose program a machine lacks is
skipped by name, which fails the run: so where a run plans the mechanism
or the flakes stage, the preflight also holds every program, file and
Python module a group needs to the list (`atomos_ci::oracle_tools`). Each
is found on the machine -- along `PATH`, or at the path the group writes
-- and traced to the package that installed it by dpkg's own records, its
symbolic links and the alternatives system followed; it is declared where
every Debian system holds that package (essential, or of priority
required: a minimal system or a container holds none of priority
important) or a package row of both stages brings it: the row's package
itself, or one it needs, as apt would install it on a fresh machine -- of
each relationship the first alternative that is a package installed here,
or a virtual name only one installed package provides. Of two installed
providers neither counts, since which one apt takes is not this machine's
to say: a `gawk` installed by hand beside the required `mawk` is not
brought by a row that needs `awk`. A group of pinned programs (`pinned`,
decision 0077) is held so only for what the machine has, which
`ci/oracles/packages` may pin as well; what it lacks is the pinned
environment's. What is not found, or comes from a package no row brings,
stops the run, naming the group, the path and the package whose row the
list lacks; `cargo xtask setup` says the same. So a machine set up from
the list alone runs every group.

## Times, kept and judged

Each job's processor time is what the kernel accounted to it as the driver
reaped it (`wait4(2)`): what its processes, and every process they waited
for, spent of the processor -- the scheduler's count of the time they ran,
never the clock's, which counts every wait for a processor on a loaded
machine (CONTRIBUTING §5d rule 45). A process a job leaves running unwaited,
which the driver ends with its group, is counted by no one: the kernel gives
its time to the process that reaps it. Each job's is said in the run's
summary beside the clock's and kept in `events.jsonl`; a stage's is its
jobs' together, kept beside its time on the clock as the seventh field of
its row of `stages.tsv`, the history's lines of six -- the shell script's,
of acceptance tests and test steps -- saying the clock's alone.

```text
  each job, a program  --wait4-->  its processor time
          |                                 |
          v                                 v
  a stage: its jobs'          stages.tsv: when, tier, tree, clock,
  together                    result, stage, processor [, work]
          |                                 |
          v                                 v
  the judge, on the processor:      the deadline, on the clock:
  its level, its spread;            three times the most of its
  twice its level twice on one      last five runs -- what ends
  tree fails a stage that           a job that hangs
  compiles nothing
          |
          v
  stage 1, a whole commit tier: its jobs' processor time
  at most its bound, which only lowers, to 60 s; the
  clock's said beside it
```

**A stage's time is judged on the processor** (decision 0279 section 4, the
cpu gate): its processor time is held to its runs before on the machine, in
the tier, by the judge below. A stage that compiles nothing -- stage 1's --
fails the run where it is slow again on the same tree; one that compiles is
said instead, for what
it spends is what its build directory left it to compile, all of it on a
build VM that was evicted, which is no work of the change it gates. That is
provisional: roadmap M0.213 ends it (the coordinator's ruling of
2026-12-23). The machine's own spread a stage is held to is pooled over
stages alike -- those that compile, or those that do not -- so that a cold
build's several-fold swing widens no floor of a stage whose time is its own.
**Stage 1 is bounded**: a whole run of the commit tier whose jobs spent more
of the processor together than its bound fails, whatever the clock says, and
is kept as `slow` -- a budget of the stage, not a level of the judge's,
which stays as it is (decision 0358); the clock's time is shown beside it (the owner's "one
minute", decision 12.2 of 2026-12-22). The bound is written in
`ci/stage-one.tsv`, a list of `ci/`'s data whose one row is the bound in
whole seconds, the roadmap's row that steps it down and why, and only ever
lowers: the lint stage's rules fail a bound above the one at the change's
base, the base the rules over a change read. Its goal is 60 s. It was set
at the level stage 1 was measured at on the build VMs, idle and with every
sibling thread busy, above the most that load alone made it spend
([measurement 0220](measurements/0220-the-processor-time-of-stage-1.md)): a
red is the work's, never the machine's, by that measurement and not by a
retry. Roadmap M0.213 steps it down to the goal, the owner's grant of
2026-12-23 ("the bound first at today's value and then step by step to 60
seconds, but mind the VMs' load").

Each stage's time, each acceptance test's and each test step's are kept
under `$XDG_STATE_HOME/atomos-ci/<machine>/` (`~/.local/state` where it is
unset), outside the build directory that a sweep or `cargo clean` empties,
under the machine's host name -- a host renamed starts afresh -- and under
the tier that ran. The directory is the CI's own, made at `0700` before
any job runs; it is never in atomos's `$XDG_STATE_HOME/atomos/`, whose
key directory atomos refuses at any other mode (decision 0101, roadmap
M0.125). A time -- a stage's of the processor, an acceptance test's still
of the clock -- is held to what it took
before on the same machine in the same tier, in its logarithm: its level
the median of its last twenty passing runs, its spread a robust one never
below the machine's own; three spreads above is said, three runs in a row
that agree move the level (Q-269, Q-286), and more than twice the level --
its logarithm above the level's by more than ln 2, never at it -- is said
as `slow` once and fails as `slow-again` where a run before **of the same
tree** was slow too ([decision 0358](decisions/0358-what-stops-a-landing.md)).
Below a second, twice the level is a few tenths, which the tenth a
history writes a time in and a job's start decide as much as its work: a
run is more than twice its level only where it is also more than its
**margin** above it -- three of its level's runs' spreads in seconds
(their median distance from their median, 1.4826 times it), the spread
never below a tenth, so the margin at least three tenths, and the margin
never above a second (decision 0358, amended 2026-12-25). A run more
than twice a level of a second or more is more than a second above it,
so the margin decides only below a second: a job of half a second that
takes five is slow whatever its spread, and one of a fifth of a second
whose runs agree is slow only past half a second. A job with fewer than
five passing runs on the machine since its level was set -- a fresh
machine, or a level just moved -- is held to none: the run is kept, said
`new` -- a test beside its time, the stages together in one note of the
run's summary -- and fails nothing.

**A stage whose work is the change's size is held to its time for that
work** (roadmap M0.440, decision 0358 as amended on 2026-12-26). The commit
stage judges each commit since the base, the secrets stage reads each file
and version the change wrote (in the release tier every file): a train of a
hundred commits does a hundred times a lane's work. Such a stage says what its work is counted in
(`Stage::counted`: commits; files and versions), its job says how much it
did in a file of its slot the driver hands it (`ATOMOS_CI_WORK`), and its
row of `stages.tsv` keeps the count in an eighth field (its seventh `-`
where no processor time was measured). Its level at a count is what its
runs held took for that much work: their times at each count they did,
made never to fall as the work grows by the isotonic regression under
absolute deviations (the pool-adjacent-violators algorithm, each pool at
its median), and between two counts the line through them -- a fixed
start and a time per unit, as the work on either side shows them. Each run
before is taken as it would have been at this run's count -- its own
distance from the level at its count, added to the level at this one --
and the run is judged as any is: more than twice its level for its work in
two runs of one tree fails -- twice the stage's time for that work, which
with a fixed start is more than twice its time per unit. A run of less
work than its level's runs did is held to the fewest's level, and one of
more to the line through its lowest and its highest level, never below the
highest, up to `judge::REACH` (five) spans of its held counts -- the most
less the fewest -- above the most; beyond
that the line is extrapolated too far, and the run is kept and said `new`,
judged by nothing, the run kept giving the next one a level there -- and so
is one whose job said no count. Replayed over the gates' logs of
2026-12-22 to 26 ([measurement
0437](measurements/0437-a-stage-s-time-for-its-work.md), its histories
beside it, which a test of the judge replays), one level said 257 of the
commit stage's 1,475 runs of commits slow and this judgement 7; of the
secrets stage's 5,188, 343 and 98. The machine's own spread is pooled
without these stages, whose spread about one median is their work's. Two
stages that compile have work of the change's size too, `affected` and
`flakes`, the tests of what the change touched: their time is said and
never fails a run, so they count nothing yet -- before roadmap M0.213 lets
it fail, they are judged for what they ran. Every other stage reads, or
builds, the whole tree whatever the change -- `coverage` too, which runs
every fixed test -- and its moving level follows the tree's growth.
A tree is git's name of the working tree the run gated: the driver adds
every file to a copy of the index, writes the tree into objects of its
own beside the repository's, and gives the name to its stages as
`ATOMOS_CI_TREE`, which every row of the history keeps in its third
column; a row kept outside the driver keeps `-`, no tree, which is never
the same as another, and is run again for nothing. One loaded moment of a
host so fails nothing; a test truly slower fails the gate that found it,
by its run again at once on the same tree, whose two times it says. The history is the
host's, per tier, and so the level -- per features as well, since a test
program is built with one set of them (`atomos_ci::suites`). An absolute
deadline a test asserts of a security or real-time property is no time
the judge reads: it is the test's claim, and stays as it is.
`cargo xtask judge --replay` judges a whole history as each run would have
been judged then.

### Where a QEMU test's time went

Every QEMU test keeps a record, passed or failed (roadmap M0.268,
`atomos_testkit::evidence`): in a run of the driver in the directory the
driver names in `ATOMOS_CI_RECORDS`, the run's own
`target/ci/<run>/qemu/`, under `<test program>/<test>/`, kept on the
machine the run ran on with the run's other evidence; outside one under
`target/<profile>/qemu-records/`. A test of many cases keeps the last
case's record, and the last failed case's beside it as `<test>.failed`
until another case fails. The gate on a build VM brings home after a green
run every test's `timeline.json`, `programs/` and `left-out`, and the
consoles too only after a red one. It holds

- `timeline.json`: the test's phases in the Trace Event Format, the form
  `atomos` writes its own timeline in (`ATOMOS_TIMINGS`, roadmap M15.49) --
  a span each, following one another and adding up to the time the test
  held its workspace, of `build`, `install`, `start` (each start of each
  machine its own), `asked-inside`, `shutdown`, `atomos-test`, `program`
  and `other`, and the test whole with how it came out;
- `programs/<n>.json`: the own timeline of every `atomos` the test ran, a
  build's steps each `ran` or `cached`;
- `consoles/<n>-<name>.gz`: every machine's console, gzip -- the
  harness's machines', and any serial log in the workspace, among them
  those of the machines `atomos test` starts, which it copies where every
  program the test runs is told (`ATOMOS_TEST_CONSOLES`,
  [the command's](cli.md#its-machines-consoles)), passed or failed;
- `left-out`: what did not fit, and why, or that no console was found.

A record keeps at most 16 MiB, a console its first mebibyte and its last
fifteen; the driver takes a run's records away after a week, the harness
its own outside a run after a week. Every file passes the one redaction of
evidence, `atomos_secret_patterns::withheld`: what the secrets
scan finds is `<withheld>`.

The effect stage hands the judge each run's records and keeps each test's
phases beside its time (`phases-<crate>-<program>.tsv`, a row a phase,
named `<test>/<phase>`):

```
cargo xtask judge <history> <tier> <records> <phases>   # results on standard input
```

What of a test's judged seconds its record does not hold -- the stage
moving the test into its control group and starting its program, the
test's own work before it took its workspace, and the record's keeping --
is the phase `unrecorded`, so that a test's phases add
up to its time. Waiting for room before a test is admitted is in none of
its judged seconds: the stage starts its clock after it. A test judged `slow`, `high` or `moved` is said with the phase that
grew the most -- each phase held to its own level as the test is to its own
-- with its seconds and its level: `the phase that grew the most: build,
187.8 s against its level 75.8 s`. A record that cannot be read is said
beside its test, which is judged by its time alone.

## The performance gate, `bench`

`cargo xtask bench` measures atomos's own speed -- its builds, cold and warm,
and `atomos test` -- as a comparison of two versions on one machine, and is
the instrument every block that makes atomos faster measures itself with,
before and after (CONTRIBUTING §13, "Performance is a standing job"; roadmap
M15.49, research performance-2026-12 §10). In the release tier it is the
`bench` stage: the candidate this checkout, its programs built as the effect
stage builds them, and the version before `main`, the last release, which
every release moves -- and nothing else: no variable names another base.
The version before is cloned beside the tree, on its disk, sharing its
objects -- outside it, as cargo reads the configuration of every directory
above the one it runs in, and the candidate's must not build the version
before -- built there by its own `ci/release-flags.sh` into its own target,
as it was released, and removed when the bench is done. A block names its
own base by running the bench itself:

```sh
cargo xtask bench --before ../atomos-base --candidate . --into /srv/work/bench/myblock
cargo xtask bench --list                     # the scenarios
cargo xtask bench ... --scenario office-cold # one alone
```

Each version is a checkout whose `target/release` holds the programs a
release ships. Each builds **its own** examples -- before 1.0 no version is
asked to read another's configuration -- signed with the same keys, made
once as `atomos init` makes a machine's.

**The archive held still.** Debian publishes several times a day, and a
bench takes hours. Every `atomos` the bench runs, of either version, fetches
the archive's plain-HTTP addresses through the bench's own copy of it: a
forward proxy on the loopback (`http_proxy`, the machine's `no_proxy` set
aside) that answers each address once from the archive and then, for the
rest of the bench, from what it kept -- the release files, their indexes and
the packages. The first seed's fetches fix the archive's state; no later run
sees it move, a package the archive deletes meanwhile is still served, and
no `--locked` run is sent to snapshot.debian.org for what moved on. Every
byte is still held to the signed index by the `atomos` that asked, as from
any mirror; HTTPS addresses go to their hosts. It answers Debian's archive,
`deb.debian.org`, and refuses every other host (403): the loopback is
every user's of the machine, and a proxy that fetched anything for them
would reach what only the machine should. The project's own mirror, a
fact of the builder, is another thing (Q-635, roadmap M15.58).

**What is measured.** A scenario is a project of `examples/`, a state of
the cache and a command. Each version first builds each project once from an
empty cache, its **seed**: that run fetches everything, and its time is said,
never judged. The seed also writes the project's lock list, and every
measured build takes it and nothing beyond it
([`--locked`](cli.md#taken-from-the-lock-list)); where the two versions'
lock lists pin different states of the archive -- which the bench's archive
now keeps from happening -- the project is not compared. Every measured run
then starts from a copy of part of the seed, by the places [the
cache](build/cache.md#where-it-is) keeps; a seed without one of them is its
version's failure:

| Scenario | Starts from | What it is |
| --- | --- | --- |
| `office-cold`, `laptop-cold`, `lobby-cold` | `packages`, `blobs` | a cold build with every package at hand: the compute critical path |
| `office-warm`, `laptop-warm`, `lobby-warm` | everything | every step from the cache |
| `office-archive-move` | all but `steps` | every step again with the recipes kept: what an archive move costs while the step cache's keys follow the archive's whole state |
| `office-kernel-update` | all but `steps`, `recipes` | every step again, OpenZFS compiled again |
| `lobby-test` | everything, the prober built | `atomos test` of the kiosk's image, its breaking and disturbances left out |

`office-archive-move` stands for an archive move by emptying `steps/`: it
cannot tell a step whose packages did not change from one whose did, and so
it cannot show what roadmap M15.53 gains -- package steps keyed by what
they install, an archive move that touches nothing installed costing
seconds (PF-8, office 70 -> 2.6 s). After M15.53 it still rebuilds every
step. A scenario of two real archive states, the same packages in both, is
roadmap M15.85's.

| `studio-cold`, `studio-warm` | as `office-cold`, `office-warm` | every machine of the studio, the desks' class among them, built by the bench as its operator (below) |

**The operator.** The studio and the office build only with an
administrator: the studio's router names a key and two passwords of the
project's vault, the office's gateway carries a vault of its own made from
the project's, with the password it dials its provider with, and a
project an administrator pushes versions to has each networked machine say
where its updates come from. The bench operates each version's copy of
them as a person would the first time: an administrator made by `atomos admin
init`, with a key of the bench run's own -- made in the run's directory,
under a passphrase drawn for the run, removed when the run ends -- and then
`atomos validate` asked until it is content, each refusal answered by the
write or the vault entry it asks for. What the bench may write is data,
each write keyed by what its refusal says (`STUDIO_OPERATED` and
`OFFICE_OPERATED` in `crates/atomos-ci/src/bench/scenario.rs`): the
studio's three machines' `updates`, the one administrator acknowledged, the
desks' unbuilt receiver acknowledged, the router's two vault entries
generated, and the desks' socket; the office's two machines' `updates`, the
one administrator acknowledged, the file server's unbuilt receiver
acknowledged, and the gateway's vault entry generated. A refusal nothing answers,
or answered already, stops the bench; so does a write of the candidate's
data that its `atomos` never asks for, so that the data cannot outlive its
refusal. The version before is operated as far as the data reaches; where
it asks for more, its studio is not compared. The desks are bound to the
slot `pci-0000:00:03.0`, QEMU's first network card, which `atomos build`
alone refuses the class without: a stand-in for the measurement, not advice
for a class of mixed hardware, which a slot binds only where every machine
of it has the same. This is the bench's stand-in for the assistant's
commands (roadmap M3.61) -- `--set`, `--acknowledge`, `--secret
<entry>=-` -- which its writes become once they land.

**What is not measured yet.** `office-test` waits for roadmap M3.198: the
office's machines name no socket, and `atomos test` of a machine of a
project builds every machine of it with the one settings file given, so
that its test world cannot wire them -- the gateway's settings are refused
for the file server, and the file server, given none, has no card its
image knows. It is listed in every run and said as not measured, never as
passed or left out; it changes no exit status, and is written to
`outstanding.tsv` with its row. The scenarios' own test holds every such
entry to a row of the roadmap that is not done and turns red once it is,
so that the entry cannot outlive its reason.

**Each run** is the version's `atomos` started in its project, as a person
starts it, with `ATOMOS_TIMINGS` naming its [timeline](cli.md#its-timeline):

- its wall time;
- its processor time, user and system, of the program and of every program
  it waited for -- its own `/proc/<pid>/stat`, read as it ended and before it
  was reaped: the run's alone, whatever else the bench waits for;
- **the load it shared the machine with**: the threads the machine's other
  work kept busy on average over the run -- `/proc/stat`'s busy time less the
  run's own -- and the load average at its start, named beside every result;
- its timeline, summed by phase: `fetch`, `plan`, `step` (each with its
  module), `resolve` (the resolver's share, inside the steps), `recipe` (a
  recipe built or taken from the cache, inside its step, timed in the one
  place every recipe passes, `atomos_engine::facility::recipe`, once its key
  is held: a wait for another build's result is no part of it), `assemble`,
  `pack`, `boot` (the initramfs and the unified kernel image), `sign` (the
  signing, inside `boot` and the recipes' steps), `output`, `record`,
  `cache`; a test's `prober`, `start`, `asked-inside`, `asked-outside`
  and the rest ([its timeline](cli.md#its-timeline)); a version from
  before the timeline has none, and its whole times are compared all the
  same.

**In turn.** The runs of a scenario alternate between the versions, the one
that goes first changing every round -- A B, B A, A B -- so that a load that
rises or falls over the bench weighs on both alike; the rounds are even, so
that each goes first as often. Six rounds a version for a scenario of
minutes, twelve for one of seconds (`--rounds`, `--warm-rounds`, each an
even count from 6 to 50). A run has an hour; one that overruns it is ended
and fails as its version's.

**Room first.** Each seed is a project's cache with everything fetched and
its images, and every run takes a copy of one. Before it lays anything
out, the bench asks `df` how much room the file system of `--into` has and
refuses to start where it cannot hold every seed of both versions and one
run's copy: six gibibytes a seed (`--seed-room`), from four seeds of the
studio and the office that took 13 GB and filled a build machine's 32 GB
system disk on 2026-12-23. So the bench writes below a machine's large
disk -- the release tier into `target/bench/run` -- never into a home
directory on its system disk.

**The verdict**, per scenario: the shift between the versions in the
logarithm of time, estimated by Hodges and Lehmann -- the median of every
difference between a candidate's run and one of the version before's -- and
bounded by the exact distribution-free 99 % interval of the
Wilcoxon-Mann-Whitney test. A scenario is **slower** where the whole
interval of its **processor time** lies above its least change that counts
-- 3 %, and 10 % for a run of seconds, whose spread is larger -- and
**faster** where it lies wholly below, which is said. The wall time is said
beside it with its own interval and never gates: on a shared build machine
it varies with the others' load far beyond what a change shows, while the
processor time of the same work varies by a few per cent
([measurement 0191](measurements/0191-the-bench-s-baseline.md)). Why not a
bootstrap: from six values its interval covers less than it claims, and it
needs random numbers, so the same times could give two verdicts. Phases are
said, never judged: compared one by one, a few dozen of them would find a
difference by chance in every run.

**Measured again before it fails.** A scenario slower is measured again, as
many rounds more, numbered on; it fails only where that is slower too. With
nothing changed, a scenario of six rounds comes out slower by chance at most
4 times in 924 (the share of the runs' arrangements its 99 % interval leaves
out above), whatever its noise, and slower twice at most once in some
53 000; measurement 0191 gives the rate for a whole release run from the
noise it measured.

**A slowdown on purpose** -- an example grown, a feature that costs time --
is accepted by a line of `ci/bench-accepted.tsv`: the scenario, the factor of
processor time accepted, the commit of `main` the line is written against,
why, and the roadmap row that makes it slower. Where the interval does not
lie wholly above that factor beyond the least change, the scenario is
accepted and said, and fails nothing. A line holds for its release before
alone: once `main` moves, the bench refuses to run until it is taken out --
nothing is accepted for good, and no base but `main` is compared with. The
repository's rules hold each line's form (C-BENCH-1, §10, `atomos-conformance`'s
`accepted`, in the lint stage's `lint/rules`), with the reading the bench
shares.

**The exit status** is the CI's: 0 every scenario compared and none slower;
1 a scenario slower twice, or the candidate failed -- its example missing,
its seed or a run failed, a place of the cache missing, a timeline that does
not read; 2 none slower and a scenario not compared; 3 a usage error. What
could not be compared fails no candidate, and is no pass either: each such
scenario is written to `left-out.tsv` with its cause, one of a fixed set,
and the stage says each as a skip -- a skip no row of `ci/skips-allowed.tsv`
allows holds `main`, and each row is the owner's to consent to (Q-322):

| The bench stage's skip | When |
| --- | --- |
| `bench: not compared: the last release, main, has no ci/release-flags.sh to be built as it was released by` | `main` from before this gate |
| `bench: not compared: the last release, main, could not be built as it was released` | its build failed |
| `bench: <scenario> not compared: the version before could not run it` | its example, seed or run failed |
| `bench: <scenario> not compared: neither version could be seeded for it` | both seeds failed |
| `bench: <scenario> not compared: the archive moved between the two versions' seeds` | their lock lists pin unlike states |
| `bench: <scenario> not compared: measured, not judged: not every claim of its test held` | a test that stops at a claim did less |
| `bench: <scenario> not compared: measured, not judged: the runs of one version found the cache differently` | runs that did unlike work |

A scenario that waits for a row of the roadmap is said as a skip of its
own, `bench: <scenario> not measured until <row>: <why>` -- today
`office-test`, until M3.198 -- as the release tier's outstanding stage says
what is not built yet.

`atomos test` is gated as a build is: the lobby's kiosk is started with a
display, which its world's `screen` line asks for ([testd](boot/testd.md)),
and every one of its claims holds. Measurement 0191 measured it before
that, when four of them failed in every run for want of a screen.

Everything a bench did stays in its directory, which is to be empty when it
begins: `runs.tsv` (a run a line: its times, the others' load, the load
average at its start, the steps of its plan and how many of them the cache
held -- the cache's hit rate -- and how it ended), `phases.tsv` (every step
of every run), `verdicts.tsv` (a scenario's pass, measure, medians, factor,
interval, verdict, and whether it gates), `left-out.tsv` and
`outstanding.tsv` (a scenario not measured, its row and why), each written
again after every scenario, and each run's log and timeline under
`runs/<scenario>/<round>-<version>/`; the seeds and the archive's copy,
gigabytes each, and the operator's keys are removed at the end.

**Where it departs from the research's design** (performance-2026-12 §10),
and why:

- **The interval** is the exact Mann-Whitney one, not a bootstrap (above).
- **The least change is fixed** -- 3 %, 10 % for a run of seconds -- where
  the research asked for the larger of 3 % and the scenario's own measured
  noise. An interval at 99 % already holds the noise of the runs it is made
  of; the least change only says what size of a difference is worth a red
  gate. [Measurement 0191](measurements/0191-the-bench-s-baseline.md), the
  same version twice on a loaded build machine, tells what the processor
  time resolves there.
- **Processor time gates, wall time is said**: the research judged both;
  0191 measured wall times varying by up to a factor of 3.3 between rounds
  under the other lanes' load.
- **No committed lock list**: each version's seed writes its own, from the
  archive the bench holds still -- a lock list kept beside each example
  would pin one archive state for every bench, and is a change of the
  examples.
- **Processor time from `/proc`**, not `perf stat`'s task clock: no tool
  beyond the kernel's own accounts, and the same sum.
- **Not built yet**, and on roadmap M15.49's row: a kept `bench.tsv` with
  the rule that a median above the least change three runs in a row is said
  even where no interval is; the guest's time to its first claim, apart from
  `atomos test`'s whole; each run's peak memory, in a scope of its own; the
  stage held back while another tier boots machines on the VM; and the
  office gateway's test, which waits for each machine's own settings in a
  project's test (M3.198; the lobby's kiosk is tested in its place).
- **The keys** of the examples' machines are made by `openssl`, as `atomos
  init` makes them, not by atomos's own code: the CI's driver links neither
  the engine nor any C library (decision 0200), and a key the product
  refused would fail both versions' seeds, loudly.

## Trusting a run

- **The commit, not the working tree.** The rules in Rust read the files
  the index holds; a run after `git add -p` judges what will be committed.
  Cargo and the deps stage's tools read files, so each of their jobs is
  handed the index's files, written out of the repository into the
  person's own cache (`$XDG_CACHE_HOME/atomos-ci`): a change not staged,
  or a configuration of Cargo's in the working tree, reaches none -- nor
  one another user wrote above the shared `/tmp`, since Cargo reads its
  configuration from every directory above the one it runs in. A
  symbolic link among those files is refused: Cargo would follow it, where
  the rules read its text alone. So is one above a path any reader of the
  index or of a commit's tree reads -- the rules', the jobs', the export
  -- such as `.cargo` or a member's directory linked elsewhere: Git's
  pathspecs pass over it, and all beneath it would be hidden from the
  rules. What chooses the programs a job runs is read before any is
  started: every configuration of Cargo's, and the toolchain's pin,
  `rust-toolchain.toml` -- held to its one reader, the one toolchain file
  the index may hold, so that a `path` or a custom toolchain's name there
  runs nothing. Every job runs cargo under the release the pin names
  (`RUSTUP_TOOLCHAIN`, with `RUSTUP_AUTO_INSTALL=0`), never the toolchain
  rustup started the driver under, which it hands on and which outranks
  every toolchain file. The driver's own start it cannot cover:
  `cargo xtask ci` through rustup's proxy runs under whatever the working
  tree's pin chose before the driver runs a line. (Stages still in the script read the
  working tree until they are ported.)
- **The fix writes through no link.** `cargo xtask ci --fix` writes the
  working tree, and starts rustfmt over it; a symbolic link among the
  crates' or the fuzz targets' sources, whatever its name and whether Git
  tracks or ignores it, ends it before either, and each file it reads and
  writes is opened beneath the repository's root through no link.
- **Nothing to inspect is a failure.** A rule that reads no file fails,
  each rule on its own.
- **Every rule can fail.** Each conformance rule carries breakers -- trees
  that break it -- and passers; a registry test fails a rule with none, a
  breaker that passes, or a passer that fails.
- **Refused by construction, not looked for.** What one place alone may
  call, name or depend on -- a way to start a program (§3, §15.15), a lock
  on a file, the system's temporary directory, an executor beside GLib's,
  a crate a decision took out -- is refused by its resolved path in
  `clippy.toml` or over the dependency graph in `deny.toml`, each a row of
  the one owner table `ci/owners.tsv`, which `cargo xtask ci --fix` writes
  them from; the `lint` stage holds the two files to the table, every
  `#[expect]` that lifts a refusal to a file the table grants, and what
  each lift names to the functions its file is granted, since Clippy lifts
  a lint for all an attribute stands on ([decision
  0259](decisions/0259-the-test-strategy-requirements-traced-designed-judged.md)
  §14, CONTRIBUTING §7a rule 17). A renamed import, a glob, a macro's
  expansion and a function pointer are all the same call to Clippy.
- **A change against its base.** The rules over a change (CONTRIBUTING
  §10, C-LISTS-1 and C-LISTS-2) read the index and the base's commit from
  Git's objects -- `ATOMOS_AFFECTED_BASE`, else where the branch parts
  from `develop` (a block's commits, or QA's stack), else `HEAD` where the
  tree has changes, else `HEAD~1` -- and the day of the run: a breach
  added, a debt past its day or its day moved later, a figure that rises
  fail but by the owner's grant, a settled question naming the list. Their
  cases are pairs of trees, each breaker with what its finding says, held
  by the same registry test.
- **A rule says what the thing is.** Beside §15.15's, the conformance
  rules of stage 1 compute the form a file must have and compare (decision
  0286): `C-FORM-1` a member manifest's keys in the Rust Style Guide's
  order, `C-FORM-2` a crate root's attributes, `C-ERROR-1` a `Result` of
  both parameters in every signature, `C-UNSAFE-2` every `SAFETY:`
  comment's preconditions defined and each held by a running test that
  says `Verifies:` its id, or a row of `ci/unpinned-preconditions.tsv`.
  A finding names the form the rule computed. Each Rust file a rule reads
  is parsed once for all of them, so a file none can read is one finding.
- **The documentation is one graph; a generated file says so.**
  `C-DOCS-1` reads every page of `docs/` and `manual/src/` by the
  CommonMark parser the manual is rendered with, walks the links from
  `docs/README.md` and `manual/src/SUMMARY.md`, and fails a page neither
  reaches, naming the index that should link it. `C-GENERATED-1` holds the
  files marked `@generated` and the rows of `ci/generated.tsv` equal, and
  every row held to its source -- by `cargo xtask generate`'s comparison,
  the test `cargo xtask bless` runs, or a check named in `held:` -- or a
  debt; the registry is a list of `ci/`, its rows' form and debts
  `C-LISTS-1`'s.
- **Every parser is fuzzed.** The history, the tool list, git's answers,
  the rules' reading of Rust, of the lists of `ci/` (`ci/pauses.tsv`,
  `ci/polls.tsv`, `ci/test-durations.tsv` and `ci/generated.tsv` among
  them), of the owner table
  and of the documentation's links, the command lines, the machine's
  files, a fold's sides and locks, a bless's list and the bench's
  timelines each have a fuzz target; so do the dependency rules over any
  manifest, lock or record, and what the deps stage reads --
  licence expressions, `cargo metadata`'s answer, a snapshot's stamp,
  Rust's channel manifest, the Debian package's assets.
- **A wait is written on its event, never for a while** (C-TEST-44 and
  C-CODE-44, CONTRIBUTING §5d rule 44). clippy refuses
  `std::thread::sleep` in every crate; a pause the code keeps says why in
  its `expect`. A test's pause kept as a debt has its row in
  `ci/pauses.tsv` (C-TEST-44); a program's own poll kept as a debt has
  its row in `ci/polls.tsv` with its owner, whose roadmap row and last
  day it carries (C-CODE-44). Each conformance rule holds its list to the
  marked pauses both ways. A window test makes no deadline on the clock:
  it waits through `atomos_desktop_testkit::main_loop`, or bounds a wait
  off the main loop on its own time (§5d rule 44 deadlines).
- **A timeout is a category, never a literal** (C-TEST-35, CONTRIBUTING
  §5d rule 35). A literal `Duration` in test code -- what the compiler
  compiles into the tests alone, by the module graph, and every item under
  `#[test]` or a test's `cfg` -- is a pause handed to `sleep`, or the
  test's subject listed in `ci/test-durations.tsv` by file and literal with
  why; a timeout is one of `atomos_testkit::timeout::Timeout`'s
  categories. The rule holds the list to the literals both ways.
- **A tool never changes what it judges.** Every run of Cargo in a stage
  is locked -- `cargo metadata --locked`, `cargo deny --frozen` -- so that
  a lock that no longer fits its manifests is a finding, not rewritten
  under the run; `cargo machete` runs without `--with-metadata`, which
  could not be locked.
- **One finding per cause.** A graph Cargo could not read is one finding;
  the checks that need it say nothing further, and the shipped programs'
  bans stop at the first graph cargo-deny could not read.

## The caller's variables

A job of a run is handed of its caller's variables of the project's own
(`ATOMOS_*`) only the inputs the driver lists (`atomos_ci::inputs`), each
with why a caller sets it and what it changes in the run; every other is
taken out of the job's environment, and the plan -- the run's `plan.txt`,
`--plan`, and the notes before the first job -- says each the caller set
but the driver's own: an input with its value, its effect and why it is
set, any other as handed to no job. So
no switch of the shell a gate was started from changes what the gate
judges. `ATOMOS_BLESS` would make a test write its golden rather than hold
its output to it, `ATOMOS_COVERAGE_GAPS=write` the coverage stage write the
list it judges by, and either would pass. Writing them is a person's
command of its own: `cargo xtask bless <package> <test>` for a test's
goldens (below), and `cargo xtask ci coverage --write-gaps` for the list
of coverage gaps, which hands its one job the writer's mode itself and is
refused with a tier or another stage. The driver reads `ATOMOS_CI_CORES`
and `ATOMOS_CI_HISTORY` itself, and hands its jobs the tier, the run's
directory and the revision under names of its own.

```text
ATOMOS_CI_CORES: the cores the run is planned on, exactly (default: the machine's, at most CARGO_BUILD_JOBS)
  set for a machine shared with other runs
ATOMOS_CI_HISTORY: where the times are kept, which the jobs' deadlines are drawn from (default: $XDG_STATE_HOME/atomos-ci/<machine>)
  set for a test or a machine that keeps its times apart
ATOMOS_ACCEPTANCE_JOBS: how many acceptance tests run at once, the memory then not counted
  set for a machine whose memory the acceptance stage cannot weigh by itself
ATOMOS_ACCEPTANCE_RESERVE: the memory in megabytes the acceptance stage leaves free (default: 4096)
  set for a machine that runs more than the acceptance tests
ATOMOS_AFFECTED_BASE: the commit the commit and feature tiers compare with, which sets the crates they take as affected (default: where the branch parted from develop)
  set for a block judged for its own change, from the base its gate names
ATOMOS_DISTRO_IMAGES: where the release tier's installations on other distributions keep their images (default: /var/tmp/atomos-distros/images)
  set for a machine whose /var/tmp has no room for the distributions' images
ATOMOS_DISTRO_WORK: where the release tier's installations on other distributions work (default: /var/tmp/atomos-distros/work)
  set for a machine whose /var/tmp has no room for the distributions' machines
ATOMOS_FLAKES_BASE: the commit the flakes stage compares with (default: main)
  set for a hunt for the flaky tests of another range than the last release's
ATOMOS_FLAKES_ROUNDS: how many rounds the flakes stage runs (default: 42)
  set for a machine given more time, or less, than a release's run
ATOMOS_FLAKES_ROWS: the rows of ci/flakes.py the flakes stage's rounds take, by number (default: all six)
  set for a flaky test hunted under the conditions it failed in
ATOMOS_FUZZ_SECONDS: how many seconds the fuzz stage's campaign runs each target (default: 120)
  set for a machine given to fuzzing, which no tier runs
ATOMOS_MUTATION_AGAIN: the mutation stage tries only what its last run did not catch
  set for the tests written for the mutants that survived the last run
ATOMOS_MUTATION_BASE: the commit the mutation stage takes the changed files from (default: main)
  set for a release other than the last one
ATOMOS_MUTATION_JOBS: how many mutants are built and tested at once (default: 4)
  set for a machine of more cores, or fewer
ATOMOS_MUTATION_MEMORY: the memory the mutation stage's builds may hold together (default: 24G)
  set for a machine of more memory, or less
ATOMOS_MUTATION_SCOPE: the files whose mutants are tried: core, or all of them (default: the changed files')
  set for a machine given to mutation testing, which no tier runs
ATOMOS_MUTATION_SHARD: which share of the mutants the mutation stage tries (default: the day of the week's)
  set for a run that tries a share of the mutants other than the day's
ATOMOS_MUTATION_SHARDS: how many shares the mutants are tried in (default: 1)
  set for a machine that tries every mutant over several runs
ATOMOS_PACKAGE_WORK: where the package stage checks the release's Debian package (default: target/package-check)
  set for a machine whose build directory has no room for the package's check
ATOMOS_PROPTEST_CASES: how many cases each property test tries in a stage of ci/legacy.sh (default: 256)
  set for a machine given more time, or less, for the property tests
ATOMOS_TEST_PROGRAMS_JOBS: how many test programs run at once (default: a quarter of the cores)
  set for a machine whose test programs contend with other runs
ATOMOS_VARIANT: the one pairwise variant the acceptance tests boot, by name (default: every one in the release tier, the day's in another)
  set for a variant that failed, booted again in the tier it failed in
```

## Folding a batch

QA lands finished blocks a batch at a time (CONTRIBUTING §9): each
block's commit is cherry-picked onto the batch's stack, and the stack is
gated once. Every tool of a fold is `cargo xtask fold` ([decision
0252](decisions/0252-folding-a-batch-three-way.md)); nothing of it lives
outside the repository.

```text
        base ----------> theirs          the block's commit, on its base
          \                 :
           \                :  cherry-pick
            v               v
          ours  ----------> result       the stack, and the index after the pick
```

**One block, step by step.**

1. `git cherry-pick <commit>` onto the stack.
2. Where it stops on a conflict: each conflicted index, lock or file of
   counts merged by its tool, `cargo xtask fold rows|locks|numbers <path>...`;
   whatever is left resolved by hand and staged. A lock that does not
   merge is made again by Cargo, from the manifests once they are settled.
3. `cargo xtask fold check --onto <the stack before the pick> <commit>` --
   after every pick, whether Git stopped or not -- and the pick committed
   or amended only once it passes.

**The merges are three-way, from whole files.** While a pick stops, Git's
index holds the three versions of each conflicted path whole -- the base,
ours and theirs, its stages 1, 2 and 3. Each tool reads those, never the
conflict's hunks: a hunk is only what Git could not place, and a row Git
placed wrongly beside it is in none. A path whose ours or theirs is
missing -- one side deleted it, or Git merged it clean and it holds no
stages -- is refused and left as it stands, never written empty. The
three are aligned by what each line is keyed by, a longest common
subsequence of the keys (Myers' algorithm in linear space), and walked
together as diff3 does: what one side left as it was takes the other
side's, what both changed alike is taken once, and what both changed
apart is the tool's to resolve, or a conflict between Git's markers, the
file left unstaged and the reason said.

| Tool | A line is keyed by | Both changed apart |
| --- | --- | --- |
| `rows` | a table row's first cell, or a `.tsv` line's, where it names one row in every version; any other line by its text | a row deleted on one side and left on the other is deleted, deleted and changed is a conflict, a row the base never had is added after the row it follows; a row both changed is merged cell by cell and a cell word by word; a table ordered by its keys stays ordered; lines both inserted where the base held nothing are both kept, ours first |
| `numbers` | its skeleton, its digits one placeholder, where no version holds that skeleton twice; any other line by its text | a line both changed only in its numbers is `ours + (theirs - base)` for each -- a count both raised alike raised twice -- and is said |
| `locks` | -- (a package is its name, version and source) | every version of a name kept; a package merged field by field, its dependencies as a set of the packages they name, so a dependency each side added is kept; a version one side moved kept and the base's it left dropped; a name both sides moved apart, and a dependency on a package the merge took out, a conflict; the merged lock is staged only once `cargo metadata --locked` takes it for its workspace |

**The check after every pick.** Git applies a pick hunk by hunk, by the
lines around each. Where the stack moved a line the block deletes -- a
dependency a rename re-sorted -- both sides deleted it where it stood, the
stack added it further down, and Git keeps it without a word (2026-12-21).
`fold check` takes each line a file loses in the commit -- deleted, or
moved to another file -- and counts it across the whole tree, by its text
without the space around it: a merge that applied both sides
holds it

```text
expected = ours + theirs - base + both
```

times, where `both` is a deletion both sides made in one file, which Git
makes once -- unless the stack wrote the line into another file between
the neighbours it had there, which is a move. The result holding it more
often is a deletion lost, named with each place it stands. The check also
names a line of more than twelve characters each side added once to a
file whose base lacked it and that the result holds twice -- Rust is the
compiler's -- the repository's rules over the index, conflict markers
among them, the fuzz targets' lock read `--locked`, and the whole
workspace compiled, `cargo check --workspace --all-targets --all-features
--locked`. Every check runs; the whole-workspace compile last. The
compile reads the work tree, so a work tree that is not the index is
refused. Over the 112 picks that landed from 2026-12-18 to 2026-12-22 the
check flagged six, one of them a change lost when it landed, fixed by QA
in `01e568b97` ([measurement
0177](measurements/0177-the-fold-check-over-landed-picks.md)).

**What every commit holds anyway.** Stage 1's `lint` refuses a conflict's
marker in any file -- a line that begins with seven of `<`, `|` or `>` --
and an id two rows of an index share: the questions, the decisions' and
measurements' indices, the roadmap's milestones. The crate count is
derived, the locks are read `--locked` and dead links refused in stage 1
as before.

## Blessing on a build VM

A golden file is written again by its test, `ATOMOS_BLESS=1`
(CONTRIBUTING §5d rule 32). `cargo xtask bless [--ignored] <package> <test>
[<filter>...]` runs `cargo test` of that test target -- `lib` for the unit
tests -- with every feature, and lists each file of the work tree the run
changed, made or took away: a line each, its Git object and its path, or
`deleted`, in `target/bless/written.tsv`, said on standard output. A file
changed before the run and left as it was is not the run's. Where a test
needs what this machine lacks, the bless runs on a build VM, and exactly
the listed files come back; `cargo xtask bless --verify
target/bless/written.tsv` then holds each where it arrived to its object,
and a file the list took away to being gone.

## A release, signed only where an independent rebuild agrees

*(Decision 0115, 2026-12-18; built 2026-12-22, roadmap M2.14, M2.8,
M2.10.)* A signature of the release key says that the files it covers are
atomos at a commit. A builder alone cannot make that true: a build machine
in a shared cloud is read and written by more than the project, and one
changed -- or only corrupted -- would be signed, its provenance written by
the same machine. Reproducible builds turn the claim into something a
second machine can check: the same source, build environment and
instructions give bit-for-bit identical artefacts, as the [Reproducible
Builds project](https://reproducible-builds.org/docs/definition/) defines
it. So two builders in two trust domains build the same commit, and the
signer compares what they made before it signs.

```text
  release VM (Azure), after a         router's VM (the owner's hardware)
  green stage 3: release build        release build --environment
  --environment reference             changed main
  --tested-by <run> <commit>          (everything compiled anew)
  (stage 3's tested programs)
        |  <commit>/: artefacts,              |  <commit>/: artefacts,
        |  SHA256SUMS, provenance.json        |  SHA256SUMS, provenance.json
        +----------------+   +----------------+
                         v   v
              test laptop: release request          (the lane's account)
                compare byte for byte; on a difference name the first
                artefact and keep the refusal; check both statements;
                hold until the release set is a root
                         |  /var/lib/atomos-release-sign/request
                         v
              test laptop: release sign             (its own unit)
                the TPM opens the key for it alone; compares again;
                writes CHECKS.txt; signs it and SHA256SUMS with both
                halves, or says why not

  on a refusal, release VM: atomos-release-evidence@<commit>
    the named artefact of both builds compared by diffoscope, bounded;
    the refused build kept out of the rotation until the report is there
```

- **What is signed is what stage 3 tested, and an independent rebuild
  made too** (0115 §1). On the release VM, `release build --environment
  reference --tested-by <run>` packages the programs stage-3 run `<run>`
  built and tested, in stage 3's own checkout and target directory, and
  names that run in its statement, with the commit's own
  `ci/release-package.sh` and no `--compile`: the script refuses where
  cargo would compile anything, and `release build` refuses a checkout
  that holds another commit. On the router's VM, `--environment changed`
  clones the commit into a directory of its own and compiles everything
  anew into a target directory of its own (`--compile`). Each lists every
  file it made in `SHA256SUMS` -- one form: a line
  an artefact, its SHA-256, two spaces and its name, the names in byte
  order -- and says what it built in `provenance.json`, an in-toto
  statement of SLSA provenance v1: the commit, the version, the lock
  list's SHA-256, the toolchain, its surroundings and its builder. The
  version is the commit's -- the workspace's, a nightly of the commit's
  day in UTC -- so that two builders on either side of midnight build the
  same release.
- **The surroundings changed on purpose** (Q-328). The two builds differ
  in machine, account, paths and time already; the rebuild changes, beside
  that, what reaches the build and one machine can change without root:
  the file mask (`077`) the checkout is made under, and so its files'
  modes, half the cores, the home and the user's name, and the paths of
  the checkout and the target directory. The zone, the locale and the
  mask of what the build writes are not varied: `ci/release-package.sh`
  fixes them itself (`LC_ALL=C.UTF-8`, `TZ=UTC`, `umask 022`), so a
  dependence on them is out of the comparison's reach, and the statement
  names only what was varied. Neither build inherits the caller's compiler
  flags or wrappers (`RUSTFLAGS`, `RUSTC_WRAPPER` and their kin), and both
  are given the commit's time as `SOURCE_DATE_EPOCH`. Whatever a build
  takes in from what was varied, the comparison finds. The files a build
  leaves are readable by all (`0644`), whatever mask it was built under.
- **The comparison is of bytes, and what is signed is what was compared.**
  A list is read in its one form only, so two lists are the same list
  exactly where they are the same bytes. The signer's only way to the
  bytes it signs is the comparison's agreement (`Agreed`, which only the
  comparison makes): it cannot be handed a list nobody compared. A
  builder's statement is no line of the list -- when and where it ran
  differ by design -- so it is checked instead: both name the commit to be
  released, the same version and lock list, two builders and not one
  twice, each a host's name, exactly the agreed artefacts as their
  subjects, and one package of tested programs, in the reference
  surroundings and naming its stage-3 run, and one rebuild, in the changed
  surroundings and naming none. The statements are the lanes' own words,
  unsigned: the checks catch a lane's mistake, not a lane's operator
  (decision 0115 accepts that the laptop is trusted).
- **A difference stops the release** (0115, §3). The refusal names the
  first artefact, in the order of the names, that differs or that one
  builder alone made; the lane keeps it under the exchange directory's
  `evidence/<commit>/refusal.txt`. The laptop is handed the two lists and
  statements alone, not the artefacts, and never runs `diffoscope`: the
  release VM does, in a unit of its own
  (`ci/jobs/atomos-release-evidence@.service`, the commit its instance),
  with the named artefact of the rebuild fetched beside its own build.
  `release compare --evidence <builds>/<commit>.evidence` writes the
  refusal there and then `diffoscope`'s report on that artefact,
  `<artefact>.diffoscope.txt`, bounded in time (an hour), in size
  (16 MiB, `--max-report-size`) and, by the unit, in memory (8 GiB). Until
  the report is there, the refused build stays out of the release VM's
  rotation of kept builds. Each builder keeps the checkout and log of
  every build it keeps, a rebuild's target directory
  (`<commit>.work/elsewhere/target-rebuilt`) until its next build.
- **The signer signs and does nothing else** (0115, §5). Its unit has
  systemd open the two private halves from the TPM's encrypted credential
  store for it alone (`LoadCredentialEncrypted=`); it runs as a dynamic
  user of the lane's group, with no network, no capability and the system
  read-only, writes only the exchange directory, and asks no program but
  `openssl`, which is handed the agreed bytes on its standard input, never
  a file of the shared directory (`systemd-analyze security --offline`,
  2026-12-22: exposure 0.4, "safe"). It reads no file of a request beyond
  1 MiB, and is ended when the lane stops waiting. The lane makes the
  request's directories `2770` and its files `0660`, whatever its own
  mask, so that the signer, a member of the group only, can take the
  request in and remove it; from its hand-over on the request is the
  signer's, which moves it aside, answers, and removes it. The lane then
  checks the answer: every file is the one the lane writes from the same
  inputs, and each signature verifies against the public half in the
  repository's `docs/`. A request the signer never took gives way to the
  next; the lane removes the signer's answers.
- **What a signature attests is written beside it** (0115, §4; the
  coordinator's ruling of 2026-12-22). The signer writes `CHECKS.txt`
  itself, from the two statements it checked and the agreed list and
  nothing else, so the same inputs give the same bytes: the commit and the
  version, both builders -- the release VM, which packaged what stage-3
  run `<run>` tested, and the rebuild -- each builder's statement by its
  file's name and SHA-256, and the artefacts both made. It signs
  `CHECKS.txt` with `SHA256SUMS`, each with both halves
  (`<file>.<half>.sig`); the statements are published beside them,
  unsigned, as `provenance.<host>.json`, covered through the sums
  `CHECKS.txt` names. Where anything in the statements disagrees or is
  missing, nothing is written and nothing signed.
- **Nothing is signed yet.** No release is published -- signed, or moved to
  `main` as one -- until the release set is a root of the epoch generator
  (decision 0159's gap; the coordinator, 2026-12-22): `release request`
  reads the commit's `crates/atomos-epoch/data/resolved-features.tsv` and
  ends with status 2, naming the precondition, while it records no root
  `release`. The comparison runs all the same, so that the two builders'
  agreement is known before the first signature.
- **Nothing makeshift is released.** Nor while the closed list of
  makeshifts is not empty (the owner's rule of 2026-12-23, [CONTRIBUTING
  §3](../CONTRIBUTING.md#nothing-makeshift-ships)): `release request` reads
  the commit's `crates/atomos-config/src/makeshift.rs` and ends with status
  2, naming how many members are left and which, as it does where the list
  cannot be read. The lint set holds the list to the base: a member, a
  place or a kind the base did not have fails it, and so does a new
  command the unit builder runs past a unit's sandbox, a member whose
  places or kinds are not literal lists (or that takes fields from another
  record), and a base it cannot resolve -- a shallow clone's -- unless the
  repository has no commit before `HEAD`, where the list is introduced.
  Against the base it fails a day (`until`) or a `LATEST` later than the
  base's -- only the owner moves one, by his grant as the lists' rule
  C-LISTS-2 takes it: the list's `GRANTED` cites a question of
  `docs/QUESTIONS.md` settled on the base, naming the list's path, that
  the base's list does not cite. On the index alone it fails a member
  whose day is past on the day of the run, later than the list's `LATEST`
  or missing, a carrier that is no row of `docs/planning/roadmap.md`'s
  milestones, a `GRANTED` that cites no settled question, and a `record`
  other than the inherent method of `impl Makeshift`. From fourteen days
  before a member's day, the lint set says it in a `NOTE` line, as it
  says a list's debt that ends soon.

`release compare` and `release request` end with 0 where the builders
agree (and the request was signed), 1 where they do not or a step failed,
2 where they agree and the signature is held, and 3 on a usage error.

## Scheduled jobs

Some of the CI runs on a schedule rather than on a commit. Each is defined
once, in `atomos_ci::schedule`, by its command and its schedule -- what a
systemd user timer runs today, and what a GitLab or GitHub schedule would
run tomorrow, the same command at the same times. `cargo xtask schedule
install` writes the timers from that definition -- into the unit text of
`ci/jobs/atomos-job.service.in` and `ci/jobs/atomos-job.timer.in`, user
units of the CI's own machines, which no image carries -- `cargo xtask
schedule run <job>` runs a job at once, `cargo xtask schedule check <job>`
says whether its snapshot is current and whether the timer runs the
program checking (an install runs a copy, which a later change to where
the snapshots are kept leaves behind: reinstall), and the table below is
written from it as well; a test fails while it says otherwise
(`ATOMOS_BLESS=1` writes it):

<!-- schedule: begin -->
| Job | Command | Schedule | Needs | Where |
| --- | --- | --- | --- | --- |
| Fuzzing | `cargo xtask ci fuzz`: every fuzz target, `ATOMOS_FUZZ_SECONDS` long, rebuilt at each new `develop` | always, one run after another | AFL++ (`cargo-afl`) | the router's VM |
| Mutation | `cargo xtask ci mutation`: the mutants, `ATOMOS_MUTATION_SCOPE=all` | always, one run after another | `cargo-mutants` | the router's VM |
| Whole coverage | `cargo xtask ci coverage`: every line of the newest `develop` measured and held to the coverage's lists, the whole tree (`ATOMOS_COVERAGE_SCOPE=whole`, as the stage named alone judges): a loss -- a file short of more lines than its row allows, or short and on no list -- fails it, named; it gets an owner and is mended within a day (decision 0358) | every 24 hours, and at once after a start that missed one (`OnCalendar=00/24:00`, cron `0 */24 * * *`) | `cargo-llvm-cov`; a checkout of its own on the release VM, its unit's working directory, brought to the newest `develop` before each run (`git fetch origin develop`, `git checkout --detach FETCH_HEAD`, its unit's `ExecStartPre=`); its unit's `OnFailure=`, which reports a red run with the files it names to the coordinator -- each the coordinator's to install | the release VM, `atomos-build4` |
| Advisory snapshot | `cargo xtask schedule run advisory-snapshot`: refreshes the local snapshot of the RustSec database that stages 1 and 2 judge against, and crates.io's index entries of the crates adopted code follows, for its yanked check; a snapshot older than 24 hours fails them | every 6 hours, and at once after a start that missed one (`OnCalendar=00/6:00`, cron `0 */6 * * *`) | the network to RustSec's repository and crates.io's index, `cargo-deny`, `cargo-audit` | every machine that runs stages 1 and 2 |
| Toolchain snapshot | `cargo xtask schedule run toolchain-snapshot`: refreshes the local snapshot of Rust's current stable release, which `rust-toolchain.toml` is held to (§2); a snapshot older than 24 hours fails the stage that holds it | every 6 hours, and at once after a start that missed one (`OnCalendar=00/6:00`, cron `0 */6 * * *`) | the network to static.rust-lang.org, `curl` | every machine that runs stages 1 and 2 |
| Release build | `cargo xtask release build --environment reference --tested-by <run> <commit> ~/.local/state/atomos-release/builds`: in stage 3's own checkout: its tested programs packaged, nothing compiled, the run named; a commit built already is not built again (roadmap M2.14) | after each green stage-3 run, as its last step | stage 3's checkout and the programs it tested | the release VM, `atomos-build4` |
| Release rebuild | `cargo xtask release build --environment changed main ~/.local/state/atomos-release/rebuilds`: in a checkout kept at `main`'s newest state: compiled anew, the surroundings changed on purpose, outside the release VM's operators (`ci/jobs/atomos-release-rebuild.{service,timer}`; roadmap M2.8, M2.10) | every 6 hours, and at once after a start that missed one (`OnCalendar=00/6:00`, cron `0 */6 * * *`) | a checkout of `main`, the network to fetch its sources | the router's VM |
| Release evidence | `cargo xtask release compare --evidence <builds>/<commit>.evidence <builds>/<commit> <fetched>/<commit>`: the rebuild's named artefact fetched beside the release VM's own: diffoscope's report, bounded, never where the key is (`ci/jobs/atomos-release-evidence@.service`, the commit its instance) | once the signing machine refused a candidate | diffoscope (`diffoscope-minimal`) | the release VM, `atomos-build4` |
| Release signature | `cargo xtask release request <commit> <first> <second> /var/lib/atomos-release-sign`: both builds' `SHA256SUMS` and `provenance.json` fetched; answered by `cargo xtask release sign` through its path unit (`ci/jobs/atomos-release-sign.{path,service}`, `ci/jobs/tmpfiles.d/`, `ci/jobs/sysusers.d/`); held until the release set is a root of the epoch generator | once both builds of a candidate are there | the release key in the laptop's TPM | the test laptop, whose TPM holds the release key |
<!-- schedule: end -->

The daily `coverage` job (decision 0358) runs in a checkout of its own on
the release VM, its unit's working directory, brought to the newest
`develop` before each run -- `git fetch origin develop` and `git checkout
--detach FETCH_HEAD`, its unit's `ExecStartPre=` -- so that it judges what
landed, never a tree a lane left. A red run is reported by its unit's
`OnFailure=` to the coordinator with the files it names, each given an
owner who mends it within the day; the rows a run says short by fewer
are lowered by the coordinator, who writes the list from its measure
(`ATOMOS_COVERAGE_GAPS=write`) and lands it. The
checkout, the steps before the run and the report are the coordinator's
to install: `cargo xtask schedule install` writes the gate machines' jobs
alone.

The release lane's steps (decision 0115) are jobs of the same definition,
so that the table says them with the rest. They run by units of their own
where they run -- `ci/jobs/atomos-release-*`, the signer's with a user
of its own and started by a path unit -- which `cargo xtask schedule
install` does not write; `cargo xtask schedule run` refuses them, naming
where they run.

Adopted code's releases are watched by `python3 -I ci/adopted.py watch
<root> <items.tsv>` on `develop`'s record, on the router's VM daily at
05:30 UTC (`OnCalendar=*-*-* 05:30:00 UTC`): each upstream release after
the version followed becomes a dated work item, due in 14 days or 2 where
it speaks of security ([decision 0125](decisions/0125-atomos-syscall.md)
§6, roadmap M0.123). It is no job of the definition above: its units are
the router's own.

A schedule is written as systemd writes it (`OnCalendar=`) and as cron
does, so that either kind of scheduler takes it as it is.

## The router's finds

Fuzzing and mutation run on the router's VM around the clock, in no stage
(decision 0059). What they find comes back through one task, which reads
the jobs' results directory and writes the repository's own files:

```sh
cargo xtask continuous import <results>
```

It exits 0 when nothing new was found, 4 when something was -- each find
said as an error, as loudly as a red test -- 1 when it failed, and 3 on a
usage error. It reads the results and writes only into the checkout; where
the results come from -- a copy of the VM's, read over SSH -- is its
schedule's. A results directory that is not there fails it: read as
empty, it would say that both jobs ran nothing.

**The results directory.** What the two jobs keep, and the one place its
layout is defined (`crates/atomos-ci/src/continuous/results.rs`):

| Path | What |
| --- | --- |
| `corpus/<target>/<input>` | each target's corpus as its last campaign left it, minimised |
| `crashes/<target>/<input>` | every input a campaign saved as a crash, once, its name a file's name (lower-case letters, digits, `_`, `-`, `.`) |
| `fuzzing.tsv` | a line a campaign that ended: `<YYYY-MM-DDTHH:MM:SSZ>`, the revision, the target, `completed` or `failed`, a tab between -- written by `cargo xtask continuous record <results> <target> <revision> completed\|failed` |
| `mutants/<shard>-<revision>-<YYYYMMDDTHHMM>/` | a part of every mutant, two digits: cargo-mutants' `outcomes.json` and its `caught.txt`, `missed.txt`, `timeout.txt`, `unviable.txt` |
| `mutants/diff-<from>-<to>-<YYYYMMDDTHHMM>/` | the mutants of the code a move of `develop` changed, the same files |

What is not of this layout is passed over and said. No file of the results
is read through a link: the tables are mirrored in public, and a link
planted among the results would read a file of the machine the import runs
on into them. A link anywhere in the layout -- an input, a target's
directory, `corpus/`, `crashes/`, `mutants/`, a run's directory, its
`outcomes.json` or a list, `fuzzing.tsv` -- ends the import, naming it, and
a file is opened only where it is a plain file; one put in its place between
that look and the opening is refused once opened, by its device and inode,
before a byte of it is read. That holds against a copy that brings links
along; one who can write the results directory while the import runs is
another matter, as the directory is the import's own.

**What the import does.**

- *Crashes.* The fuzz targets are built as the `fuzz` stage builds them for
  AFL (`cargo afl build`, into `fuzz/target-afl`), and each crash input is
  run through its target, on the checkout as it is. One that still crashes
  it -- or hangs it past a minute of the clock -- is a row of
  `ci/fuzz-crashes.tsv`: a task. Its input stays where the router keeps
  it, `crashes/<target>/<input>` of the results: a regression test that
  fails is no regression test, so the input joins the repository once it
  passes. One that no longer crashes it joins the target's corpus as
  `fuzz/corpus/<target>/crash-<input>` (each character of the name that no
  file's name of the repository holds a `-`), the regression stage 2
  replays -- if the corpus can hold it (below). An open row whose input no
  longer crashes goes the same way at the next import. A row whose input
  this import did not try -- the results no longer hold it -- is kept as it
  was, but for one of a corpus: an input of a corpus the results hold of
  its target that is gone from it goes with its row, as the `fuzz` stage
  fuzzes no target one of whose seeds fails it, so that a campaign
  minimised it away only once it passed. A row of a target gone goes. An
  input whose bytes the corpus holds already is not imported again, said.
  What a crash `says` is Rust's panic, its place and the message Rust
  writes on the line after it.
- *What the corpus can hold.* A seed runs within §7's budget, as the stage
  measures it: the import runs `ci/fuzz-seeds.py measure` on the inputs
  that pass, the stage's own measurement of the processor's time and of
  waiting, so that the import and the stage take one input for a seed
  alike -- all of them at once, and only where it refuses one, each
  alone, as its status says only whether it refused any. And §1 refuses
  a text in UTF-8 that holds a character beyond ASCII anywhere, a corpus
  too; bytes that are no UTF-8, or hold a nought byte, are a parser's
  input and join. No list of removed components judges a seed: what
  atomos removed is gone by its structure (§5c; decision 0259 §14, the
  owner, 2026-12-23), so a seed that names one is a parser's input like
  any other. A crash fixed whose input the
  corpus cannot hold has a unit test of its target's crate for its
  regression, its bytes escaped (`b"\xd4\x87"`), which
  `ci/fuzz-regressions.tsv` names: the input's file among the results, the
  test as `<file>::<function>`, and what the input is. Its row stays, a
  task, saying so, until the test that table names is there -- its file
  is, and defines the function as a test, under `#[test]`; then the import
  says it is held, and the row goes.
- *Seeds.* Of each target's corpus on the router, the inputs of open rows
  first, each run through its target as a crash is: one that passes now
  closes its row as above. A text beyond ASCII is never a candidate, but
  is run through its target all the same: one that crashes it is a row
  and a find as any crash is. Of the inputs the committed corpus does not
  hold and can hold, the import takes those that add coverage over it, as
  fuzz/README.md's rule asks, by AFL's own minimisation as
  `afl-cmin.bash -e` makes it: the edges each reaches (`cargo afl
  showmap` in `afl-cmin`'s mode, `-Z`, counts left out, `-e`, each input
  run by a process of its own), against the edges of the committed
  corpus's files mapped alike, smallest first, each taken only where it
  reaches an edge the corpus and those taken before it do not. An edge is
  a new shape; the class of an edge's count, which AFL tells apart too,
  is how often, and would take 40,656 of the router's 49,755 new inputs
  (2026-12-22), its queue nearly whole, which fuzz/README.md refuses. An
  input that crashes or hangs the target has no map: it is set apart, and
  run as a crash is. `cargo afl cmin` itself is not used: the Python
  `afl-cmin` of AFL++ 4.40c, which it runs, finds no edge at all on most
  targets and sets every input apart as a crash (measured on the router's
  corpora, 2026-12-22). Each
  taken runs through the stage's measurement: within the budget, it joins
  named by the day it joined (`YYYY-MM-DD`, then `-2`, `-3`); past it, it
  stays out, said. How many of how many joined is said for each target.
  The same results imported again at the same revision change no table
  (at another, an open row is tried again there, and says so), and the
  corpora only
  where a target's coverage varies from run to run: `judge_journal_file`,
  a target removed since, reached 1983 to 1990 edges on one input over five runs, so that an
  input's edges, or those of the corpus it is held against, differ from
  one import to the next. The router's results of 2026-12-22, imported a
  second time, added 10 of the 34,755 inputs left, of six such targets.
  What the seeds cost: the 15,052 files that import added held 51.9 MB,
  and the `fuzz` stage's measurement of them, 13 more then, took 68.7 s of the clock on
  atomos-build8 (35.1 s of the processor, 30.9 s of the system), and of
  the whole corpus after it, 16,050 files, 55.3 s; AFL's `-t` stayed
  between 40 and 820 ms, the slowest seed 66.3 ms. The 238 of them in the
  corpora of `judge_journal_file`, `read_journal_file` and
  `read_verification_key` went with those targets, as an import at the
  newer revision would have left them out: 14,814 files, 44.3 MB, stay.
  The `replay` stage runs each once in stages 2 and 3: 16,059 inputs in
  69.4 and 76.2 s of the clock on atomos-build8 (2026-12-23), against 11.6
  and 12.7 s for the 1,245 without them -- about a minute a gate.
- *Survivors.* Each part's newest run whose baseline passed counts the
  instances of each mutation -- its file and its text, as cargo-mutants
  writes it -- that it tested, and a mutation's row sums the parts'
  counts. The code moves among the parts as it grows: an instance may count
  twice, in a part that ran before it moved and in one that ran after, until
  the first runs again; how many of a listed mutation survive is therefore
  no find and no figure -- no sum of it is held to fall -- and a mutation
  the table did not list is one: a new row is the find, and each row a
  task. A mutation a part
  tested and none found surviving goes. A row no part tested stays -- it
  may sit in a part not yet run again -- until every part has run since the
  revision it was found at: then no part holds the mutation, and the row
  goes. A survivor of code that is gone is no row, whichever run found it:
  its file is no longer the checkout's, or no longer names the function the
  mutation was made in, as cargo-mutants names it (`in Store::get`, or the
  function a body replacement replaces) -- runs at older revisions find
  such code. A run of the changed code alone is no part: what it tested,
  its part's next run tests again.
- *The jobs.* Each job's last good run -- a campaign that ran its time, a
  mutation run whose baseline passed -- and its newest run, with why.

**The tables.** Tracked in `ci/`, the first three written by the import
alone, the fourth by whoever writes a regression's unit test; each with its
kind and columns in its header, a row a line, a tab between two columns.
They are the interface the finds are read by. Two readers are to come, and
neither reads them yet: the dashboard (the coordinator's `gen.py`) and a
release's `outstanding` (01-cirust7). The rule that holds every list of
`ci/` to such a header (01-standardsdebt's C-LISTS-2) has not landed
either; until it does, the tables' own readers refuse a row out of form.

| Table | Columns |
| --- | --- |
| `ci/mutants-survived.tsv` | `path`, `mutation` (as cargo-mutants names it), `mutants` (how many instances the parts' newest runs found surviving; no figure), `at` (each `<line>:<column>`, a space between, at `revision`), `seen` (`YYYY-MM-DD`, the first day), `revision` |
| `ci/fuzz-crashes.tsv` | `target`, `input` (its file among the router's results, `crashes/<target>/<input>` or `corpus/<target>/<input>`), `seen` (`YYYY-MM-DD`), `revision` (where it was last tried), `says` (the panic -- its place and message -- the hang, or why the corpus cannot hold the input and which test is to hold it; at most 200 characters) |
| `ci/continuous-jobs.tsv` | `job` (`fuzzing`, `mutation`), `good` (`YYYY-MM-DDTHH:MM:SSZ` or `-`), `revision` (or `-`), `done` (or `-`), `newest` (`YYYY-MM-DDTHH:MM:SSZ` or `-`), `why` |
| `ci/fuzz-regressions.tsv` | `input` (its file among the router's results, as in `ci/fuzz-crashes.tsv`), `test` (`<file>::<function>`, the file from the repository's root), `why` (what the input is) |
