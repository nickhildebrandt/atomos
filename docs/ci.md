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
cargo xtask fold rows docs/QUESTIONS.md        # a conflicted index merged row by row
cargo xtask fold check --onto HEAD~1 <commit>  # the stack after a block's commit was picked
cargo xtask bless atomos-calculator translations   # a test's goldens written, and listed
cargo xtask generate             # every file ci/generated.tsv names written again by its command
cargo xtask generate --check wayland   # one generator's files compared, nothing written
cargo xtask deadlines <history> <tier> <floor> <unmeasured> <counted>  # the deadline of each name on standard input
cargo xtask deadlines --replay <history>...  # stage histories replayed against the deadlines of the jobs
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
     the ledger: cores and memory measured on this machine,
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
before the script's part is deleted. Beside them run the driver's own jobs:
the lint stage's rules, read from the index in the driver's process; the
docbuild stage's doc tests, `cargo test --locked --doc --workspace`, a cargo
the driver starts itself; and the replay stage's one job, which builds the
fuzz targets and replays their corpora (below).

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

**The ledger.** A job starts, in the plan's order, where its cores and
memory fit beside the running ones, no other job is running test
programs -- the test runners of today each admit their programs by the
whole machine's load, and two side by side would each take the machine for
their own -- and no other job builds into its build directory. Two builds
into one directory would wait for each other on cargo's lock and overwrite
each other's programs, so the second waits in the ledger, its cores free
for another job; `--plan` says where each job builds. A stage whose own
checks run side by side -- the contract's, `checks_side_by_side` (decision
0144) -- runs them on the cores the ledger granted it, which the driver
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
of `ci/legacy.sh`, cargo, the fuzz targets the replay runs; the Git a job
of the driver's own process reads the index with is the driver's. A test of the driver stands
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
driver's own work on a thread, which cannot be ended safely, is given up
on and ends with the driver -- asked to end all the same, so that the
replay ends the program it waits for. A program a job started in a group of its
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
and `events.jsonl`, each job's start and end with its outcome; the newest
fifty runs are kept, the older removed as a run starts. A failure ends the
jobs still running, every job that ran is shown whole at the end, and the
failure names the command that runs it alone.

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

## Times, kept and judged

Each stage's time, each acceptance test's and each test step's are kept
under `$XDG_STATE_HOME/atomos-ci/<machine>/` (`~/.local/state` where it is
unset), outside the build directory that a sweep or `cargo clean` empties,
under the machine's host name -- a host renamed starts afresh -- and under
the tier that ran. The directory is the CI's own, made at `0700` before
any job runs; it is never in atomos's `$XDG_STATE_HOME/atomos/`, whose
key directory atomos refuses at any other mode (decision 0101, roadmap
M0.125). A time is held to what it took
before on the same machine in the same tier, in its logarithm: its level
the median of its last twenty passing runs, its spread a robust one never
below the machine's own; six spreads above and a minute over fails, three
is said, three runs in a row that agree move the level (Q-269, Q-286).
`cargo xtask judge --replay` judges a whole history as each run would have
been judged then.

## Trusting a run

- **The commit, not the working tree.** The rules in Rust read the files
  the index holds; a run after `git add -p` judges what will be committed.
  (Stages still in the script read the working tree until they are
  ported.)
- **Nothing to inspect is a failure.** A rule that reads no file fails,
  each rule on its own.
- **Every rule can fail.** Each conformance rule carries breakers -- trees
  that break it -- and passers; a registry test fails a rule with none, a
  breaker that passes, or a passer that fails.
- **No code the rule does not read.** §15.15's rule counts every file
  under a crate's `src/` as its code -- a module under `src/tests/` too;
  only `tests/`, `benches/` and `examples/` beside `src/` are tests -- and
  refuses what the compiler would take unread: a symbolic link in the
  index, an `include!` or a `#[path]` module of anything but the crates'
  own Rust it reads, a path a macro assembles from its variable after
  `std::`, a `process` module or a system-call crate, and every exec,
  fork, spawn and raw `syscall` of `libc`, `nix` and atomos's own
  system-call crates.
- **A change against its base.** The rules over a change (CONTRIBUTING
  §10, C-LISTS-1 and C-LISTS-2) read the index and the base's commit from
  Git's objects -- `ATOMOS_AFFECTED_BASE`, else where the branch parts
  from `develop` (a block's commits, or QA's stack), else `HEAD` with work
  staged in the index, else `HEAD~1` -- and the day of the run: a breach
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
  `ci/polls.tsv` and `ci/generated.tsv` among them) and of the
  documentation's links, the command lines, a fold's sides and locks, and
  a bless's list each have a fuzz target.
- **A wait is written on its event, never for a while** (C-TEST-44 and
  C-CODE-44, CONTRIBUTING §5d rule 44). clippy refuses
  `std::thread::sleep` in every crate; a pause the code keeps says why in
  its `expect`. A test's pause kept as a debt has its row in
  `ci/pauses.tsv` (C-TEST-44); a program's own poll kept as a debt has
  its row in `ci/polls.tsv` with its owner, whose roadmap row and last
  day it carries (C-CODE-44). Each conformance rule holds its list to the
  marked pauses both ways.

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

## Scheduled jobs

Some of the CI runs on a schedule rather than on a commit. Each is defined
once, here, by its command and its schedule -- what a systemd user timer
runs today, and what a GitLab or GitHub schedule would run tomorrow, the
same command at the same times:

| Job | Command | Schedule | Where |
| --- | --- | --- | --- |
| Fuzzing | `cargo xtask ci fuzz`, `ATOMOS_FUZZ_SECONDS` long, rebuilt at each new `develop` | always, one campaign after another | the router's VM |
| Mutation | `cargo xtask ci mutation`, `ATOMOS_MUTATION_SCOPE=all` | always, one round after another | the router's VM |
| Advisory snapshot | refreshes the local snapshot of the RustSec database that stages 1 and 2 judge against; a snapshot older than 24 hours fails them | daily (`OnCalendar=daily`, cron `0 3 * * *`) | every machine that runs stages 1 and 2 -- built with roadmap M0.83 |

A schedule is written as systemd writes it (`OnCalendar=`) and as cron
does, so that either kind of scheduler takes it as it is.
