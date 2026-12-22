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
before the script's part is deleted.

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
desktop. It is set in one place, the job environment the driver builds;
every job is a stage of `ci/legacy.sh` or the rules, which run in the
driver's own process and start no program. A test of the driver stands
in a listening system bus and holds that a job never reaches it. contract, clippy,
docbuild, affected, mechanism, flakes, effect and package build in cargo's
target directory; coverage, fuzz and mutation each in one of their own; the
rest build nothing. The release tier's coverage, which boots the machines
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
| contract, clippy, docbuild | 30 min | 1 h |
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
on and ends with the driver. A program a job started in a group of its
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
or after another job failed -- is cancelled; a job ended by any other
signal, the kernel's out-of-memory killer or a person's `kill`, failed. A
run in which a job was cancelled or never ran, with no signal and no
failure, does not pass.

**What a run leaves.** `target/ci/<run>/` holds the plan, each job's log
and `events.jsonl`, each job's start and end with its outcome; the newest
fifty runs are kept, the older removed as a run starts. A failure ends the
jobs still running, every job that ran is shown whole at the end, and the
failure names the command that runs it alone.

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
- **Nothing to inspect is a failure.** A rule that reads no file fails.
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
- **Every parser is fuzzed.** The history, the tool list, git's answers
  and the rules' reading of Rust each have a fuzz target.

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
