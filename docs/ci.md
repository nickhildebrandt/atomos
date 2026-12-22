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
under `$XDG_STATE_HOME/atomos/ci/<machine>/` (`~/.local/state` where it is
unset), outside the build directory that a sweep or `cargo clean` empties,
under the machine's host name -- a host renamed starts afresh -- and under
the tier that ran. A time is held to what it took
before on the same machine in the same tier, in its logarithm: its level
the median of its last twenty passing runs, its spread a robust one never
below the machine's own; six spreads above and a minute over fails, three
is said, three runs in a row that agree move the level (Q-269, Q-286).
`cargo xtask judge --replay` judges a whole history as each run would have
been judged then.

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
any mirror; HTTPS addresses go to their hosts. The project's own mirror, a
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

**The studio's operator.** The studio builds only with an administrator:
its router names a key and two passwords of the project's vault, and a
project an administrator pushes versions to has each networked machine say
where its updates come from. The bench operates each version's copy of it
as a person would the first time: an administrator made by `atomos admin
init`, with a key of the bench run's own -- made in the run's directory,
under a passphrase drawn for the run, removed when the run ends -- and then
`atomos validate` asked until it is content, each refusal answered by the
write or the vault entry it asks for. What the bench may write is data,
each write keyed by what its refusal says (`STUDIO_OPERATED` in
`crates/atomos-ci/src/bench/scenario.rs`): the three machines' `updates`,
the one administrator acknowledged, an acknowledgement nothing raises any
more taken out, the desks' unbuilt receiver acknowledged, the router's two
vault entries generated, and the desks' socket. A refusal nothing answers,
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

**What is not measured yet.** `office-test` waits for roadmap M8.4: the
gateway dials its provider with a password from a vault the TPM opens,
which `atomos test` opens no copy of, so that it stands no provider in front
of the gateway. It is listed in every run and said as not measured, never
as passed or left out; it changes no exit status, and is written to
`outstanding.tsv` with its row. Its own test
(`crates/atomos-config/tests/configurations.rs`) turns red once the
gateway's world carries a `vault` line, so that the entry cannot outlive
its reason.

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
  recipe built or taken from the cache, inside its step, timed where every
  module asks for one, `atomos_modulekit::facility::recipe`), `assemble`,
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
repository's rules hold each line's form (§10, `atomos-conformance`'s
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
`office-test`, until M8.4 -- as the release tier's outstanding stage says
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
  office gateway's test, which waits for the TPM vault (M8.4; the lobby's
  kiosk is tested in its place).
- **The keys** of the examples' machines are made by `openssl`, as `atomos
  init` makes them, not by atomos's own code: the CI's driver links neither
  the engine nor any C library (decision 0200), and a key the product
  refused would fail both versions' seeds, loudly.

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
- **Every parser is fuzzed.** The history, the tool list, git's answers,
  the rules' reading of Rust, the machine's files and the bench's timelines
  each have a fuzz target.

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
