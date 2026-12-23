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
  input and join. And §5c: a text names no component atomos removed, a
  seed's neither -- the import asks the contract stage's own guard
  (`ci/stale-components.py`) once it wrote its seeds, and takes out again
  each it names, said (13 of the router's on 2026-12-22, configurations
  of what atomos removed in December). A crash fixed whose input the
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
  where a target's coverage varies from run to run: `judge_journal_file`
  reaches 1983 to 1990 edges on one input over five runs, so that an
  input's edges, or those of the corpus it is held against, differ from
  one import to the next. The router's results of 2026-12-22, imported a
  second time, added 10 of the 34,755 inputs left, of six such targets.
  What the seeds cost: the 15,052 files that import added hold 51.9 MB,
  and the `fuzz` stage's measurement of them, 13 more then, took 68.7 s of the clock on
  atomos-build8 (35.1 s of the processor, 30.9 s of the system), and of
  the whole corpus after it, 16,050 files, 55.3 s; AFL's `-t` stayed
  between 40 and 820 ms, the slowest seed 66.3 ms.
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
