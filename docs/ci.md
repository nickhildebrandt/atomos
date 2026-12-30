# The CI

atomos's continuous integration is one program of the workspace's own,
`cargo xtask`, its three stages the verbs `validate`, `test` and `publish`
([decision 0200](decisions/0200-the-ci-in-rust.md)). It
runs on any Debian 13 machine set up as [Building atomos](building.md#3-the-host)
says, the same way on a developer's machine and on a build VM: there is
no hosted CI, and no check lives anywhere but here
([CONTRIBUTING §10](../CONTRIBUTING.md#10-ci-and-quality-tooling)). This
page explains how a run is planned, how it shares the machine and how it
can be trusted; §10 is the rule.

## The commands

```sh
cargo xtask doctor               # what this machine lacks of ci/tools.tsv
cargo xtask setup                # ... installed; sudo only for what needs root
cargo xtask setup --for package  # ... only what the stages named need
cargo xtask test --first         # a change's first answer: its crates checked, their tests the nearest first
cargo xtask validate             # stage 1, the commit tier
cargo xtask test                 # stage 2, a finished block
cargo xtask test --after-landing # after a landing, on develop: what no single change decides
cargo xtask publish              # stage 3, everything
cargo xtask test --bound         # the seconds its jobs' deadlines add up to
cargo xtask test clippy docbuild # those stages alone
cargo xtask test --build-only clippy docbuild  # their builds made, nothing built run
cargo xtask test --dry-run       # what a run would do, nothing started
cargo xtask stage list           # the stages and the tiers that run each
cargo xtask publish --part 1/2 effect  # part 1 of 2 of the effect stage, on one machine
cargo xtask run verify RUN RUN   # the one exit code over every part's run
cargo xtask landing verify --tree TREE --onto COMMIT RUN...  # whether the runs prove the tree for the landing's tier
cargo xtask __overdue --onto COMMIT --lane NAME COMMIT  # whether a known red past its day holds the landing
cargo xtask history verify --tier release HISTORY   # the judge of times over a history
cargo xtask __coverage EXPORTS host  # a coverage run's exports judged against the lists
cargo xtask __job lint/rules     # a job of the driver's own, as a run starts it
cargo xtask validate times --history HISTORY --tier release --records PATH --phases FILE   # a run's times judged, the phase that grew named
cargo xtask __claims counted RECORDS 40   # the claims a run's machine tests judged, by kind
cargo xtask fold merge --kind rows docs/QUESTIONS.md   # a conflicted index merged row by row
cargo xtask validate fold --onto HEAD~1 COMMIT  # the stack after a block's commit was picked
cargo xtask validate fold --base develop HEAD  # a pin's translations held to its base's
cargo xtask build golden --package atomos-calculator --test translations   # a test's goldens written, and listed
cargo xtask build generated      # every file ci/generated.tsv names written again by its command
cargo xtask validate generated wayland   # one generator's files compared, nothing written
cargo xtask build generated --settled   # every generator run twice: the second run writes nothing, or fails naming what it wrote
cargo xtask build coverage-gaps  # ci/coverage-gaps.tsv written from what was measured
cargo xtask __after-landing run --repository CLONE --develop RECORD --spool SPOOL --into TARGET  # the after-landing tier on develop's newest move, its record kept
cargo xtask __after-landing bisect --repository CLONE --develop RECORD --spool SPOOL --into TARGET  # each red the tier queued, bisected, its revert prepared
cargo xtask __bisect TEST --good REVISION --bad REVISION --repository CLONE --develop RECORD --into TARGET  # the one bisect engine: a red's culprit over the landed batches
cargo xtask build binding atomos-pam  # a C library's binding written again from its headers; every one where none is named
cargo xtask __deadlines --history HISTORY --tier release --floor 60 --unmeasured 600 --counted ok  # the deadline of each name on standard input
cargo xtask deadline verify HISTORY...  # stage histories replayed against the deadlines of the jobs
cargo xtask history show HISTORY...  # stage 1's processor figure over the runs kept since its bound stepped
cargo xtask history add HISTORY --tier feature --tree TREE --elapsed 12.3 --result ok --name build  # a run the shell script timed, kept as a row of the history
cargo xtask validate declaration --package CRATE --memory FILE FILE  # each QEMU test's declared machines against the most its runs held
cargo xtask suite list           # every test in its suite and the stages that run it
cargo xtask __suites network atomos-modules  # a suite's targets, as the stages run them
cargo xtask setup corpora --tier release  # the pinned corpora -- the public test collections, the PDF gate's files of the tier -- laid in the host's store (~/.cache/atomos/corpora), its place said
cargo xtask build release --environment changed --into BUILDS main  # a rebuild, listed and attested
cargo xtask release verify FROM TO       # two builds of a commit compared byte for byte
cargo xtask __conservation RUN                # a coverage run's profiles settled: a function a process never left set aside, a torn profile set apart
cargo xtask __shares SHARES RUN               # the machines' records read off their shares
cargo xtask __selection measure --recording FILE --targets FILE --machine-bound FILE --run DIRECTORY --tools DIRECTORY --jobs 8 --within 600 --map FILE  # every test run alone: the per-test function map
cargo xtask __selection backtest --map FILE --blocks FILE --reach FILE --reds FILE  # lanes' changes chosen by it and by affected, compared
cargo xtask scenario verify --before CHECKOUT --candidate CHECKOUT --into DIRECTORY
                                 # builds and tests measured, two versions in turn
cargo xtask layout show --structure   # the move S into the domain folders: its map and checks
cargo xtask build layout --structure --into DIRECTORY  # ... written into a new tree, the checkout left as it is
cargo xtask validate layout --structure --before BEFORE --after AFTER  # two checkouts' metadata, tests and programs compared
cargo xtask layout why --structure FILE...  # files outside the repository rewritten by the move's map
cargo xtask build branch --branch BRANCH --onto MOVE --structure  # a branch begun before the move carried over it
```

`--strict` makes a skipped stage a failure. The exit code says the outcome,
each code one meaning ([decision 0424](decisions/0424-how-a-change-lands.md)
point 4): 0 everything ran and passed, 2 every job ran and every failure
was classified by its run (a test in quarantine failing sometimes), 4
something was skipped -- whatever else the run holds, a skip outranks a
classified failure --, 1 a stage failed or the machine lacks a tool, 3 a
usage error, `128 + n` the run ended by signal `n`. A stage of the shell
script, and a job of the driver's own run as `cargo xtask __job <id>`, still
tell the driver their skips by their own exit 2 and the file
`ATOMOS_CI_SKIPS`, between the driver and the job alone: no run of the
driver exits 2 for a skip. A job that passed short of all it does -- the
flakes stage its budget cut, rows that had no round -- says so in one line
in the file `ATOMOS_CI_NOTE` the driver hands every job: its row of the
summary reads "passed: " and that line, and its end in the run's events
carries it as `note`, so that nobody reads it as a whole pass. A note is no
skip and no failure: the run's exit is as it would be without it.

## The first answer

`cargo xtask test --first` gives a change its first answer in a minute or
a few, where stage 2 takes most of an hour -- measured on ten blocks
(roadmap M0.557), the first red under 75 s where a dozen crates are
affected and in 1.5 to 4 minutes where some 260 are, and all green in a
fifth to three fifths of stage 2's affected job's time: the work of a block
runs **edit, `cargo check -p <crate>`, `cargo xtask test --first`, stage 1,
stage 2, hand over**, on a person's machine as on a build VM
(`vm-run.sh <tree> -- cargo xtask test --first`). It is no stage and no
tier: a selection of what stage 2's affected tests run, in the order that
answers first, which judges nothing otherwise than stage 2, holds no rule,
list or table, and lands nothing (decision 0059's three stages stand as
they are).

1. The crates the change affects, by the affected stage's selection
   (`atomos_ci::affected`, which stage 2's tests job asks too) against the
   base stage 2 compares with -- `ATOMOS_AFFECTED_BASE`, or the driver's
   own -- each said with its distance from the change: 0 for a crate a
   changed path lies in, one more for each crate that uses one at a
   distance. Both read a change the same way: a renamed file counts at its
   old path as at its new (`git diff --no-renames`), so a test moved out of
   a crate selects that crate and every crate that uses it too.
2. `cargo check --locked` over them, their libraries, programs and tests,
   in stage 2's words; a crate that does not compile is the answer, its
   errors relayed, before any test runs.
3. Their libraries', programs' and integration tests, recorded as stage 2
   records them -- the same cargo command and the same revision stated
   (decision 0068), so the same build, which stage 2 then finds warm --
   and run side by side by the test programs' runner
   (decision 0144), the nearest first and the slowest first among equals,
   ending at the first program that ends red. The programs' order and
   deadlines are read from stage 2's histories of their times, the
   machine's and the tree's, and it writes neither: a first answer moves
   nothing that decides a landing. The oracle groups and the network's
   and the feature-gated suites stay stage 2's.
4. A red is judged as stage 2 judges it -- but what a program the red cut
   short said, which is none of its own end -- each failed test run again,
   broken told from flaky, a test the quarantine holds failing nothing but
   said -- and each red test said with the command that repeats it on the
   machine that ran it,
   `cargo xtask test --record <run> --only <test>`, with
   `--program <kind>/<name>` where its name is in several programs:
   the run is kept under `target/ci/<run>/` as every run of the driver is.
   Where every
   failure of the red that ended the run is one the quarantine holds, the
   programs it ended have not answered: every program runs again, to its
   end, as stage 2 runs them. A test program past its deadline is red, the
   test it was running named but with no command that repeats it:
   `cargo xtask test --record <run> --only <test>` finds a test by its result line, which a test that
   never ended did not write -- 01-repeatline's to give. The base's own
   build, which calls a red foreign, is stage 2's alone. A run that passed
   is judged by nothing, as stage 2's step that passed shows its job no
   program's output.

It ends with one verdict line, which names what to run next -- stage 2,
`cargo xtask test`, after a green one -- and exits as the
driver does: 0 green, 1 red, 2 green but for a test in quarantine or with
no test at all, 3 a usage error, 128 and the signal's number where one
ended it, at any step. What it cannot reach is stage 2's: reds
that other blocks share, the coverage of the change's lines, and the
stages that build no test of the change.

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
test programs -- and why it runs; `-n` (`--dry-run`) prints exactly this and starts
nothing, the same on every run with the same request on the same machine.
A stage not yet written in Rust is one job, `bash ci/legacy.sh <stage>`,
the shell script's stage as it always ran; the stages move into Rust slice
by slice (roadmap M0.79 to M0.89), each shown to find what the script found
before the script's part is deleted, and the script goes with the last
(slice CI-8, M0.89). Until then it only shrinks: the lint stage's rule over
a change C-LEGACY-1 fails a commit that leaves the script more lines, shell
functions or checks than the tree before it held, and one that writes it
again once it is deleted; C-LEGACY-2 fails one that adds a shell file under
`ci/`, or renames one there. Both judge the commits made since they were
laid. Beside them run the driver's own jobs.
Stage 1's are the driver's own since CI-3 (M0.82): `commit/messages` judges
the commit messages and the languages a change drops
(`atomos_conformance::commits`, read with git), `format/rustfmt` is
`cargo fmt -- --check` -- in the commit tier over the packages the
change touched since `develop` (below), elsewhere `--all` -- the `rules`
jobs of the stages `lint`, `unsafe` and `docs`
hold the index to the repository's rules, each stage its own set of them
-- `lint`'s and `deps`' since CI-5c (M0.86) also the rules of the
`contract` stage that read only the tree, the manifests read from the index
rather than by `cargo metadata` over the working tree --
`secrets/scan` reads the scope's files and every version its commits wrote,
and the `docs` stage's `style` job runs Vale over the manual. `lint/rules` runs its rules
on two threads, a core each: the rules that parse Rust on one, and those
that read a file's tokens or its text on whichever is free. Each file is
read once a run, when a rule first asks for it: its tokens lexed once,
into one flat reading every thread shares (`atomos_conformance::flat`),
and parsed once, from those same tokens, for the rules that parse; until
the parsing thread has run its rules, a file such a rule may read is its
own, so that it is never lexed twice (roadmap M0.524). Beside them it
reads and judges the change, and says what the rules took together and on
the clock (roadmap M0.576). Every other set's job runs on one, and reads
the same way.
Beside `lint/rules` runs `lint/selection`, in every tier of the stage: the affected
stage's reading of the crates (`atomos_ci::affected::readable`, the one
the selection makes) asked with no change of the files the index holds.
The selection reads every crate's sources whatever the change, and
refuses every selection on a tree where one crate names the repository's
root or climbs to it rather than naming the paths it reads (M0.27): after
cut 4 one such test on `develop` left the affected stage and every first
answer without an answer (2026-12-31). Each such place fails the job at
its file and line, in the stage 1 of the change that brings it (roadmap
M0.767, REQ-CI-6245).

**The packages a change touched.** In the commit tier `format/rustfmt`
judges only the packages the change touched since its base: the run's own
base, the one every comparing job takes (`ATOMOS_AFFECTED_BASE`), where the
gate names that very commit in `ATOMOS_GREEN_BASE` as one whose own stage 1
is recorded green -- it judged every package with the same tools -- and
otherwise the newest of the tree's ancestors that is a commit of `develop`
(`git merge-base HEAD develop`), which nothing lands on but through stage 1
(`atomos_ci::touched`, measurement 0220; the coordinator's ruling D-R30-1
(d)); the others stand on that base's verdict. A package is touched where a
file under its directory differs from the base -- added, changed, removed
or renamed -- or where a `#[path]` of its Rust reaches a file out of its
directory that differs, which rustfmt follows. Only a tree with a staged or
changed file is judged so -- a block's. A clean tree, HEAD as it stands, is
a commit judged -- a train's, a landing's tip, a contributor's -- and is
judged whole, by itself, with no variable a caller must remember. Every
package is judged too where the change touches a file the job reads for
every package -- the toolchain's pin, a configuration of rustfmt's out of
every package, and the job's own code -- and where there is no such base.
The workspace's manifest is read by the keys `cargo fmt` takes of it, compared
at the base and in the tree as the one reader of a manifest parses them: the
edition `[workspace.package]` gives its members, moved, judges every package,
and a package that enters the set by `members` or `exclude` is judged, whether
or not a file of its own changed; `[workspace.dependencies]`, `[profile.*]`,
`[workspace.lints]` and every other table move nothing rustfmt judges, and a
manifest the reader cannot read or refuses -- a `[patch.*]` among it -- or one
that is a package's own judges every package. Where such a change leaves
rustfmt nothing to judge, `cargo fmt` does not run, and `deps/graph`'s `cargo
metadata` is what holds that Cargo accepts every member's manifest and what it
inherits. `deps/shipped` stands on its base's verdict, judged against the same
base, where the change moved nothing that verdict rests on: the index's files
Cargo and the tools read with every Rust file's bytes taken as none -- so a
Rust file added or removed moves it, its contents do not -- every toolchain
file and configuration of Cargo's wherever it stands, cargo-deny's row of
`ci/tools.tsv`, and the job's own code: the driver's crate and every crate of
the workspace it links, found by their manifests; and it stands only on a base
whose own verdict of the job is known green -- the base recorded green, or
develop's merge base where the gate names it clear of an open red of the job
in `ATOMOS_SHIPPED_CLEAR` -- so that standing never hides a red develop's own
run has; on any other base every program is judged, saying why.
cargo-deny is handed an export whose Rust files are there but empty, and
`ci/deny-shipped.toml` is read by a typed reader of the tables the job knows,
so that its verdict rests on nothing else. `deps/deny`, `deps/deny-fuzz` and
`deps/audit` read the host's advisory snapshot, which moves apart from the
tree, and judge every run. `deps/machete` is planned in the feature and release
tiers alone, over the whole tree; in the commit tier C-DEPS-4 judges every key
of every manifest in its place, within stage 1's bound (decision 0200, amended
2026-12-30), reading no byte of the workspace's manifest. Asked by name in the
commit tier (`cargo xtask __job deps/machete`), it judges the packages a change
touched as rustfmt does, and every package where the change touches the
workspace's manifest, its version in `ci/tools.tsv` or its own code. The job's
log says first which of the two it was, against which base and why that one,
what the manifest moved, then how many packages it judged and how many stand on
the base's verdict. Stages 2 and 3, and every tier but the commit tier, judge
the whole tree. Since CI-5a (M0.84) the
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
stage holds every ignored oracle test to, and the groups that lay out the
pinned environment to the tests that ask it, both ways, as it holds
`ci/oracles-asked.tsv` to every test that asks it, an oracle or not
(C-ORACLES-2; below, "A test that asks the pinned environment, run by
name"); and
every package `ci/oracles/packages` names it holds pinned in the lock list
(C-ORACLES-1), one way: a package the lock pins that the list no longer
names it cannot see (roadmap M0.462). The docbuild stage's doc tests,
`cargo test --locked --doc --workspace`, are a cargo the driver starts
itself; the replay stage's one job builds the fuzz targets and replays
their corpora, and the fuzz stage's fuzzes them (below); and beside the contract stage's script,
`contract/cryptography` holds atomos-cryptography to be the one crate that
chooses cryptography (CONTRIBUTING §4) on what `cargo metadata` resolved
for both workspaces, and in the release tier alone `contract/toolchain`
holds the index's `rust-toolchain.toml` to the stable releases the
toolchain snapshot names (§2), since CI-5c (M0.86) -- once the intake's
rule makes the oldest release after the pin due, a week after the day it
came out (roadmap M24.9); the landing's `cargo xtask validate fold` holds
the same, and that the pin is no lower than the stack's; a block's stages
never judge it, so that a release day turns no block red (the
coordinator's rulings of 2026-12-23, archreview-r41 R41-7, and of
2026-12-24 11:50).
Every job is a program in a process group
of its own, the driver's own work among them -- the driver's own program,
`cargo xtask __job STAGE/NAME`, as the run's plan names the job -- so
that every job can be ended, and what every job spent of the processor is
its own (below, "Times, kept and judged").

**A line's findings.** Where the gate hands, in `ATOMOS_BASE_FINDINGS`, a
file of the findings the run's base's own recorded stage 1 holds -- its
first line `base <commit>` -- the rules that judge file by file say a
finding equal in file and text (the rule cited in it) to one the record
holds, as often as it holds it, as the base's (`BASE`), and leave it out of
the verdict; every other finding fails as before, a second copy of a base
finding among them. A record of any other commit than the run's base, or
one the job cannot read, is said and not taken (the coordinator's ruling
D-R42-1 (c), for the aosh line, whose findings are the line's with their
owner; `atomos_ci::rules::Recorded`).

**The machine, measured.** The driver reads the cores the scheduler gives
it and the memory `/proc/meminfo` and the cgroup's `memory.max` allow,
keeps four gigabytes back -- half of a small machine -- and plans within
the rest. A bound it cannot read is never taken for none: where its list
of groups names no group of the unified hierarchy (cgroup v1), or a group
of it cannot be read under `/sys/fs/cgroup` (a hybrid host, or a
hierarchy mounted elsewhere or nowhere), it refuses to plan, naming the
file it could not read. `CARGO_BUILD_JOBS` lowers the cores; `ATOMOS_CI_CORES` sets them.
No host name and no machine's size is written in the CI: a laptop of 8
cores and 16 GiB and a build VM of 64 cores and 128 GiB run the same stages,
side by side as far as each has room.

**One jobserver for the whole run.** The driver creates a GNU make
jobserver with a token per core, and every program it starts is told its
name. It is GNU make 4.4's named form alone: a named pipe, mode `0600`, in
a directory of the run's own, mode `0700`, in the run's directory under
`target/ci/`, named to each program by `CARGO_MAKEFLAGS`, `MAKEFLAGS` and
`MFLAGS` as `-j --jobserver-auth=fifo:PATH`
(`atomos_syscall_process::jobserver::Server`). No descriptor is handed
through an `exec`: make, ninja from 1.13, cargo and rustc open the pipe by
its path, and a recipe's build the engine runs finds it by the one path
its sandbox binds it at, which a pipe handed by its two descriptors does
not have -- the engine refuses one (roadmap M15.122). A run whose
directory's path holds a blank or is no UTF-8 is refused before any job:
no `MAKEFLAGS` could name its pipe to every program. The directory goes
with the pipe as the run ends, by any way the driver ends but a kill,
the signals it notes among them; after a kill it is left in the run's
directory, which goes with the run. A token is held by whoever read it
until it writes it back: a program killed while it holds tokens takes
them with it, and the run goes on with as many fewer, as under make. The
driver waits for its own on a thread that waits in a read of the pipe, in
turn with the cargos' waiting readers, rather than look at the pipe at its
tick, where a waiting cargo would always have taken the token first. A
running job holds one token, and its cargo draws more from the same pool
for its compilers; two builds side by side therefore share the cores rather
than each taking all of them -- the protocol make and cargo have used for
decades. The runner of the test programs (`cargo xtask __programs run`) draws
on the same pool: it starts a program only once it holds tokens for the
cores the machine's history measured that program to keep busy, and those
of every program of it still running, rounded up, beside the job's own
token -- as well as where the machine's runnable threads leave room for it
-- and gives back what it no longer needs (`atomos_ci::programs::pool`).
A job whose test harness runs on threads of its own -- the feature tier's
coverage, whose libtest runs each program, and the doc tests' rustdoc -- is
given as many threads as the cores the plan gives it (`RUST_TEST_THREADS`):
a quarter of the machine's and an eighth, two at the least, as many as
each kept busy in the runs of 2026-12-24. It holds one token, as every job
does: its threads are counted by the runner's floor of runnable threads,
not by tokens. Held as many tokens as threads, it waited for them with
those that had come idle, while the runner, which keeps a program's token
for the next one it starts, gave few back: in a run of 2026-12-24 the doc
tests waited 2,000 s, up to seven tokens unused. The stage tells the
runner to draw on the jobserver (`--jobserver environment`): one it cannot
draw on fails the step, never a silent admission by the machine's load
alone. So the test programs of several jobs never start into more than the
machine's cores beside the builds and the harnesses' threads, which is
what made a second
runner beside the first lose the desktop's window tests' races with their
timeouts (measurement 0133).

**The allotment.** A job starts, in the plan's order, where its cores and
memory fit beside the running ones, its token has come, no job that
admits its programs by the whole machine's load alone -- the acceptance
tests' machines, the package's witness, the README's way -- runs beside
another test job, and no other job builds into its build directory. Test
jobs whose programs share the jobserver's tokens run side by side: the
affected tests start as the run starts, beside coverage and the checks'
builds. Two builds into one directory would wait for each other on cargo's
lock and overwrite each other's programs, so the second waits in the
allotment, its cores free for another job; `--dry-run` says where each job
builds, and how its tests share the machine. A stage whose own checks run
side by side -- the contract's, `checks_side_by_side` (decision 0144) --
runs them on the cores the allotment granted it, which the driver tells it
in `ATOMOS_CI_JOB_CORES`: one budget for the stages and their checks, never
a second scheduler beside the driver's.

**A job that reads what another built starts once that one passed.** A
build directory is held by one job at a time for its whole run, so a check
that builds nothing but reads what a build wrote is a job of its own, with
no build directory, rather than a step of the build's job that holds the
directory while nothing is compiled. It names the job of its stage whose
work it reads; the plan orders it after that job and says so (`once
docbuild/manual passed`), and the run starts it only once that job passed
-- what it reads is then this run's, whatever an earlier run left there --
and never where that job failed, was skipped, ended or was not run: it is
then not run, and where the run keeps going, said so. Asked alone, by
`cargo xtask __job`, it reads whatever is there, as the plan's line says:
ask its stage, whose run orders the two. The docbuild stage's manual is
such a pair: `docbuild/manual` draws the diagrams and builds and checks
the manual in the target directory; `docbuild/manual-browser` (Chromium)
and `docbuild/manual-style` (Vale over the generated pages), which build
nothing, then run beside the builds after it -- 343 s of a run's docbuild
in which the target directory was held and nothing compiled
(buildspeed-r29) -- and `docbuild/website` builds the website in the
target directory in its turn (roadmap M0.344; decision 0200 as amended
2027-01-01). Where the manual's check fails, the three are not run: the
pages Vale would read may be an earlier build's, which the single job read
as they lay.

**No test reaches the machine's system bus.** Every job is given
`DBUS_SYSTEM_BUS_ADDRESS` at an address where nothing listens, over
whatever the driver was started with (CONTRIBUTING §7), and every program
the job starts -- cargo, each test, what a test starts -- inherits it: a
test that asks the machine's systemd or polkit as an unprivileged user is
refused at once rather than putting polkit's password prompt on the
desktop. It is set in one place, the job environment the driver builds,
which every program a job starts for its work is started with -- a stage
of `ci/legacy.sh`, cargo (rustfmt among it), the fuzz targets the replay
runs; the Git and Vale a job of the driver's own process starts
are the driver's, and ask no bus. A test of the driver stands in a
listening system bus and holds that a job never reaches it. contract,
clippy's workspace pass, docbuild, effect and package build in cargo's
target directory; affected, mechanism and the release tier's flakes the
test programs in `target/tests`, stage 2's flakes in `target/flakes`,
clippy's pass over the compositor's protocol code in
`target/clippy-panics`, the rustdoc stage in `target/rustdoc-edited`, each
of which the driver hands them as `CARGO_TARGET_DIR`; coverage (`target/llvm-cov-continuous`), replay
(`fuzz/target`, where fuzz builds plain the targets that saved a crash)
and fuzz (`fuzz/target-afl`) each in one of their own,
and mutation in a copy of the checkout for each three cores under
`/var/tmp`; the rest build nothing. The plan names every directory a stage
builds in. The release tier's coverage, which boots the machines of
`ci/coverage-machines.tsv`, and the release tier's flakes stage, 42 rounds
over every crate, each take the whole machine, as the acceptance tests do.
Stage 2's flakes job runs beside affected and coverage (archreview-r93
R93-8, REQ-CI-6111): it holds one core of the plan, and its rounds start a
program by the one admission the runner of the test steps starts its
programs by -- only where the machine's room, its runnable threads
counted, admits it, and once they hold the run's jobserver's tokens for
the cores the machine's history measured that program to keep busy;
before, it waited for affected to end, reserved the whole machine and kept
6.5 of its cores busy. The driver tells every job it draws on the run's
jobserver (`ATOMOS_CI_JOBSERVER`), and a flakes job so told that finds none
named refuses to go rather than admit its programs by their count; only
one started outside a run does that. It repeats only the tests the change
adds or edits, which alone can become unsteady by this change
(REQ-CI-6110, CONTRIBUTING §10); every test of every crate is stage 3's
rounds. Only a program's whole runs count: the run says how often the
change's tests ran, and rules out no failure rate for their programs, and
the kept count is given no run of a program handed its tests by name.
Its build is a directory of its own because affected's steps build a
crate's binaries again in `target/tests`, which a round's integration test
would start by `CARGO_BIN_EXE_<name>` while they are replaced. Its cost,
measured on 2026-12-28 over the block stage2order's own change (71 tests
of six programs of four crates, on one build VM at a load of 2.3 a core):
6.0 GB on disk, its build 40 s cold and 0 to 8 s warm; the directory is
swept with the rest of `target/`, under its limit. A build has a directory of its own where it is a
configuration of its own -- flags or lints cargo writes into every crate's
fingerprint, so that two in one directory would each build everything
again after the other: clippy's pass over the product's code
(`target/clippy-product`), its pass over the fuzz workspace with AFL's
`--cfg fuzzing` (`target/clippy-fuzz`) and its job over the compositor's
protocol code (`target/clippy-panics`) -- or where it is the test programs',
which no other stage reads and which waited for the checks' builds before
every test (stage2order, roadmap M0.344: on 2026-12-24 the affected tests
started at 880 s of a 2,515 s run in the median), or where its selection
would hold the target directory before the stages that need it, as the
rustdoc stage's packages a change edits would (`target/rustdoc-edited`). The job over the
compositor's protocol code is handed its directory as `CARGO_TARGET_DIR`:
in `target/` its lints, `-D clippy::indexing_slicing -D clippy::panic`,
made the workspace's pass check 302 crates again in every warm stage 2,
472 processor seconds (buildspeed-r3, 2026-12-29). It holds a gibibyte,
the most its group held in a first check being 0.75 GiB, and no lock on
`target/`, so it runs beside the contract's build and is done long before
the script's passes start after it; in a run without the contract and
without `--keep-going`, a failure of the script's passes during its first
check in a new directory ends that check, and the stage is then kept in no
history. A second directory is never given only to spare a wait: that
would be a second build of everything. Each job that runs tests runs them
in places of its own: a temporary directory and a home below the run's
temporary directory, and a directory under `/dev/shm` its tests make
their shallow ones in (`ATOMOS_TEST_SHALLOW`, "The temporary directory"
below), removed as it ends, its toolchain and crate registry where the run
keeps them -- the affected tests and coverage run the same tests at once,
and must not meet in a socket, a lock or a configuration file a test
chose. One job always runs, so one larger than the machine runs alone.

**Supervision.** Every program the CI starts is started by one module,
`atomos_ci::process` (CONTRIBUTING §15.15): in a process group of its own,
standard input closed, `LC_ALL=C.UTF-8` and `TZ=UTC` over the caller's
locale, without the variables `cargo run` set for the driver and its
`LD_LIBRARY_PATH`, mask `022`, a soft limit of 1024 open descriptors, its
output to its job's log, and a deadline after which its group is sent TERM
and then KILL. The soft limit is 1024 because that is the one a program on
the machine starts with -- systemd's default for every service,
`DefaultLimitNOFILE=1024:524288` -- and `select(2)`'s `FD_SETSIZE`: a test
is judged under the limit the product meets, whatever limit the run was
started under (the gate's wrapper gives 524288, a unit or a shell 1024), so
that a gate, the release lane and a run by hand judge alike. The hard limit
is left as it is, and a test that holds more descriptors raises its own
soft limit to it (`atomos_testkit::descriptors::room_for`); where the hard
limit is below 1024, the soft limit is the hard one. A program's end is learnt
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
its two bounds, sized from what the stages took on the build hosts
([measurement 0194](measurements/0194-stage-durations-and-the-bounds-of-a-job.md)):

| Stages | Floor | Never measured |
|---|---|---|
| commit, format, lint, secrets, docs, outstanding | 5 min | 30 min |
| unsafe, deps | 15 min | 30 min |
| rustdoc, contract, clippy, docbuild, replay, models | 30 min | 1 h |
| package | 30 min | 2 h |
| readme | 1 h | 2 h |
| coverage | 1 h 15 min | 2 h |
| affected, mechanism | 2 h | 4 h |
| flakes | 1 h | 8 h, times the rounds asked over the default 42 |
| mutation | 2 h | 13 h |
| effect, measurements | 9 h | 10 h |
| bench | 12 h, as no run of it was measured yet: twice measurement 0191's six hours | 1 day |
| fuzz | 30 min and the campaign | 1 h and the campaign |
| candidate | 3 h | 6 h |

A floor is about twice the slowest passing run measured on any build
host, so that a slow run after five fast ones is not ended. Where a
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
`ATOMOS_FLAKES_ROUNDS`, the release tier under a candidate by
`ATOMOS_CANDIDATE_TIER=release` (12 h, a day where never measured). The
mutation stage's cargo-mutants holds a bound of its own, an hour for a
block's change and twelve for the whole core, and the stage's deadline is
the backstop behind it; every crate's mutants are the continuous job's,
in no stage ("Mutation" below). Past its deadline a job's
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
(`cargo xtask __deadlines`). Whether the bounds still fit is checked by
replaying the machines' stage histories against them,
`cargo xtask deadline verify`, given the histories' `stages.tsv`: what each history's
deadlines would have ended, and the least room each stage's passing runs
had; it fails where one of them would have been ended.

**No job outlives the run.** The process `cargo xtask validate`, `test` or
`publish` starts is the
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

**No job runs among a person's apps.** A program that tells an app by its
unit (decision 0227) refuses a process in `app.slice` that runs as no
app's -- and a terminal's shell, and so a run started in it, lies there.
Where the reaper finds its own group among the apps, it starts the driver
in a transient scope of the person's service manager in a slice of the
run's own, `systemd-run --user --scope --slice=atomos-ci.slice`, which
becomes the driver; every job's scope lies in the slice the driver runs in
(`--slice-inherit`). A gate or the release lane, started elsewhere, starts
its driver as it is. With the soft limit above and the temporary directory
below, this is what the run sets up for every test, in one place, so that
a gate, the release lane and a run by hand judge alike.

**The temporary directory.** The run's temporary directory is the
caller's `TMPDIR`, or `/tmp`; the run says it as it starts, with the file
system it lies on (`the run's temporary files: /tmp, on tmpfs`), and its
own programs make their files there, and so does a job that runs no
tests. **Each test job's** is one of its own in it, `cXXXXXX/t`, ten bytes
deeper, beside its home -- said once as the run starts (`each test job's
temporary files and home: a directory of its own in /tmp, on tmpfs, ...`)
-- never in the checkout, where Git and Cargo, asked in a directory a test
made there, would find the checkout's repository and workspace above it,
and removed as the job's outcome is final, however it ended: passed,
failed, killed at its deadline or with the run. Beside it each test job
has a directory of its own under `/dev/shm`, handed as
`ATOMOS_TEST_SHALLOW` and removed alike -- its owner's to list and any
user's to pass, as a test whose parties run as other users needs -- in
which its tests make their shallow directories for a socket reached by
its path (`atomos_testkit::shallow`, CONTRIBUTING §5d rule 31,
archreview-r104 R104-4): an address holds 107 bytes, and the run's
temporary directory lies as deep as the host lays it. A program a stage
starts that binds its own sockets in its temporary directory is handed a
shallow one: the doc build's Chromium (`ci/manual-layout.py`) keeps its
profile and its `TMPDIR` in `ATOMOS_TEST_SHALLOW`'s directory where the
job has one, and in `/dev/shm` itself where it has none. A test that makes its files in its temporary directory holds on
every file system the product runs on -- an answer two file systems give
differently is read by one function with both in its table -- and a red
found on one file system is placed by the note.

**How a job came out.** A job the driver ended -- on a signal to the run,
or after another job failed -- is cancelled; the replay, a job of the
driver's own process, is asked to end by a flag its waits for cargo and for
the targets watch, ends the group of the program it waits for, and says it
was cancelled; a job ended by any other
signal, the kernel's out-of-memory killer or a person's `kill`, failed. A
run in which a job was cancelled or never ran, with no signal and no
failure, does not pass.

**What a run leaves.** `target/ci/<run>/`, named by when the run started
-- `<seconds>.<nanoseconds>-<process>`, the seconds since the epoch, the
nanoseconds into that second and the driver's process ID -- and said by
the run, whole from `/`, before any job
(`note: the run's directory: ...`), holds the plan, each job's log and
`events.jsonl`, each job's start and end with its outcome, in
`atomos-pictures/<process>/` the pictures of every window test's
comparison that failed -- the picture drawn, its reference and where they
differ ([CONTRIBUTING §5d rule 32](../CONTRIBUTING.md)) --, and each
failing case a property test kept during the run, by its file, which the
run's output says too (CONTRIBUTING §5d rule 51) -- and each place under
`crates/` the run could not read for them, which fails the run once every
job's outcome is shown; and in `concordance/` what every image the run's
acceptance tests built themselves carries (not yet those `atomos test`
builds of a configuration itself: roadmap M15.130), a file each, which
every later build of the run is held to, one build of each thing they
share (decision 0318, `atomos_concordance`); every job is given the
directory, whole from `/` too, as `ATOMOS_CI_RUN`. The newest fifty runs
are kept, the older removed as a run starts, ordered by the clock alone:
a process ID tells no order, since the kernel hands them out again from
the bottom past `pid_max`. Whatever reads a run takes its directory by
what the run said (`atomos_ci::run::found`), never as the newest name. An
entry there that is no run's is named in a note and left to its owner. A
failure ends the jobs still running, every job that ran is shown whole at
the end, and the failure names the command that runs it alone.
`--keep-going` ends no job on another's failure: every job runs to its
end, every failure is said at the end, and the run still fails -- the one
way to a whole verdict, so that a run of the feature tier, stage 2, a
lane's as a landing's, keeps going whether asked or not (archreview-r48
R48-5, the coordinator, 2026-12-24 07:05); the plan's jobs depend on none
of each other, so no job is left unrun by another's failure.

**A run that builds alone** (`cargo xtask test --build-only <stage>...`,
roadmap M0.817): each job of the stages named makes the builds its stage
makes -- in the stage's own directories, with its own arguments and
features -- and runs nothing it built, so that a later run of those
stages at the same path finds its builds made: the seed a build machine
keeps of develop's target, at the one path its gates see. The driver says
what each job does then, never a list written beside it
(`atomos_ci::building::Building`): clippy's passes, rustdoc and the
sanitizers' targets are builds by nature and run as they are, the last
where the run's base says a change touches them; the affected stage's
test programs are built for every crate, recorded and not run, of which a
change's run builds those its crates reach, with the features they ask
together; the replay's fuzz targets are built and no input replayed; the
doc tests are listed, not run (`-- --list`: cargo refuses `--no-run`
beside `--doc`); the documentation's test programs are built with
`--no-run`; the CLI the examples are read by, every program a release
ships that says its version -- together, and each alone as its `cargo
run` builds it -- and the manual's program are built, and the manual's
diagrams drawn into the target directory, and nothing asked of any of
them. A job that builds nothing -- the repository's rules, the commit
messages, rustfmt, the secrets scan, Vale, what cargo resolved, the
revision's cases -- is left out, and the plan names it; a stage all of
whose jobs build nothing is refused, and so is a stage one of whose jobs
builds only where its checks run -- every stage of `ci/legacy.sh` but
clippy's, the dependencies' tools, the bindings' generator, the budgets,
mutation -- naming the job, rather than built in part. The run names its
stages and no tier -- beside `--part`, `--first`, `--after-landing`,
`--record` or the commit stage's input it is refused -- and `validate`
and `publish` take no `--build-only`: it behaves as the commit tier's run, which proves
nothing of a landing's, its times are kept under no tier, where no gate's
judge reads them, and no stage of it is run again for its time. Each job
it stops after its builds is told so by `ATOMOS_CI_BUILD_ONLY=1`, which
the driver hands it itself; the variable in a caller's environment is
handed to no job, so that no shell turns a gate's tests into builds that
pass.

**Each test program is an event of the run** (archreview-r76 R76-10): the
tests job writes, for every program of every step, green or red, a line
`{"event":"program","job":...,"program":...,"crate":...,"target":...,
"tests":...,"outcome":...,"seconds":...,"processor":...}` into the run's
`events.jsonl` -- its file, its crate, its target, the tests its harness's
summaries counted, `ok`, `failed`, `hung`, `ended` or `unstarted`, the
seconds it ran and the seconds of the processor its processes spent -- so
that the slowest programs of a green run are read from its evidence.

**A test program that leaves a process running fails its step**
(CONTRIBUTING §5d rule 50, REQ-CI-672; decision 0144, amended
2026-12-24). Each program of the test steps, and of the flakes stage, is
started through the driver's stage, `cargo xtask __programs enter`, which
is the reaper of everything the program leaves: a child not waited for, a
double fork's grandchild, a daemon in a session of its own. As the
program ends, each process still running is named on the step's log, one
line each -- `the program left a process running as it ended, ended now:
sleep (4242: sleep 1200)`, its name, ID and command line -- killed with
its group and reaped, and so is what it started in turn. The step's
status is then the program's own where it failed, and **125** where it
passed; a program a signal ended reads as 128 and the signal's number --
`ended with status 139` is a `SIGSEGV`, `137` a `SIGKILL` -- with the line
`the program was ended by SIGSEGV`; a negative status is the stage's own
death by that signal. 126 is a program the stage could not start, and
says why. Such a failure names no test, so it is `unnamed`: a test that
leaves a process on purpose is mended, never quarantined.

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
`cargo xtask __verdict`, started as the job's program ends, writing what the
run reads of it -- whether the stage's log found something, and the tests
in quarantine it said -- and what a reader of a red run reads of it -- the
tests whose failure fails the job, `failed`, each by its `crate`, `program`
and `test` (none for a program that failed naming no test, or with its run
unfinished) and `unrepeated`, why it was not run again where it could not
be, as a keyword -- `check`, `property`, `unrecorded`, `unlisted`,
`beyond`, `spent` -- or null: every failure of its program's own run but
one judged quarantined, and nothing more of the test
-- beside the job's log (`<job>.verdict.json`),
held to what is left of the job's deadline and ended with its group, what
its repetitions spend of the processor counted as the job's; a judging
that fails, or writes no verdict that reads, fails its job.
Every test that failed -- the first eight of a job -- is run again, alone,
four times more, within a quarter of the job's deadline from its program's
end (`JUDGING_SHARE`: one it ends among keeps the runs it had), each
repetition's time recorded
(`repeated_for`), under the start cargo gave its program, which
`ci/legacy.sh` keeps in the run's `programs/` -- its own name exactly,
ignored or not, in libtest's own format; a repetition passes only where
libtest says the test passed.
Which failures are the program's own the log's frames say, as libtest
writes them, never its program's `--list`: a run that opens with `running
<n> test(s)` inside the program's own, until its `test result:`, is a
child's the test started -- a cargo, a driver -- and so is what a failed
test printed after its heading among the run's failures (`---- <name>
stdout ----`, libtest-mimic's `---- <name> ----`); neither is read as a
test of the program. A name is read bare, without libtest's padding and its
` - should panic`, ` - compile fail` and ` - compile`. The runner's own
lines close every frame; a program whose run is still open at its
failure's line -- a child's run left open, or its own cut short -- names
the failures its own run listed last (`failures:` and the names under it,
before its `test result:`; where more than one run's end after the last
test said could be its own, every one of them) and stands `unnamed`
beside them. The listing
says only whether a failure can be run again by its name: one that
cannot -- a check libtest does not name (`check`), a property's failure,
whose input a run by its name draws anew (`property`), its program's start
not kept (`unrecorded`), its name not in the listing (`unlisted`), beyond
the first eight (`beyond`), the share spent first (`spent`) -- is
`unrepeated`, with that reason, and fails its job as a broken test does.
The repetitions classify and turn nothing green: failing every time it is
`broken`, sometimes
`flaky`, and a program that failed without naming a test, or with its run
unfinished, is `unnamed`, a class of its own. A flaky test `ci/quarantine.tsv` holds in force -- its
row naming it by the lists' one identity,
`<crate>/<lib|bin|test>/<target>/<full name>`, the program's target as the
runner recorded it from cargo's artifact messages -- every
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
exits 2, never 0 (1 with `--strict`; 4 where a check was also skipped). A test in quarantine that passed is
run as often all the same, and its every outcome counted: failing in its
repetitions, it leaves a job whose stage found nothing quarantined too, never
passed; a job that failed with nothing found stays failed; a job that
passed but for an allowed skip comes out quarantined, each skip kept a
skip beside its test -- the job's events name its classified tests
(`classified`) and its skips (`skips`) apart, and the run exits 4.
`cargo xtask test --record RUN --only TEST` (with `--program KIND/NAME`,
`--times COUNT`, and `--condition ROW` with `--seed SEED`) runs a test
of a run's record again as its stage ran it -- its program
whole, its sibling tests beside it, as cargo started it in that run, under
the run's mask -- and reads the test's own result line; 300 passes in a
row mend a test in quarantine, and the summary says that the stage's load
is no part of what it reproduces. `--condition` runs it under a row of the
flakes stage's conditions, as that stage's round did -- `--seed` the seed
the failure said its row drew from -- and the flakes stage keeps what the
rerun reads of each test it failed in the run's `flakes-rerun/`, apart
from the runner's starts and the jobs' logs, which the run's own judging
reads: each rerun line its failure prints works for a run of that stage
alone, and no judging takes the rounds' start for cargo's. The starved row is run again by the stage's own
variables, which its line says.

## What stops a landing

CONTRIBUTING §10 ("What stops a landing") is the rule, by the owner's
decisions of 2026-12-25 ([decision
0358](decisions/0358-what-stops-a-landing.md)), amended by [decision
0424](decisions/0424-how-a-change-lands.md) on 2026-12-28; this is how
the driver holds it.

**One verdict, on the exact tree** (decision 0424 point 1). Every run of
the driver opens its `events.jsonl` with what it is, closes it with its
tree read again once every job has ended, and ends it with the status it
exited with:

```text
{"event":"opened","tree":"<git's name>","tier":"feature","whole":true,
 "revision":"<commit>[-dirty]","machine":{"cores":64,"memory":...,"key":"<host>"},
 "strict":false,"jobs":["commit/messages", ...],"planned":["commit/messages", ...]}
... {"event":"started"|"ended",...} ...    an end names its "skips" and its "classified" tests
{"event":"closed","tree":"<git's name>"}    or {"event":"closed","why":"..."}
{"event":"exited","status":0}               the run's own exit code, last
```

The tree is what `git add --all` and `git write-tree` would name of the
working directory (`ATOMOS_CI_TREE`): of a clean checkout of a commit `c`,
what `git rev-parse c^{tree}` says. `"planned"` is the jobs the run's tier
plans for a whole run on its machine, as the run's own driver plans them.
A part's run adds `"part"` and `"of"`; a run whose stage was handed
arguments adds `"arguments"`, and one handed inputs (`cargo xtask stage list` names them)
adds `"inputs"`, each with its value. `"base"` is the commit, in full,
its checks judged the change against (`ATOMOS_AFFECTED_BASE`, or where
the branch parted from develop, or the last commit's change). The status weighs in what no job's
end says: a run's times, a second run of a slow stage (whose own events
lie in `again/`), a case its property tests kept that could not be read, a
skip where it is strict, and a signal.
`cargo xtask landing verify --tree TREE --onto COMMIT RUN...`, asked in
the repository whose history holds `COMMIT` -- the commit, in full, the tree
lands onto, develop's -- reads the runs' evidence --
a run's directory, or the directory `vm-gate.sh` brings a gate's evidence
home to, which holds one run -- and judges (`atomos_ci::landing`):

- every run opened, closed on the tree it opened on, exited 0, 2 or 4,
  and ended every job it planned; each run is named once;
- every run ran `TREE`, in the feature tier; stages named alone
  (`test <stage>...`) run in no tier, and a whole run's jobs are the
  tier's plan on its machine;
- no run was narrowed: no stage handed arguments (`commit <range>`), no
  input that can make a check do less than its tier's run
  (`atomos_ci::landing::NARROWING`: the flakes stage's programs, rounds and
  rows, the property tests' cases, the fuzz seconds, the mutants'
  scope, shares and second tries);
- the jobs the runs of `TREE` in the tier ended, put together, cover
  the feature tier's own plan (`plan::plan`, what `cargo xtask test --dry-run`
  says) on every machine they name, as the runs record it -- the plan of
  the tree's own driver, never of whatever build judges, and never a list
  written by hand: parts are `test <stages>`; runs on one
  machine that record two plans are a red;
- every run judged its change against `COMMIT` or a commit before it,
  never against one the landing brings: a checkout without develop judges
  only its last commit, and the commits before it would land unjudged;
- runs that are parts of a stage are one division of it, each part once,
  and their images one build of what they share, each part's record of
  them named and whole beside its events (decision 0318, below, "The
  verdict");
- a job two runs ended -- in the same part, where they ran parts -- is
  accepted by both or by neither: passed, or failed by classified failures
  alone, is accepted, as either lands; a listed chance red in one run
  beside a pass in another is no disagreement;
- each job passed, or failed by failures its run classified alone, each
  named; a skip is a check that did not run, and a red.

It exits 0 where the runs prove the tree, 2 where they prove it with every
failure classified, each named, and 1 where they do not, each red named --
what is missing among them; 3 is a usage error. A landing moves develop on
0 or 2 alone (the coordinator's LP-1 and LP-2 of 2026-12-27).

`cargo xtask __overdue --onto COMMIT COMMIT`, with `--lane NAME` where the
landing is a lane's, judges the known reds' last days at the landing, the
one place they are judged (decision 0424 points 3 and 5;
`atomos_ci::landing::past`), a hidden command, as the start set's script
calls it: no stage reads a row's day -- C-LISTS-1 holds only that a row's
`until:` is a day of the calendar within its seven days, and a run honours
a flaky row past its day as before it. Each row of `ci/quarantine.tsv` of
the commit `--onto` names, of either kind, past its last day, holds the
landing -- every commit from that commit to the candidate, the operand,
laid on it -- where the landing changes its test program's own crate: a
file of the crate's directory, its sources, its manifest or its tests,
never a crate that depends on it. It never holds its owner's mend: the
landing of the lane its `owner:` names, which the landing says (`--lane
NAME`); a landing of another lane, or of none, is held whether or not it
takes the row out of the list. Nor a revert: a commit whose message names
a commit of the history it lands onto that it reverts (`This reverts
commit <object name>.`), that commit no revert itself, and whose change is
that one's inverse, as Git's patch identity says without context lines,
changes nothing here. A row naming a job of the driver's
(`<stage>/<job>/<crate>`) holds by the crate it names; one of the whole
workspace (`<stage>/<job>`) by the file or directory its `measures:`
names, a path from the repository's root that C-QUARANTINE-1 holds to
every path of the index, by name, and by nothing else. It exits 0 where no
row holds the landing, 1 where one does -- each named with its last day,
its owner and the crate or files the landing changes, with the commits
that change it -- or where the landing cannot be judged, and 3 on a usage
error. Every other row past its last day is named too, with why it holds
the landing not.

```text
  stage 2, a landing                     after it, on develop
  ------------------                     --------------------
  coverage: the lines the change         coverage: the whole tree, held
  adds or alters against its base,       to the lists (stage 3, and the
  each covered or granted                job `coverage` every 24 hours)
          |                                       |
  times: twice the level in a            a loss: named by its file, an
  second run of the same tree,           owner, mended within a day
  said (a red by function where
  the change alone brings it, 0424)
          |
  reds: a listed test, proven on
  the base, run again, named: exit 2
          |
  the landing's verdict over the
  runs of the tree: 0 or 2 lands
```

**Coverage** (`atomos_ci::coverage`, `cargo xtask __coverage`, which the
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
the after-landing tier's run as a loss where a machine's line or a test's timing was
missing. A source of the change no program held is named; a measure that
names no file at all fails. A change that deletes or narrows a test so
loses the lines it no longer reaches unseen at its landing: they are no
lines of its own, and the after-landing tier's run finds them after the landing. In the
release tier, and where the stage is named alone, the scope is the whole
tree, as before: each file's uncovered lines held to its row, a loss
failing with its file named, a row short by fewer said -- a gain is no
loss -- and lowered from that run's measure by `ATOMOS_COVERAGE_GAPS=write`.
`ATOMOS_COVERAGE_SCOPE=change|whole` names either. The lists are held in
both scopes -- each there and read whole, the core naming a file at
least, no core path on a list, no file on two, no row of the exceptions or
the machines naming no file -- and
`ATOMOS_COVERAGE_GAPS=write` writes the gaps' list from a whole measure.

**Regions of critical code** (`atomos_ci::coverage::regions`; CONTRIBUTING
§7a rule 11, roadmap M0.132). Where the run hands its llvm-cov JSON
export (`cargo llvm-cov report --json`, its functions kept) in
`ATOMOS_COVERAGE_REGIONS`, every file the table of levels of
`docs/specification/README.md` rates critical is held to every region the
lines cannot see. That is a code region no test ran, taken once over every
instance of its function and run where any instance ran it, that begins on
a line the line measure holds and of whose span no measured line is
unreached: a `?`'s error, an operand of `&&` or `||`, a match arm on a line
that runs. A region on an unreached line is that line's, judged by the
line measure and its lists. A landing fails each such region that begins
on a line of its own, named by its span, and no row grants it. A landing
holds each file at the higher of its base's level and its own, so that a
change that lowers a file's level is held to the level it lowers it from.
A level follows the file across a move: a file the landing renames or
moves (Git's rename detection) is held at the higher of its new path's
level and its old path's level at the base, however the old path was
levelled -- by its own row or a directory's. Git pairs the move only once
the new path is tracked, staged or committed, as it is in a landing; a
file moved and not yet added reads as one removed and one new.
A critical file whose lines the run measured and of which the export
holds no region fails where it is judged -- the whole tree's, or one the
landing touches: the export does not cover it (another checkout, some
crates alone, another run), and its regions would pass unread. The whole
tree holds each critical file to its row of `ci/coverage-regions.tsv`,
the regions it may keep unrun, which only falls. A loss fails, a gain is
said, and a row of a file not measured or not critical fails.
`ATOMOS_COVERAGE_GAPS=write` writes the list from the run's export
beside the gaps. Without an export no region is judged. The stage hands
one once its port into the driver (01-cirust6c) reports the regions beside
the lines: `ci/legacy.sh` only shrinks.

**Times** (`atomos_ci::judge`, below): a test or a stage more than twice
its level, whatever its spread, is `slow`, said -- below a second only
where it is also more than its margin above it, three of its runs'
spreads in seconds, at least three tenths and at most a second, since
a time kept in tenths and a job's start make twice a few tenths no
slowness (decision 0358, amended 2026-12-25); again on the same tree,
`slow-again`, ~~a failure~~ *(amended 2026-12-28, D-20261226-1633 and
decision 0424 point 4: a slowness stops no landing by itself; a red by
time alone lands with a row -- until 1.0 its row in the list of open
reds, a landed row only where the coordinator rules so, decision 0438
point 5 as amended 2027-01-01 -- only where develop's own record shows
the test slow too, 01-redcourse; until it lands, `slow-again` still fails
the run, and the run's exit fails the landing's verdict with it)* --
judged before three runs that agree move the
level, so that a slowness seen twice is never taken for the test's own.
The second run is the gate's own: a stage that compiles nothing, `slow` in
a run whose jobs all passed, is run again at once on the same tree -- its
jobs alone, in the run's directory `again/` (`atomos_ci::times::again`) --
and an acceptance test so by `acceptance_again` of `ci/legacy.sh`, each
judged with its first run kept before it, both times said.

**Chance reds** (`ci/quarantine.tsv`, the verdict above): the one list a
gate honours, and the landing through its verdict -- a run whose every
failure its run classified exits 2 and lands; a red not on it fails, and a
row past its last day holds the landings that change its test program's
own crate, judged by `__overdue` at the landing alone (amended
2026-12-28, decision 0424 point 5; built by pastdaystop, 2026-12-31).

**Until 1.0** ([decision 0438](decisions/0438-landing-until-1-0.md);
CONTRIBUTING §9): a landing on `develop` is proven in two parts -- before
it, on the exact tree, every commit's build, stage 1, contract, clippy,
docbuild, affected and the QEMU start set; after it, on `develop`,
coverage, the replay, the flakes stage, the rest of the QEMU stage and
stage 3 -- and a long red lands with its dated row in the list of open
reds the coordination keeps (CONTRIBUTING §7); a row of the same list of
the kind `landed` -- its test, signature, the commit it was first seen on
and the run it failed in, its owner and seven days -- is entered only
where the coordinator rules that a check of the repository must know the
red, citing that row (decision 0438 point 5, as amended 2027-01-01,
D-20270101-1519). The driver keeps the reader's
flaky rows alone (`quarantine::read`'s `Listed::flaky`), so a landed red
fails every run it fails, and a lane names it among its foreign reds by
its row. The end is held by the workspace's version (`Cargo.toml`'s
`[workspace.package]`, read by `atomos-cargo-workspace`, ordered by
`atomos-intake`'s one reader of a version): from 1.0, `1.0.0-nightly.*`
among it, C-QUARANTINE-1 refuses every landed row and `release request`
holds every release while a row of either kind stands. Before 1.0 a
landed red of security holds every release -- traced to a requirement of
security, or its trace not found or not read whole, whatever its sorter's
`class:` says; of no trace by its kind, a QEMU test, its row naming by
`verifies:` no requirement of the base's specification outside
security; sorted `class: security`; or not sorted, its class read in the
change and, where the base holds the test, in the base, the stricter
winning; a red traced, or named, outside security and sorted `class:
other` holds none -- and lands only
as the base's: a landed row of security the change brings fails
C-QUARANTINE-2 unless the driver finds it the base's red by its own
evidence -- its commit of the base's history, and the run it names there,
read where the check runs (`target/ci/<run>`, by its name alone, no file
of it tracked by the repository), opened and closed on that commit's
tree with a verdict naming the test failed. A
row's word alone shows nothing. A landed test enters once; under
another signature it enters again only by a decision of its own that its
row names. From 1.0 on every landing runs every stage, held by machine
(roadmap M0.616).

**A red of the base told from a red of the change** (`verdict::base`,
roadmap M0.435). A test `broken` or `flaky` by its repetitions is run again
five times, alone, on the base's own build: the commit the run compares
with (`ATOMOS_AFFECTED_BASE`, or the driver's own base), its tree laid out
by Git under the target directory's `ci-base/<job>/tree` -- a second
laying writes only the files that differ, so its build stays warm -- and
built, cargo's target directory being `ci-base/<job>/` itself, whose
profiles the sweep of build directories reaches, by
the flakes stage's one selection of a crate's test programs, with the
variables cargo gave the stage's program but those cargo sets for each
program itself, its cores drawn from the run's jobserver as every cargo
the driver starts draws them (decision 0200): the judging is started with
it, as the job's program was; the program's start, as the runner recorded
it, is moved onto the base's tree and build, its program there the one of
the same crate and target, never one found by its file's name. Beside it the driver says what the change reaches of the test's
crate: a file of the crate, of a member it is built from (`cargo metadata`
with every feature on; the crate's own development dependencies among
them), a file the test program is compiled from wherever it lies (rustc's
dependency file beside the program, its names read from the workspace's
root, where cargo runs rustc, and their `.` and `..` resolved -- an
`include_str!` of `../../../ci/jobs/a.in` names the file it takes in), the lock or the workspace's manifest,
or none of these, a file moved counting at both its paths, with its files
outside the crates counted -- a test may read such a file by name as it
runs, which no graph says and the base's run, reading the base's own
files, then shows (the coordinator's ruling on the block's review,
2026-12-25: were each such file to reach every test, every block -- each
changes the roadmap -- would reach them all and no flaky red could be
shown the base's; the job stays failed either way). The red is `foreign`, the base's, only where the base
fails the test -- libtest naming it failed -- of every cause it failed of
in the change (each its line aside) and that accounts for the change's
failure: every one of five runs on the base, or some runs there while the
test passed in some of its own and the change reaches nothing of its
crate; a cause that names no site matches nothing. A test the change makes fail every
time where the base fails it now and then stays the change's, and so does
a flaky failure in a crate the change reaches. Where the base cannot be
laid out, built or run, where the judging's share is spent, or where the
change moves `rust-toolchain.toml` or `.cargo/` -- the base built by the
driver's toolchain below the change's tree would not be its own build --
nothing is judged and the red stays the change's, the reason said. A red of
the base is said with its evidence and its two captures, the job's log and
the base's runs' output in the run's `base/`, in the job's log and in a
section of the run's summary that counts them; it never makes a job green.
Measured on atomos-build14 (2026-12-25, base 1fe225bebb): laying the tree
out takes 2.6 s the first time and 0.9 s after; building a crate's test
programs there 32 to 45 s cold and 0.3 s warm; its runs the test's own time
five times.

**The effect stage's timelines.** The effect stage's job is named a
directory beside its log, `effect-legacy.timelines/`, in
`ATOMOS_CI_TIMELINES`: every `atomos` its acceptance tests start -- an image
built, a machine tested -- writes its [timeline](../manual/src/concepts/how-atomos-speaks.md#the-timeline) into
a file of its own there, `<test>.<process>-<number>.json`, and so does the build of
each example project's recipes before the first test,
`recipes.<project>.json`. Once the job ends, its log ends with their phases
summed over them all and for each test, the longest first, and
`phases.tsv` beside them holds a row for each test and phase: said, never
judged, as [the bench](#the-performance-gate-bench) says its phases -- a
build that found its steps kept and one that ran them take two times by
construction. A timeline that cannot be read is named with why, and the
job's outcome stays its own.

## The stages

`cargo xtask stage list` says every stage, in the order a run starts them,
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
  docs         commit feature after-landing release
  rustdoc      feature
  contract     feature release
  clippy       feature release
  docbuild     feature after-landing release
  replay       feature after-landing release
  models       release
  affected     feature after-landing
  mechanism    release
  coverage     feature after-landing release
  flakes       feature after-landing release
  counts       feature release
  fuzz         none: the router's VM runs it, by its name
  effect       release
  package      release
  readme       release
  bench        release
  outstanding  release
  measurements release
  mutation     feature release
  budgets      release
  candidate    none: a gate VM runs it, by its name, while the toolchain snapshot records a candidate
  sanitizers   none: the router's VM runs it, by its name
```

**rustdoc**, stage 2's first stage that builds, documents the packages a
change edits -- each package a path the change made differ from its base
lies in, the deepest where packages nest, a first answer's distance 0 --
with `cargo doc --no-deps`, every warning of rustdoc's an error, with
docbuild's configuration, in a directory of its own,
`target/rustdoc-edited`, beside the stages that build in the target
directory rather than before them: on a block of a line, whose base is
develop's tip, a change edits most of the workspace -- 251 packages for
the block stage2split -- and their documentation held the target directory
14 min 35 s before the contract could start (2027-01-01). A broken or
private link in what a block wrote is then a red in the run's first
minutes -- 3 min 07 s for the same block's own -- where in the docbuild
stage it came at the end of a run, a median of 19 to 30 minutes in, the
first red of 37 of a day's block runs (workway-r30); a block's stage 2
names its stages, and runs this one once it names it. The features are
those Cargo resolves over the packages selected, as a person's `cargo doc
-p` resolves them, not over the whole workspace: a link to an item that
only another member's feature turns on reds here and not in docbuild, and
is a link the package's own build breaks, mended in the package. A change
that edits no package documents nothing here: the docbuild stage documents
every package whatever the change, and no check runs less. A run asks it
alone by its name, `cargo xtask test rustdoc`; a whole run of the feature
tier runs it, and no other tier, whose docbuild documents the whole tree
anyway.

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

The `commit` stage reads, beside a message's form, the fault a fix names
([CONTRIBUTING §9](../CONTRIBUTING.md#9-commits-and-git), §7a rule 14):
its trailers `Fault-type`, `Trigger`, `Impact`, `Fault-class`, `Found-by`
and `Should-find`, each a word of [the escape
ledger's](escapes.md#the-words-of-a-fault) vocabulary,
`atomos_conformance::faults`; a fix whose finder acts at a later place
than the kind that should have found it names an `Escape`, and one whose
finder acts no later names none. Where the fix names an `Escape`, the
stage reads the ledger on both sides of the commit's change and holds the
entry it names to be the change's own, classified as the trailers
classify the fault. For the message the hook hands over, the change is
the index's from `HEAD`, or from `HEAD`'s parent, since the hook cannot
tell an amend from a new commit: an entry the parent added passes there,
and the stage, which judges each commit against its own parent, refuses
it. The `lint` stage holds the ledger
itself: its tables of the words to the code (C-ESCAPES-1) and each entry
to them (C-ESCAPES-2), with its level to the specification's, where it
was seen and what mended it, its regression's red, and each environment
not modelled to the ledger's table of the test environments' known
differences. What reads the trailers afterwards -- which kind
finds which class, and the escapes of each class -- reads them by these
names, from the history of `develop`.

The `fuzz` stage is the driver's own job too, `campaign`
(`atomos_ci::fuzzing`), started in a delegated scope of the user's service
manager of its own (`atomos-fuzz-<driver>.scope`): every target the index
holds -- or those `ATOMOS_FUZZ_TARGETS` names alone, a change's own, a
comma between -- built by cargo-afl into `fuzz/target-afl`, for the
baseline's processor; each seed measured in that program by
`ci/fuzz-seeds.py measure`, a seed that fails or is too slow a finding and
its target not fuzzed; every other target run by AFL without its dry run,
through the one admission the acceptance tests run by
(`atomos_ci::admission`), each run a test in control groups of its own
laid in the job's scope: at once no more than the cores the driver's
ledger grants the stage (`ATOMOS_CI_JOB_CORES`, REQ-CI-358: the machine's
as the run may use it, `ATOMOS_CI_CORES` where told), each started only
where the host has free the most its run held in its last five runs
(`memory-fuzz.tsv` in the machine's history; 448 MiB where never measured)
beside four gibibytes and what the runs started have not yet touched --
but for the first, which starts whatever is free when nothing runs, so that
the stage always goes on. Each target is given its share of the campaign
on a processor of its own -- `ATOMOS_FUZZ_SECONDS` (two minutes where it is
unset) times the host's processors over the targets, rounded up
(`ATOMOS_CI_CORES` where told, else the processors available; never
`CARGO_BUILD_JOBS` nor the grant); the whole campaign where there are no
more targets than processors -- the processor time it had when all ran at
once, which took 545 targets' memory together and stood build hosts still
([measurement 0519](measurements/0519-the-fuzz-stage-admitted-by-the-machine.md)).
No target has less of the clock than it had where the grant is below the
host's processors -- 48 of a build VM's 64 under `vm-run.sh` and
`vm-gate.sh` -- the runs take longer than the campaign instead, by the
host's processors over the grant. A share of the clock is not one of the
processor: on a host other lanes' work holds, the admitted runs get less
of the processors than all of them at once took, and make fewer
executions (measurement 0519). The stage yields so (the coordinator's ruling
of 2026-12-29), and says what each run had: the executions AFL made and the
processor time its control groups spent, as a share of a processor through
the seconds it was given, both kept with what it held
(`memory-fuzz.tsv`). A target below half the executions of its last five
counted runs in the tier, at their median, is listed as not fuzzed enough
-- no failure -- for the nightly campaigns to take first. A run is cut
150 s past its share; each is judged by `ci/fuzz-seeds.py judge`, how AFL
ended and what it saved as a crash, each crash replayed outside AFL's fork
server by the program AFL ran and by the plain build, built into
`fuzz/target` for the targets that saved one, so that a crash of the fork
server alone is said as the harness's, not the input's; the cut one fails
as cut. What
the helper names is a finding, and a helper that fails naming nothing is
one; its own breakers are a test of the driver's.

The `affected` stage's tests are L1 and L2: none draws a window on a booted
machine, and the pictures every app of the Desktop is held to, in
`crates/atomos-cli/tests/golden/desktop/`, are compared by the desktop
machine's QEMU test in the effect stage alone. So the stage's first job,
`affected/looks`, reads the change against its base with Git and tells each
app whose data under its crate's `data/` changed -- but its desktop entry and
its metainfo, which no window draws -- or whose own window tests' pictures,
the PNGs under its crate's `tests/golden/`, changed, while its picture did
not, as a
`NOTE` line with the files, the picture and the command that holds its window
to it. It takes a second and fails nothing but a change without a base: a
definition changed may keep every pixel, and the run that draws the window
is the one judge
([CONTRIBUTING §10](../CONTRIBUTING.md#10-ci-and-quality-tooling), "What
`affected` tells of the apps' looks").

The `budgets` stage is where an absolute performance budget is judged
strictly ([CONTRIBUTING §5d rule
45](../CONTRIBUTING.md#5d-code-structure-and-conventions), roadmap M0.469).
Such a budget holds the code's cost to a number of nanoseconds of processor
time, and what runs beside it on a shared machine adds a fifth to nearly a
half, which no count of the kernel's says. So every one is judged through
`atomos_testkit::budget::Absolute`: each run is the test program run again
for its one test, in a process of its own held to one processor with every
thread and helper it starts, and the budget is judged on the runs whose
core's other hardware threads were charged no busy tick in `/proc/stat`
and ran a hundredth of their span at the most by `/proc/schedstat`; on a
shared machine, where too few runs were alone, a budget the statistic of
every run keeps still passes, and one it breaks is not judged, said with its
count. The stage is the release tier's last, and its one job runs alone: no
other job of the run is started beside it, and it starts only once every job
before it has ended. It
waits for the machine to be quiet -- a hundredth of the processors' time
busy at the most over ten seconds, by `/proc/stat` -- and fails, naming the
ten busiest processes of the last window, where that does not come within
ten minutes. It builds the test programs as the flakes stage built them,
and runs the test of each absolute budget of
[`ci/budgets.tsv`](#the-table-of-budgets) -- each row whose instrument is the
judgement, `crates/atomos-testkit/src/budget/mod.rs::judged_where`, its scope
the test, `test:<crate>/<target>/<test>` -- by itself, `--exact` and on
one thread, with `ATOMOS_RESERVED_MACHINE=1`, under which too few runs alone
fail the budget, the machine quiet again before each program. A test its
program does not run, ignores or filters away fails the stage; the whole
step ends within twenty minutes. The `lint` stage holds these rows to the
code both ways (C-BUDGETS-3): every `Absolute` a crate declares is a row's
test, and every such row names a test declared beside one. The stage fails
too on a decided trade of the table past its last day -- a row's cell,
`accepted: ... until <day>` ([the cell](#a-decided-trade-the-rows-cell))
--, said with its row before anything runs: the release holds no trade
beyond the day it was decided until. On the release machine the stage-3
loop runs it as it runs every stage, by its name, after the others.

Each run of the stage keeps what became of every absolute budget it was to
judge in the machine's history, `budgets-judged.tsv` beside its stages'
times, through the driver's one writer and reader of a history
(`atomos_ci::history`; the record and its check `atomos_ci::budgets::record`,
roadmap M0.503): a row a budget, named by its scope and written `ok` -- its
test run on the reserved machine and passed --, `failed` or `unjudged`,
then the step's own row, `ok` or `failed`, every row of the run ending at
the same second on the same tree. As it ends, the step reads the record
back and finds each budget of the table judged within its bound in it; a
pass the record does not bear out fails, so that no run passes whose
record the daily check cannot read. The same check runs once a day on the
release machine, the scheduled job `budgets-judged`: a shared machine
never fails an absolute budget over its limit, so a day without a run of
the step, or a budget added to the table that no run has judged yet,
would go unseen. It is red, naming each, for a budget the last run did not
judge within its bound -- failed, not run, or never reached by a run that
failed first; a test with more than one budget counts by the worst of its
rows, and the run must keep a row a budget --, a last run that ended more than a day before, no record,
and a record that cannot be read, is of an older form, or ends more than
an hour after the machine's clock (the hour a snapshot may be ahead). A
budget the last run kept no row of is asked of the run's own tree: one
that tree did not list yet -- a commit that landed after the run began
added it -- waits for its first run, said with the time it is due by, a
day after the commit that added it, as the next day's run is, and is red
only after that; one the run's tree listed is red at once
(assurance-r1 A1, 2026-12-29: two budgets that landed at 16:32 were
named red by a run that began at 14:34 on an older tree). A
stage 3 that skipped the step is found where a day passes without a run of
it: one run within the day on an older tree passes, as the record says
nothing of the trees stage 3 ran on without the step, until the release
build refuses a tree the record holds no whole run of the step for
(roadmap M0.589).

The formal models of the protocols atomos composes itself -- the link
attestation's, `models/link/` (the owner's D-20261224-1337, and the
admission register of decision 0379) -- are the `models` stage's, stage
3's alone: one job of the driver's own runs ProVerif over every model of
`models/` the index holds, once as written and once without each of its
guards, and holds every verdict to the comment that announces it
([CONTRIBUTING §7](../CONTRIBUTING.md#formal-models-of-the-protocols-atomos-composes)).
The form is held twice by its one reader: in stage 1 by the `lint`
stage's rule C-MODELS-1, in milliseconds and without ProVerif, and again
by the job before ProVerif runs, so that a model out of it is never run; a
verdict not its announcement's, a breaker that does not turn the queries
naming its guard, and a run without its summary each fail the job, said
with how to run it again. Each run is bounded as the replay's are: the
processor by `prlimit(1)`'s `RLIMIT_CPU`, its address space by
`RLIMIT_AS`, and the clock. The job takes minutes -- 31 runs of four
models in 407 s, run by the driver on a loaded build VM on 2026-12-30, the
composition as written 153 s, its run without the confirmation 177 s, no
process over 3.5 GiB ([measurement
0553](measurements/0553-proverif-against-tamarin-and-the-vacuous-drafts.md))
-- so it runs in the release tier, and in a lower one only where a run
names the stage; a change of the link's code does not change what the
models prove. ProVerif is a program `ci/host-setup.sh`
builds: Debian packages none, so the root's setup fetches its maker's
pinned source release as the person, holds it to its SHA-256, builds it
there with Debian's OCaml (the row `ocaml`) and installs the one program
into `/usr/local/bin`; the preflight asks it `-help`, whose first line
names its version. A machine that runs stage 3 has that setup first --
`sudo bash ci/host-setup.sh ocaml proverif` -- because the preflight
judges every stage a run plans before its first job: on a machine without
it, the whole run of the release tier, or any run that names the stage,
starts no job and names the rows and the setup.

The `counts` stage gates a change's performance before it lands by what
a shared build machine counts exactly ([CONTRIBUTING §5d rule
45](../CONTRIBUTING.md#5d-code-structure-and-conventions), [decision
0279](decisions/0279-the-rules-and-checks-of-the-test-strategy.md) section
4 as amended 2026-12-28, roadmap M0.569). The build VMs' guests have no
counters of the processor, and what runs beside a run moves its
processor time by a twentieth and more; valgrind counts the same work
the same on any load. Each counted scenario of
[`ci/budgets.tsv`](#the-table-of-budgets) -- a count gate whose
instrument is `callgrind`, its scope the test that is the scenario,
`test:<crate>/<target>/<test>`, its bound a shift against the change's
base -- whose crate the change reaches by the affected stage's own
rule, read as the first answer reads it (`atomos_ci::affected`;
every scenario in the release tier), is counted twice
in one run on one machine: on the candidate, the tree as it stands, and
on the change's base, which Git checks out beside the tree
(`.<tree>.counts-base`, a shared clone) and the stage removes as it
ends, however it ends -- a checkout that cannot be removed is said. The
base builds into the tree's own target directory, under `counts-base`,
warm from run to run where the base moved little and gone with the
tree's target. Both trees build the scenarios' test programs in the
profile `counted` -- the release profile's optimisation and overflow
checks, the symbols kept, no link-time optimisation across crates --
defined on cargo's command line, so that a base whose manifest predates
it builds alike. Each test runs once under valgrind, held to one
processor by `taskset` with every process it starts, as an absolute
budget's run apart (`ATOMOS_BUDGET_RUN=1`, so that such a test measures
its workload once): callgrind for instructions and the system calls it
traces, dhat for allocations and their bytes.

Counts are compared only under one key: the toolchain each tree pins
(`rustc -vV` and `rust-toolchain.toml`'s channel); the test function's
own item, as the rules' syntax reader reads it from the test program's
file, its comments and attributes left out, so that a test added beside
it moves nothing; and the files and directories its row names,
`inputs: <path> <path>`, from the repository's root -- C-BUDGETS-1 holds
that they name every file or directory the test opens by a string
literal, read from its crate's directory, where cargo runs it, or from
its file's, where `include_bytes!` reads. A toolchain, a test or an input
the change moves is said not compared, its count the next change's base;
where the change moves the pin, nothing is built. The processor's model
is part of the key too, but both trees are counted in one run on one
machine, so it is one by construction: the verdict refuses two models
wherever two counts meet, a guard rather than a check the stage can
fail today. A scenario the base lacks, its test program or its test, is
counted on the candidate alone and said not compared; a scenario whose
test does not run -- libtest's summary says no one test passed -- or
whose program valgrind wrote no file of fails the stage.

A count above its row's shift fails the stage on a line that begins with
the row's place, followed by the functions whose instructions changed
most, by `callgrind_annotate` of both sides. A row's cell
([the decided trade](#a-decided-trade-the-rows-cell)),
`accepted: +<n> % by <decision> for <row> until <day>`, decided by the
owner's grant, lets a shift up to it pass for the change that writes it,
said with its decision: it holds while the base's row lacks its trade and
until its last day, however often that change's base moves -- a rebase, a
fold, the landing -- and is spent once it has landed, said in the red with
the advice to take it out; a count that grows past the cell names the
cell too. A base whose table, or a row of it, the candidate's reader
refuses holds no cell there, said once, as the bench's release before. `+0 %`
holds a count that may not grow at all, one the scenario's own inputs
fix.

The whole stage -- the base laid out, both trees built and every
scenario counted -- ends within twenty minutes (`STEP`), the brief's
budget for the landing run beside the QEMU stage: what is not done by
then fails, said as the stage's time spent, never the bound raised; a
closure that outgrows it is to be split across parts of the stage, which
the first scenarios do not need (measurement 0498: five minutes cold,
both builds included, six seconds warm). The landing run that is to
carry it beside QEMU (01-landqueue) is not built; until it is, the stage
runs in stage 2's feature tier and stage 3's release tier.

One work is counted once. `atomos validate`'s gathering and deriving is
counted by the bench's count over the schema's reference project,
`validate-instructions-reference`, in the build a release ships (see
"The candidate's own work, counted" below): an absolute bound, held in
the release tier's `bench` stage and, until 1.0, counted by hand before
every landing with the same command. No counted scenario counts it again
over a smaller project, so stage 2 counts none of validate's work, and
the plan `--plan` prints is counted by neither; both read callgrind's
file by one reader (`atomos_ci::counts::readings`).

## The effect stage in parts

The effect stage is the longest of a landing. It runs whole on one machine,
or as `n` parts on `n` machines at once, each started as its own run:

```sh
cargo xtask publish --part 1/2 effect   # on one build VM
cargo xtask publish --part 2/2 effect   # on another, at the same time
cargo xtask run verify RUN...           # the runs of part 1 and part 2
```

**The division.** Each part builds what the whole stage builds -- the
release programs, the manual, the desktop, the recipes -- and lists every
acceptance test target's tests as the whole stage does. A part runs the
stage's tests alone: `effect/repeated`, the repetition of the release
programs' build, is no test to divide, and runs with the whole stage. Then
it asks the driver for its part of each target (`cargo xtask __parts select`): the tests
are divided by the longest-processing-time rule over their measured times,
the longest first, each to the part that holds the least time so far, the
lowest part on a tie, so that no part holds more than the mean of the parts
and the longest test (Graham, 1969). The times are the tree's own,
[`ci/effect-times.tsv`](../ci/effect-times.tsv): each test's median of its
last five passed runs in the tier, the same statistic the stage orders its
tests by, written by `cargo xtask build part-times --history HISTORY --tier
release CRATE/TARGET` (a target or more) from a machine's history -- that of the machine that
ran the most of the tier's effect runs, its rows copied as written -- and
never read from the machine a part runs on. So two machines given the same tree and the same count reach
the same division without asking each other. A test the file does not hold
weighs as the longest of its target, since it may be the slowest. Every test
is in exactly one part by construction, and the driver checks that before a
part runs any test; a stale time makes the parts unequal and never leaves a
test out.

**The image steps a part shares.** Within each run of the stage -- the
whole stage, or one part -- the tests that opt in share the results of
image steps with the same key, and the package indexes' tables and
compressed blocks with the same name (D-20261229-1656, amending Q-081;
D-20261230-1927-17): the stage's job makes a directory of its own under
`target/steps-shared/`, never under the run's directory a gate brings
home, names it to the tests in `ATOMOS_TEST_STEPS_SHARED`, and takes it
away as the job ends, saying what its tests ran, how many distinct steps
that was, and what was served from the share. The job holds its directory
(`flock(2)`) while it runs; one a run left behind -- killed, or its
machine stopped -- is held by nobody, and the next job to make one there
takes it away and says so. Each distinct step runs, and each distinct
table and block is made, once a run; two parts, two runs and two machines
share nothing. The double builds and the examples' first builds share
nothing ([the cache](build/cache.md#the-acceptance-tests-steps)). A run
whose caller names `ATOMOS_TEST_STEPS_COMPARED` -- the nightly guard,
`cargo xtask schedule run steps-compared` ([Scheduled
jobs](#scheduled-jobs)) -- shares nothing and compares each repeated
step's result, table and block with the first; it keeps each run in the
machine's history (`steps-compared.tsv`), and `cargo xtask validate
schedule steps-compared` reads its last: red where it ended more than 48
hours ago, did not find every repeated step, table and block alike, or is
not there.

**The evidence.** A part's run opens its `events.jsonl` as every run does
(above, "What stops a landing") -- the name Git gives the tree it gates,
its tier, its part and their count, the revision `ci/revision.py` states,
its machine, whether it is strict and its jobs -- and writes the whole
division of each target into it before its job's end, with the tests the
part ran of each to their end (`cargo xtask __parts ran`), and each job's end
with what it skipped and which tests it classified. Once every job ended,
it names its record of the images its tests built -- each file of its
`concordance/` by its name, the SHA-256 of what the image carries -- and
closes its events with its tree read again. Its machine is named by its
host name, the key its times are kept under, which a finding about the
parts' images names each part by. A whole run is never a part: the driver empties `ATOMOS_CI_PART` for every run it starts without
`--part`. `vm-gate.sh` brings `events.jsonl` home after every run, green or
red, and a part's `concordance/` beside it, green or red -- about 4 MB a
part in the look of 8d0b2706f7: `vm_evidence_fetch` in `vm-lib.sh` takes
every run's `concordance/*.json` into what a green run brings home too (the
coordinator, 2026-12-29; roadmap M15.150). A part whose record did not come
home is red, never a warning.

**The verdict.** `cargo xtask run verify RUN`, a run or more, asked in the checkout
that would land, reads every part's events -- a run's directory, or the
directory `vm-gate.sh` brings a gate's evidence home to, which holds one run
-- and gives one exit code, as one run of the whole stage would: 0 when every
part of one division of the checkout's tree ran and every job of each
passed, 2 when each passed but for failures its run classified (each
named), 4 when something was skipped (each skip said), 1 otherwise. A part
missing, run twice or outside the count, runs of two trees, revisions,
tiers, counts or strictness, a tree other than the checkout's (the name
Git gives its working directory), a tree changed beneath a run (its close
names another than its opening), a run that never opened, a run that
exited other than 0, 2 or 4 or never said its status, divisions that
differ or name another part than their run's, a part that ran other tests
than its share or did not say which it ran, a run cut short or never
closed, a job that failed or overran, and a skip in a strict run are each a
red, named with its run. **The images of the parts** are held as the
images of one run of the whole stage are (decision 0318): each part's
record, named by its events, is read beside them in `concordance/`, and
every image of every part, named by its part and its machine, joins one
concordance. What a machine of its own gives a part -- the db keys its
tests sign under -- is told apart by 0318's rule of the project's key, and
nothing else. Events that name no record, a record its run could not read,
or one that is not beside them whole (an image they name missing, one they
do not name beside them) are a red: a part without its record is no pass.
A thing carried as two builds is a red of its own, a finding about
reproducible builds -- the thing, for a tree how many of its files differ
and the first by its place, and each build of it (of a tree, of that first
file) with the parts and machines whose images carry it and how many each
-- and the verdict says how many
images of how many runs carry how many things. A
landing lands on that exit code, never on a part's own.

**What it gains.** A part's run takes at least its longest test: the
division balances the tests' sum, never one test. The first measurement
(effectparts, 2026-12-24, QA's effect run on line K, 2965 s) found the stage
held by one test: atomos-cli's QEMU target took 2563 s, of which its longest
test alone took 2562 s, beside a sum of 36,656 s, 1,745 s per machine where
21 run at once. Two parts halve the sum, not that test. Until the longest
tests are shortened or split (the block after classtestcost), landing
lines run the stage whole; the parts are its groundwork.

## A test that asks the pinned environment, run by name

Some tests ask Debian's programs as an image installs them, pinned in
`ci/oracles/packages.lock` and laid out by `cargo xtask build oracles`
(decision 0077): the oracle tests of the mechanism stage's `pinned` groups,
and QEMU tests of the effect stage whose guest is given a pinned program --
atomos-testkit's `radios::the_kernel_s_simulated_radios_are_read_as_iw_reads_them`
boots with the pinned `iw` (decision 0360). Each stage lays the environment
out and names its directory to the tests in `ATOMOS_ORACLES`
(`atomos_testkit::oracle::ENVIRONMENT`). A test run by name outside them --
a red run again, one QEMU test asked of a build VM -- has no such
environment and fails before it asks anything, saying that `ATOMOS_ORACLES`
names no environment laid out (2026-12-30: three sessions met it, each
with a way round of its own).

**Which tests.** [`ci/oracles-asked.tsv`](../ci/oracles-asked.tsv) lists
every test that asks the environment, one a row, by the lists' one
identity of a test, `<crate>/<lib|bin|test>/<target>/<full name>`, in
order. The `lint` stage's rule C-ORACLES-2 derives it from the crates: a
test whose code reaches the constant, itself or through helpers of its
crate or of the test kit, as the rule reads the call graph of the crates'
syntax trees, each named as libtest names it, by the module walk that
reads every module where the compiler does, a `#[path]`'s among them. A
test that asks and has no row, a row of no such test and a row out of
order or twice are its findings, each naming the command that writes the
list again, `cargo xtask build generated oracles-asked`. A runner asks the list
whether a test needs the environment; it never guesses from the test's
name.

**How.** On a build VM, lay the environment out once -- the command says
the directory it laid it out in -- and name it to the run; the row's target
is cargo's selection (`lib` is `--lib`, `bin/<name>` is `--bin <name>`,
`test/<name>` is `--test <name>`), its full name is libtest's filter with
`--exact`, and an oracle, ignored, is run with `--ignored`. The row does
not carry the features: a target whose manifest names `required-features`
is built only with them, so the run passes the same `--features` -- the
QEMU target `qemu` of atomos-testkit needs `network,qemu`
(`crates/atomos-testkit/Cargo.toml`); without them cargo refuses the
target rather than run it. A runner that reads the list, `vm-qemu.sh`
among them, reads the features from the target's `[[test]]` or `[[bin]]`
entry in its crate's manifest:

```sh
laid="$(cargo xtask build oracles)"
ATOMOS_ORACLES="$laid" cargo test --locked -p atomos-testkit \
    --features network,qemu --test qemu -- --exact \
    radios::the_kernel_s_simulated_radios_are_read_as_iw_reads_them
```

## The host's tools, checked first

[`ci/tools.tsv`](../ci/tools.tsv) lists everything a stage needs of the
machine -- [the host's tools](host-tools.md) is the list as a page. Before
its first job, a run looks at every row the planned stages need: the release
`rust-toolchain.toml` pins among rustup's toolchains, a Debian package
installed, a cargo tool or a program along `PATH` that says its pinned
version -- cargo-afl with AFL++'s runtime built for the pinned release -- a
device it may open, a setting of the kernel. One missing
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

## The tree's pins, in one file

A build machine installs a tree's pins before any stage of it runs: the
toolchain rustup installs, the programs cargo installs, Vale, and the
index entries of the releases adopted code is judged by, which the
advisory snapshot keeps. It decides on a computer where no cargo runs,
so the tree carries its pins in one generated file,
[`ci/pins.tsv`](../ci/pins.tsv), and the coordination's VM tools read a
tree's pins from it alone. `cargo xtask build generated pins` is its one
writer: it derives the file from `rust-toolchain.toml`, `ci/tools.tsv`,
Vale's installer `ci/install-vale.sh` and the manifests of the crates
under `crates/`, by the one reader of each (`atomos_conformance::pins`).
A row is tab-separated, its kind, its name and its version first, then
the columns its kind has, each `<key>: <value>`:

| Kind | Name | Version | Then |
| --- | --- | --- | --- |
| `toolchain` | `rust` | the release the pin names | `profile:` and `components:` (comma-separated), where the pin names them |
| `cargo` | the program's package | the version its row of `ci/tools.tsv` pins | -- |
| `vale` | `vale` | the release the installer pins, the one the list's `program vale` row says | `url:`, the address as the script writes it, `${VERSION}` unexpanded, without its quotes; `checksum:`, the archive's SHA-256 |
| `adopted` | the crates.io crate | the release an adopted crate follows, or, of one followed at a Git commit, the release its manifest names as `published` below it, as the register of adopted code reads them | `checksum:`, its `.crate`'s SHA-256 |

Every word is a version of three numbers apart by dots, a name of at most
64 lowercase letters, digits, `-` and `_`, a SHA-256 of 64 lowercase
hexadecimal digits or an `https` address of letters, digits and `-._~/:`,
whose one expansion, `${VERSION}`, is the one `$` a row holds: a word of
another form is refused at the source that pins it, naming the word, and
so is an installer that pins another release of Vale than the list. The
`lint` stage holds the file to its sources row by row (C-PINS-1): a pin
changed without the file written again fails stage 1, before any machine
reads the file. Stage 2 holds it whole (`cargo xtask validate generated`).

## Times, kept and judged

Each job's processor time is what the kernel accounted to it as the driver
reaped it (`wait4(2)`): what its processes, and every process they waited
for, spent of the processor -- the scheduler's count of the time they ran,
never the clock's, which counts every wait for a processor on a loaded
machine (CONTRIBUTING §5d rule 45). A process a job leaves running unwaited,
which the driver ends with its group, is counted by no one: the kernel gives
its time to the process that reaps it. Each job's is said in the run's
summary beside the clock's and kept in `events.jsonl`; a stage's is its
jobs' together, kept beside its time on the clock in its row of
`stages.tsv`. Every row of every history the driver keeps -- the stages',
the `budgets` stage's record of what it judged (`budgets-judged.tsv`),
and those of acceptance tests and test steps the shell script times,
which it keeps through `cargo xtask history add` -- has one form: ten fields,
which the file's first line names, its header, `# columns:` and `when`,
`tier`, `tree`, `seconds`, `result`, `name`, `processor`, `work`,
`load-start` and `load-end`. A field that says nothing of its run is `-`:
a test's processor time, which the script does not measure, a stage's
load, a whole run's work. A whole run's row keeps the machine's load a
core at the run's start and at its end -- the one-minute load average of
`/proc/loadavg` over the machine's processors online -- since a run's
processor time rises on a loaded machine, its caches and its cores'
siblings shared. A history whose first line is not the header -- one a
machine kept before the header named its columns -- is not read: it is
left behind, its history begun anew, and moved aside by the next row kept,
to its name and `.left-behind-` and its inode's number, never replaced;
the run that judges by it says once per program that its level begins
anew (`atomos_ci::history`). Nothing before 1.0 reads two forms (decision
0082), and the header names columns, never a version (§13a).

```text
  each job, a program  --wait4-->  its processor time
          |                                 |
          v                                 v
  a stage: its jobs'          stages.tsv, its header first: when,
  together                    tier, tree, seconds, result, name,
                              processor, work, load-start, load-end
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
minute", decision 12.2 of 2026-12-22). The bound is the row `stage-one`
of the one table of budgets, [`ci/budgets.tsv`](#the-table-of-budgets): a
cpu gate of processor seconds, `<= <seconds>`, and rises only by the
owner's grant: the lint stage's rule C-BUDGETS-2 fails a bound above the
one at the change's base, the base the rules over a change read, without
it. Its
goal is 60 s. It was set
at the level stage 1 was measured at on the build VMs, idle and with every
sibling thread busy, above the most that load alone made it spend
([measurement 0220](measurements/0220-the-processor-time-of-stage-1.md)).
One run above the bound on a machine loaded above one a core as it
started counts only once the driver ran it again, the machine quiet --
below 60 % of its processors' time busy over a window of ten seconds, as
the budgets stage measures it -- within twenty minutes
(`atomos_ci::times::again_quiet`, the coordinator's rule of 2026-12-29 and
ruling 4 of 2026-12-30; decision 0279 as amended 2026-12-30): the second
run's verdict counts, and it says the first's figure beside its own, so
that a slowdown never hides behind a busy machine. A wait in
`ATOMOS_CI_QUIET_WITHIN` that names no whole number of minutes is refused
and said, and the first run's verdict stands. No processor of the build VMs counts the
instructions a program retires, and a reference piece timed beside the run
moved by a tenth as the run did, so neither weighs the load out of it
(measurement 0220, "One reading of each file's tokens, and the packages a
change touched"). Roadmap M0.213 steps it down to the goal, the owner's grant of
2026-12-23 ("the bound first at today's value and then step by step to 60
seconds, but mind the VMs' load"). A step is written with one figure,
never one run's: `cargo xtask history show` reads the build
VMs' histories, their `stages.tsv`, and takes every whole run of the commit tier kept since
the bound last stepped -- the last commit that wrote a bound other than
its parent's, a change of the comment alone none -- their count by
machine, the directory each history lies in naming its machine, and a run
that several histories of its machine hold row for row counted once (a
build VM's lanes' histories hold copies of one another's runs); the least
and the most, their median level and robust spread (1.4826 times the
median distance from it), and the level and three spreads against the
bound in force, the room it leaves; and the same again in each band of the
load a core the runs started under -- the end's, kept beside it, counts the
run's own jobs too: below 0.5, 0.5 to 1, above 1, and the runs kept before
the load was.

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
row of `stages.tsv` keeps the count in its `work` column (`-` in a row of
a stage that counts none). Its level at a count is what its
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
secrets stage's 5,188, 343 and 98. **Since 2026-12-31 the secrets stage
is held per unit above the most its runs did** (decision 0358 as amended
that day): there its level lies on the steeper of that line and its held
runs' own time a unit, the median of the slopes between every two of them,
so that a cut is held to what its files take, never to a line flat over a
lane's few; a scan more than twice as slow a file is slow from about 1,100
files and versions on, the start being in its time. Three runs more than
twice its level never move it; a wanted rise comes in only as the stage's
accepted time a file, with why, in `Stage::counted`. The
machine's own spread is pooled
without these stages, whose spread about one median is their work's. Two
stages that compile have work of the change's size too, `affected` and
`flakes`, the tests the change adds or edits: their time is said and
never fails a run, so they count nothing yet -- before roadmap M0.213 lets
it fail, they are judged for what they ran. The flakes stage's stage 2 is
not widened to the tests of the crates that depend on a changed one, nor
divided into parts: R93-8's narrow scope is the later ruling and made for
speed, and what a changed product file does to unchanged tests the flakes
stage finds after the landing, under the same rows (the coordinator,
2026-12-30, on the block raceclasses2). Every other stage reads, or
builds, the whole tree whatever the change -- `coverage` too, which runs
every fixed test -- and its moving level follows the tree's growth.
The `docs` stage is one of them, and counts nothing (roadmap M0.532,
decision 0358 as amended on 2026-12-27): its time follows its rules, not
its tree's size -- over 4,524 stage-1 runs of 2026-12-23 to 27 the bytes,
the Rust bytes and the files of the tree explain under a tenth of its
spread within one set of its rules, while a rule that lexed every Rust
file once more made it three times as dear -- and a count that grows with
every landing would put the next base's run beyond the reach of the runs
held, `new` and judged by nothing, just where a rule grown dearer is the
slowness its one level is there to find.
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
`cargo xtask history verify` judges a whole history as each run would have
been judged then.

### Where a QEMU test's time went

Every QEMU test keeps a record, passed or failed (roadmap M0.268,
`atomos_testkit::evidence`): in a run of the driver in the directory the
driver names in `ATOMOS_CI_RECORDS`, the run's own
`target/ci/<run>/qemu/`, under `<test program>/<test>/`, kept on the
machine the run ran on with the run's other evidence; outside one under
`target/<profile>/qemu-records/`. A test of many cases keeps the last
case's record, and the last failed case's beside it as `<test>.failed`
until another case fails. The gate on a build VM -- the coordination's,
outside this repository -- is to bring home after a green run every test's
`timeline.json`, `programs/`, `left-out` and `claims`, and the consoles too
only after a red one; until its change of 2026-12-24 is applied there, it
brings home none of a green run's QEMU records, its patterns one level
short of `<test program>/<test>/`. It holds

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
  [the command's](../manual/src/concepts/how-a-machine-is-tested.md#the-machines-consoles)), passed or failed;
- `transcripts/<n>-<name>.gz`: beside each console, its test daemon's
  transcript, the lines the daemon said as its one reader reads them
  ([testd's](boot/testd.md#its-transcript)), by the console's number --
  `transcript` beside `serial.log`, `<machine>.transcript` beside
  `<machine>.serial.log` -- held to the same bounds; one torn, or cut where
  its machine ended, is said in `left-out`;
- `journals/<n>-<name>.gz`, of a test that failed: every machine's journal
  as it wrote it, gzip, in journald's export format (every field of every
  entry as journald forwards it, `ForwardToSocket=`, every start of the
  machine one after the other, each from the moment its hand-over listened
  to its stop's end) -- written by the
  machine through a port of its own as it ran, into its own workspace
  ([the test daemon's](boot/testd.md#its-journal-as-it-is-written)), so
  that what a machine said before it hung, or before the test or the run
  was stopped, is there; the harness's machines' and those of every `atomos
  test` the test ran, one it kept in its run and copied beside its consoles
  kept once. An entry a stop cut short keeps its whole fields, and the entries
  after the next one that ends whole are read whole. A test that passed keeps none;
- `output.log` and `ended`, of a test that failed: what it said -- its
  panic, and every table its claims were said in -- every secret withheld
  by the one redaction (the driver's `evidence create`), and how it came out, its
  status, seconds and the most memory it held in mebibytes, as the effect
  stage's runner ran it (`cargo xtask __acceptance`, atomos-ci's `admission`);
- `claims`: every answer its machines' test daemons and probers said of a
  claim, in any of those transcripts -- never read from a console, which
  the kernel prints into -- a line each: the console's number, a
  tab, and the answer line in its one form ([testd's](boot/testd.md#what-it-says)):
  the verdict, the claim and its origin, the reason, the values, and its
  evidence, the claim's kind, what was asked, the raw answer of one that
  held -- whole where it is a short value, by its length and SHA-256 where
  it is content -- and when the verdict was given. A test that passed is
  read back by it claim by claim; an empty file says its machines answered
  nothing. Where a transcript holds a test daemon's summary (`TESTD summary`)
  and none an answer, the daemon answered a round the file would keep
  nothing of: the record is kept whole and refused, and the test fails for
  it;
- `left-out`: what did not fit, and why, or that no console was found.

A record keeps at most 16 MiB, a console its first mebibyte and its last
fifteen; a failed test's journals are held to no figure of the record's,
but a run's together where the gate brings them home: 2 GiB, the oldest
journals cut first, and said. The driver takes a run's records away after a
week, the harness its own outside a run after a week. Every file of a
record passes the one redaction of evidence,
`atomos_secret_patterns::withheld`: what the secrets scan finds is
`<withheld>`; and every line of at least eight characters the test typed
into a program or on a machine's console -- a vault's passphrase -- is
withheld from every file the harness writes, wherever it stands. A journal
is withheld from entry by entry, since journald keeps every line a program
writes as an entry of its own: an entry with nothing to withhold is kept
byte for byte; one the scan or a typed line finds something in is written
again with each value withheld from, and whole where the scan still finds
something; and every entry of a private key's armour, from its first line
to its last, is withheld whole -- the entries of the program that opened
it, until it closes or the boot ends -- each but journald's own address
of it, its cursor, times and boot, which no program writes.
fifteen, its `claims` 2 MiB -- kept first, by whole lines -- and a run's
tests' `claims` together 64 MiB, counted in the run's own directory beside
its records (`target/ci/<run>/claims-kept`, never among the records, which
hold a directory a test program and nothing else): under its lock a test reads the room left, cuts its claims
to it and books the bytes it kept, and gives them back as its record is
taken away for a case run again or a retry. What a bound cut, `left-out`
says, with how many answers of how many were kept. The
driver takes a run's records away after a week, the harness
scan finds is `<withheld>`. A transcript is withheld from as its console
is, and every secret its console's scan finds is withheld from it besides:
a secret a service names on the console is withheld where an answer says
it bare in the transcript, as the console kept withholds it.

The claims a run's tests judged are read back from their records
(`atomos_ci::claims`):

```
cargo xtask __claims counted RECORDS 40   # the answers counted by kind and verdict
```

It says last a table of every claim kind's answers, `ok`, `failed`,
`elsewhere`, `unbuilt` and `unjudged` -- what the stage's tests asked of their
machines -- and fails the stage for every test whose record does not keep
what its machines answered: a record without `claims`, a line of it that is
no answer, or a transcript whose answers are not those its `claims` keeps
of it, in their order. A transcript the record cut to its head and tail
holds its first answers and its last; claims `left-out` says were cut to
their bound hold each transcript's first answers, as many as were kept. A failed case's
record set aside (`<test>.failed`) is held to the same rule, its answers
not counted twice. A held answer -- an `ok` line -- without its kind, what
was asked, its raw answer or its time fails its record too, naming what
it lacks: what every speaker's held answer carries by construction is
checked on every run. Every such line of a record is named and its answer
counted with the rest, the first five quoted whole and those beyond by
their line numbers, so that the table says every answer judged and a
record none of whose answers carries its evidence says a few lines, not
hundreds. A record
whose transcripts hold a test daemon's summary (`TESTD summary`) while its
`claims` keeps no answer fails as well, saying so: a daemon that reached
its summary answered its round, and a check that read none of it would
pass with nothing behind it -- unless `left-out` says the claims were cut
to their bound. `<ran>` is the number of acceptance test targets the stage ran: a
stage that ran any and whose tests kept no record at all fails. The
transcripts are read for it, not what the record says of them.

The effect stage does not call it yet. It reads the answers from the test
daemons' transcripts (roadmap M0.648), which the kernel's messages cannot
tear; the stage calls it once a whole effect run's records have been read
by it (roadmap M0.268, Left): a check does not land before what it needs.

The effect stage hands the judge each run's records and keeps each test's
phases beside its time (`phases-<crate>-<program>.tsv`, a row a phase,
named `<test>/<phase>`):

```
cargo xtask validate times --history HISTORY --tier release --records PATH --phases FILE   # results on standard input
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

`cargo xtask scenario verify` measures atomos's own speed -- its builds, cold and warm,
and `atomos test` -- and the images' -- what coming up takes a machine, the
memory its services hold, the bytes of its image (roadmap M0.44, decision
0059's stage 3) -- as a comparison of two versions on one machine, and is
the instrument every block that makes atomos faster measures itself with,
before and after (CONTRIBUTING §13, "Performance is a standing job"; roadmap
M15.49, research performance-2026-12 §10). In the release tier it is the
`bench` stage: the candidate this checkout, its programs built as the effect
stage builds them, and the version before the **base** -- and nothing else:
no variable names another base. The driver chooses it and says why in the
stage's log (`cargo xtask scenario why --candidate <checkout>`,
`atomos_ci::bench::base`):

- the release before, the newest commit `main` names, which every release
  moves: the checkout's own `main`, and where the checkout has none -- the
  release lane's is cloned from a bundle of `develop` -- `main` of the
  repository it was cloned from (`origin`), fetched into
  `refs/remotes/origin/main` and from nowhere else;
- where no release is, the commit `ci/bench-base.tsv` pins, with why and the
  decision it rests on: where `main` names no commit there either, and
  where `main` is from before the entry point a release is built by -- a
  release is a `main` whose task program builds its programs by the entry
  point -- `build programs`, or before the command-line standard (decision
  0285) `release programs` -- read with Git from the commit's files that
  declare it (the tree's `crates/atomos-task-grammar/src/release.rs`; the
  task program's help before). The stage builds a base by `cargo xtask
  build programs` alone, as its built program's `cargo xtask build --help`
  names it: a base that cannot be built so -- one from before the
  command-line standard among them -- is not compared, a skip said in the
  run's summary and never a pass (the coordinator's ruling (b) on the
  review's finding 1). `main` stood on 2026-12-08 at a commit from before
  it, which no release tier made, so that a bench against it could compare
  nothing; the pin is `develop` as cut 8 landed it, the first landed tree
  that builds its programs by `cargo xtask build programs` (Q-753, the
  coordinator's D-20270101-0948, amending D-20261228-1905 for this one
  move). Once a release is
  `main`, `main` is the base whatever the list pins -- no pin moved by hand
  outweighs a release -- and the pin is spent: the stage says so. Taking
  its line out is to be the release step's, 02-releasepointer, the act
  that moves `main`, which is also to bundle `refs/heads/main` for the
  release lane beside `develop`; neither is done yet (roadmap M15.49,
  "Left"). The list holds one line at most, as its head says, and its
  commit is one that builds its programs by the entry point, held by the
  lint stage's job, which reads it from Git's objects -- a pin the stage
  could only fail on is refused before it lands (C-BENCH-2, §10,
  `atomos-conformance`'s `bench_base`); commit by commit a pin is
  written or moved only by the owner's grant -- its decision a question
  settled on the change's base that names the list and that the list cited
  on no line before -- its line goes freely, the list never, and the list
  came in once without a grant (C-BENCH-3), so that no later commit pins a
  base past a slowdown it would hide; a pin the candidate was not made
  from, or one the checkout does not hold, is refused; where `main` is
  from before the entry point and nothing is pinned, `main` is the base and
  the stage fails, saying it cannot be built as a release (below);
- neither: the stage fails, "main names no commit, and the release before
  is what the candidate is compared with", and the places it looked.

The stage's last line names both commits, the candidate's and the base's.
The version before is cloned beside the tree, on its disk, sharing its
objects -- outside it, as cargo reads the configuration of every directory
above the one it runs in, and the candidate's must not build the version
before -- built there by its own `cargo xtask build programs` into its
own target, as it was released, and removed when the bench is done. A block names its
own base by running the bench itself:

```sh
cargo xtask scenario verify --before ../atomos-base --candidate . --into /srv/work/bench/myblock
cargo xtask scenario list                    # the scenarios
cargo xtask scenario verify --before ../atomos-base --candidate . --into /srv/work/bench/myblock --scenario office-cold  # one alone
cargo xtask build synthetic --scale 4 --into /srv/work/synthetic4  # the synthetic project
cargo xtask budget verify synthetic-processor-exponent --atomos target/release/atomos --into /srv/work/synthetic  # its growth
cargo xtask budget verify validate-instructions-reference --candidate . --into /srv/work/count  # validate's instructions
cargo xtask budget verify engine-instructions-firewall --candidate . --into /srv/work/engine  # the template engine's, on one template
cargo xtask scenario why --candidate .  # the base the release tier compares with, and why
```

**The candidate's own work, counted.** Where every scenario is asked, the
bench counts the instructions the candidate's `atomos validate` executes
over a copy of its `docs/schema/reference`, by Valgrind's callgrind, and
judges the count by its row of `ci/budgets.tsv`,
`validate-instructions-reference`, a count gate (roadmap M15.144,
measurement 0492) -- and beside it the count of many machines, below, by
its two rows: no version before is needed for it, and a figure more than
its row allows -- its bound, or its cell's number where a decided trade
stands on that row ([the row's cell](#a-decided-trade-the-rows-cell)),
said with the cell where it held the figure -- fails the bench as a
scenario slower does. A count is
the work itself, not the machine's load: it moves from run to run by
less than 0.05 % and with the length of the paths counted (as "Reading
the count" says), so it
finds what the processor time's interval cannot resolve -- a fact of the
project read again for every machine, a table scanned again for every
name.
`cargo xtask budget verify validate-instructions-reference --candidate
CHECKOUT` asks it alone of a checkout whose `target/release` holds the
programs a release ships, and exits 0 where every row of the count holds
its figure and 1 where one does not. A row holds its figure where the
figure is within its bound and the bound lies no more than twice the
bench's margin of 0.5 % above it (archreview-r139 R139-12): a bound
further above lets a regression of the difference pass unseen, and is
said with the bound the row is to hold, the figure and the margin above
it. Above its bound a figure is held by its row's cell alone, where one
stands on that row and accepts it -- said with the cell; every row
without such a cell is judged as above. A row that does not hold its
figure is said with its bound, and the command that counts again
(`recount: cargo xtask budget verify
validate-instructions-reference --candidate <checkout> --into <a
directory not there yet>`).

**Reading the count: the whole and the own part** (the coordinator's
ruling of 2026-12-29, roadmap M15.144). The bench stage and `cargo
xtask budget verify validate-instructions-reference` alike say, beside
the count and its verdict, the count's own part in one fixed line (here
of the reference on atomos-build11, 2026-12-30):

```
own: atomos 838576750 instructions; memcpy 2919011 calls; malloc 7129447, calloc 144914, realloc 270018, free 7268023 calls
```

The C library's `memcpy` moves by up to 2.5 M instructions between two
builds that make the same calls, as the binary's layout moves the
buffers it copies. So the bound is judged on the whole number, as
before; whether a block costs something is judged by its own part --
the instructions in atomos's own code plus the number of calls of
`memcpy`, `malloc` and `free` -- against its base counted by the same
command on the same host, and a block is asked to mend only what shows
there, from 0.3 M. The own part is read from callgrind's file
(`atomos_ci::bench::instructions::read`): the instructions the `atomos`
object at the checkout's path executed itself, not those of the
functions it called, and the calls of glibc's `memcpy` -- a function of
`libc.so.6` named `__memcpy_<variant>` or `__memmove_<variant>`, the
copy its `ifunc` chose, its checking variant `__memcpy_chk_<variant>`
among them; `memcpy@@GLIBC_2.14`, `memmove`, `__memcpy_chk` and
`__memmove_chk` are the resolvers the dynamic linker calls to choose,
and copy nothing -- and of jemalloc's `malloc`, `calloc`, `realloc` and
`free` in `libjemalloc.so.2`, the allocator atomos links. A checked
copy counts once: `__memcpy_chk_<variant>` falls into the copy's code
without a call, and callgrind gives that code to it, with no call on
(read in a count on atomos-build16, 2026-12-31). The objects'
own instructions add up to the count; a file where they do not, or that
names no such object, no call of `memcpy` or none of the allocator, says
`own: not said:` and why, never a nought, and the verdict is the whole
count's all the same. Two counts' own parts are compared by the reader,
the command on the tip and on its base beside each other. Three runs of
one build on one host (2026-12-30) differed in `atomos`'s own
instructions by up to 2,074 and in the calls by up to 29, where the whole
count moved by up to 781,708: jemalloc returns memory by the clock, so
that its own work and the `memset` and `memcpy` it asks differ from run
to run. The length of `--into`'s path moves the own part, as `atomos
validate` handles every path of the copy it counts, which begins there:
one of 32 characters against one of 1 counted 670 k more of `atomos`'s
own instructions, 1,150 more calls of `memcpy`, 231 of `malloc` and
`free` and 279 of `realloc` (atomos-build18, 2026-12-31; the checkout's
own path moves nothing). A base and its tip are therefore counted into
directories whose paths are equally long, `/srv/work/count/base` and
`/srv/work/count/tip0`. Two builds of one commit whose binaries differ,
atomos-build13's own and atomos-build5's, counted on atomos-build13 and
on atomos-build11 -- both AMD EPYC 9V45, the one processor model of the
build hosts -- into paths equally long (2026-12-30), said the same own
part within the runs' spread: `atomos` 838,574,676 to 838,576,750
instructions, `memcpy` 2,918,972 to 2,919,011 calls, `malloc` 7,129,445
to 7,129,447, `realloc` 270,018 to 270,019, `free` 7,268,004 to
7,268,023. Whether another processor model moves it is not measured.

**The count of many machines.** Both callers count a second project
beside the reference: the reference grown by 64 classes of desks
(`atomos_synthetic::desks_added`): `desk1` to `desk64`, each with the
`site` and `instances` of its `desk` entry and its file, written before
it where atomos's own YAML reader says the entry is, so that the project
lists 71 machines. They say the count, its machines and what a machine
more costs -- the two counts' difference shared by the 64 -- each with
its verdict, and that count's own part, in two lines of their own:

```
many: <n> instructions at 71 machines, within its bound of <n> (ci/budgets.tsv, validate-instructions-many); <n> a machine, within its bound of <n> (ci/budgets.tsv, validate-instructions-a-machine)
own: atomos <n> instructions; memcpy <n> calls; ...
peak: <n> bytes held at once at 71 machines, within its bound of <n> (ci/budgets.tsv, validate-peak-many)
```

Two rows judge it, each a count gate as the reference's is (measurement
0602): `validate-instructions-many` the count, and
`validate-instructions-a-machine` what a machine more costs. The second
is no copy of the first: a change that makes the project's own work
cheaper by more than it makes the machines' dearer keeps the count
within its bound, and only the cost of a machine shows that each
machine costs more (archreview-r170 R170-8). A grown reference that
cannot be counted -- a row not there, a `machines:` that does not read or
lists no `desk` -- is said, `many: not counted:` and why, and fails as a
reference not counted does.

**What validate holds at once.** Over the grown reference the bench also
runs `atomos validate` under Valgrind's DHAT and reads the most bytes of
the heap it held at once, its `At t-gmax` line: the `peak:` line above,
held by its own row, `validate-peak-many`, a count gate as the
instructions are -- the same in every run of a build to within hundreds
of bytes (measurement 0602). It holds what keeping a machine's derived
claims for the command costs: the instructions fell by more than half
there while the peak grew six times, and no row said so
(archreview-r181 R181-6 (a)). DHAT saying no peak fails as a grown
reference not counted does.

The reference's seven machines weigh what a machine costs a seventh: a
change that made each machine cost 114.6 M instructions instead of 64.6 M
counted 9.3 % more on the reference and passed its bound, and 57.6 % more
at 71 machines (archreview-r153, 2026-12-30). Two runs of one build of
64adf22ddc5 on atomos-build16 (2026-12-31) counted 5,822,203,739 and
5,823,597,345 instructions at 71 machines, 64,480,400 and 64,514,384 a
machine, `atomos`'s own part 2,961,842,455 and 2,961,833,290; the
command, built already, took 59 s there for both counts. Every `cargo
xtask budget verify validate-instructions-reference` runs both counts,
and so does the release tier's `bench` stage.

Beside it the bench counts the candidate's template engine, atomos-jinja
(roadmap M0.166, measurement 0517): the instructions one render executes
of each of three templates -- the firewall's ruleset, NetworkManager's
settings and the website's start page in its layout -- pinned, with their
contexts, in the release tool `atomos-manual-build`, which renders them
when asked `__engine render --template <name> --times <n>`. Each template
is counted at 20 renders and at 40, and the difference divided by 20 is
one render's count, the program's start falling out; each is judged by
its row, `engine-instructions-firewall`, `-networkmanager` and
`-site-page`. The inputs are pinned so that only a change of the engine
moves the count, never one of the ruleset, the settings or the site.
`cargo xtask budget verify <row> --candidate <checkout>` asks one
template's alone, and exits 0 where its count is within its bound and 1
where it is beyond it.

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
([`--locked`](../manual/src/concepts/debian-underneath.md#the-lock-list)); where the two versions'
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
| `lobby-test` | everything, the prober built | `atomos test` of the kiosk's image, its breaking and disturbances left out; judged by the programs' processor time and by what coming up took the kiosk's image itself: the processor time its machine spent until its test daemon started (below) |
| `office-test` | everything, the prober and both machines built | `atomos test gw01 --settings gw01.settings.yaml --settings files.settings.yaml`, its breaking and disturbances left out: the gateway built by its test and booted with the file server beside it, each bound by its own settings file; judged as `lobby-test`, the start and memory the gateway's, the programs' processor time the whole command's, the two machines' builds from the cache among it |

`office-archive-move` stands for an archive move by emptying `steps/`: it
cannot tell a step whose packages did not change from one whose did, and so
it cannot show what roadmap M15.53 gains -- package steps keyed by what
they install, an archive move that touches nothing installed costing
seconds (PF-8, office 70 -> 2.6 s). After M15.53 it still rebuilds every
step. A scenario of two real archive states, the same packages in both, is
roadmap M15.85's.

| `studio-cold`, `studio-warm` | as `office-cold`, `office-warm` | every machine of the studio, the desks' class among them, built by the bench as its operator (below) |

**The operator.** The studio, the office and the laptop build only with an
administrator: the studio's router names a key and two passwords of the
project's vault, the office's gateway carries a vault of its own made from
the project's, with the password it dials its provider with, the laptop's
vault, made from the project's too, gives the pool its home lies on its key
at boot, and a project
an administrator pushes versions to has each networked machine say where
its updates come from. The bench operates each version's copy of them as a
person would the first time: an administrator made by `atomos admin init`,
with a key of the bench run's own -- made in the run's directory, under a
passphrase drawn for the run, removed when the run ends -- and then
`atomos validate` asked until it is content, each refusal answered by the
write or the vault entry it asks for. What the bench may write is data,
each write keyed by what its refusal says, and one loop answers by it
(`STUDIO`, `OFFICE` and `LAPTOP_DESKTOP` of the crate
`atomos-example-operation`, and its `operator`: the one data and the one
loop the effect stage's test of each example founds it by too, strictly,
at every landing): the studio's three machines' `updates`, the desks'
unbuilt receiver acknowledged, and the router's two vault entries
generated; the office's two machines' `updates`, the file server's unbuilt
receiver acknowledged, and the gateway's vault entry generated; the
laptop's `updates`. A refusal nothing answers, or answered already, stops
the bench; so does a write of the candidate's data that its
`atomos` never asks for, so that the data cannot outlive its refusal. The
version before is operated as far as the data reaches; where it asks for
more, its studio is not compared. The desks' socket is the example's own
(`desk.atomos.yaml`), as every stateless example machine binds its
networks, so no build is refused for it. This is the bench's stand-in for
the assistant's commands (roadmap M3.61) -- `--set`, `--acknowledge`,
`--secret <entry>=-` -- which its writes become once they land.

**Each machine its own settings.** A scenario names the settings files
its command is given, and the bench writes each beside the version's copy
of the project before anything runs, as an operator writes one for each
machine ([each machine its own
settings](../manual/src/concepts/projects-machines-and-settings.md#each-machine-its-own-settings),
roadmap M15.145): the lobby's kiosk is built with its name,
`kiosk01.settings.yaml`, and the office's gateway is tested with
`gw01.settings.yaml` and `files.settings.yaml`, each machine's networks
bound to the PCI slots QEMU's cards are put in. The office's machines are
installed and name no socket, so that without them `atomos test` refuses
the gateway before it is built; the office's builds bind nothing, as an
installed machine's networks are its installer's. An image built already is tested
with none: its build's settings bound it.

**What is not measured yet.** Every scenario is measured. The images'
quantities no scenario measures yet (below) are listed in every run and
said as not measured, never as passed or left out; each changes no exit
status, and is written to `outstanding.tsv` with its row. The scenarios'
own test holds every such entry to a row of the roadmap that is not done
and turns red once it is, so that the entry cannot outlive its reason.

**Each run** is the version's `atomos` started in its project, as a person
starts it, with `ATOMOS_TIMINGS` naming its [timeline](../manual/src/concepts/how-atomos-speaks.md#the-timeline):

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
  and the rest ([its timeline](../manual/src/concepts/how-atomos-speaks.md#the-timeline)); a version from
  before the timeline has none, and its whole times are compared all the
  same.

**In turn.** The runs of a scenario alternate between the versions, the one
that goes first changing every round -- A B, B A, A B -- so that a load that
rises or falls over the bench weighs on both alike; the rounds are even, so
that each goes first as often. Six rounds a version for a scenario of
minutes, twelve for one of seconds (`--rounds`, `--warm-rounds`, each an
even count from 6 to 50), and more, up to fifty, where a scenario's wall
time asks for them (the verdict, below). A run has an hour; one that
overruns it is ended and fails as its version's.

**Room first.** Each seed is a project's cache with everything fetched and
its images, and every run takes a copy of one. Before it lays anything
out, the bench asks `df` how much room the file system of `--into` has and
refuses to start where it cannot hold every seed of both versions and one
run's copy: six gibibytes a seed (`--seed-room`), from four seeds of the
studio and the office that took 13 GB and filled a build host's 32 GB
system disk on 2026-12-23. So the bench writes below a machine's large
disk -- the release tier into `target/bench/run` -- never into a home
directory on its system disk.

**The verdict**, per scenario and per time, its processor time and its
wall time, each by its own row: the shift between the versions in the
logarithm of time, estimated by Hodges and Lehmann -- the median of every
difference between a candidate's run and one of the version before's -- and
bounded by the exact distribution-free interval of the
Wilcoxon-Mann-Whitney test. Each time has its criterion:

- **Processor time** is **slower** where the whole 99 % interval lies above
  its least change that counts -- 3 %, and 10 % for a run of seconds, whose
  spread is larger --, **faster** where it lies wholly below, which is
  said, **same** only where the whole interval lies within the least change
  either way, an equivalence shown, and **undecided** where it reaches past
  it: a change of that size neither shown nor ruled out, which passes the
  gate as `same` does ([decision
  0343](decisions/0343-the-statistics-of-every-measurement.md); the
  estimators are `atomos-statistics`', which every measurement is said in;
  [measurement 0191](measurements/0191-the-bench-s-baseline.md): the
  processor time of the same work varies by a few per cent on a shared
  machine).
- **Wall time**, what a person waits for, is **slower** where the estimate
  lies above the owner's 2 % and its 95 % interval above no change at all
  (decision 0279, question 12.1, decided 2026-12-22): a slowdown both large
  enough to matter and told from noise. It is **same** where its interval
  ends within the 2 %, or is no wider than the 2 % either side of its
  estimate, and **undecided** where a wider interval reaches past the 2 %:
  its runs cannot tell such a slowdown from noise, and the bench takes **as
  many rounds more as their noise asks for**, up to fifty a version, and
  judges all of them: a sample size re-estimated from the first rounds' own
  spread, after Stein (1945), and never from where the estimate fell -- the
  classical sample size of a two-sided test at 5 % with a power of 80 % to
  tell a shift of 2 % from none, which brings the interval to some 0.7 of
  the 2 % either side. A true shift below the 2 % is decided as surely as
  none, and held. A wall time still undecided then is **not resolved**:
  said, with the rounds that would resolve it, as a skip of the stage,
  never as a pass. Where the first rounds ask for more than 200, four times
  the most the bench takes, it says so at once, with no second stage that
  could not resolve it. **The wall time's gate is off**, and comes into
  force with [measurement
  0428](measurements/0428-the-bench-s-wall-time-against-itself.md)'s table,
  taken by the release lane on the release machine as a release runs,
  where it shows that machine resolves it (the coordinator, 2026-12-26 and
  2026-12-30): until then its rows are measurements, and the bench counts
  each wall time -- its shift against the 2 %, the spread of its runs and
  the rounds that would resolve it -- and fails nothing by it.

Every other quantity a run says -- a machine's moments and memory, an
image's bytes -- is said beside them with its own interval and never
gates. Why not a bootstrap: from six values its interval covers less than
it claims, and it needs random numbers, so the same times could give two
verdicts. Phases are said, never judged: compared one by one, a few dozen
of them would find a difference by chance in every run.

**Measured again before it fails.** A scenario slower is measured again, as
many rounds more, numbered on, and as many more again as its wall time's
noise asks for; it fails only where the same time is slower again. A wall
time the first pass left not resolved that only the second finds slower
stays not resolved. With nothing changed, a scenario's processor time of six
rounds comes out slower by chance at most 4 times in 924 (the share of the
runs' arrangements its 99 % interval leaves out above), whatever its noise,
and slower twice at most once in some 53 000; measurement 0191 gives the
rate for a whole release run from the noise it measured. Its wall time,
judged on a 95 % interval and an estimate above the 2 %, comes out slower by
chance in at most one pass in 25 on a 2 % noise, and so twice in at most one
in 625 (the Monte Carlo test of `atomos_statistics`' shift,
`the_rounds_the_first_stage_asks_for_resolve_a_shift_below_the_least_and_find_one_beyond`).
A true shift just below the 2 % is judged slower more often -- one of 1.5 %
in about a third of the passes on a 2 % noise, and so about one in ten
measured again: the owner's criterion puts its line at the estimate, and the
second pass is what holds such a shift.

**Each scenario's two shifts are rows of the candidate's
[`ci/budgets.tsv`](#the-table-of-budgets)**: A/B regressions whose
instrument is `bench:<scenario>`, each its bound the least change its
verdict counts, its unit the time it judges -- `bench-<scenario>` processor
seconds (`+3 %` for a run of minutes, `+10 %` for one of seconds),
`bench-<scenario>-wall` wall seconds (`+2 %`), a measurement while its gate
is off, which C-BUDGETS-1 takes as its row too. The bench reads the table of
the version it measures, so that a change and its bounds are judged
together, and refuses a scenario without both rows.

**A slowdown on purpose** -- an example grown, a feature that costs time, a
build made longer for the running machine's speed (§11a) -- is the decided
trade of its row's cell ([below](#a-decided-trade-the-rows-cell)) beside
the row's own shift, which stands: `accepted: +<n> % by <decision> for <row>
until <day>`; for processor time decided by the owner's grant: the cell's
decision is a question settled on the change's base, `Q-<n>`, that names
the table and the row; for wall time with a measurement record the change
brings, named in the row's measurement column (C-BUDGETS-2). Where the time
is not slower by its own criterion against the accepted shift, the scenario
is held and said as accepted with the cell, and fails nothing -- and a wall
time's resolution is judged against the accepted shift too, so that a
slowdown accepted is never held as not resolved. The cell accepts its
release's step once and until its last day: where the release before -- the
`--before` checkout, the bench's base -- holds its trade it is spent, and past its day
it lapses; either accepts nothing, the bench says so for the scenario before
it measures, with what to do, and a scenario slower than its own shift fails
-- nothing is accepted for good, and no base but the stage's is compared with.
A release before whose table, or a row of it, the candidate's reader refuses
-- its columns another version's -- holds no cell there, said once: the
release before passed its own lint, and its step cannot be told any other
way (the counts stage's rule, `atomos_conformance::budgets::Before`).

### The table of budgets

`ci/budgets.tsv` is the table of atomos's budgets (decision 0279 section
4; CONTRIBUTING §5d rule 45, C-BUDGETS-1, C-BUDGETS-2 and C-BUDGETS-3): a
row a measured quantity held to a bound -- its quantity, unit, scope, class,
bound, noise, instrument, measurement record, rule, breaker, and why. It
holds today the commit tier's processor time, the bench's scenarios, the
reference projects' warm rebuilds -- the steps that run again, the files
each machine fetches, the entries of its steps the cache keeps that no
record reaches (BT-6) --, the synthetic heavy user project's growth, and
the absolute budgets the `budgets` stage judges: the archive reader's first
entry, the camera's 1080p conversion, the confinement's start and the
picture loader's first frame. The budgets still written elsewhere -- the
apps' start bounds of the desktop's R22.9, the fuzz seed's budget and the
tests' durations (`ci/test-durations.tsv`) -- move into it by roadmap
M0.391; a new budget is a row of it. Its classes are rule 45's: a
**count gate** (steps, bytes, packages, an image's components, frames,
system calls, files, entries, an exponent; `= n`, `<= n` or `level`), a
**cpu gate** (processor seconds; `<= n` or `level`, the judge's moving
level), an **A/B regression** (the bench's version before against the
candidate; `+n %`) and a **measurement** (a person's wait on the wall clock,
recorded on a quiet machine, or a quantity no instrument judges yet, as the
synthetic project's exponents; never a gate; `-`). A cpu gate holds an
exponent of processor time as well. A gate never counts the wall clock
alone: an A/B regression does, its two versions taken in turn on one
machine, so that a load falls on both.

The lint stage holds it: every row in its form, on a measurement record of
`docs/measurements/`, its instrument -- `bench:<scenario>` or
`crates/<crate>/<file>.rs::<function>` -- and its breaker, a `#[test]`
that proves the gate fails beyond its bound, held by the tree, and every
scenario of the bench with one row of its processor time and one of its
wall time (C-BUDGETS-1); and, against the
change's base, a looser bound, another unit or instrument, a gate made a
measurement or a shift accepted for a release only with its justification
-- the reason a count's change cites in its why where the count follows
from the configuration, the owner's grant for any other count and for
processor time, a measurement the change brings for wall time -- and a
gate's row goes only once it is a measurement (C-BUDGETS-2). A count
follows from the configuration where its row says so, `follows:
configuration`: a count gate of what a project, an image, an app or a
program is configured to hold, which a configuration asking for more makes
larger; never an exponent or a count held to nought, which are atomos's
own. The rule refuses the mark on any other row, and a mark the base had
not is a loosening that takes the owner's grant. A new row's `accepted:`
takes the grant as an old row's does.

#### A decided trade: the row's cell

A regression is mended, reverted, or decided -- and a decided one is
written in one place, the cell of its row (study qualityconcept §7.2
item 3; CONTRIBUTING §5d rule 45):

```text
accepted: <bound> by <decision> for <row> until <day>
```

- **the bound** accepted beside the row's own, which stands: looser, and
  of its kind -- `+<n> %` on a row held by a shift, `<= <n>` on a row held
  to a number;
- **the decision** that made the trade, which is its justification: a
  question settled in `docs/QUESTIONS.md`, `Q-<n>`, or a decision of the
  register, `D-<YYYYMMDD>-<HHMM>`, recorded on the change's base before the
  cell cites it, its text or its entry naming `ci/budgets.tsv` and the
  row, and of the row's class -- for processor time and counts the
  owner's grant, a settled question no row cited before; for wall time
  either, with a measurement record the change brings, named in the row's
  measurement column. The row's `granted:` justifies the row's own bound,
  never the cell;
- **the roadmap row** whose work the trade is for, which the roadmap
  holds;
- **its last day**, `YYYY-MM-DD`, at most 92 days after the change that
  writes it, as a list's debt (CONTRIBUTING §10); the reason is the row's
  why.

A cell stands only on a gate whose verdict reads it, and every such
verdict fails above the row's own bound unless the cell accepts it,
naming the cell it used: the bench's A/B regressions, the `counts`
stage's counted scenarios, and the instruments
`atomos_conformance::budgets::READERS` names -- stage 1's bound
(`atomos_ci::times`), the counts of `atomos validate`'s instructions --
the reference's, the grown reference's and what a machine more costs,
each row by its own cell alone (`atomos_ci::bench::instructions`) --, the warm builds' fetched files and
kept entries, the synthetic project's growth, the tests among them judged
by `Budget::held_by`. A measurement judges nothing, and an
absolute budget is judged by its test's own number: neither takes a
cell. On a row compared with a version before, a cell accepts the step
once: the bench's is spent once the release before holds its trade, a
counted scenario's once the change's base holds it -- and a verdict that
would need a spent cell fails, saying to take it out. A version before
whose table, or a row of it, the candidate's reader refuses holds no cell
there, said once (`Before`, one rule for both). The version before holds
the trade unless the cell steps beyond its cell: a second step takes a
decision of its own **and** a looser bound, never the decision alone,
and a day or a roadmap row written anew decides no step. Past its last
day a cell accepts nothing in any reader -- the bench, the `counts`
stage, stage 1's bound, the counts the tests hold -- and the release
tier's `budgets` stage fails, said beside any fault that ends the stage
early. To keep a trade longer, its cell is **renewed**: its decision
kept, its day moved alone, by a fresh grant in the row's `granted:` --
a settled question that names the table and the row and no row cited
before; never a new decision, which would accept a second step nobody
decided.

C-BUDGETS-1 holds the cell's form, its reader and its roadmap row;
C-BUDGETS-2 holds a cell on a new row, or stepping beyond the base's, to
a decision the base records of that row and of the row's class, and to a
last day still to come and within 92 days; a renewal to its fresh grant
and its days; a bound tightened, its day kept, to a decision the base
records, its own or another (tightening gives nothing away); and refuses
any other decision changed without a looser bound, and a bound loosened
by the same decision. A tolerated red is no trade and never a cell: a test red by time on
a shared machine goes to the quarantine of reds (landingdesign §3.6,
01-redcourse), a list apart.

Its programs read it through `atomos_conformance::budgets`, the one
reader: the bench each scenario's shifts, the driver stage 1's bound, the
acceptance tests the warm rebuilds' and the images' counts, the `counts`
stage its scenarios, the `budgets` stage its absolute budgets and every
cell's last day.

**Every example image's components** are a count gate (decision 0279,
question 12.4, decided 2026-12-22): rows `components-<example>-<machine>`,
`<=` the components the image held when the row was measured -- Debian's
packages and what atomos laid itself, its programs, objects and trees, as
the build's record names them ([measurement
0429](measurements/0429-the-components-of-every-example-image.md)) -- marked
`follows: configuration`. Every example's first build at every landing (the
effect stage's `the_example_<name>_is_built_from_a_checkout`) holds each
machine's record to its row, so that a component an image did not have fails
until its change raises the row with its reason in the row's why; the
image's bytes are said beside the count, never gated: the owner's "every
codec ships". The count is the interim's: once the composition record
(M15.60) is written into the image, its components are counted there, and
each added one carries its why-chain from the dependency model rather than a
row's sentence (roadmap M0.471). **Debian's archive is a cause of its own**:
the effect stage builds the examples against the archive as it is, with no
lock list committed, so that a point release or a security update can bring
a package the image did not have, in every lane's landing at once. The
refusal names what came in and what went out since the count, against the
composition counted then --
`crates/atomos-cli/tests/golden/components/<example>-<machine>`, as many
lines as the row's bound, which `ATOMOS_BLESS=1` writes where the build
holds more components or it is missing -- so that the archive's cause is
read off the message, and the row is raised with that reason. Once the
committed lock list exists, the count follows it.

**The synthetic heavy user project** is how a budget is held as a project
grows (STD-PERF-03): `cargo xtask build synthetic`, given a scale
(`--scale`) and a directory (`--into`), writes it, a pure function of its scale (the leaf `atomos-synthetic`, its
tree's fingerprint a golden test) -- sixteen machines a scale in four kinds,
files, desks, services and runners, 2,000 files to ship, 300 services and
ten opaque commands, the variables whose output atomos cannot know before
it runs them; no finding to acknowledge, whose digest only `atomos
validate` gives. The exponent of each quantity's growth is a row of the
table ([measurement
0346](measurements/0346-the-synthetic-heavy-user-project.md)): its plan's
steps a count gate, `<= 1`, held by atomos-cli's test of `validate`, which
writes the project at scales 1 and 2, validates each whole and fits the
steps its plans hold; and the processor time `atomos validate --plan`
spends on it, a measurement, taken by `cargo xtask budget verify
synthetic-processor-exponent --atomos ATOMOS --into DIRECTORY` (its rounds
`--rounds`), which writes
scales 1, 2, 4 and 8 and plans every scale in each round, in turn and in
the reverse order the next, so that a machine's changing load falls on
every scale alike, and says the medians and both exponents. Container
images, source recipes, base components fetched finished from the central
store and every module enabled once are not in it yet (roadmap M0.323).


**The exit status** is the CI's: 0 every scenario compared and none slower;
1 a scenario's processor time or its wall time slower twice, the
candidate's instructions more than their row allows, or the candidate
failed -- its example missing, its seed or a run failed, a place of the
cache missing, a timeline that does not read, its instructions not
counted; 4 none slower and a scenario not compared, or its wall time not
resolved, as a run with a skip ([decision
0424](decisions/0424-how-a-change-lands.md)); 3 a usage error. What could
not be compared fails no candidate, and is no pass either: each such
scenario is written to `left-out.tsv` with its cause, one of a fixed set,
and the stage says each as a skip -- a skip no row of `ci/skips-allowed.tsv`
allows holds `main`, and each row is the owner's to consent to (Q-322):

| The bench stage's skip | When |
| --- | --- |
| `bench: not compared: the base, <commit>, has no cargo xtask entry point to be built as it was released by` | a base from before the entry point: its driver's help names no `build programs` (decision 0285's grammar), so it cannot build its set as it was released |
| `bench: not compared: the base, <commit>, could not be built as it was released` | its build failed |
| `bench: <scenario> not compared: the version before could not run it` | its example, seed or run failed |
| `bench: <scenario> not compared: neither version could be seeded for it` | both seeds failed |
| `bench: <scenario> not compared: the archive moved between the two versions' seeds` | their lock lists pin unlike states |
| `bench: <scenario> not compared: measured, not judged: the runs of one version found the cache differently` | runs that did unlike work |
| `bench: <scenario> not compared: measured, not resolved: its wall time's interval is wider than its shift on this noise` | the rounds its noise asked for, at most fifty, left its interval wider than its 2 % either side, or the first rounds asked for more than 200 (a wall time's gate on) |

A quantity that waits for a row of the roadmap is said as a skip of its
own, `bench: <scenario> not measured until <row>: <why>`, by the name of
the scenario it will be measured under -- the images' quantities no
scenario can measure yet (below) -- as the release tier's outstanding
stage says what is not built yet.

**The images.** Decision 0059 measures in stage 3, beside atomos's own
speed, the images' -- "start time, memory, size, databases, web services,
input and output, network" -- each the release before against the
candidate, as the builds are. Each version's image is built by its own
`atomos` and booted by its own `atomos test`, so that the comparison is of
the two versions whole, as for the builds; and what each scenario gates is
a processor time, the quantity of a run the code controls (CONTRIBUTING
§5d rule 45; decision
0279 §4's A/B class admits processor and wall seconds, and the wall clock
is said beside it as everywhere in the bench). What else is measured is
said, never gated: a wall clock's time is a person's wait, a measurement on
a quiet machine; an image's bytes are measured and shown, never gated, the
gated quantity being what an image holds, counted (decision 0279's 12.4,
F4); a service's memory is held to a budget of its own, a count, not to
the release before (0279 §4's count class; the desktop's apps by roadmap
M22.165).

| Quantity | How | Gated |
| --- | --- | --- |
| The start | `lobby-test` and `office-test`: the kiosk's image and the office's gateway booted by their tests, their consoles kept (`ATOMOS_TEST_CONSOLES`), and the daemon's readings read from the machine under test's transcript, `image.transcript` ([what coming up took](boot/testd.md#what-coming-up-took)): `machine-start-cpu`, the processor time the machine spent until its test daemon started -- the boot to `multi-user.target`, before any claim, and whatever had started beside it by then; the kiosk's browser, wanted by its compositor and not by that target, may be starting still, so that its own start counts in part, and the A/A says how much that spreads the runs -- and `machine-start`, the kernel's monotonic clock then; `machine-ready-cpu` and `machine-ready`, the same once every claim was answered and the machine settled, what the claims made it do among it | `machine-start-cpu`, beside the programs' processor time, against a least change of its own, 10 %: on a shared build VM the same build twice was judged slower in no split of its runs. The gate is coarse: a guest's processor time is not proof against the host's load as a program's is -- its kernel counts as busy the time its processors were kept waiting, and the same image's start spread from 5.7 to 11.8 seconds -- so that a start half again as slow was judged slower in 12 % of the splits, twice as slow in 73 %, three times in all ([measurement 0403](measurements/0403-the-noise-of-an-image-s-start.md)). The gateway's start spreads wider: its A/A on a loaded build VM (roadmap M15.145, 2026-12-30), the same build as both versions in six rounds, read 14.6 to 23.6 seconds over twelve runs while the host's other work kept 39 to 60 of its 64 threads busy, x0.972 with a 99 % interval of [0.759, 1.293], undecided -- so the same 10 % tells a far larger change of the gateway's start than of the kiosk's, and no record of its splits stands as 0403 does for the kiosk; the others said |
| The memory | the same runs: `machine-memory`, the proportional set size of every service and scope together once every claim was answered, each unit's in `readings.tsv` | said |
| The size | every cold build: `bytes:<machine>`, the bytes of the UKI and of each part of the image beside it -- the boot loader, the system image and its verity partition -- that the run wrote, the images in the run's copy of the project removed before it so that what its seed built is not counted | said |
| Databases | awaited, `databases`: a fixed workload of atomos's own against a project's PostgreSQL, the processor time a transaction gated, until roadmap M5.9 runs PostgreSQL | -- |
| Web services | awaited, `web-services`: a fixed corpus of requests to a served workload, the processor time a request gated, requests a second and their latency's percentiles said, until M5.87 runs a workload (the reverse proxy's plans are superseded, M1.4) | -- |
| Input and output | awaited, `pool-io`: sequential and random reads and writes on a machine's pool, the processor time a mebibyte gated, until M0.682 has the test daemon read and write a fixed workload on it -- since M15.145 a machine with a pool is tested, the office's gateway, each of the office's machines bound by its own settings file | -- |
| Network | awaited, `network`: throughput and round trips over virtio between two guests, the processor time a mebibyte gated, until M0.437 wires two guests by the kernel in a network namespace of the run's own -- through `atomos test`'s switch in user space a throughput would measure the switch | -- |

A run of a test whose machine's start cannot be read -- no console
of the machine under test, two, one that cannot be read, the start missing,
twice, broken or without processor time, or the daemon's own `nothing` and
why -- failed: the
candidate's fails the bench, the version before's leaves the scenario not
compared. Readiness or the memory a run's console did not hold whole is
said as such and its measure left unjudged: neither gates. Claims that did
not all hold leave the programs' processor time said and not judged -- a
test stops at its first claim that does not hold, and so did less -- and
the machine's start judged: it was read before the first claim was asked,
and the claims are the effect stage's. On real images,
`a_kiosk_kept_busy_as_it_starts_is_read_slower_to_start`
(`crates/atomos-ci/tests/bench_breaker.rs`, a measurement's test, run with
`--ignored` when what the bench reads is in question) runs the bench on the
workspace's programs against themselves, the candidate's kiosk given
services that keep a processor busy from `multi-user.target` on, and holds
that every run says its start and the candidate's is read a fifth higher
or more. It does not trip the gate reliably: the services start beside the
rest of the boot, not before it, and what they add before the daemon
starts varies -- x1.56 with three services and x1.52 with twelve, each
undecided, as measurement 0403 finds the gate for a start half again as
slow, and x3.11 in a third run, slower, whose measuring again ended with a
candidate's run that did not answer its claims within ten minutes. The gate's
own breaker on a real image needs a slowdown the boot waits for, a unit
ordered before the target, which no field of the configuration writes
(roadmap M0.44, left). Each awaited quantity is listed by `cargo xtask scenario list` and written to
`outstanding.tsv` with its row whenever the bench compares all its
scenarios, as the release tier does -- a comparison asked for scenarios by
name says theirs alone -- and
the scenarios' own test turns red once its row is done. The desktop's own
quantities -- the greeter, a login, an app's start, the idle memory, the
frames -- are roadmap M22.32's suites, measured on their own claims, and
not measured twice here.

`atomos test` is gated as a build is: the lobby's kiosk is started with a
display, as every machine of a project is ([how a machine is tested](../manual/src/concepts/how-a-machine-is-tested.md#the-virtual-machine)), and
every one of its claims holds. Measurement 0191 measured it before
that, when four of them failed in every run for want of a screen;
measurement 0403 found one more that failed in every run, the kiosk's
`kiosk:devices`, which still asked for the console in the compositor's
unit after the console's holder had taken it into its own (decision 0293),
and which asks now that the compositor holds no console.

Everything a bench did stays in its directory, which is to be empty when it
begins: `runs.tsv` (a run a line: its times, the others' load, the load
average at its start, the steps of its plan and how many of them the cache
held -- the cache's hit rate -- and how it ended), `phases.tsv` (every step
of every run), `readings.tsv` (what a run's machine said coming up took --
`started_ns`, `started_processor_ns`, `ready_ns`, `ready_processor_ns`, each
unit's `pss_bytes` -- and each image's `image_bytes` a cold build wrote),
`verdicts.tsv` (a scenario's pass, measure, its unit, medians, factor,
interval, verdict -- bytes are `larger` or `smaller` -- and its gate: held,
slower, accepted, unresolved, or said for a wall time counted with its gate
off and every measure that never gates), `left-out.tsv` and
`outstanding.tsv` (an awaited quantity not measured, by the scenario it will
be measured under, its row and why), each written again after every
scenario, and each run's log and timeline under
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
  same version twice on a loaded build host, tells what the processor
  time resolves there.
- **Both times judged, each by its criterion**: the research judged both;
  0191 measured wall times varying by up to a factor of 3.3 between rounds
  under the other lanes' load, so the wall time is judged only from
  question 12.1's answer on, with the rounds its noise asks for and its
  verdict said not resolved where they do not suffice, rather than a pass
  -- and its gate stays off, the time counted, until measurement 0428's
  table, taken by the release lane, shows the release machine resolves it.
- **No committed lock list**: each version's seed writes its own, from the
  archive the bench holds still -- a lock list kept beside each example
  would pin one archive state for every bench, and is a change of the
  examples.
- **Processor time from `/proc`**, not `perf stat`'s task clock: no tool
  beyond the kernel's own accounts, and the same sum.
- **Not built yet**, and on roadmap M15.49's row: a kept `bench.tsv` with
  the rule that a median above the least change three runs in a row is said
  even where no interval is; each run's peak memory, in a scope of its own; the
  stage held back while another tier boots machines on the VM.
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
  `cargo xtask` through rustup's proxy runs under whatever the working
  tree's pin chose before the driver runs a line. (Stages still in the script read the
  working tree until they are ported.)
- **The form is written, and a red shows its patch.** `cargo xtask format
  [<path>...]` writes the order of the rules of form -- C-FORM-1 to
  C-FORM-4 and C-MANIFEST-1's sections and dependencies -- into the files
  the change touches against its base, or into those under the paths
  named, by each rule's own ordering function, then rustfmt over each file
  it wrote. Where one of those rules is red, its job shows below the
  findings an `  FIX   ` line with the command and the files, the patch the
  fixer would write, made by the same function, for `git apply` in the
  repository's root, and a closing `  FIX   ` line (REQ-CI-6138).
- **The fix writes through no link.** `cargo xtask format` writes the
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
  the one owner table `ci/owners.tsv`, which `cargo xtask format` writes
  them from; the `lint` stage holds the two files to the table, every
  `#[expect]` that lifts a refusal to a file the table grants, and what
  each lift names to the functions its file is granted, since Clippy lifts
  a lint for all an attribute stands on ([decision
  0259](decisions/0259-the-test-strategy-requirements-traced-designed-judged.md)
  §14, CONTRIBUTING §7a rule 17). A renamed import, a glob, a macro's
  expansion and a function pointer are all the same call to Clippy.
- **A change, commit by commit, from its base.** The rules over a change
  (CONTRIBUTING §10, C-LISTS-1, C-LISTS-2, C-QUARANTINE-1, C-LEGACY-1,
  C-LEGACY-2 and C-BENCH-3, §13, C-TECHNOLOGY-2, and §7a rule 2,
  C-SPEC-6) read from
  Git's objects the base's commit -- `ATOMOS_AFFECTED_BASE`, else where the
  branch parts from `develop` (a block's commits, or QA's stack), else, on
  `develop`, `HEAD` where a tracked file has changes and `HEAD~1` where
  none has; with no base the lint fails, saying how to give one, the run
  says the base it compared with in full as it starts, and `cargo xtask
  base show` says it beforehand (`--repository DIRECTORY` for another
  checkout) -- each commit after it
  that changes a place they read, and the index, and judge each step
  against the tree before it on the day of the run: a breach a commit adds,
  a debt's day it moves later, a figure it raises fail but by the owner's
  grant read in the base, though a later commit takes it back; a tree
  before a step that holds no list gives no verdict and fails, but for the
  list's named introduction, and so does one without the quarantine's
  ledger. A row of the register of technology choices a step adds or
  changes with a look older than 60 days, or after the day of the run,
  fails (C-TECHNOLOGY-2), and so does a step that grows `ci/legacy.sh` by
  a line, a shell function or a check, or writes it again once deleted
  (C-LEGACY-1), or adds or renames a shell file under `ci/` (C-LEGACY-2),
  or makes a requirement of stage 3's table a skip without the owner's
  grant, a question settled on the base that names `` `outstanding` ``
  in its backticks and that no table before cites (C-OUTSTANDING-1); the
  same rule holds the last tree's table to consents the records hold and
  to roadmap rows still open. So does a pin of the bench's base,
  `ci/bench-base.tsv`, written or moved but by the owner's grant, and the
  list taken out (C-BENCH-3).
  The table of cited standards of the change's last tree is held on the
  day of the run, its form, each replacement and each day, and no
  requirement in force citing a row replaced (C-SPEC-6).
  Beside its steps, the change's last tree is judged against the
  base as one commit, so that no way through a weakened tree in between
  leaves more than one commit could. The verdict names the base and every
  step.
  Their cases are pairs of trees, each breaker with what its finding says,
  held by the same registry test. In the commit tier the same base is what
  a rule that judges file by file reads the touched files against
  (`atomos_conformance::Reach`, roadmap M0.213): only those of its kinds
  the change added, changed or took out, its lists whole; stages 2 and 3,
  and every rule of the tree's reach, read every file.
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
  every row held to its source -- by `cargo xtask validate generated`'s comparison,
  the test `cargo xtask build golden` runs, or a check named in `held:` -- or a
  debt; the registry is a list of `ci/`, its rows' form and debts
  `C-LISTS-1`'s. `C-TECHNOLOGY-1` holds the register of technology choices
  in `docs/planning/performance.md`: every layer with a row, each choice
  once, the decisions and measurements that chose it there, its questions
  settled, a choice no record made carried by a row, every carrier a row
  of the roadmap, and every look a day of the calendar.
- **Every parser is fuzzed.** The history, the tool list, git's answers,
  the rules' reading of Rust, of the lists of `ci/` (`ci/pauses.tsv`,
  `ci/polls.tsv`, `ci/test-durations.tsv` and `ci/generated.tsv` among
  them), of the owner table
  and of the documentation's links, the command lines, the machine's
  files, a fold's sides and locks, a bless's list and the bench's
  timelines each have a fuzz target; so do the dependency rules over any
  manifest, lock or record, and what the deps stage reads --
  licence expressions, `cargo metadata`'s answer, a snapshot's stamp,
  Rust's channel manifest, the Debian package's assets and the table of
  programs the release set takes its programs from.
- **A wait is written on its event, never for a while** (C-TEST-44 and
  C-CODE-44, CONTRIBUTING §5d rule 44). clippy refuses
  `std::thread::sleep` in every crate; a pause the code keeps says why in
  its `expect`. A test's pause kept as a debt has its row in
  `ci/pauses.tsv` (C-TEST-44); a program's own poll kept as a debt has
  its row in `ci/polls.tsv` with its owner, whose roadmap row and last
  day it carries (C-CODE-44). Each conformance rule holds its list to the
  marked pauses both ways. A window test makes no deadline on the clock:
  it waits through `atomos_desktop_testkit::wait`, or bounds a wait
  off the main loop on its own time (§5d rule 44 deadlines).
  A window test named for what its app says, said, told or warned of
  waits for the journal's entry by `atomos_desktop_testkit::journal`, or
  `ci/said-tests.tsv` names it with why, a debt (§5d rule 27 said).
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
  under the run; `cargo machete` runs with `--with-metadata` (Q-008),
  which asks `cargo metadata` unlocked, so over the index's files written
  out, whose locks are copies, and offline -- once a crate, so in the
  feature and release tiers alone, over the whole tree; the commit tier's
  C-DEPS-4 judges every key of every manifest.
- **What is on its way out is left out by name, for days, and said.**
  `ci/obsolete.tsv` (CONTRIBUTING §9; the owner, D-20261224-0210) names
  each test or test program a recorded decision has taken away, with the
  roadmap row that removes it and a last day at most 14 days after the
  row's first commit. The contract stage's job `contract/obsolete`
  (`atomos_conformance::obsolete`; a test named by
  `atomos_conformance::lists::identity::TestIdentity` and a row's debt by
  `lists::debt::Debt`, the one identity and the one core the lists share,
  archreview-r48 R48-6) reads
  the index's tests from the
  crates' sources as the compiler resolves modules, and the base's
  tests, specification, decisions and roadmap from Git's objects, and
  fails a row it refuses: never a test of security, safety or a critical
  requirement, of no known class, a claim, a test the base has not, an
  `#[ignore]`d one, or a name `--skip` might match elsewhere -- in another
  test, or in the source of a program of trials no `#[test]` names.
  Before any job the driver makes the same judgement and hands every
  test program of the stages contract, docbuild, affected, mechanism,
  coverage and flakes `--skip` and each admitted test's full name
  (`ATOMOS_CI_LEFT_OUT`; the flakes stage's rounds hand them to every
  program they start);
  the run's summary and `events.jsonl` (`"event":"left out"`) say each by
  its number, its name and its row, for each of those jobs. The coverage
  stage runs each row's left-out tests in a pass of their own
  (`ATOMOS_CI_LEFT_OUT_ROWS`), whose verdict it tolerates, joins what the
  pass reached to the measurement and names those lines by their row: no
  gap while the row lives (until the tests are run in Rust, roadmap
  M0.87). No outcome is changed by it but one: a step that must run a
  test fails where a row leaves out every test it runs. Each row cites
  the owner's own grant of it; a decision counts only by its own entry in
  the base's register. The dashboard counts the list's rows from
  Git (`git show develop:ci/obsolete.tsv`, every line not a comment).
- **One finding per cause.** A graph Cargo could not read is one finding;
  the checks that need it say nothing further, and the shipped programs'
  bans stop at the first graph cargo-deny could not read.

## The caller's variables

A job of a run is handed of its caller's variables of the project's own
(`ATOMOS_*`) only the inputs the driver lists (`atomos_ci::inputs`), each
with why a caller sets it and what it changes in the run; every other is
taken out of the job's environment, and the plan -- the run's `plan.txt`,
`--dry-run`, and the notes before the first job -- says each the caller set
but the driver's own: an input with its value, its effect and why it is
set, any other as handed to no job. So
no switch of the shell a gate was started from changes what the gate
judges. `ATOMOS_BLESS` would make a test write its golden rather than hold
its output to it, `ATOMOS_COVERAGE_GAPS=write` the coverage stage write the
list it judges by, and either would pass. Writing them is a person's
command of its own: `cargo xtask build golden --package PACKAGE --test
TEST` for a test's goldens (below), and `cargo xtask build coverage-gaps` for
the list of coverage gaps, which runs the coverage stage alone, in no tier,
and hands its one job the writer's mode itself. The driver reads `ATOMOS_CI_CORES`,
`ATOMOS_CI_HISTORY` and `ATOMOS_MUTATION_RECORD` itself -- the last it
hands the mutation job alone, and every other program starts without
it --, and hands its jobs the tier, the run's
directory and the revision under names of its own.

```text
ATOMOS_CI_CORES: the cores the run is planned on, exactly (default: the machine's, at most CARGO_BUILD_JOBS)
  set for a machine shared with other runs
ATOMOS_CI_HISTORY: where the times are kept, which the jobs' deadlines are drawn from (default: $XDG_STATE_HOME/atomos-ci/<machine>)
  set for a test or a machine that keeps its times apart
ATOMOS_CI_QUIET_WITHIN: how many minutes the driver waits for a loaded machine to be quiet, to run a whole commit tier above stage 1's bound once more; 0, none (default: 20)
  set for a test of the commit tier's bound, which waits for no machine
ATOMOS_MUTATION_RECORD: the gate's record of the mutation stage's verdicts, handed the mutation job alone, which takes a unit as judged where it holds a verdict the runner wrote at the unit's key, and writes each verdict that caught every mutant to (default: none, every unit run)
  set for a gate, which keeps the record where no commit reaches
ATOMOS_ACCEPTANCE_JOBS: how many acceptance tests run at once at most, their machines' memory counted all the same
  set for a machine whose processors the acceptance stage cannot weigh by itself
ATOMOS_AFFECTED_BASE: the change's base, a commit HEAD is built on, which every job that compares with it is handed as the driver resolved it, and which sets the crates the commit and feature tiers take as affected (default: where HEAD parts from develop, or on develop its last commit's parent)
  set for a block judged for its own change, from the base its gate names; a release, from the develop commit it released last
ATOMOS_BASE_FINDINGS: a file of the findings of the base's recorded stage 1, its first line `base <commit>`: in the commit tier a finding of a rule that judges file by file the file holds as often is said as the base's and fails nothing, where the commit is the change's base (default: none, every finding fails)
  set for a lane on a line whose base's own stage 1 is recorded with findings of the rules, handed by its gate (D-R42-1 (c))
ATOMOS_CANDIDATE_TIER: the tier the candidate stage runs under the candidate: feature or release (default: feature)
  set for a candidate of Rust's next release held to more than the feature tier
ATOMOS_CI_BUILD_BASE: where coverage's and the replay's own builds go in place of the checkout's root
  set for a run under the candidate of Rust's next release, which the candidate stage starts in a home of its own
ATOMOS_COVERAGE_REACHED: with 1, the coverage stage says each file's lines reached and measured, `reached <path>: <reached> of <measured>`, beside a verdict it does not change
  set for the move's rehearsal, which holds each file's lines reached before the move and after it (roadmap M3.82, its check V9)
ATOMOS_DISTRO_IMAGES: where the release tier's installations on other distributions keep their images (default: /var/tmp/atomos-distros/images)
  set for a machine whose /var/tmp has no room for the distributions' images
ATOMOS_DISTRO_WORK: where the release tier's installations on other distributions work (default: /var/tmp/atomos-distros/work)
  set for a machine whose /var/tmp has no room for the distributions' machines
ATOMOS_FLAKES_PLACES: the directory whose tmpfs, xfs and ext4 directories the flakes stage's rows make their temporary directories on, each held to its kind (default: /srv/flakes-<kind>, as ci/host-setup.sh lays them)
  set for a machine whose places of the flakes stage lie elsewhere, or a test of the stage's own
ATOMOS_FLAKES_PROGRAMS: the programs the flakes stage runs alone, <crate> <kind>/<name> with a comma between (default: every program of the scope)
  set for a test that failed in a flakes run, run again by itself
ATOMOS_FLAKES_ROUNDS: how many rounds the flakes stage runs (default: 42 in the release tier, 12 otherwise)
  set for a machine given more time, or less, than a release's run
ATOMOS_FLAKES_ROWS: the rows of its conditions the flakes stage's rounds take, by number (default: all twelve)
  set for a flaky test hunted under the conditions it failed in
ATOMOS_FLAKES_SEED: the seed a flakes run said, which draws its rounds again (default: drawn anew)
  set for a failure of a flakes run, run again as it ran
ATOMOS_FUZZ_SECONDS: how many seconds the fuzz stage's campaign runs, each target its share on a processor of its own (default: 120)
  set for a machine given to fuzzing, which no tier runs
ATOMOS_FUZZ_TARGETS: the targets the fuzz stage fuzzes alone, by their names under fuzz/targets/ with a comma between (default: every target)
  set for a change's own fuzz targets, fuzzed by themselves
ATOMOS_GREEN_BASE: the commit the commit tier's rustfmt and shipped programs' graphs judge the change against, where it is the change's base; any other names none (default: none, the change judged against develop's merge base)
  set for a lane whose base's own stage 1 its gate found recorded green (D-R30-1 (d))
ATOMOS_PACKAGE_WORK: where the package stage checks the release's Debian package (default: target/package-check)
  set for a machine whose build directory has no room for the package's check
ATOMOS_PROPTEST_CASES: how many cases each property test tries in a stage of ci/legacy.sh (default: 256)
  set for a machine given more time, or less, for the property tests
ATOMOS_PROPTEST_KEPT: the directory a property test keeps a case it finds in, at its test's file's path below it -- a run of the driver names its own directory's kept-cases over it, for every program its jobs start (default: beside the test)
  set for a person's run of the tests outside the driver, whose found cases are to stay out of the checkout
ATOMOS_SHIPPED_CLEAR: the commit of develop the commit tier's shipped programs' graphs may stand on where the change moved nothing they rest on; any other names none (default: none, every program judged unless the base is the one recorded green)
  set for a lane whose gate found develop's merge base clear of an open red of the shipped programs' job (open-reds.tsv)
ATOMOS_TEST_PROGRAMS_JOBS: how many test programs run at once (default: a quarter of the cores)
  set for a machine whose test programs contend with other runs
ATOMOS_TEST_SHALLOW: the directory a test's shallow directory -- for a socket reached by its path -- is made in -- a run of the driver names one of each test job's own under /dev/shm over it, removed at the job's end (default: /dev/shm)
  set for a person's run of the tests outside the driver, whose sockets are to lie in a directory of its own
ATOMOS_TEST_STEPS_COMPARED: the effect stage's tests keep each image step's result as their own and hold it to the first one the run kept under the same key, in the directory named, rather than share their steps in one the stage makes
  set for the nightly guard of repeatable steps, which shares nothing (D-20261229-1656)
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

1. `git cherry-pick <commit>` onto the stack. Git runs the fold's merges
   itself on every file `.gitattributes` names a driver for (below), so a
   pick stops only where they leave a conflict.
2. Where it stops on a conflict: each conflicted index, lock, file of
   counts or derived file merged by its tool, `cargo xtask fold merge
   --kind rows`, `--kind locks` or `--kind numbers` with the paths, and a
   derived file kept as ours's, as `.gitattributes` names it;
   whatever is left resolved by hand and staged. A lock that does not
   merge is made again by Cargo, from the manifests once they are settled.
3. `cargo xtask validate fold --onto STACK COMMIT`, `STACK` the stack before
   the pick -- after every pick, whether Git stopped or not -- and the pick committed
   or amended only once it passes.
4. Once the last pick is in: `cargo xtask validate fold --base BASE PIN`,
   `BASE` the commit the stack was folded onto and `PIN` its top -- every translation the
   base holds kept, where the top's template still holds its message --
   before any of the train's generated files is made anew, catalogues and
   their lists of what is untranslated among them.
5. Then `cargo xtask build derived`, and what it wrote
   committed -- a derived file is kept as ours at every pick (below), and
   every tier fails one that is not as derived.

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
| `rows` | a table row's first cell, or a `.tsv` line's, where it names one row in every version; any other line by its text | a row deleted on one side and left on the other is deleted, deleted and changed is a conflict, a row the base never had is added after the row it follows; a row neither side kept, where each side put a row of its own at its place, is a conflict that shows the base's row too (`||||||| base`), never two rows; a row both changed is merged cell by cell and a cell sentence by sentence -- item by item where it is a list of names -- never word by word; a table ordered by its keys stays ordered; lines both inserted where the base held nothing are both kept, ours first, each side's run of lines that are no rows whole and a run both inserted alike once |
| `numbers` | its skeleton, its digits one placeholder, where no version holds that skeleton twice; any other line by its text | a line both changed only in its numbers is `ours + (theirs - base)` for each -- a count both raised alike raised twice -- and is said |
| `locks` | -- (a package is its name, version and source) | every version of a name kept; a package merged field by field, its dependencies as a set of the packages they name, so a dependency each side added is kept; a version one side moved kept and the base's it left dropped; a name both sides moved apart, and a dependency on a package the merge took out, a conflict; the merged lock is staged only once `cargo metadata --locked` takes it for its workspace |

**Git's own merge drivers.** The merges are the same whoever merges: Git
runs them as merge drivers (gitattributes(5), "Defining a custom merge
driver"; decision 0252, amended 2026-12-28) at every merge, cherry-pick
and rebase in a clone set up for them -- a lane's rebase onto develop and
a fold on a build host alike -- so the shared files most blocks change
stop none of them where the merge resolves them. `.gitattributes` is the one table:
it names each shared file's driver -- `atomos-rows` for the indices, the
roadmap, `CONTRIBUTING.md` and the lists of `ci/`, `atomos-numbers` for
the command reference whose counts each block raises, `atomos-locks` for
the two Cargo locks, `atomos-derived` for each file `ci/generated.tsv`
marks `derived:` -- and each driver is the fold's own merge of that kind,
`timeout --kill-after=30 600 cargo --locked xtask fold merge --kind KIND
--ancestor %O --ours %A --theirs %B %P` (a derived file's, `cargo --locked
xtask build derived --ancestor %O --ours %A --theirs %B %P`): Git waits on a driver without a deadline of its own, so the
command holds one, about eleven times a cold build of the task on a
loaded build host (52 s, 2026-12-28).

Git hands a driver the base, ours and theirs as files and the path, takes
the result from ours's file, and the verdict from its exit: 0 merged, 1 in
conflict, the path then left with its three stages for the index form. A
row or count both sides changed apart is written with Git's markers at
that place, the rest merged; a lock whose packages do not merge, and a
version the fold cannot read, are left as Git's own text merge leaves them.
A driver sees one file, so whether Cargo takes a merged lock is judged
after the whole merge, by the tree's commit tier, which reads every lock
`--locked`. The drivers are defined in the repository's own configuration,
which no clone carries over -- `cargo xtask setup` writes them, `cargo
xtask doctor` says what is lacking and fails for it only where `--for` names
no stage, a developer's checkout, since no stage merges in the checkout
(a machine set up for stages notes it), and `git config --get-regexp
'^merge\.atomos-'` shows them -- and Git merges a file whose driver is
undefined as text, without a word. A clone is set up for the drivers only
where Cargo builds (the coordinator's ruling of 2026-12-28): vm-gate's
checkouts and the folds on a build host are to write the keys
themselves, which is the coordinator's part and not built here; the
workstation's clones stay on Git's text merge and the index form. So
`cargo xtask fold merge` says in one line where the configuration lacks a
driver, or defines it as another command, and goes on; it merges a path
only as the table names it.

A driver is the tree's own task, built by Cargo at its first run in a
clone and run under Cargo's lock of the build directory. Where it cannot
run -- no Cargo on the machine, a tree whose task does not build, its
deadline passed -- Git leaves the path in conflict with its three stages,
as it does for any driver that fails, but its work-tree file is ours's
version without markers. The index form (`cargo xtask fold merge --kind rows PATH`, or its
kind's) merges it from the stages; a `git add` of ours's text instead
loses what theirs added, and `validate fold` after the pick finds each row
of a table the block added that the result lost, so no row is lost
silently.

**Derived files.** A file no person reads as a statement, written from the
tree's own files alone and sound when stale, is derived where a tree is
put together rather than carried by every lane: its row of
`ci/generated.tsv` says `derived:` and why, its merge keeps ours's copy,
and `cargo xtask build derived` writes every such file again from the tree in one
step (`cargo xtask validate derived` writes nothing and fails where one differs). A fold runs
it as its last step; the landing queue will run it on each candidate
before its run (01-landqueue, roadmap M0.538, not built yet). The deps
stage's job `derived` holds the table and `.gitattributes` to one set, and
fails a stale copy in every tier, with the change and the command that
writes it -- until the landing queue's derive step, which relaxes the
check in the same commit (the coordinator's ruling of 2026-12-28). A test's golden file is a reviewed expectation, and a
page a change of meaning alters is read by its reviewer: neither is
derived, and C-GENERATED-1 refuses a `derived:` row of any generator
`build derived` does not run. To start, the one derived file is the resolved
features (`crates/atomos-epoch/data/resolved-features.tsv`), whose
forgotten copy reddened 105 stage-2 runs of 94 lanes in a week.

**The check after every pick.** Git applies a pick hunk by hunk, by the
lines around each. Where the stack moved a line the block deletes -- a
dependency a rename re-sorted -- both sides deleted it where it stood, the
stack added it further down, and Git keeps it without a word (2026-12-21).
`validate fold` takes each line a file loses in the commit -- deleted, or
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

**No translation is lost.** A block written on an older base holds an
app's catalogue as that base had it; where the pick takes its catalogue,
the stack's newer translations go, and the app's catalogue test, merging
the template again, lists them as untranslated -- work undone reads as work
still to do. Train D lost 51 German translations of the Camera's settings
so at one pick, and every other check passed it ([escape
ESC-14](escapes.md)). So `validate fold`, at every pick, proves a set inclusion
over each catalogue the four trees do not hold alike, read by
atomos-gettext's one reader of the format: every message -- its context
and its identifier -- that ours or theirs translates, and that the
result's template (the one `.pot` beside the catalogue) holds, the result
translates too: its entry present, not fuzzy, and every form said. Where
the two sides translate a message differently, either passes. `validate fold
--base BASE PIN` proves the same of a pin against its base, the
translations alone, as the fold's last step before the train's generated
files are made anew. A finding names the catalogue, the message, the side
that translated it and the mend: that side's translation taken, then the
template merged into the catalogue again by the command `ci/generated.tsv`
names for it (`cargo xtask build golden --package <package> --test translations`). Nothing is
excepted: a wrong translation is replaced by the right one, never removed
(decision 0105).

**A cell, sentence by sentence.** A cell both sides changed is merged by
the same three-way merge over its units: its sentences, bounded as
Unicode bounds them (UAX #29: after `.`, `!` or `?`, the marks closing
it and the space after, unless a small letter follows), or -- where
every version is names separated by commas or spaces, each with a digit
or a mark no prose word holds -- the items of its list. Where a side
holds the whole base cell and then, after a space, more, the base's end
bounds a sentence too: an amendment's note appended to a source that
ends without a full stop is a sentence of its own. Sentences both sides
appended follow the base, ours first -- theirs first only where its run
ends with what ours' begins with, joined there -- each side's run whole;
a sentence both changed, or one deleted and the other changed, is a
conflict with both rows whole. A word is never a unit: two sentences
appended to one cell share words, and a merge that aligned them by their
words kept of each only what the other did not match (escape ESC-10 in
[the ledger](escapes.md#the-entries): seven rows of
`ci/dependency-direction.tsv`; decision 0252, amended 2026-12-27).

**What every commit holds anyway.** Stage 1's `lint` refuses a conflict's
marker in any file -- a line that begins with seven of `<`, `|` or `>` --
and an id two rows of an index share: the questions, the decisions' and
measurements' indices, the roadmap's milestones. The crate count is
derived, the locks are read `--locked` and dead links refused in stage 1
as before.

## Blessing on a build VM

A golden file is written again by its test, `ATOMOS_BLESS=1` (CONTRIBUTING
§5d rule 32). `cargo xtask build golden --package PACKAGE --test TEST`
runs that test target -- `lib` for the unit tests; its ignored tests alone
with `--ignored`, an oracle's; the one test `--only NAME` names where it
names one -- with every feature, and lists each file of the work tree the
run changed, made or took away: a line each, its Git object and its path,
or `deleted`, in `target/bless/written.tsv`, said on standard output. A
file changed before the run and left as it was is not the run's. Where a
test needs what this machine lacks, the bless runs on a build VM, and
exactly the listed files come back; `cargo xtask validate golden --list
target/bless/written.tsv` then holds each where it arrived to its object,
and a file the list took away to being gone.

**One build of every test that writes files (REQ-CI-6272, roadmap
M0.242).** `cargo xtask build generated` -- writing, `--settled` and
`cargo xtask validate generated` alike -- builds every test the rows of
`ci/generated.tsv` name for `cargo xtask build golden` to run, not
`held:`, in one `cargo test --all-features` of their packages, with the
libraries' unit tests and each test target named, under one resolution of
features; `cargo xtask build golden` builds the same selection, its own
test added where no row names it, and runs its one program out of it. A
golden is so written and held under the one resolution. The driver's own
program is cargo's runner, as in a stage's test step (decision 0144): it
records how cargo starts each program and starts none, into a file of the
run's own that is gone once read, and cargo's artifact messages name each
program's target. A test program cargo linked and the runner did not
record refuses the build. Each test's program -- its package's test target
of its name, or its library's unit tests for `lib` -- is then started as
cargo would have started it, in its package's directory with the
environment cargo handed it, and handed `--ignored` and its filter; one
whose binaries were built again since is not started. Cargo takes `--lib`
and each `--test` for every package selected, so the build holds more
programs than the tests -- 109 where the tests need about 60 -- and where
a change reaches only the tests, a warm run compiles more than one call a
package did, while it compiles fewer where the change reaches their
libraries; every test's program is found before any runs, and a test whose
program the build does not hold is refused by its name. A test whose
binary was built again since the build, or that runs past its hour, fails
with its reason, and the tests after it still run. One `cargo test` a
package, the form this replaced, resolved the features of the crates the
tests share anew in each call, and so compiled the same libraries again
under other hashes, most of them in nearly every call (roadmap M0.242
gives the counts). `atomos-manual-build`'s `cargo run` stays a call of its
own: a program's build resolves the features of its one package without
any test's dev-dependencies, and to join the tests' build its package
would be taken among theirs, moving every test's resolution, and its
program would be started out of a test build, as no stage starts one.

## A release, built once and signed as tested

*(Decision 0115, 2026-12-18, as amended 2026-12-24 by the owner's word
D-20261224-0010, 2026-12-28 by his word D-20261227-1526-9 and 2026-12-30
by his word D-20261229-1147-8; built 2026-12-22, 2026-12-28 and
2026-12-30, roadmap M2.14, M2.8, M2.10.)* A signature of the release key
-- the owner's one key, a file of his on his own computer, which he signs
each version with himself, by his command -- says that the files it
covers are atomos at a commit, as stage 3 tested them. A release is built once: the programs
stage 3 built for its own tests are packaged, nothing is compiled for the
release, and no second build is a condition of the signature -- the owner,
2026-12-24 00:10: "Ja, doppelter Bau streichen, auf alle Faelle. Sowas
machen wir nicht mehr. Generell." ("Yes, strike the double build, by all
means. We don't do that any more. In general.") The builds stay bit for
bit repeatable, as the [Reproducible Builds
project](https://reproducible-builds.org/docs/definition/) defines it.
The coordinator's ruling of 2026-12-24 06:15, that no other build runs for a
comparison's sake, is superseded by the owner's D-20261225-0413-5: "the same
image built twice on the same machine and compared, in our tests and before
a release" (roadmap M2.36). The programs a release ships are repeated by the
job `repeated` (`atomos_ci::release::repeated`): in the release tier beside
the acceptance tests, `effect/repeated`, always; in the feature tier beside
the affected tests, `affected/repeated`, where the change since the run's
base reaches what the release set is built from -- a crate the release's
build root of `crates/atomos-epoch/data/resolved-features.tsv` builds, or
the workspace's manifest, lock, toolchain pin, cargo's configuration, the
neutral paths or the release set (`release::repeated::BUILT_FROM`);
elsewhere it says so and passes. The set is built by the one entry, `cargo
xtask build programs`, into the target directory cargo names for the
checkout, then again in a second checkout of the same revision that
`ci/revision.py` witnesses, into a target directory of its own, in the
changed surroundings of `release build --environment changed` -- the mask
`077`, half the cores, another home, user and path; the two lists of sums
are compared by `release::compare` -- every program the release ships; the
tools it is made with, never shipped, are built but not compared -- and kept
in the run's `repeated/` (the second build beside them where they differ,
for diffoscope), every program that differs named with both digests; and
every program the release ships, the Desktop's too, is asked `--version`, to
say decision 0068's line of the workspace's version and the revision stated,
but those `ci/unasked-versions.tsv` names with why (`atomos-init`, whose
arguments are the kernel's), the one list the docbuild stage's check of
the version reads too. It is the successor of the package check's repeat half
for the programs (R72-9). **A debt until packagesout:** the package check
(`ci/package-check.sh`) still makes a second package of the commit, so the
release tier builds the programs three times -- the effect stage's, the
package check's second and the repetition's second -- until the brief
packagesout removes the package and its check, and with them the third
build.
The comparison of the
release's bytes with a build CI made of the same commit for its own tests
is not built: `release verify` is its tool, and no CI build writes the
list and statement it takes yet.

```text
  publishing builder (the release VM), after a green stage 3:
    build release --environment reference --tested-by <run> --into <builds> <commit>
    (stage 3's tested programs packaged, nothing compiled)
        |  <builds>/<commit>/: artefacts, SHA256SUMS, provenance.json
        v
    __release request <commit> <build> <outbox>        (the lane)
    the statement checked against the commit and the list;
    held until the release set is a root, while a message
    ships untranslated, while a landed red of security
    stands, and from 1.0 while any known red stands
    (ci/quarantine.tsv, decision 0438)
        |  <outbox>/request: kind, commit, build/
        v
  the owner copies it to his computer      (no machine fetches it)
        |  <place>/request
        v
  the owner, as his own account at his own computer:
    atomos-release-signer sign <place>/request <medium>/release-key
    the key his own file; checks the request itself -- the statement,
    the screen lock's claims; writes CHECKS.txt; signs it and
    SHA256SUMS -- or refuses on his terminal, writing nothing
        |  <place>/answer
        v
  the owner copies it back
        |  <outbox>/answer.part, moved to <outbox>/answer
        v
  publishing builder: __release request <commit> <build> <outbox> again
    the answer verified by the commit's signer against
    docs/release-key.pem; the release laid out whole
        |  <outbox>/release
        v
  the owner copies it to the web space

  the repeatability test, the release tier's package stage:
    ci/package-check.sh: a second package of the commit, in a second
    checkout on the same machine; the two the same bytes

  the release programs' repetition, effect/repeated (and affected/repeated
  in the feature tier where the change reaches the release set):
    the set built twice by cargo xtask release programs's entry, the second
    in a witnessed checkout, changed surroundings; compared; --version read

  not built, run by no job until a CI build writes its inputs:
    release verify [--evidence <directory>] <release build> <CI's build>
```

- **Stage 3 names its base: the `develop` commit it released last.**
  Its checkout holds `develop` as a commit, detached, and not as the
  branch, so the change's base (CONTRIBUTING §10) has nothing to part
  from. The release lane names in `ATOMOS_AFFECTED_BASE` the `develop`
  commit it released last: the last point tested, so that the release
  tier's rules, commit messages, secrets, binding and `affected` judge
  everything since. A stage-3 run that names none is red, saying so,
  and never compares with the last commit alone (REQ-CI-654). The lane's
  loop is the coordinator's, outside the repository; this is what it
  must hand the run.
- **What is signed is what stage 3 tested** (0115 §1). On the release VM,
  `build release --environment reference --tested-by <run>` packages the
  programs stage-3 run `<run>` built and tested, in stage 3's own checkout
  and target directory, and names that run in its statement, with the
  commit's own `ci/release-package.sh` and no `--compile`: the script
  refuses where cargo would compile anything, and `build release` refuses
  a checkout that holds another commit. It lists every file it made in
  `SHA256SUMS` -- one form: a line an artefact, its SHA-256, two spaces
  and its name, the names in byte order -- and says what it built in
  `provenance.json`, an in-toto statement of SLSA provenance v1: the
  commit, the version, the lock list's SHA-256, the toolchain, its
  surroundings and its builder. Beside them it writes `claims`, the claims
  run `<run>` answered, read from that run's records in its directory
  (`<target>/ci/<run>/qemu`; a run named with no directory there builds
  nothing), each claim's id and verdict -- `ok` only where every answer to
  it held -- and the statement records their SHA-256, so that the owner's
  command signs by the claims that run held and no others. The version is the commit's -- the
  workspace's, a nightly of the commit's day in UTC -- so that a build on
  either side of midnight builds the same release.
- **What is signed is what was checked.** The signer's only way to the
  bytes it signs is the release build's list checked against its
  statement and the commit (`Release`, which only that check makes): it
  cannot be handed a list nobody checked. The statement is no line of the
  list -- when and where it ran are not artefacts -- so it is checked
  instead: it names the commit to be released, its host as a host's name,
  exactly the list's artefacts as its subjects, the reference
  surroundings, and the stage-3 run that tested what it packaged. The
  lane, which reads the repository where the signer reads none, holds the
  statement's version and lock list's SHA-256 to the ones the commit
  makes -- the workspace's version at the commit, a nightly of its day,
  and its `Cargo.lock` -- before it writes the request. The statement is
  the lane's own words, unsigned: the checks catch a lane's mistake, not a
  lane's operator.
- **Builds are repeatable** (Q-328). The package check's second package,
  of the same commit on the same machine, is the test that runs. The
  comparison of the release's build with a build CI made of the same
  commit for its own tests is not built: `release verify <first>
  <second>` takes two directories of a list and a statement each, and no
  CI build writes those yet (for the base, the block 03-baseci). `build
  release --environment changed`, callable and run by no job, clones the
  commit into a directory of its own and compiles everything anew into a
  target directory of its own (`--compile`), changing on purpose what
  reaches the build and one
  machine can change without root: the file mask (`077`) the checkout is
  made under, and so its files' modes, half the cores, the home and the
  user's name, and the paths of the checkout and the target directory.
  The zone, the locale and the mask of what the build writes are not
  varied: `ci/release-package.sh` fixes them itself (`LC_ALL=C.UTF-8`,
  `TZ=UTC`, `umask 022`), so a dependence on them is out of the
  comparison's reach, and the statement names only what was varied.
  Neither build inherits the caller's compiler flags or wrappers
  (`RUSTFLAGS`, `RUSTC_WRAPPER` and their kin) or its sysroot
  (`ATOMOS_SYSROOT`), and both are given the commit's time as
  `SOURCE_DATE_EPOCH`. A rebuild that compiles lays its checkout's own
  [sysroot](build/sysroot.md) first, held to that commit's pins. The files a build leaves are
  readable by all (`0644`), whatever mask it was built under. `release
  compare <first> <second>` compares two builds' lists byte for byte --
  read in their one form only, two lists are the same list exactly where
  they are the same bytes -- and checks that both statements attest the
  list both wrote and name the same version and lock list. The refusal
  names the first artefact, in the order of the names, that differs or
  that one build alone made; with `--evidence <directory>` it writes the
  refusal there and then `diffoscope`'s report on that artefact,
  `<artefact>.diffoscope.txt`, bounded in time (an hour) and in size
  (16 MiB, `--max-report-size`), never where the key is. A build whose
  refusal is kept as `<builds>/<commit>.evidence/` stays out of the
  rotation of kept builds until its report is there. A builder keeps the
  checkout and log of every build it keeps, a rebuild's target directory
  (`<commit>.work/elsewhere/target-rebuilt`) until its next build. No job
  runs the comparison: it waits for a CI build that writes its inputs
  (roadmap M2.8).
- **The signer is the owner's command and does nothing else** (0115 as
  amended 2026-12-30, §5; D-20261229-1147-8). The owner runs
  `atomos-release-signer sign <request> <key-file>` himself, as his own
  account, on his own computer; run as root it refuses. Nothing waits for
  a request and nothing starts it: it answers the one request it is
  named and ends. The key is the file he names, on his computer or a
  medium he keeps: read by atomos-secret's one reader of a key of a fixed
  length, opened without following a link and judged on the open
  descriptor -- a regular file, owned by the account that runs the
  command, no permission bit for group or others, exactly 32 bytes -- and
  held only while it signs. The signer asks no program, reaches no
  network, writes only beside the request, and signs in process with
  Q-410's composite (decision 0353), the list under
  `atomos/release-sums/v1` and `CHECKS.txt` under
  `atomos/release-checks/v1`. It reads no file of a request beyond 1 MiB
  and follows no link in it, and takes only a request of the one kind it
  gives, `sign-release` (`atomos_release_record::exchange::Request`).
  It reads the request only where it, each of its directories and files
  and the directory that holds it are the account's that runs it and no
  other's to write, refusing and naming the path otherwise: nothing it
  reads comes from a place another account writes. Beside the statement
  it checks that the request's `claims` -- the table the release VM's
  build wrote from the records of the stage-3 run it packages
  (`<target>/ci/<run>/qemu`, read by `atomos_ci::claims::answered`),
  `run<TAB><run>` first and then one `<claim id><TAB><verdict>` a row,
  carried by the lane as `build/claims` -- are the file the statement
  records by its SHA-256 among its resolved dependencies, of the run it
  names, and hold the screen lock's claims `desktop:lock/idle`,
  `desktop:lock/lid`, `desktop:lock/super-l` and
  `desktop:lock/held-until-unlock` with the verdict `ok`; it refuses
  otherwise, naming the claims' SHA-256, the other run or each claim
  missing or not held (D-20261229-1348-3 as amended by D-20261230-0009;
  decisions-r16 R16-1; roadmap M22.11). Claims written by hand are not the
  recorded file and are refused. It shows the commit, the run and each
  artefact by its SHA-256 before it opens the key. Until the lock's claims
  are answered under these ids, every request is refused; the gate host's
  signed verdict, the revocation list and the version rule
  (03-releaseverdict) and the log leaf before the signature leaves
  (03-releasesigner) are checked by the same command once those land.
  There is no rate limit: a limit guards a signer nobody
  watches, and with a person at the key it has no object. Its exit
  statuses: 0 signed, 1 refused (and why), 2 failed (the answer could
  not be written; nothing handed over), 3 a usage error.
- **What a signature attests is written beside it** (0115, §4; the
  coordinator's ruling of 2026-12-22). The signer writes `CHECKS.txt`
  itself, from the statement it checked and the build's list and nothing
  else, so the same inputs give the same bytes: the commit and the
  version, the build -- the release VM, which packaged what stage-3 run
  `<run>` tested -- its statement by its file's name and SHA-256, and the
  artefacts. It signs `CHECKS.txt` with `SHA256SUMS`, each with one
  composite signature (`<file>.sig`); the statement is published beside
  them, unsigned, as `provenance.<host>.json`, covered through the sum
  `CHECKS.txt` names. Where anything in the statement is wrong or
  missing, nothing is signed and nothing written: the command says why
  on the owner's terminal.
- **Nothing is signed yet.** No release is published -- signed, or moved to
  `main` as one -- until the release set is a root of the epoch generator
  (decision 0159's gap; the coordinator, 2026-12-22): `__release request`
  reads the commit's `crates/atomos-epoch/data/resolved-features.tsv` and
  ends with status 2, naming the precondition, while it records no root
  `release`. The checks run all the same, so that a build that does not
  attest its commit is known before the first signature. Nor is one
  signed before the owner has made the key and committed its public half
  as `docs/release-key.pem` ([releases](releases.md#making-the-key)).

### The release's exchange

No machine carries a request or an answer, and none reaches the owner's
computer: he copies both (D-20261227-1526-9, D-20261229-1147-8). Whoever
hands a directory over -- the lane, the signer or the owner -- makes it
whole under its name with `.part` and then moves it to its name, so that
no reader ever sees half of one ([the owner's steps](releases.md#signing-a-release)).

- **The lane's outbox** (`~/.local/state/atomos-release/outbox` of the
  lane's account on the publishing builder) holds `request/`, which the
  lane writes -- `kind`, `commit`, `build/SHA256SUMS`,
  `build/provenance.json`, every file readable by all, so that whoever
  the owner copies it as can read it -- `answer/`, which the owner moves
  in, and `release/`, which the lane lays out. A request of another
  commit gives way to a new request, and so does an answer of another
  commit whose release is laid out; any other answer of another commit
  stands -- it may be a signature carried back while a newer build came --
  and the lane makes no request over it, saying so, until the lane run
  for its commit lays it out or a person removes it.
- **On the owner's computer** the request lies wherever he copied it
  (`<place>/request`). The signer writes its answer beside it, in the
  request's parent directory: made whole as `answer.part/`, every file
  new, and moved into place as `answer/`. A part a run left that was
  stopped -- killed, its computer gone down -- is removed by the next
  run, which signs as if nothing had been there; where an `answer/` is
  already there, it refuses and writes nothing: the owner copies that
  answer back, or removes it to sign again. A refusal writes nothing and
  is said on the terminal; no refusal is carried back to the lane.
  *(Amended 2026-12-30: until then a unit of its own on a signing
  computer took requests from an exchange directory,
  `/var/lib/atomos-release-sign`, kept its state as `signing/`, took a
  request up again after a stop and answered a refusal as
  `answer/refused`; all of it is gone.)*
- **The lane takes the answer** only where the signer of the checkout's
  own commit, built from it by Cargo (`cargo run --quiet --locked
  --package atomos-release-signer --bin atomos-release-signer -- verify`,
  bounded to 30 minutes; nothing is installed on the publishing builder
  for it), says it is the answer to this request: the
  commit asked for, every file the one the lane writes itself from the
  same build, and each signature verified with the public half in the
  repository's `docs/`. The verifier is handed the lane's own copy of the
  answer, made in `release.part/`, so that what is laid out is the very
  bytes checked. It then lays the release out whole there and moves it to
  `release/`: the build's artefacts, each held to the signed list by
  atomos's own SHA-256 as it is laid, the list, `CHECKS.txt`, the
  statement and the two signatures, directories `0755` and files `0644`;
  and removes the request. An answer that is no
  signature of the release stays the commit's answer, said by every run,
  until a person removes it; a verifier that could not read the public
  half (its status 4) gives no verdict, and the answer stays for the next
  run. The lane never waits: a run before the answer is there says the
  request waits, for as long as it stands.

`release verify` ends with 0 where the two builds agree, `__release
request` where the build was signed and its release laid out; either with
1 where they do not agree, the build does not attest its commit, the
answer is no signature of the release, an answer of another
commit stands, or a step failed; `__release request` with 2 where the
build is attested and the signature is held, and with 4 while its request
waits for its answer; and both with 3 on a usage error.

## The repository's move

The move of every crate into its domain's folder (roadmap M3.82,
`crates/<place>/<package>`) and of every inline test module into a
`tests.rs` of its own (M3.83) is made by a program, `cargo xtask
layout`, and never by hand: two transforms of the whole tree, each a
pure function with its inverse (decemberplan §3.4.2).

- **T, the test modules.** A module's `#[cfg(test)] mod tests { ... }` is
  written into `tests.rs` in the module's folder, its body dedented, with
  the licence line and a sentence naming the module; a leaf module
  `foo.rs` becomes `foo/mod.rs`, and its proptest regressions move along. A
  module whose move would change what the compiler reads -- reached by
  `#[path]` or `include!`, its text read by `include_str!` or
  `include_bytes!` (its own too), a target's root, a program beside its
  crate's library -- is left where it is and said.
- **S, the structure.** Every member moves to the place its
  `[package.metadata.atomos]` declares, in a folder named as its
  package; the root lists its members by globs; the declaration of the
  place goes -- `domain`, the program's facts beside it staying -- since
  the path then says the place; and the resolved features' inputs line
  (`crates/atomos-epoch/data/resolved-features.tsv`) is derived again
  for the manifests moved, where it was fresh, its rows as they were. S
  renames nothing: no crate, no folder of the fuzz targets, and the
  locks stay as they are (the coordinator's ruling of 2026-12-30; a name
  a decision changes is changed by a change of its own, roadmap M3.380).
  Every path a text names is rewritten -- a path read as a run of the
  characters the tree's file names are written in but `:` and `+`, `@`
  among them, a string's escape (`\t`) no part of it --: a relative one
  so that it reaches what it reached before, a root-relative one whole.
  A path that climbs to nothing the tree holds but holds a moved crate's
  folder -- a test laying a tree of its own as the repository is laid,
  or a path one `../` short -- is rewritten as the root-relative path it
  holds; which of the two it is no tree can tell, so `layout show` and
  `build layout` say each, with its file, its line, and its text before and after, and
  how many there are, for a person to read before the move. A record --
  a decision, a measurement, a plan, a question -- keeps its words; only
  its links are rewritten, since they must resolve.
- **The last step** is rustfmt over the tree written, since a dedented
  body and a longer path are laid out anew.

Nothing is written unless the checks of the trees hold: every path where
the maps put it (V1), the files moved, changed and made counted (V2),
the inverse transforms giving the tree back but for what they name (V3),
the locks the same, byte for byte (V4), and no path left in a flat
crate's folder (V13). `validate layout` holds what the trees build:
`cargo metadata` the same through the map (V5); the same sorted list of
tests, and the same targets failing to list where one cannot run on the
machine (V6), a target whose tests do not compile failing it, since it
lists nothing on either side, and so does a failure of Cargo that names
no target (a build script, the lock, a manifest), said with Cargo's last
lines, since it leaves every test unlisted; and the release programs
(V11), built before the move and after T alone in turn, in one directory
with one build directory, and after the move, each build's paths
remapped to the ones before the move. A program built from nothing T changed keeps its bytes,
or the check fails; what a program is built from is what Cargo lists
beside it (`<program>.d`: every source of every crate it links, and what
its build scripts say they read), and T changed a file where it changed
what a build compiles of it -- not a test module moved out, nor a
comment's link. A program built from what T changed is said with those
files: T must rewrite paths in code (an `include_bytes!` one level deeper,
which rustfmt may then break over two lines, moving the panic locations
after it), in rule tables, and in what a build script hashes. The
rehearsal keeps that group each night; it may only shrink or stay, unless
a cause is written beside a program that joins it (the coordinator's
ruling of 2026-12-24). S makes and loses no program, and each program whose
bytes S changed is said. After S their bytes cannot be the same: Cargo makes a moved crate's
identity (`-C metadata`, of which type identifiers and symbols' hashes are
made) of its path from the workspace's root. What the programs do after S
is held by the tests instead: V6 here, and the feature tier on the moved
tree in the nightly rehearsal. The two builds in turn share their
directory because a program's bytes can depend on where it was built: the
same tree built at two absolute paths, each remapped, gave one program of
44 other bytes (`atomos-manual-build`, measured 2026-12-24). `layout why <steps>
FILE...` rewrites files outside the repository -- the coordination's briefs and
runners -- by the same maps, and only where the move's checks hold. The
program's own files (`atomos-ci`'s `restructure` module) are never
rewritten: their paths are its test data, the same before the move and
after it.

`validate layout` makes V5, V6 and V11, or those named after the two
checkouts (`cargo xtask validate layout --structure --before BEFORE
--after AFTER V5 V6`: a carried branch's metadata and tests without V11's
three release builds). Every command of the move -- `layout show`, `build
layout`, `validate layout`, `layout why` and `build branch` -- names its
steps, `--structure` for S, `--tests` for T, or both: none has a default,
and a command that names none is refused with the usage status, saying the
steps there are (the coordinator's ruling of 2026-12-30), so that no
command makes, compares or maps another move than the one named -- a tree
S alone made is compared, and a file mapped, as it was moved.

A branch begun before the move is carried over it by the move's own
transform, never by Git's rename detection, which loses a branch far
behind (20-37 % similarity measured), leaves a new folder of a moved
crate behind, and cannot see a leaf module made a folder (decemberplan
§3.4 item 3). `build branch --branch <branch> --onto <move> <steps>`
takes the move's commit `M`, whose one parent `P` is the tree it moved, and a
branch first rebased onto `P` -- ordinary conflicts alone. Each commit
`C` of `P..B` is carried as `M` with every path where the move of `C`
and the move of `P` differ taken from the move of `C`, formatted as the
move formats its tree: where `M` is what the program alone made of `P`,
exactly the move of `C`. A file the branch changed, made or deleted goes
with it, and a crate it made goes to the place its manifest declares.
Each commit keeps its message, author and committer, so that the same
carry made twice is the same commits; a merge keeps its parents, each
carried, a parent from before `P` becoming `M` and a parent named twice
once. Work a lane holds staged is carried as one commit more: the
worktree that has the branch checked out is read, and where its index
differs from its commit, the index is the branch's last,
work-in-progress commit, with the author and committer of the branch's
commit, which the lane takes back into its index (`git reset --soft
HEAD~1`) once its worktree is on the carried branch. A climbing path a
commit brings that names nothing the tree holds but a moved crate's
folder is carried as the root-relative path it holds, and said, as the
move says its own, with the commit that brought it. The result is
written to `refs/carried/<branch>`; the branch, its worktree and its
index stay as they are. The carry refuses, saying why and writing no
ref, wherever it cannot be exact: a branch that does not hold `P`, or
holds `M` already; a move's commit of other than one parent, or one that
is no move of `P` -- a path left where the move takes it from; a
worktree holding anything beside its index; a tree whose move fails one
of the checks above or whose map cannot be made -- a new crate that
declares no place; a path the move's commit changed beyond the transform
that the branch changes too, each such path said with every carry; a
submodule; a path that is no UTF-8 or that holds a line's end; and a
source rustfmt cannot read. A commit is carried only as the move makes
it, so a commit the move cannot make exact refuses the whole branch at
that commit, however many come after it: a `Cargo.lock` that Cargo would
rewrite -- a dependency listed twice or out of order, which Cargo lays
out anew when the moved tree is read (V3) -- is one. Such a branch is
squashed past that commit, or the commit mended, and carried again; the
move's day plan names a carry and `validate layout --structure --before
<before> --after <after> V5 V6` for every lane. A carry names the steps its move's commit was
made by; a move's commit that lacks a path T makes in the move of `P` --
a module's new folder, a `tests.rs` it writes -- where T is named, is a
move by other steps (by S alone, carried onto by S and T) and is
refused, naming the path; a path the commit lacks beyond the transform,
one it deletes, is a change of its own, which a branch that leaves it
alone is carried over. Git is asked of the repository the carry is run
in alone, its `GIT_DIR`, `GIT_WORK_TREE` and `GIT_INDEX_FILE` left out,
through the CI's one reader of Git (`repository.rs`), which reads a
commit's tree in Git's own form (`ls-tree -z`), not one `--format`
writes, which quotes a path outside printable ASCII even with `-z`. Its
trees are written in a directory of the person's own cache
(`$XDG_CACHE_HOME/atomos-ci`), never the shared one for temporary files,
since Cargo reads its configuration from every directory above the one
it runs in.

The program is temporary code: `ci/temporary-code.tsv` names its folder
with its last day, 2027-01-16, fourteen days after the move, by when no
branch begun before it is left to carry, and row M3.251, whose work
removes it. The lists' rule C-LISTS-1 fails every gate from the day
after, or once M3.251 is built while the row stands, as it does every
list's debt. The lint stage's rule C-LISTS-3 refuses a row whose path
the tree no longer holds, as it does every list's row whose subject is
gone: its row goes with the code.

## Scheduled jobs

Some of the CI runs on a schedule rather than on a commit. Each is defined
once, in `atomos_ci::schedule`, by its command and its schedule -- what a
systemd user timer runs today, and what a GitLab or GitHub schedule would
run tomorrow, the same command at the same times. `cargo xtask schedule
install` writes the gate machines' timers from that definition, and `cargo
xtask build units --into <directory> <job>` the units of a job of another
place for that place to install -- user units of the CI's own machines,
which no image carries, each written from the one typed form of a unit
(`atomos-unit-file`) and bounded by its job's measured run (below) --
`cargo xtask schedule run` runs the job it is given at once, `cargo xtask
validate schedule` given a job says whether its snapshot is current and in
the form the checking program reads, and whether the timer runs a program
built from the checking program's schedule code (an install runs a copy,
which a later change to the schedule leaves behind: reinstall) -- `cargo
xtask validate schedule --checkout CHECKOUT advisory-snapshot` also whether it
keeps the index entry
of every release the checkout's adopted code follows, each named, and
`cargo xtask validate schedule --release 1.101.0 toolchain-snapshot`, given
a release, whether the
toolchain rustup installed for the release is the one its signed manifest
names (below, "A release of Rust, gated before its day"), and `cargo xtask
validate schedule steps-compared` whether the guard of repeatable image
steps kept a run in the machine's history less than 48 hours ago that
found every repeated step alike -- `cargo xtask
validate schedule --checkout CHECKOUT` whether the program is built from
the schedule's code the checkout holds, the files themselves compared (a
gate host installs it anew from that checkout where it is not), and the
table below is written from it as well; a test fails while it says
otherwise (`ATOMOS_BLESS=1` writes it):

<!-- schedule: begin -->
| Job | Command | Schedule | Needs | Where |
| --- | --- | --- | --- | --- |
| Fuzzing | `cargo xtask schedule run fuzzing`: every fuzz target, each its share of an `ATOMOS_FUZZ_SECONDS` campaign on a processor of its own, rebuilt at each new `develop` | always, one run after another | AFL++ (`cargo-afl`) | the router's VM |
| Mutation | `cargo xtask __mutation run <results>`: the next part of every crate's mutants, the crates by risk -- the core, cryptography, the readers of what comes from outside, the rest -- each run again only where what decides its mutants moved, recorded in the results' `mutation.tsv` | always, one run after another | `cargo-mutants` and the tests' tools (`cargo xtask setup --for mutation`) | the build hosts' idle class: every gate machine at the least priority it has (`CPUWeight=idle`, `Nice=19`, `IOSchedulingClass=idle`), a gate always first; each machine its own share `<i>/<n>` |
| After-landing tier | `cargo xtask __after-landing run --repository <clone> --develop <record> --spool <spool> --into <target> --attention <file>`: the `after-landing` tier on the newest `develop`, in a fresh tree of it, the crates fetched once and every stage offline: the docs whole, every corpus replayed, the tests and the flakes' rounds of the crates the landed range changed -- where it puts every crate in scope, the tests judged once, by coverage's instrumented run -- the whole tree's coverage, its gaps lowered from its measure into the run's directory, a loss failed with its file named and given its owner and a day (decision 0358 point 2), within 90 minutes, a run past them `cut`, said, and never the start of the next range; develop's record kept of every test's and job's outcome, signature, time and level, each level that moved an event; each red new since the run before -- a test, a build that broke, the docs, a corpus's replay -- queued for the bisect's unit, three a run, or said for the duty with its log; a move no judging run started after within three hours said (`cargo xtask __after-landing overdue --develop <record> --spool <spool>`) | on each move of `develop`: the landing writes the move into the spool, whose `DirectoryNotEmpty=` path unit starts the run, one at a time, again after a run while a move waits; and every hour by a timer of its own, so that an unjudged run is run again | `cargo-llvm-cov`; a clone of the repository whose `develop` the landing moves, a spool directory the landing writes each move into (its top, and each block's lane and commits), develop's record, a target directory of the runner's own -- each the coordinator's to install, with the unit's `Nice=19` and `CPUWeight=1`, the lowest weight a unit takes, so that the queue's runs go first | a VM of the landing pool, at the lowest priority (the queue's runs first) |
| After-landing bisect | `cargo xtask __after-landing bisect --repository <clone> --develop <record> --spool <spool> --into <target> --attention <file>`: each red the `after-landing` tier queued in develop's record, one at a time, the oldest first, by the one bisect engine over the landed batches -- a test's culprit proven by five runs red with it and five green without, a build's, the docs' or a replay's by one each way -- each bisect within four hours; the culprit's revert prepared as a commit under `refs/after-landing/reverts/`, written into the record's reverts for the queue's head (four a day) or proposed to the duty, and said; no branch moved, QA lands it; while a move waits in the spool, nothing is bisected and it exits 75, so that the move is judged first | by a timer of its own, ten minutes after its last start ended (`OnUnitInactiveSec=10min`), one start at a time | the clone, the spool, the record and a target directory of the bisect's own -- each the coordinator's to install, with the unit's `Nice=19`, `CPUWeight=idle` and `IOSchedulingClass=idle`: below the judging run, which keeps a weight | a VM of the landing pool, at the lowest priority (the queue's runs first) |
| Sanitizers | `cargo xtask schedule run sanitizers`: the tests of every crate with `unsafe` or a binding of a C library and every fuzz target over its corpus under AddressSanitizer, the tests of the crates with `unsafe` under ThreadSanitizer, through the pinned toolchain's targets; their reports in `~/continuous/results` | every 24 hours, and at once after a start that missed one (`OnCalendar=*-*-* 00:00:00`, cron `0 */24 * * *`) | the toolchain's targets `x86_64-unknown-linux-gnuasan` and `x86_64-unknown-linux-gnutsan` (`rustup target add`) | the router's VM |
| Budgets judged | `cargo xtask schedule run budgets-judged`: finds every absolute budget of `ci/budgets.tsv` in the checkout it runs in judged within its bound in the last run of stage 3's `budgets` step, by the record that step keeps in the machine's history (`budgets-judged.tsv`, a row a budget and the step's own) and reads back as it ends; red, naming each, for a budget that run did not judge within its bound -- one added to the table alone among them --, a last run more than a day old, no record, or a record that cannot be read; a budget the run's own tree did not list yet waits for its first run, said with its due time, a day after the commit that added it, and is red after it | every 24 hours, and at once after a start that missed one (`OnCalendar=*-*-* 00:00:00`, cron `0 */24 * * *`) | the history the release VM's stage-3 runs keep, `$XDG_STATE_HOME/atomos-ci/<machine>/` or where their `ATOMOS_CI_HISTORY` names it; a checkout of `develop` of its own, its unit's working directory, brought to the newest `develop` before each run (`git fetch origin develop`, `git checkout --detach FETCH_HEAD`, its unit's `ExecStartPre=`); its unit's `OnFailure=`, which reports a red run with the budgets it names to the coordinator -- each the coordinator's to install | the release VM, `atomos-build4` |
| Steps compared | `cargo xtask schedule run steps-compared`: the effect stage run once on the newest `develop` sharing no image step, index table or compressed block: every test keeps each step's result, each table it derives and each block it compresses as its own, and every one more than one test made is held, byte for byte, to the first the run kept under the same key; red, naming the step's summary and module, both tests, both digests and the paths whose entries differ, for every step whose result is not repeatable, naming the table's index or the block, both tests, both digests and the first byte that differs, for every table or block made otherwise for one test -- of a pack's blocks its first forty, the others counted --, and where nothing was compared or a comparison went unwritten; each run kept in the machine's history (`steps-compared.tsv`), which `cargo xtask validate schedule steps-compared` reads, red where the last run ended more than 48 hours ago, did not find every repeated step, index table and compressed block alike, or is not there (D-20261229-1656, D-20261230-1927-17) | daily at 23:30, and at once after a start that missed one (`OnCalendar=*-*-* 23:30:00`, cron `30 23 * * *`) | a build VM's room for one effect stage, about 25-40 processor-hours, and its disk for the first result of every step and the first of every index table and compressed block, and a file for each of those; a checkout of its own, brought to the newest `develop` before each run (`git fetch origin develop`, `git checkout --detach FETCH_HEAD`, its unit's `ExecStartPre=`); QA owns it and judges its result; it waits where a landing row is queued on its VM, and a night without it is said, never counted as green -- its units the coordinator's to install | QA's guard VM, `atomos-build22` |
| Advisory snapshot | `cargo xtask schedule run advisory-snapshot`: refreshes the local snapshot of the RustSec database that stages 1 and 2 judge against, and crates.io's index entries of the crates adopted code follows, for its yanked check; a snapshot older than 24 hours fails them | every 6 hours, and at once after a start that missed one (`OnCalendar=*-*-* 00/6:00:00`, cron `0 */6 * * *`) | the network to RustSec's repository and crates.io's index, `cargo-deny`, `cargo-audit` | every machine that runs stages 1 and 2 |
| Toolchain snapshot | `cargo xtask schedule run toolchain-snapshot`: refreshes the local snapshot of Rust's current stable release, which `rust-toolchain.toml` is held to (§2), and records the next release's candidate, signed on dev-static.rust-lang.org before its day, as `next`, comparing the release with it on its day; each release's manifest believed by its signature (Q-283); a snapshot older than 24 hours fails the stage that holds it, and a candidate fails nothing | every 6 hours, and at once after a start that missed one (`OnCalendar=*-*-* 00/6:00:00`, cron `0 */6 * * *`) | the network to static.rust-lang.org and dev-static.rust-lang.org, `curl`, and the verifier the install lays beside the task program | every machine that runs stages 1 and 2 |
| Upstream watch | `cargo xtask schedule run upstream-watch`: reads every upstream the code of the checkout it runs in follows or is generated from -- a crates.io release, a Git tag or a Git commit, as the manifests declare it --, every crate `Cargo.lock` and `fuzz/Cargo.lock` pin, and every public test collection `atomos-suites` pins, a newer version of which it tries against the row's tests in a checkout of its own and proposes with their verdict (decision 0442), and keeps each newer release as a dated work item, due by the intake's rule; each dated fact of the checkout -- a row of the register of technology choices looked at more than 60 days ago, a module's page cut to atomos checked more than half a year ago -- an item opened at its lead, 14 days before it lapses; each part's lag, and an upstream quiet for a year with an open advisory an item; each said once as it opens, is raised, falls unread past its read-by day (urgent, 2 days, `cargo xtask component confirm --directory <directory> --upstream <name> --release <version>` marking it read), falls overdue, closes or is withdrawn (its units written by `cargo xtask build units --into <directory> upstream-watch`, its state in `~/.local/state/atomos-watch`), the open items, the lag per part and per kind published beside it in `published/`, stamped with when they go stale, two periods later; every scheduled job's liveness judged on the machine its place names, by its own machine's reading and every other's pulled to `readings/<machine>.tsv` there -- a job not installed there, run where its place is not, whose timer is not enabled, whose service failed or restarts, whose last run did not end well, or whose last good run is older than twice its period, and a machine whose program is built from other schedule code than the checkout's, each a liveness item said as every item is (decisions 0147 and 0412 point 3); a source or a machine's reading it could not read is said with the day it was last read, stale past two days, and fails the run | every 24 hours, and at once after a start that missed one (`OnCalendar=*-*-* 00:00:00`, cron `0 */24 * * *`) | the network to crates.io, the upstreams' Git hosts and the test collections' publishers; `curl`, Git and the toolchain's Cargo; a checkout of `develop` at `~/atomos-develop/atomos`, which the unit brings to the newest `develop` of `~/atomos.bundle` before each run; every other machine's reading of its jobs pulled beside its state -- the coordinator's to install, for the watch's machine holds no credential of another (decision 0412 point 3) | the router's VM |
| Jobs read | `cargo xtask schedule run jobs-read`: reads every scheduled job's service and timer on the machine as systemd's user manager keeps them -- installed, enabled, active, its last result and how often it restarted it --, the end each job's last run and its last good run recorded (`cargo xtask __schedule ended <job>`, each job's `ExecStopPost=`, `~/.local/state/atomos-jobs/ended/<job>.tsv`) and the schedule's code the program the timers run was built from, and keeps them as the machine's reading, `~/.local/state/atomos-jobs/reading.tsv`, which the upstream watch judges; fails where systemd or a record cannot be read | every 6 hours, and at once after a start that missed one (`OnCalendar=*-*-* 00/6:00:00`, cron `0 */6 * * *`) | the person's systemd user manager and journal; the reading pulled to the watch's machine, `~/.local/state/atomos-watch/readings/<machine>.tsv`, the coordinator's to install | every machine that runs stages 1 and 2 |
| Release build | `cargo xtask build release --environment reference --tested-by <run> --into ~/.local/state/atomos-release/builds <commit>`: in stage 3's own checkout: its tested programs packaged, nothing compiled, the run named, and the claims it answered read from its records, written beside the list and recorded by the statement; a commit built already is not built again (roadmap M2.14) | after each green stage-3 run, as its last step | stage 3's checkout, the programs it tested and the run's records in its target directory | the release VM, `atomos-build4` |
| Release signature | `cargo xtask __release request <commit> <build> ~/.local/state/atomos-release/outbox`: the release build checked against its commit and held to the publication's precondition, its request -- `SHA256SUMS`, `provenance.json`, the run's `claims`, the commit -- written into the outbox for the owner to copy to his own computer, where he signs it himself by `atomos-release-signer sign`; a later run takes the answer he copies back, has the commit's `atomos-release-signer verify` check it against `docs/release-key.pem`, and lays the signed release out whole in the outbox's `release/`, which the owner copies as it is to the web space; ends 4 while the answer is not there | once the release build of a candidate is there, and again until its answer is laid out | the owner, who signs each version himself: he copies the request to his own computer, signs it there by his command, and copies its answer back (D-20261229-1147-8) | the release VM, `atomos-build4` |
<!-- schedule: end -->

Every unit the schedule writes ends a run that hangs and one that grows
without end, by its job's own bounds, both from the job's run as measured
where it runs (measurement 0569): `TimeoutStartSec=` ten times its longest
run, in whole seconds rounded up, and `MemoryMax=` twice its highest
memory peak, the unit's control group whole as systemd counts it at the
run's end, page cache and all, which the kernel takes back at the
ceiling before it ends anything. The runs of one job spread twelvefold
between the gate machines and from one run to the next, the network's
answer the part that varies: the advisory snapshot's 24 runs on nine
machines took 1 to 12 s and peaked at 44 to 196 MiB, the toolchain
snapshot's 24 took up to 6 s and 275 MiB. The upstream watch's measured
run is the router's first, 5 min 10 s with the first clones of every
upstream, after a build of the task program from nothing, 150 s at the
router's six processors on atomos-build8 and 3.5 times as long on the
router's own (measurement 0390), its peak 4.5 GiB: a deadline of 8,350 s,
and 9,216 MiB. A run past its deadline is ended and fails (`timeout`), one
past its ceiling ended by the kernel (`oom-kill`), and the timer starts the
next; systemd itself is the oracle of both
(`systemd_ends_a_job_past_its_deadline_or_its_memory_s_ceiling`). A job's
units name no system unit to wait for: a person's manager has none, and
`network-online.target` is not found there.

The program that refreshes a snapshot and the program that reads it are
two: the copy the install laid, and every tree's own. They meet at two
places, and each says what a reader needs to know of the other (roadmap
M0.582; on 2026-12-28 every build VM's copy, older than develop, wrote
the toolchain's list undated, its own check called that current, and
every tree's reader counted it as no release):

- **The snapshot's form.** The toolchain snapshot's refresh writes the
  number of its files' form beside them, `atomos-form` (form 2: a release
  and its day a line in `stable`), after them and before the stamp, with
  the moment of that stamp -- `2 2026-12-28T15:23:42Z` -- so that a stamp
  an older program writes later, leaving the file as it was, is known as
  such. A reader that meets another form reads nothing else of it and
  names the program that wrote it: an older one -- a lower number, none
  said, as every copy installed before this wrote it, or a stamp since --
  with `cargo xtask schedule install` and the refresh that renew it, a
  newer one with the tree new enough to judge it; a refresh never writes
  over a newer program's form, nor does the check of an installed
  release read its records in another.
  The advisory snapshot says none: its copy is cargo-deny's and its index
  entries are in cargo's layout, read by those tools alone.
- **The installed program's code.** The install records beside the copy
  the files of the schedule's own code it was built from
  (`~/.local/libexec/atomos/atomos-xtask.code`, each file `cargo xtask
  validate schedule --checkout <checkout>` compares, by its path, laid whole and put in place in one step),
  and `cargo xtask validate schedule` given a job, run by a tree, holds them to its
  own, naming each file that differs -- the copy is then installed anew
  from a checkout of the live head, develop or the newest line QA has
  pinned, never from a lane's (decision 0200, the ruling of 2026-12-25),
  as every message that asks for an install says -- or the record's
  absence (an install by an older program, or one that stopped). The
  files, not the program's bytes: the same code built in another checkout
  is another file -- its path is in it -- and the same schedule; and the
  files rather than a digest of them, compared as `validate schedule
  --checkout CHECKOUT` compares them, so that each that differs is named. Still
  open (roadmap M0.582): the verifier the timers run beside the copy
  (`atomos-manual-build`) is held by its bytes, which hold its checkout's
  path too, so that `validate schedule toolchain-snapshot` run by another
  tree than the one that installed it fails at the verifier even where
  the record of the code matches.

A job that runs a stage -- fuzzing, mutation, the sanitizers -- is run
by the table's command, `cargo xtask schedule run` with the job's name,
never by the stage's own `cargo xtask test` with the stage's, which
installs nothing. It runs in
its checkout and first installs, as the person and never as root, what the
stage needs of `ci/tools.tsv`: the release of Rust `rust-toolchain.toml`
pins, handed to rustup by name with the profile, components and targets
the file names -- the one reader of the file reads them, as a rustup older
than 1.28, Debian 13's 1.27.1, installs nothing without a name; the cargo
programs at their versions; and what a program keeps for each release,
AFL++'s runtime, which `cargo afl config --build` builds where cargo-afl's
own install has not (`atomos_ci::tools::provide`). Each install step is
held to a deadline about forty times its measured time -- rustup's ten
minutes, a cargo program's 35, the runtime's 25 -- and one that runs past
it is ended and fails the run, said, so a stalled network never holds a
job silently. It then runs the stage under that release
alone (`RUSTUP_TOOLCHAIN`, `RUSTUP_AUTO_INSTALL=0`), wherever its unit
starts it. A commit that raises the pin is installed by the job's next run,
with no step by hand on the machine. What only root installs -- a package,
a setting -- the job never asks for: it fails, naming each row the machine
lacks, and runs nothing, and it never builds with another toolchain. The
router's fuzzing stopped for five days in December 2026 because its loop
built with rustup's default release instead of the pin.

The `after-landing` tier (the study landingdesign's tier P; decision 0358
point 2's whole-tree coverage placed in it) runs
on each move of `develop`, coalesced, one run at a time, at the landing
pool's lowest priority: `cargo xtask __after-landing run` takes every move
the landing wrote into its spool -- a file a move, its top on the first
line and each block's `<lane>\t<commit> <commit>...` after it, every
commit by its full hash -- a line after the top that is no such row
refuses the run, said with its file and line, and the move stays in the
spool --, written under a name that starts with a dot and renamed into
place once whole (a name with a dot is not taken) -- into
develop's record's list of batches, and judges the newest `develop` in a
fresh tree of it, removed after. The crates are fetched once, `--locked`,
and every stage then runs offline, so that a download that fails is said
as the run's cause and judges nothing; a run in which no stage started is
`unjudged`, never red, exits 75, and the next start judges the same
`develop` again. Its range begins after the tree the last judging run
judged (`ATOMOS_AFFECTED_BASE`): the docs whole, every corpus replayed,
the tests and the flakes' rounds of the crates the range changed, and the
whole tree's coverage, a loss failed with its file named and said with the
lanes whose commits touched it, a day to mend it and its log; the gaps it
measured fewer are lowered into the run's directory
(`ATOMOS_COVERAGE_GAPS=lower`, `coverage-gaps.tsv`), never into its
checkout, and the coordinator lands that list.

Its wall is 90 minutes. Where the range puts every crate in scope -- a
change to the testkit, or to what every crate reads -- the tests are judged
once, by the coverage stage's instrumented run, whose verdict names each
failed test as the `affected` stage's would, and `affected` says so and
runs nothing; the plain run of every crate's tests is the release tier's,
stage 3's nightly run,
and the property tests, which coverage leaves out, run there. Measured on
2026-12-29 (atomos-build2, 48 cores): a run of every crate with `affected`
took 8,564 s -- `affected` 58 min 32 s beside coverage's 49 min 33 s, the
flakes' rounds 31 min 13 s after them -- and coverage alone 19 min 43 s on
the same tree (atomos-build19); the run is measured again with `affected`
left out (roadmap M0.602). A run past its wall is `cut` (exit 124): its
driver's log is kept whole under the runner's target directory and named
in the attention file, the jobs that ended are recorded, and its tree is
never where the next range begins, so the next run judges that range
again.

The unit -- started by the spool's `DirectoryNotEmpty=` path unit, which
starts it again after a run while a move waits, and by a timer of its own
every hour, so that an unjudged run is run again with no move to start it
-- the clone, the spool, the record and the attention file are the
coordinator's to install; `cargo xtask __after-landing overdue --develop
RECORD --spool SPOOL [--attention FILE]` says a move no judging run started after within
three hours of its taking, whatever order the batches' rows are in, and
one still in the spool that no run took (exit 4).

**develop's record** is a directory of tables
(`atomos_ci::after_landing::record`), each read and written by its form
alone (`atomos_tsv::Form`), its columns declared in its header: a line that
is no row of its form, or a column that does not read, refuses the record,
the file and line named, for the duty to mend -- nothing is read past it
or written over it. `tests.tsv` -- `tree test outcome signature seconds
level when host`, every test a run ran, by the lists' one identity
`<crate>/<kind>/<target>/<test>`, its failure's signature in 0358's normal
form, every job of the run as `job:<stage>/<name>` with its outcome, and
each stage, step and test program the machine's history timed with the
level it was judged by -- `events.tsv`, each level that moved by the
judge's own rule read both ways (`slower`, or `gain`), once, with the
trees of the last run at the old level and the first at the new,
`runs.tsv` (`passed`, `failed`, `cut`, `unjudged`) and `batches.tsv`. The
rows of the tests, the events and the runs are kept 14 days; the batches
and the reverts whole.

**A red new since the run before** -- a test, or a job, that passed on the
tree the last judging run judged and is red now, its worst outcome of
every job that ran it -- is queued in the record's `bisects/` directory,
three a run, each further one said for the duty: a test by its name; a
job of the docs, the doc build or a corpus's replay as its stage; a job
whose log says a crate could not be compiled as the workspace's build. A
job whose log names failed tests is looked for by their own bisects; a
coverage red, and a program that ended naming no test, are said for the
duty with the log's path. The bisect's own unit, `cargo xtask
__after-landing bisect`, takes each queued red one after another, the
oldest first, below the judging run's priority, and none while a move
waits in the spool (exit 75, its timer starts it again), so that a move is
judged first; each bisect within four hours. The one bisect engine is
also `cargo xtask __bisect TEST --good REVISION --bad REVISION
--repository CLONE --develop RECORD --into TARGET`: the red end run as many times as its predicate proves by --
five for a test (one that does not fail each time is chance, never
bisected), once each way for a build, the docs or a replay, which are
functions of the tree -- the green end run again (failing there now, the
red is the world's, mended forward, never reverted), the batches halved by
their tops, then the batch's commits, each probe in a fresh tree of its
commit, a commit that cannot be judged passed over and named with the
culprit -- a batch whose top cannot be judged searched with the red batch,
commit by commit; the culprit proven by every run red with it and green
without it on the one machine, and by holding one commit, or commits of
one block. The unit prepares the culprit's revert as a commit on the red
tree, kept under `refs/after-landing/reverts/<commit>` -- never a branch:
QA alone moves one -- and writes it into the record's `reverts.tsv` for
the queue's head, at most four a day, or else proposed to the duty, who
never reverts unproven work; either way said at once in the attention
file for QA and the coordinator. A `develop` that does not descend from
the tree the red passed on -- refolded since -- is said, and nothing
bisected. The command says its finding and prepares and writes nothing: a
person's or another lane's bisect proposes, and only the unit's writes
for the queue.

The daily `budgets-judged` job runs on the release VM in a checkout of
`develop` of its own brought to the newest `develop` before each run
(`git fetch origin develop`, `git checkout --detach FETCH_HEAD`), so
that a budget that landed is red there once its day has passed without a
run of stage 3's `budgets` step that judged it; it reads the history the
stage-3
runs keep on that machine -- `$XDG_STATE_HOME/atomos-ci/<machine>/`, or
the directory their `ATOMOS_CI_HISTORY` names, which its unit then names
too. Its unit, the checkout and the report of a red run are the
coordinator's to install.

The release lane's steps (decision 0115) are jobs of the same definition,
so that the table says them with the rest. They run on the publishing
builder after a green stage 3. The signature is no job: the owner signs
each version himself, by his command at his own computer
([releases](releases.md#setting-up-the-owners-computer); D-20261229-1147-8),
and nothing of the schedule starts it. `cargo xtask schedule install`
writes none of the lane's jobs, and `cargo xtask schedule run` refuses
them, naming where they run.

A row of the register of technology choices
([performance](planning/performance.md#technology-choices)) is refused by
a gate only for what its change writes -- a row added or changed with a
look older than 60 days, or after the day of the run by more than the day
a time zone east of UTC is ahead, the run's day being UTC's
(C-TECHNOLOGY-2), a record's file renamed or a carrier renumbered being no
change -- and every row's records and carriers are held (C-TECHNOLOGY-1);
a row no change touches grows old with the calendar, which is no change's
fault and so no gate's verdict (archreview-r48, R48-4). Its next look is a
date item of the upstream watch, below, as is the next check of a module's
page cut to atomos (§12e, C-DOCS-7): no stage's verdict moves with the
calendar.

Every upstream the code of `develop` follows or is generated from, and
every crate its locks pin, is watched by the job `upstream-watch`, daily on
the router's VM in a checkout of `develop` of its own, which the unit
first brings to the newest `develop` of the bundle QA refreshes whenever
`develop` moves, as the fuzzing loop follows the same bundle
([decision 0125](decisions/0125-atomos-syscall.md) §6, [decision
0412](decisions/0412-upkeep-the-record-beside-every-part-one-watch-one-runbook-per-kind.md)
point 3, roadmap M24.9; `crates/atomos-watch/src/`). Each work item
it opens has a kind of part (`source`, `credential`, `departure`,
`service`) and one of three triggers: a newer version, a weakness (an
advisory), or a date. It reads what the
manifests declare, each upstream once however many crates follow it, by
its kind: a crates.io release through the sparse index and its `.crate`,
held to its checksum, and the default branch of the repository it names
after the commit it was packaged from; a Git tag by the repository's tags; a Git commit by the commits after it on the default
branch that change a file followed or whose subject names the upstream
(`hayro-syntax: ...`); a generated crate's upstream by its newest tag,
its item naming the commands `ci/generated.tsv` names for the crate's
files. At the version followed, the records are held to the upstream both
ways -- each kept file as it is there, each unit recorded there, and of a
crate (found by its manifest, at the root or a member of a workspace such
as hayro's `hayro-syntax/`) each file of its `src/` beneath a unit
recorded, kept or said not taken -- and a repository that answers from another place is a move to
declare anew; a lag the newest release only asks of is carried into the
item of the next one. Each newer release is a
work item due by the intake's rule (a week after it came out; urgent
where a line it changes in a file followed or in its changelog speaks of
security or is a safety comment, measurement 0178 -- "undefined behaviour"
counts in a changelog's line, in a commit's subject, in C, C++ or
assembly, or in code beside changed `unsafe` code of the same release,
never in other code, where a library's own words for a template's
undefined values say it -- and due in its week all the same, for that is
the project's own word, which opens no fast lane: decision 0125's
amendment of 2026-12-30), its deadline 14 days,
or 2 where urgent, after the later of its due day and the day it is first
found; an urgent item is also to be read within 2 days of the day it is
found or raised, `cargo xtask component confirm --directory DIRECTORY
--upstream NAME --release VERSION` marking it read, and one unread past that day is said once
(`READ-OVERDUE`; the ruling of 2026-12-30 20:55 on the fast lane); a crate of either lock is said once its newest release is past that
week, with its age, and one the index lists no more -- taken down -- is an
urgent item due the day it is found. An item of a change quotes the
lines upstream's diff removes and adds in each file followed, and names
the atomos files that follow it and the items their record's `## Names`
gives them; a name there for an item the upstream file does not declare
is urgent.

A dated fact the checkout holds is a work item from its lead before the
day it lapses, overdue that day: a row of the register of technology
choices 14 days before its 60-day look lapses, a module's page 14 days
before its 183-day check does; the register of parts adds departures (14
days), certificates and contracts (60 days, Q-162), trust anchors' changes
(six months) and the ends of series (a year), and the published release
index its expiry (7 days, to the owner, decisions-r6), as each is read.
How far each part read for versions is behind -- the releases and days
since its first newer release, and its open public advisories -- is kept
with the items, summed per kind for the release notes; an upstream with no
release for a year and an open advisory is an item of its own. No advisory
reaches the watch yet: its weakness items, and with them the advisories
counted and the quiet upstream, wait for the one OSV matcher (roadmap
M24.10), as does an advisory that says an upstream is unmaintained.

The items and the day
each source was last read are kept in `~/.local/state/atomos-watch/`, the
`.crate` files read beside them by their SHA-256 and the index's answers
with the validator they came with: a run asks the index by it and takes
"not modified" as the answer kept, and fetches no `.crate` it holds, so
that a second run against an unchanged world fetches none and says no
change; a run that read every source drops what it did not ask. Each
comparison of an adopted upstream's records with its files that passed is
kept by the SHA-256 of everything it read, `compared.tsv`, and made again
only where that changed. The open
items are published beside the state, in `published/` -- `items.tsv`, one
row an item (where it stands, what it is of, its kind, its trigger, the
day it was opened, due and its deadline, how urgent, whether unread past its read-by day or
overdue, and its evidence), `lag.tsv` a part's lag a row, `kinds.tsv` the kinds'
sums and `read.tsv` each source asked, the day it was last read and
whether it was read, is unread within its lifetime or stale past it --
each saying when it was written and when, two of the job's periods later,
it goes stale: the dashboard pulls them (and the block devaudit's
`component show` is to, once it lands), the router's VM holds no
credential of another host and pushes nothing, and a table gone stale is
a watch that stopped, which the release gate is to refuse, as it is to
refuse a source `read.tsv` names stale, by its name (the block
releasegate): a run that could not read a source writes fresh tables, its
items of that source kept as they were. An item of an
advisory still embargoed is in no published row until it is public. No
copy of a table is kept in the tree. An item is kept as a line of thirteen
tab-separated fields: the day found, the due day, the read-by day (or -),
the deadline, the urgency, what was said of it, the day said read (or -),
its kind of part, its trigger, its crate, lock or page, its upstream or
subject, its release, commit or day, and the work as one quoted value,
its controls escaped. Each item opened, raised, unread past its read-by
day, overdue, closed or withdrawn is said once in the
journal, and a source that could not be read is said with why and the day
it was last read, stale past two days, and fails the run (decision 0147). It
fetches with `curl` and Git through the driver's one module that starts
programs, as the toolchain's snapshot does, until a fetch of the
product's own reaches the driver (decision 0200); a crate's `.crate` and
a revision's archive it reads in memory by atomos's own tar reader,
within its bounds, and unpacks neither (roadmap M24.101); what it reads
it digests in its own process, by `atomos-cryptography`'s SHA-256
(decision 0200's amendment of 2026-12-29), nothing of an archive written
to disk.

**Every job read where it runs: its liveness** (decision 0147 as decision
0412 point 3 amends it; roadmap M0.762). A job that stopped is a dated
item of the one watch, never a thing a person finds: the same watch, its
items in the same file, each opened, said once in the journal and closed
when the job is good again (`crates/atomos-watch/src/liveness/`, on the
records and readings of `crates/atomos-ci/src/liveness/`):

- *Each run's end, recorded where it ends.* `cargo xtask schedule install`
  lays beside the service of every job whose liveness is judged -- a job
  of a period, of any place but the test laptop, whoever wrote its
  service: the install or the coordinator -- the drop-in
  `atomos-<job>.service.d/ended.conf` (`crates/atomos-ci/src/job_units.rs`),
  whose `ExecCondition=` runs `cargo xtask __schedule began <job>` and whose
  `ExecStopPost=` runs `cargo xtask __schedule ended <job>` with the
  installed program, each `-`: a failure of either is said in the journal
  and never the run's own result. The start, run before anything of the
  run, the unit's own `ExecStartPre=` lines too, keeps the run's
  invocation and the journal's cursor then, in
  `~/.local/state/atomos-jobs/began/<job>.tsv`. systemd runs the end
  inside the service's own stop, after
  a clean end, a failure, and a stop at the machine's shutdown alike --
  where it starts no other unit, an `OnFailure=` one among them -- and it
  keeps the run's end, read from `$SERVICE_RESULT`, `$EXIT_CODE`,
  `$EXIT_STATUS` and `$INVOCATION_ID`, as the job's newest end and, where
  it ended well -- systemd's result `success`, its main process ended by
  no signal, as a service not of `Type=oneshot` a stop ends by `TERM` is
  a success to systemd --, its newest good one, in
  `~/.local/state/atomos-jobs/ended/<job>.tsv`. Where it did not end well,
  the line said with it is the run's own -- its last `error:` line, else
  its last -- read by its service after the cursor its start kept
  (`journalctl --user --after-cursor=<cursor>
  _SYSTEMD_USER_UNIT=atomos-<job>.service`, every line after it), and
  only where that start is the same invocation's: a run whose lines were
  read and held none "ended with status 128 and said nothing"; one whose
  start was not its own, or whose journal did not answer, "ended with
  status 128, its lines not read" -- never another run's line. A run is
  never read by its invocation, which a line journald takes up only once
  the run has ended lacks (decision 0256 §1, measurement 0523); a last
  line journald takes up only after the stop has read is not in the
  record, which then says an earlier line of the run's own. The start
  says nothing of its own, so that no line of the program's stands among
  the run's. A run whose command before
  its program failed has no status of systemd's: "failed in a command
  before its program", its line its own. A hard power-off runs nothing; the
  age rule below says that one. Where a red is said to people is the
  installation's. On the router's VM, which holds no gate machine's job,
  `cargo xtask schedule install --drop-ins` writes these drop-ins alone,
  with the program they run, and starts no timer.
- *No silent loop.* Every service the install writes carries
  `StartLimitIntervalSec=1h` and `StartLimitBurst=3`: a loop of starts
  ends, the service failed with `start-limit-hit`, which the reading reads.
- *Each machine's reading.* The job `jobs-read`, installed on every
  machine that runs stages 1 and 2, reads every job's service and timer
  there as systemd keeps them (`systemctl --user show`: installed,
  enabled, active, its result, its restarts), each job's ends, and the
  SHA-256 of the schedule's code the installed program was built from
  (the files of `cargo xtask schedule show`, each by its path), and, of a
  job that keeps a record of its own results in the continuous jobs'
  results directory, `~/continuous/results`, its newest result and its
  last good one by that record: a fuzzing campaign that ran its time
  (`fuzzing.tsv`), a part of a crate's mutants that tested a mutant
  (`mutation.tsv`), both sanitizers' newest runs that ran every unit and
  judged their reports (`sanitizers.tsv`). It keeps them as the machine's
  reading, `~/.local/state/atomos-jobs/reading.tsv`, a row a job, every
  row naming the machine, the moment and the code. The watch takes its
  own machine's as it runs -- the router's VM is no gate machine and runs
  no `jobs-read` --; every other machine's is pulled by
  the installation to `~/.local/state/atomos-watch/readings/<machine>.tsv`
  on the watch's machine, which holds no credential of another (decision
  0412 point 3). A reading that cannot be read is said as a source not
  read is, with the day it was last read, and fails the watch's run.
- *The judging*, a pure function of the readings, the readings judged
  before (`judged/` in the watch's state), the checkout's schedule code
  and the moment. A job is an item -- keyed by the machine, the job and
  `liveness`, everything it lacks said in one line -- where it is not
  installed on the machine its place names (every machine read but the
  watch's own, for a job of every gate machine; at least one of them, for
  the idle class; the watch's own, for the router's VM, which holds the
  router's jobs alone; the release VM and the guard's by name), where it
  runs on a machine its place does not name -- a gate machine's job the
  router's VM still runs among them -- and, while no gate machine's
  reading is pulled and none kept, every job of the gate machines and of
  the idle class (whether it runs there is not known, said, never taken
  for done), where its timer is
  not installed, not enabled or not active, its service failed, systemd
  restarted it more often than when the watch read it before after a run
  that did not end well (a service its `Restart=` starts again after good
  runs, as mutation's, is none), its last
  run did not end well while nothing runs it again -- a run its machine's
  shutdown ended among the ways, an item at once --, or its last good run
  ended more than twice its period ago, or never (a continuous job's
  period is half a day: a day without a good run). A run systemd saw end
  well is no good run without its job's own result: a job that keeps a
  record of its results is an item where its last good result by that
  record ended more than twice its period ago, or never, said with its
  newest -- a loop that stopped building fuzzes days-old programs and
  ends well every round (2026-12-23 to 2026-12-28), so that a campaign
  over a revision that is no commit of the watch's checkout's
  first-parent line, or whose next commit there was committed more than a
  day before the campaign ended, is none. A machine is an item
  where its installed program is built from other schedule code than the
  watch's checkout holds, and where its reading is older than twice the
  reading job's period: its jobs are then not judged, their items kept as
  they were. A job of an event's time (`release-build`) has no period and
  is judged by its event's run; the test laptop holds no job. An item
  says how a run ended, never the line it said: the watch publishes its
  items for anyone to read, and a job's last line can hold what only its
  machine keeps -- a crash's place not yet mended, an address, an
  advisory still embargoed --, so the line stays in the job's record of
  runs, the account's alone, and in its journal.

The watch's own staleness is the release gate's rule on its item table's
age (decision 0412 point 3) and the dashboard's alarm, not an item of its
own.

The same job reads every public test collection of `atomos-suites`' table
for a newer version ([decision 0442](decisions/0442-public-test-collections-pinned-laid-and-watched.md);
`crates/atomos-watch/src/suites.rs`), by the way its row names: the
releases a page lists by the archive's name, a repository's tags of its
prefix, or its default branch's last commit. A newer version is fetched
and digested, and tried in a worktree of the job's checkout of its own
(`~/.local/state/atomos-watch/suites/checkout`, with its own target and
store beside it): the table there pins it, `cargo xtask setup corpora` lays
it and each test the row names runs against it. The table so pinned is
kept beside it as the proposal (`suites/<name>-<version>.tsv`), and a work
item of the crates the tests are in is opened, due the day it is found --
no software runs from a collection, so the intake's week has nothing to
guard --, its work the pin and the tests' verdict: a red is a finding to
mend in the crate or to set aside in the test by the clause that lets a
processor differ, and goes overdue after 14 days like any item. It closes
when the table pins that version or a later one. A collection whose page
or repository cannot be read is a source not read, said and failing the
run. A run's trials share ninety minutes, each step bounded by what is
left (`suites::WITHIN`): one past them is a source not read, tried the
next run. A trial is made again each day its item stays open, on that
day's commit of the job's checkout, so that its verdict follows a mend.

The pinned version is what every gate runs. A crate whose tests read the
pinned corpora -- whose tests take `atomos-corpora`, as Cargo says its
manifest: a collection's tests, and the PDF engine's corpus gates -- has
its steps over the network handed the one store by the tests job of the
affected and the mechanism stages (`crates/atomos-ci/src/corpora.rs`,
`crates/atomos-ci/src/test_steps/corpus.rs`): the driver lays it once,
before the first such step and only where one runs -- by the workspace's
`setup corpora`, on the machine's network, the PDF gate's files of the
run's tier among it, within the lay's hour and the job's deadline of an
hour and three quarters, its notes said as they come and its time kept in
the run's history as `corpora` -- and tells each such step its place as
`ATOMOS_CORPORA`; the step itself runs in a network of its own, so that a
read past the laid store fails. Where the store cannot be laid each such
step is refused, saying why, the lay naming the source: never a skip, and
the other crates' steps run all the same.
The store is one a host keeps across checkouts (`~/.cache/atomos/corpora`),
each file checked by its hash when read: a publisher's outage reaches
only a file the store lacks, and the lay names it as the source's, not
the tree's. Stage 3 runs every reading crate's tests whole; stage 2 the reading
crates a change reaches, as for every step of the suite.

A schedule is written as systemd writes it (`OnCalendar=`) and as cron
does, so that either kind of scheduler takes it as it is.

## Mutation

A mutant is the code changed a little -- an operator turned round, a
function made to return its default -- and one the tests do not tell from
the code is a line they run but do not check (§7). Mutation runs in
stages 2 and 3 and, continuously, over every crate (decision 0059 as
amended 2026-12-23, the owner: "rolled out everywhere, global, 100 %";
roadmap M0.220); its job is the driver's own, `atomos_ci::mutation`.

**Stage 2** mutates the lines of the core (`ci/core-paths.tsv`, §7) that
the block changed since its base -- the affected stage's base,
`ATOMOS_AFFECTED_BASE` where it is set -- **commit by commit**: the unit
judged is a commit (the coordinator's ruling of 2026-12-24). Each commit of
`git log --reverse <base>..HEAD`, and the change not yet committed made
into a commit of its own on `HEAD` ("the change not yet committed"), is a
unit whose change is `git diff` against its parent alone, mutated with
cargo-mutants' `--in-diff` over its lines of the core, at its own tree,
and bounded by itself; a merge among them fails the stage, as its change
has no one parent. A unit that changed no line of the core passes at once,
and one whose change holds no mutant -- comments, imports -- passes,
saying so. Named alone (`cargo xtask test mutation`, in no tier, which
runs no mutation of its own), the stage mutates the block's commits as
stage 2 does. **Stage 3** mutates the whole core. Each
mutant is given its own crate's tests, as cargo-mutants gives them: the
crate is the unit its tests are written for, and a mutant only a
dependent's tests catch is a gap in the crate's own (measurement 0213
found twelve of twenty survivors of one block caught that way, and named
the dependents' tests as a second step this job leaves out). A mutant
that survives fails the job, named by its file, line, column and change,
with what to do: the test that tells it from the code, or -- where no test
can, an equivalent mutant -- an entry of `.cargo/mutants.toml` with the
reasoning that proves it, above it. A mutant whose tests run into their
time is caught, as a test that never ends does not pass, and named, so
that a test that is merely slow is seen; one that does not compile is
none. A baseline that does not build or pass fails the job:
it tested nothing. So does a run cargo-mutants did not finish -- any
status but 0, 2 (missed), 3 (timed out) and 4 (the baseline failed), or a
signal: its lists hold only the mutants it came to -- and a run whose
results contradict its status (2 and no survivor named, 3 and no timeout)
or cannot be read: never judged caught.

**A verdict is kept in the gate's own record.** The gate names a file to
the stage (`ATOMOS_MUTATION_RECORD`) that it keeps where no commit, and no
one who writes one, reaches -- vm-gate.sh's beside its runs' records,
carried to the build host and back for each run, once the coordinator
lays that change of the script (roadmap M0.220; until then no gate names
one and every unit runs) --, a line a verdict, with the version of
cargo-mutants the checkout pins and the id of the run that wrote it:

```text
<key> <n> caught, <n> timed out, <n> unviable, cargo-mutants <version>, run <id>
```

A unit whose every mutant was caught is written there by the stage itself,
at the end of the file, one line at once, so that two units judged side by
side never run into each other. A later run of the same commit, QA's, or
of the commit picked onto a line by a fold, takes the verdict in place of a
run where the record holds it at the key its tree gives, and says so; any
other unit runs. Nothing a commit carries counts -- a message, a trailer, a
note is written by whoever commits, and a verdict there could be written by
hand (the coordinator's ruling of 2026-12-27) -- and the key is never said,
so that none is copied from a run's log into a record; a line of the
record out of its form, without the version or the run's id, or of
another version than the checkout pins, is no verdict, and the unit runs
again (the coordinator's ruling of 2026-12-28). A run the gate named no
record to, or whose checkout pins no version of cargo-mutants, takes no
verdict and keeps none, and says so. The driver hands the record's name
to the mutation job alone; every other job, and every program a mutant
runs, starts without it. The record guards against mistakes, not against
a hostile test: the tests run as the same user as the runner and could
still write the file, and the run has no place its tests cannot write
to. The key is Git's hash
(`git hash-object`) of a text that holds, a line each:

- the unit's change of the core: each file, and the lines of the new side
  its hunks hold (`git diff -U0 --no-renames`) -- which mutants are
  chosen;
- the tree, at the commit, of each crate that holds a changed file and of
  every crate of the workspace that one depends on, of any kind
  (`cargo metadata`) -- the code mutated, its tests, their fixtures, and
  every crate built with them;
- the workspace's `Cargo.toml`, `.cargo/config.toml`, `Cargo.lock`,
  `.cargo/mutants.toml` and `rust-toolchain.toml` -- what decides the
  build, the mutants left out and the toolchain;
- every file or directory of the repository outside those trees that
  their sources name by a string that climbs out of a directory -- from
  the file's own (`include_str!("../../../docs/a.md")`) or the crate's
  (`concat!(env!("CARGO_MANIFEST_DIR"), "/../../ci/legacy.sh")`, a test's
  `"../../examples"`), what a test reads of the repository; one that
  climbs to the root alone names all of it.
- the version of cargo-mutants `ci/tools.tsv` pins, every argument the
  stage hands it (`--in-place --workspace --in-diff <change> --shard
  <k>/<n> --sharding round-robin --no-shuffle --timeout-multiplier 5
  --jobserver-tasks 2 --output <results>`, the paths and the shard
  written as placeholders), and the version of the stage's rules of what
  a run's results come to -- what makes the mutants, how each is run and
  how it is judged.

A change of any of them is a key of its own, and the unit runs again. So a
fold runs only its units the record holds no verdict of or whose key moved
-- its own mends among them --, each within the bound a block's change
has: the bound is not raised, and nothing is put off to stage 3.

**What judging a commit at its own tree leaves to stage 3.** Two
consequences follow from the unit being the commit, and stage 2 does not
catch either:

- *A later commit can weaken an earlier commit's tests.* A commit of the
  block that deletes or weakens a test of an earlier commit's crate, and
  changes no line of the core, has no mutant of its own; the earlier
  commit was judged at its own tree, where the test still stood, and its
  verdict stands. The block passes stage 2 with lines of the core its tip
  no longer tests.
- *A later mend cannot clear an earlier survivor.* A commit whose mutant
  survived fails at its own tree whatever a later commit adds: the test a
  survivor asks for is folded into the commit that made the survivor, or
  the block is cut anew. A test added after it leaves the stage red.

Stage 3 runs every mutant of the core at the tip, where both are seen, and
takes no verdict of the record. What the key cannot see either is a path a
test builds at run time from parts no string holds a climb of --
`join("..")` after `join("..")` --, which no crate of the core does
(2026-12-27); a test reads the repository by a path it names.

**The bound of a unit** is sized from its mutants: cargo-mutants
lists them first (`--list`), and the run may take ten minutes for the
baseline and two minutes a mutant at each copy. A unit that holds none
passes at once; one whose mutants do not fit in ninety minutes is not
judged, and fails, saying how many it holds -- a commit whose change of
the core is that large is cut into commits. The base is the lane's own pin
where its gate names one (`ATOMOS_AFFECTED_BASE`, which vm-gate.sh hands
on once the tree's breakers and tests run in an environment of their own,
M0.222): a lane on a line's pin judges its own commits, not the line's; the
merge base with develop where none is given.

Each mutant is built in a copy of the repository the stage makes itself,
under `target/mutation-copies/` -- below the checkout, on the disk the
gate's slot was given: a clone that shares the repository's objects
(`git clone --shared --no-checkout`), turned to each unit's commit in turn
(`git checkout --force --detach`, and `git clean` of what the commit does
not hold but the copy's own build directory, which the next unit builds
on), every file the commit's, its mode with it. cargo-mutants' own copies
make each file anew and lose the executable bit of a program a test starts
from its tree -- the backup's `zfs` of atomos-modules' tests failed every
baseline so (2026-12-23) -- so each copy runs
`cargo mutants --in-place --shard <k>/<n> --sharding round-robin`,
mutating the copy it runs in, never the checkout. Each copy compiles
within its three cores: its cargo-mutants runs a jobserver of two tokens
(`--jobserver-tasks 2`), and the cargo it starts, which follows the
jobserver it inherits rather than `CARGO_BUILD_JOBS`, counts a third as
its own, make's rule for a recipe. At cargo-mutants' own default, a token
for each of the machine's processors, a copy of atomos-config ran 51
compilers at once on a machine of 64, sat at its high mark and spent three
quarters of its time stalled there, its baseline unbuilt after 25 minutes;
held to its share it builds and tests its baseline and a mutant in five,
its build within 2.3 GB of anonymous memory (measurement 0592). A copy for
each three cores the ledger grants, and for each 6 GiB of the machine's
memory, sixteen at most, and no more than the disk has room for at 8 GiB a
copy -- a machine with room for none tests nothing and fails, saying so,
rather than fill the disk it shares. A unit is judged in eight copies at
most; where there are more, two units are judged side by side, each in its
own half of the copies, each taking the next unit not yet begun -- two
units of ninety minutes one after the other are too long for a landing
(the coordinator, 2026-12-27). A lane whose unit could not be judged, or
that was asked to end, begins no other. Their home and temporary directory
are in a directory of the run's own in `/var/tmp` -- made exclusively,
mode 0700, where the tests' sockets keep short paths. Each copy runs in a
scope of the person's service manager (`systemd-run --user --scope`), 6
GiB of memory at most and held back above 4 GiB, so that a mutant that
grows a list without end is the one program the kernel stops; the scopes
are stopped when the run ends, and what a hung test left goes with them,
the copies with the run. cargo-mutants sets each mutant's time from the
baseline's tests, five times as long (`--timeout-multiplier 5`); a whole
run is bounded to twelve hours over the core. The stage's deadline is the
backstop: in stage 2 two hours a unit -- each commit since the base and
the change not yet committed, counted before the run starts -- and
thirteen at the least unmeasured, so that a fold of many commits, each
within its ninety minutes, is never ended for their sum. What a whole run
may take is the sum of its jobs' deadlines -- a stage that compiles
nothing counted twice, as one slow at its first run runs again at once,
and a whole commit tier twice with the wait for a quiet machine between,
as it may run once more there -- which `cargo xtask test --bound` (or
`validate` or `publish`, with the run's arguments) prints in seconds, from
the machine's own history as the run reads it: a gate bounds its run by
that and a margin, never by a figure of its own. Each unit's results stay
in `target/mutants/<unit>/`, the units numbered from 0 in their order:
each copy's in `<copy>/mutants.out/`, and gathered beside them. Generated
code is not mutated (`exclude_globs` of `.cargo/mutants.toml`): the
protocols' code is mutated in its generator.

**Every crate, continuously.** `cargo xtask __mutation run <results>`,
with `<i>/<n>` after it where a machine runs its share, is one step of the
scheduled job `mutation` (below): the next part of the plan's mutants, run
and recorded.

- *The plan* is every crate of the workspace by the risk a mutant of it
  left untested carries: the crates that hold a file of the core, then
  `atomos-cryptography` and every crate that depends on it directly, then
  the crates the fuzz targets read with -- the readers of what comes from
  outside -- then the rest; by name within each. The owner asked
  "security and data first"; the core goes before them because §7 and
  decision 0059 already ask every one of its mutants caught, and it holds
  the security- and data-critical code of the others' kinds.
- *Parts.* A crate's mutants are cut into parts of at most 100, part `i`
  of `n` the mutants of place `i` modulo `n` in cargo-mutants' list --
  its copies share a part as `--shard i+n·k/n·c --sharding round-robin`,
  which together are exactly the part's -- so that a part of the slowest
  crate, a desktop app's whose window tests wait on the display, ends
  within the twelve hours a part may run at one copy, and a stopped run
  loses one part.
- *Incremental by content.* A crate's key is the stage's key of a commit
  (above) with no changed lines: Git's hash of the trees of the crate and
  of every crate of the workspace it depends on, of any kind, with the
  workspace's `Cargo.toml`, `.cargo/config.toml`, `Cargo.lock`,
  `.cargo/mutants.toml` and `rust-toolchain.toml`, every path those
  crates' sources name beyond their trees, the version of cargo-mutants
  `ci/tools.tsv` pins and every argument the stage hands it (above), its
  `--timeout-multiplier` and `--jobserver-tasks` among them, as `HEAD`
  holds them -- and a part's copies are turned to `HEAD`'s commit, so that
  what is tested is what is keyed, whatever the working tree holds beside
  it. A part recorded at the crate's key is done; a crate done at its key
  is passed over. A round after a move of `develop` runs the crates the
  move reached, the riskiest first.
- *The record.* `<results>/mutation.tsv`, a line a part:
  `<YYYY-MM-DDTHH:MM:SSZ>`, the crate, its key, `<part>/<parts>`, the
  revision, `tested`, `baseline-failed`, `unfinished` or `empty`, and the
  caught, missed, timed-out and unviable mutants, a tab between. A part
  whose baseline failed is done at its key -- run again, it would fail
  again -- and so is one that came to no result, past its twelve hours or
  ended by cargo-mutants before its end, which run again would lose its
  hours again; the step exits 1, so that its unit says so, and the crate
  is passed over until its key moves. A part the job was asked to end
  (its unit stopped) is not recorded, and runs again at the next start. The part's own results are kept as
  `mutants/<crate>.<part>of<parts>-<revision>-<time>/`.
- *Machines.* With `<i>/<n>` a machine takes the crates whose place in
  the plan is `i` modulo `n`, so that machines given a share each run
  none twice while the plan stands; a crate added moves the places after
  it, and a crate may then be run by two. Each machine keeps its own
  results; the import reads one results directory, so a share's results
  are gathered into one machine's before it runs -- until that gathering
  exists, one gate machine runs the whole plan, `0/1`, alone; the
  router's VM runs none of it, as its disk does not hold the job beside
  fuzzing (the coordinator, 2026-12-28). A machine
  runs the job beside its gates at the least priority it has -- the
  kernel's `cpu.idle` for the processors, the idle class for the disk --
  and **frozen while a gate runs**: every run of the driver on a machine
  that names a directory of claims (`ATOMOS_CI_CLAIMS`, set for the gates'
  runs there) holds a claim in it from before its first job to its end: a
  file `claim-<ID>` made exclusively -- never written through a link
  another account planted --, holding its process's ID and its start in
  the kernel's clock ticks, so that a later process given the same ID is
  not taken for it; a path unit starts `cargo xtask
  __mutation yield <claims>` at every change of the directory, which
  freezes the job's slice, `atomos-mutation.slice` -- its service, which
  the unit puts there, and its copies' scopes, which the job starts there
  -- while a claim of a live process is there, and thaws it once none is;
  no unit outside the slice is ever frozen.
  A frozen copy stops where it stands, its processors and disk given up;
  its memory it keeps: its anonymous memory whole, as its scope may not
  swap (`MemorySwapMax=0`), up to its scope's 6 GiB, and only its file
  cache can be taken back, which the kernel takes under pressure anyway --
  the high mark, 4 GiB, holds back a running copy's growth, not what a
  frozen one holds. A claim whose process is gone (a driver killed
  outright) or started again counts for nothing at the next change, and is
  taken away then; an entry that is no claim -- a link, a directory, a
  FIFO, a name or text out of the form, a claim of a process that runs as
  another account than the one that owns the file -- is said and counts
  for nothing, as the directory is everyone's to write; each is opened
  through no link and never waited for, and read to a claim's length. The
  copies' scopes are units beside the job's and take `CPUWeight=idle` of
  their own; they take the job's niceness and disk class as its children.
  The unit's `MemoryMax` bounds the driver; the copies are bounded by
  their scopes.
- *Its unit.* A step that finds every crate done at its key exits 5, and
  its unit does not start again until what it follows moves: no step asks
  in vain. That end is a good run (`SuccessExitStatus=5`), so that the
  watch's liveness reads the job done, not failed. A machine's unit follows `develop` by the bundle the
  coordinator keeps there, and a path unit starts it when the bundle is
  written:

  ```ini
  # atomos-mutation.service
  [Service]
  WorkingDirectory=%h/atomos
  ExecStartPre=/usr/bin/git fetch --quiet %h/atomos.bundle develop
  ExecStartPre=/usr/bin/git reset --quiet --hard FETCH_HEAD
  ExecStart=%h/.cargo/bin/cargo xtask __mutation run %h/continuous/results 0/1
  Slice=atomos-mutation.slice
  Restart=always
  RestartSec=60
  RestartPreventExitStatus=5
  SuccessExitStatus=5
  CPUWeight=idle
  Nice=19
  IOSchedulingClass=idle
  MemoryMax=32G

  # atomos-mutation.path
  [Path]
  PathChanged=%h/atomos.bundle

  [Install]
  WantedBy=default.target
  ```

  On a gate machine the job's user has two more units, and the claims'
  directory is `/srv/work/claims` (made by the machine's setup, mode 1733,
  each run's claim its own):

  ```ini
  # atomos-yield.service
  [Service]
  Type=oneshot
  WorkingDirectory=%h/atomos
  ExecStart=%h/.cargo/bin/cargo xtask __mutation yield /srv/work/claims

  # atomos-yield.path
  [Path]
  PathChanged=/srv/work/claims

  [Install]
  WantedBy=default.target
  ```

**The measure.** Each crate's score is its mutants killed -- caught, or
timed out, as the gate counts them -- over those caught, missed and timed
out, unviable ones left out (M0.133 as amended 2026-12-23); each timeout
stays named in its part's `timeout.txt`, so that a test that is merely
slow is seen. From its
newest complete pass -- every part at one key -- written by `cargo xtask
__continuous import` into `ci/mutation-scores.tsv` (below). A score only ever
rises, as coverage is held: a pass that scores lower leaves the row, and
the import says the fall as a find. The target is 100 % for every crate;
each survivor is a row of `ci/mutants-survived.tsv`, a task of its crate.
What a full pass costs, and the order the crates come in, is measured in
[measurement 0224](measurements/0224-the-workspace-s-mutants-and-a-full-pass.md).

**By integrity level** (CONTRIBUTING §7a rule 11, roadmap M0.133). The
import holds the survivors to the levels of
`docs/specification/README.md`. Each survivor of a critical file that the
table did not list is a find of its own, named by its place and mutation:
the next task, with the priority of a red stage-3 run. A row holds every
survivor of one mutation of one file, so a new survivor of a listed
mutation joins its row. In critical code a row's survivors are counted by
their distinct places -- two parts that tested one place at one revision
count it once -- and a row of more distinct places than it had is a find
too, named by the places it lacked. A survivor whose place the code moved
between two parts' revisions reads at both places, as one more: a false
find, which the next pass at one revision clears, the cost accepted for
critical code; elsewhere a row's count moves as the parts run at their
revisions, and is no find. Those it listed already are said by their file
and count. A module the table of levels names apart from its crate (a file
or directory of a crate with critical code) has its score in
`ci/mutation-module-scores.tsv`, counted from its crate's newest complete
pass (the one the crate's score is), each part's mutants read from that
part's own run, unviable mutants left out. A major module's score only
rises (a fall is a find, the row kept), and no commit lowers or drops its
row by hand: the lists' rule C-LISTS-2 holds the row of a module the table
of levels levels major to the tree before. A minor or critical module's
score is measured. A crate levelled as a whole is held by its crate's row.

## The router's finds

Fuzzing runs on the router's VM, the continuous mutation job on the build
machines' idle class ("Mutation" above), around the clock, and the
sanitizers once a day ("The sanitizers", below), in no stage (decision
0059, amended 2026-12-28: the router's disk holds fuzzing alone). What they
find comes back through one task, which reads the jobs' results directory
and writes the repository's own files:

```sh
cargo xtask __continuous import RESULTS
```

It exits 0 when nothing new was found, 4 when something was -- each find
said as an error, as loudly as a red test -- 1 when it failed, and 3 on a
usage error. It reads the results and writes only into the checkout; where
the results come from -- a copy of the VM's, read over SSH -- is its
schedule's. A results directory that is not there fails it: read as
empty, it would say that the jobs ran nothing.

A commit that takes code away takes its survivors with it, without the
router's results:

```sh
cargo xtask campaign prune
```

It writes `ci/mutants-survived.tsv` without the rows of code that is gone
-- a file the checkout no longer has, or a function its file no longer
names -- by the import's own rule, and says each file's once; every other
row stays as it was. The lints' rule C-LISTS-3 fails a row of the table
whose file or function is gone (CONTRIBUTING §10), so the table is struck
by this task in the commit that removes the code, never by hand. It exits
0 when it wrote the table, 1 when the checkout or the table could not be
read or written, and 3 on a usage error.

**The results directory.** What the jobs keep, and the one place its
layout is defined (`crates/atomos-ci/src/continuous/results.rs`). On the
machine that runs them it is `~/continuous/results`, beneath the home of
the person they run as, never beneath a work tree, which its unit may
make again: the sanitizers' job keeps its reports, its record's line and
each run's `verdict.txt` -- its verdict's line and its counts, a red
run's too -- there, the one place: no variable names another, as a job
of the driver's own is handed none of the caller's variables of the
project's own; it fails before it runs a unit where `HOME` names no
absolute path. The
upstream watch's liveness reads each job's newest result from it:

| Path | What |
| --- | --- |
| `corpus/<target>/<input>` | each target's corpus as its last campaign left it, minimised |
| `crashes/<target>/<input>` | every input a campaign saved as a crash, once, its name a file's name (lower-case letters, digits, `_`, `-`, `.`) |
| `fuzzing.tsv` | a line a campaign that ended: `<YYYY-MM-DDTHH:MM:SSZ>`, the second of UTC it ended in, the revision, the target, `completed` or `failed`, a tab between -- written by `cargo xtask __continuous record <results> <target> <revision> completed`, or `failed` |
| `mutation.tsv` | a line a part of a crate's mutants the continuous job ran ("Mutation" above) -- written by `cargo xtask __mutation run` |
| `mutants/<shard>-<revision>-<YYYYMMDDTHHMM>/` | a part of every mutant, two digits: cargo-mutants' `outcomes.json` and its `caught.txt`, `missed.txt`, `timeout.txt`, `unviable.txt` |
| `mutants/diff-<from>-<to>-<YYYYMMDDTHHMM>/` | the mutants of the code a move of `develop` changed, the same files |
| `sanitizers.tsv` | a line a sanitizer's run that ended: `<YYYY-MM-DDTHH:MM:SSZ>`, the revision, `address` or `thread`, the run's directory, `completed` (every unit run and its finds written) or `failed`, a tab between -- written by the job (`crates/atomos-ci/src/continuous/sanitizer_record.rs`) |
| `sanitizers/<address\|thread>-<revision>-<YYYYMMDDTHHMM>/` | a sanitizer's run: a directory a unit -- a crate, `fuzz/<target>`, `planted` -- holding the runtime's reports, and `finds.tsv`, its judged reports in the form of `ci/sanitizer-finds.tsv`, the one file of the run the import reads; and `verdict.txt`, its verdict's line and, where its units all ran, its counts, red or not |
| `mutants/<crate>.<part>of<parts>-<revision>-<YYYYMMDDTHHMM>/` | a part of one crate's mutants, the continuous job's, the same files and its `run.log` |
| `mutants/scoped-<revision>-<YYYYMMDDTHHMM>/` | a block's scoped run, `cargo mutants --file <path>...` at its tree on a build VM, every mutant of each file it names: the proof that the block's tests close their rows (roadmap M0.10), the same files; no run of the mutation job. Its revision is the commit its tree is: a block commits its tests first (a commit of its measurement checkout, never its branch's), and the import counts the run only where the checkout's `HEAD` holds that commit. It is laid only in the results directory of that measurement checkout and imported there (`cargo xtask __continuous import <dir>`), never copied into the hosts' results: no other checkout's `HEAD` holds its commit, so there it would count for nothing |

What is not of this layout is passed over and said. No file of the results
is read through a link: the tables are mirrored in public, and a link
planted among the results would read a file of the machine the import runs
on into them. A link anywhere in the layout -- an input, a target's
directory, `corpus/`, `crashes/`, `mutants/`, a run's directory, its
`outcomes.json` or a list, `fuzzing.tsv`, `sanitizers.tsv`, `sanitizers/`,
a sanitizer's run and its `finds.tsv` -- ends the import, naming it, and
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
  writes it -- that it tested, and a mutation's row sums the parts' counts.
  The code moves among the parts as it grows: an instance may count twice,
  in a part that ran before it moved and in one that ran after, until the
  first runs again; how many of a listed mutation survive is therefore no
  find and no figure -- no sum of it is held to fall -- and a mutation the
  table did not list is one: a new row is the find, and each row a task. A
  mutation a part tested and none found surviving goes. A row no part
  tested stays -- it may sit in a part not yet run again -- until every
  part has run since the revision it was found at: then no part holds the
  mutation, and the row goes. A survivor of code that is gone is no row,
  whichever run found it: its file is no longer the checkout's, or no
  longer names the function the mutation was made in, as cargo-mutants
  names it (`in Store::get`, or the function a body replacement replaces)
  -- runs at older revisions find such code. A run of the changed code
  alone is no part: what it tested, its part's next run tests again. A
  block's scoped run tested every mutant of the files it names: in the
  order of the runs' end, its verdict on those files replaces every earlier
  run's, so that a row of such a file written before it ended (entered on
  its day or before, at a revision whose runs in the results that tested
  mutants, scoped runs left out, had all ended by then) that it did not
  find surviving goes, its mutant killed or its code gone, in the commit
  that brings the killing test, each said; a row a part found after it
  stays until a run tests it. A run of another file or crate at the row's
  revision, no scoped run (a run of the changed code alone among them),
  that ended after the scoped run holds the row too, until that revision's
  runs end before a scoped run or a later one decides: the row leaves with
  the killing test's commit only where the hosts' runs at its revision were
  done. Another block's scoped run at the same revision holds nothing. A
  scoped run counts only where the checkout's `HEAD` holds its revision
  (`git merge-base --is-ancestor`, asked by the import): one at a commit of
  tests that never landed, or at a revision Git does not know, closes no
  row and finds none, and the import says so. A scoped run is laid only in
  its measurement checkout's results and imported there, never in the
  hosts' results, where it would count nowhere and be said at every import.
  A mutant whose tests ran past their time (`timeout.txt`) is caught by no
  run: its row stays (roadmap M0.133). A scoped run is no part either: it
  never moves the clock by which a row no part finds any more goes. A row a
  commit took off the table -- by a scoped run, or any other way -- enters
  again only from a part whose revision holds that commit (`git merge-base
  --is-ancestor`, read from the table's history by the import): a part run
  at code without the closing test, though it ended later, finds no row,
  and the import says so. A row new to the table is seen on the day the
  import writes it, the day it entered: the lists' rules tell a find by it
  from a row put back (CONTRIBUTING §10, "Lists of data and lists of
  exceptions"), and each crate and level of the rows has its carrier in
  `ci/mutants-carriers.tsv`.
- *The sanitizers' reports.* Each sanitizer's newest run that ran every
  unit and wrote its `finds.tsv` says that sanitizer's rows: a report the
  table did not list is a find where its culprit is in Rust's code --
  atomos's or a crate's -- and said, with no verdict, where it is in a C
  library's (decision 0259 §10, "The sanitizers" below); a row of a C
  library's that run reports no more goes; a row of Rust's code goes only
  once the run reports it no more and the test `ci/sanitizer-regressions.tsv`
  names for it is there -- a race that did not happen in one run, or a find
  whose line moved, fixed nothing -- and stays, a task, said, until then; a
  row reported again keeps the day it was first seen. A sanitizer with no
  such run -- none yet, or its newest stopped -- keeps its rows. A find is
  mended as a fuzz crash is: an entry of the escape ledger
  (`docs/escapes.md`) and a regression test at its class, named in
  `ci/sanitizer-regressions.tsv`. The paths a row holds are written the same
  on every machine -- from the checkout's root, the registry's crate, the
  standard library, a home directory's owner left out -- as the table is
  published with the repository.
- *The scores.* Each crate's score from its newest complete pass in
  `mutation.tsv`: new, or as high or higher, its row written; lower, its
  row kept and the fall a find.

**A job that stopped.** A job whose last good run is old has stopped
working, whatever it found: the upstream watch says so as a liveness item
of the job on the machine that runs it, within a day of a continuous job's
last good run and within two periods of a job of times (C-CONTINUOUS-1;
"Scheduled jobs", above), by the end each run records where it ends --
the tables below record finds, never a job's state.

**The tables.** Tracked in `ci/`, all but `ci/fuzz-regressions.tsv` and
`ci/sanitizer-regressions.tsv` written by the import alone, those two by
whoever writes a regression's unit test; each with its kind and columns in
its header, a row a line, a tab between two columns.
They are the interface the finds are read by. A release's `outstanding`
(`atomos_ci::outstanding`) reads the crashes and the survivors as the
index holds them and names, each as a finding of the release tier, every
open crash and the surviving mutants of each crate; one reader is to
come: the dashboard (the coordinator's `gen.py`).
The lists' rules C-LISTS-1 and C-LISTS-2 hold those the import writes
as the data their program wrote, and the tables' own readers refuse a row
out of form.
A time of the tables, as of the campaigns' record, is a second of UTC,
`YYYY-MM-DDTHH:MM:SSZ`, and a day `YYYY-MM-DD`; each is read only in that
spelling -- a fraction of a second, an offset, ISO 8601's basic form or
any other is refused at its line, never rounded -- so that a row read is
written as it was read. A time that comes finer, cargo-mutants' end of a
run to the nanosecond or the clock's when a campaign is recorded, becomes
the second it falls in where it enters (`atomos_ci::continuous::tables::Second`).
The one exception to the spelling is a year before 0000, which no table
holds and RFC 3339 has no form for: it is written and read with its sign
and six digits, as jiff writes it -- a time `-000001-06-01T00:00:00Z`, a
day `-000001-06-01`. A time is written by jiff as an instant to the
second and read by jiff's reader of an instant, held to the very text it
writes again, as a day is: the CI's one whole second, which a hardware
run's end in its machine's trend and a release build's start and end in
its provenance are written as too. Read from the clock, it is
`Second::now`, held within what RFC 3339 writes -- from
0000-01-01T00:00:00Z to jiff's last instant -- whatever the clock says.

| Table | Columns |
| --- | --- |
| `ci/mutants-survived.tsv` | `path`, `mutation` (as cargo-mutants names it), `mutants` (how many instances the parts' newest runs found surviving; no figure), `at` (each `<line>:<column>`, a space between, at `revision`), `seen` (`YYYY-MM-DD`, the day it entered the table), `revision` |
| `ci/mutants-carriers.tsv` | `crate` (a package of the workspace), `level` (`critical`, `major` or `minor`, §7a rule 10), `carrier` (the open roadmap row whose work closes the crate's survivors at that level), `why`; written by hand, a row a crate and level of `ci/mutants-survived.tsv` (C-LISTS-1) |
| `ci/fuzz-crashes.tsv` | `target`, `input` (its file among the router's results, `crashes/<target>/<input>` or `corpus/<target>/<input>`), `seen` (`YYYY-MM-DD`), `revision` (where it was last tried), `says` (the panic -- its place and message -- the hang, or why the corpus cannot hold the input and which test is to hold it; at most 200 characters) |
| `ci/mutation-scores.tsv` | `crate`, `score` (per cent to two places, at most `100.00`), `caught`, `missed`, `timeout`, `unviable`, `revision` (of the pass's newest part), `ended` (`YYYY-MM-DDTHH:MM:SSZ`) |
| `ci/mutation-module-scores.tsv` | `module` (its row's path in the table of levels), `level` (`critical`, `major`, `minor`), `score` (per cent to two places), `killed` (caught or timed out), `missed`, `unviable`, `revision` (of the newest part), `ended` (`YYYY-MM-DDTHH:MM:SSZ`) |
| `ci/fuzz-regressions.tsv` | `input` (its file among the router's results, as in `ci/fuzz-crashes.tsv`), `test` (`<file>::<function>`, the file from the repository's root), `why` (what the input is) |

## A release of Rust, gated before its day

CONTRIBUTING §2 holds `rust-toolchain.toml` to the current stable release,
and the release tier's `contract` stage and the landing judge it by the
toolchain snapshot, every stable release the list of Rust's manifests
names with the day it came out. Rust releases
on a six-week train, and the release's own build is published, signed, on
dev-static.rust-lang.org about two days before its day -- the bytes
static.rust-lang.org publishes then, unless the release team builds it
again. So a release is a commit gated ahead, never a red that no commit
caused (roadmap M0.279):

1. **The candidate recorded.** Each refresh of the toolchain snapshot --
   one at a time, under the snapshot's lock -- fetches
   `channel-rust-stable.toml` and then, from dev-static.rust-lang.org, the
   manifest of each release that may follow -- the next point release
   (`1.100.2` after `1.100.1`), which the release team stages there as it
   does the train's, then the next minor release (`1.101.0`) -- each with
   its `.asc`, and believes each only as the Rust project signs it: `cargo
   xtask rust-release verify --signature SIGNATURE MANIFEST`, the engine's own OpenPGP
   reader holding it to the release key atomos pins (Q-283), says the
   release as one line of JSON -- its version, the SHA-256 of the manifest
   and of every artefact for the GNU target or for every target. The
   scheduled job runs the copy of `atomos-manual-build` that `cargo xtask
   schedule install` built and laid beside the task program; the release
   tier's refresh, the checkout's own, built first. A stable release older
   than the newest one recorded is refused: a signed manifest replayed, or
   a mirror behind, never moves the pin back. Only then does the refresh
   take the list of Rust's manifests and stamp the snapshot, so that a
   stable release not believed leaves it as it was. The first candidate published
   is recorded in the snapshot's place as `next`. A refresh says, beginning
   with `attention:`, a candidate that appeared, one built again -- what
   ran under the one before no longer counts -- and one it did not take: a
   wrong signature, the manifest of another release, a server out of
   reach. None of these fails the refresh or touches `stable`, so nothing
   about a candidate turns a gate red; only the stable release does, as
   §2 says. `cargo xtask validate schedule toolchain-snapshot` names a
   recorded candidate too, and holds the verifier the timers run to the
   one the checkout builds: a verifier of an engine whose key or word has
   changed is named before its refreshes fail.
2. **The tree run under it.** `cargo xtask test candidate`, a stage no tier
   runs, whose one job is the driver's own program as every such job is
   (`cargo xtask __job candidate/tree`), runs as an account of its own
   (`candidate` on a gate host, CONTRIBUTING §2), which reads the
   machine's snapshot and can write none of it: it leaves its word in a
   place of its own beside the snapshot, `atomos-candidate` in rustup's
   home, and opens the word's file there first, so that an account that
   cannot write the place, a lane among them, is refused before anything
   runs. A snapshot that is not current is
   named as the reason it runs nothing. It removes the homes of releases no
   longer recorded, installs the recorded candidate with rustup from
   dev-static.rust-lang.org into `target/candidate/<version>/rustup`, with
   the components `rust-toolchain.toml` names as its one reader,
   `atomos-toolchain-file`, reads them, and holds every artefact
   rustup installed -- by rustup's own record of them and the manifest it
   kept -- to the hash the snapshot believed; then it runs the feature
   tier under it -- or the release tier, the effect stage's acceptance
   tests among it, where `ATOMOS_CANDIDATE_TIER=release` asks -- `CARGO`,
   `RUSTC` and `RUSTDOC` the candidate's programs by their paths,
   `RUSTUP_TOOLCHAIN` the candidate for every other tool, into
   `target/candidate/<version>/target`, the stages' own builds --
   coverage's and the replay's -- below `target/candidate/<version>` too
   (`ATOMOS_CI_BUILD_BASE`), so that every program is built anew, the
   coverage stage runs every crate's tests under it and nothing of the
   pinned toolchain's builds is touched, and its times kept in
   `candidate-<version>` beside the machine's history. The machine's
   snapshot is copied into the candidate's home, so that the tier judges
   the pin as every run of the machine does -- with the candidate as its
   stable release where the tree pins the candidate already. The jobs
   held to the pin -- the `deps` stage's, whose cargo runs under the
   release the index's pin names, whatever toolchain started the run --
   find that release in the candidate's home too: where the tree pins
   another than the candidate, the machine's toolchain of it is lent to
   the home by a link under its name, and a machine without it fails the
   stage before the tier starts. Where the tier passed, the stage puts the
   candidate's digest in its place as `gated`, whole, by one rename. What it finds is mended in commits that pass under both
   releases; the pin commit -- the channel and the workspace's
   `rust-version`, its own commit (§2) -- is prepared and gated under the
   candidate the same way.
3. **The flip.** The refresh that first sees the release compares its
   artefacts with the candidate's, names the digest the stage passed
   under, and removes `next`; it writes nothing in the stage's place, and
   a `gated` left there counts for its bytes alone. The same bytes, under which this
   machine's stage passed: what ran under the candidate counts for the
   release. The same bytes and no pass recorded on this machine: what ran
   under the candidate counts only where a gate machine's stage passed
   under that digest. Other bytes -- a candidate built again after its
   pass leaves its `gated` naming the bytes before: the refresh names each
   artefact that differs, and the gates run again under the release before
   the pin moves. A release no candidate was recorded for is said too.
   Landing the pin commit with the snapshot refreshed on every gate
   machine, ahead of every other landing, is the coordinator's act, by
   hand, until roadmap M0.290 builds it; until then each machine's timer
   moves its `stable` at its own next refresh, and the refresh's lines say
   when the act is due.
4. **The pinned release held where it is installed.** rustup takes each
   artefact of a toolchain by the hash its manifest names, and fetches
   that manifest over TLS alone; it keeps the manifest beside what it
   installed (`lib/rustlib/multirust-channel-manifest.toml`) with its
   record of the artefacts it installed (`lib/rustlib/multirust-config.toml`).
   rustup offers no way to install a component by a hash it is given: the
   other way would be to download the artefacts ourselves, hold them to
   the record and hand rustup the tree with `rustup toolchain link` -- a
   second installer beside rustup's. So the toolchain rustup installed is
   held afterwards, by what rustup kept. The refresh keeps, beside
   `stable`, the record of each stable release it believed -- the SHA-256
   of every artefact -- in `believed/`, a file by its version, and
   `~/.local/libexec/atomos/atomos-xtask validate schedule --release VERSION
   toolchain-snapshot` -- the copy `cargo xtask schedule install` laid, which the
   timers run, built under a toolchain held already -- holds the toolchain
   rustup installed for the release in the machine's rustup home to that
   record, artefact by artefact, the kept manifest's release the
   record's. It is never `cargo xtask` in a checkout that pins the
   release: that builds the checking program with the very compiler it is
   to check, and runs the release's cargo and rustc before any check. It
   exits 0 where rustup took every artefact by the hash the Rust project
   signed, in a form the record holds -- xz's, its address beside its
   hash, or gzip's beside it, which rustup takes only where xz's is not
   whole; a manifest naming zstd's, which rustup would take first, is
   refused --, and 1 where one is not, where the toolchain is not
   installed, or where it holds a target or a component the record does
   not speak for: the record holds the GNU target's and every target's
   artefacts, so a toolchain is installed with the pin's components alone.
   It proves what rustup checked when it downloaded, not the files as they
   are on disk now. A release the snapshot keeps no record of -- one that
   was never the stable release while it refreshed -- is believed first
   from its own manifest and signature on static.rust-lang.org, by the
   verifier the timers run, and kept; a record kept that does not read, or
   is another release's, is said, beginning with `attention:`, and
   replaced only so. A manifest whose signature does not hold, signed by
   another key, of another release or published without its signature
   keeps nothing; a candidate's published without its signature is said,
   beginning with `attention:`, and the candidate recorded before stays.
   The step that installs the pinned release on a gate machine is the
   coordination's, outside the repository, in this order (builderaccounts,
   2026-12-30): the keeper account `toolchain`, which runs nothing else,
   has rustup -- Debian's package -- install the release into a home of
   its job's, in a unit of the system's manager that ends every process
   the job started; root copies that install into a home of root's -- its
   owner root, no write bit but root's, regular files, directories and
   links within it alone, read by root through the job's open directory
   --, so that what is checked can no longer change, a home that holds it
   alone beside a link to the machine's snapshot; the keeper account
   `releases`, which keeps the toolchain snapshot, runs its copy of the
   check with `RUSTUP_HOME` naming that home; and only where it exits 0
   does root rename the toolchain into the machine's rustup home, root's
   (`/opt/atomos/rustup`), and record it as installed. The check holds
   rustup's record of what it installed -- the components and the
   manifest they came from -- to the signed record, not the files
   themselves: those are what rustup fetched and checked against that
   manifest's hashes, in a job that ran Debian's rustup and nothing else. Where the check
   fails, the install is removed, said, and no gate runs under it
   (CONTRIBUTING §2, "The build host"; roadmap M0.381). The copy the
   keeper runs is root's, laid by `cargo xtask schedule install --into
   <into> --home <home>` -- what `install` writes, beneath a directory as beneath a home, its
   units naming the copy in `<home>`, no timer started -- run by the
   keeper account `toolbuild` on the commit of `develop` a gate's
   preparation names, and copied into each snapshot keeper's home by root,
   which links and starts that keeper's own timer alone; it is laid again
   only when `develop`'s schedule code changes.

**The rule of a release day.** A new stable release is taken by the
refresh -- believed by its signature, its record kept --, compared with
its candidate (3. above), and only then may a pin name it: the pin commit
lands with the snapshot refreshed on every gate machine, and a machine
that installs the release holds it to that record (4. above) before a
gate runs under it.
| `ci/sanitizer-regressions.tsv` | `sanitizer`, `kind`, `place`, `unit` (a find's key, as `ci/sanitizer-finds.tsv` writes it), `test` (`<file>::<function>`, the file from the repository's root), `why` (what the find was) |
| `ci/sanitizer-finds.tsv` | `sanitizer` (`address`, `thread`), `kind` (as the runtime names it: `heap-use-after-free`, `data race`), `place` (the culprit's `<file>:<line>`, or its library), `code` (`rust`, a find and a task; `foreign`, a C library's, no verdict), `unit` (the crate or `fuzz/<target>` whose programs reported it), `seen` (`YYYY-MM-DD`, the first day), `revision` (where it was last reported), `says` (the runtime's summary, at most 300 characters) |

## The sanitizers

AddressSanitizer and ThreadSanitizer run atomos's tests in the `sanitizers`
stage, which no tier runs: the router's VM runs it once a day by its name,
beside fuzzing and the mutants ("Scheduled jobs" above; decision 0259 §10
and §13, Q-642). The targets and their limits are CONTRIBUTING §2's; how
the stage chooses, runs and judges is `atomos_ci::sanitizers`, and here.

**The targets.** The pinned release's `x86_64-unknown-linux-gnuasan` and
`x86_64-unknown-linux-gnutsan`, a standard library built with each
sanitizer, added by `cargo xtask setup --for sanitizers` -- `rustup target
add`, as the person, into the toolchain the pin names -- and by a setup for
every stage, which adds every stage's tools: a build VM or a laptop set up
whole has them too. What holds is that no tier links or runs anything for
them: every build is written to `target/sanitizers/`, by the stage, which
no tier runs, and by stage 2's check of it below, and no release is built
for a target but `x86_64-unknown-linux-gnu`. A sanitizer's target is the
host's machine and C library, so its builds take the host's libraries
through pkg-config (`PKG_CONFIG_ALLOW_CROSS=1`, which pkg-config's crate
asks of any target but the host's), and `.cargo/config.toml` gives each
target the settings of `x86_64-unknown-linux-gnu`, the very same --
the baseline processor, the debug sections' compression, the C flags --
which its one reader (`atomos_cargo::configuration`) refuses to differ, so
that `atomos-hardware`, which refuses a build for less than the baseline,
builds for them too. One package's build script cannot build for either:
`tss-esapi-sys` 0.6.0 parses the triple with `target-lexicon` 0.12, which
knows neither; the file gives both targets its `links` override,
`[target.<triple>.tss2-esys]` with Debian's four libraries of the TPM
Software Stack and their version, under which Cargo runs no build script
of it -- until `tss-esapi` leaves for atomos's own binding (roadmap
M3.309), and the override with it.

**Checked in stages 2 and 3.** The stage runs on the router's VM alone, so
that a change that breaks its build would land green and fail the next
day's run before it ran a test -- as two did, one past the other, until
2026-12-29 (assurance-r1 A1, finding assurance-a1-2). The `clippy` stage's job
`sanitizer-targets` (`atomos_ci::sanitizers::checked`) therefore reads the
change since its base: where it touches a manifest or a build script
wherever it stands, either lock, `.cargo/config.toml`,
`rust-toolchain.toml` or `crates/atomos-conformance/src/bindings.rs`, the
table of binding crates -- the list of the crates `unsafe` is allowed in,
which decides which crates each job builds (decision 0422) -- it checks for each sanitizer's target the crates
that sanitizer's job tests, their tests and examples among them (`cargo
check --locked --tests --examples`, what `cargo test --no-run` builds),
and for AddressSanitizer's the fuzz targets, in `target/sanitizers/` --
every build script runs and every crate is compiled to its metadata;
nothing is linked or run. It fails where cargo does, naming the target.
A change that touches none of those files changes other Rust code alone, which
both targets compile as the target does -- `.cargo/config.toml` gives
them its very settings, held equal by its one reader -- and is said so.
Measured on 2026-12-29 on a build VM of 64 processors loaded by other
runs (atomos-build19, load 103 to 133): both targets from nothing in
188 s -- AddressSanitizer's 69 crates and the fuzz targets in 142 s,
ThreadSanitizer's 21 crates in 43 s -- and 18 s once built; each build
is bounded at an hour, AddressSanitizer's check making two (its crates,
then the fuzz targets).

**What each runs.** A decision table over three conditions of a crate of
the workspace (`atomos_ci::sanitizers::selection`):

| Rule | `unsafe` (a §3 exception) | A foreign library | A fuzz target | AddressSanitizer | ThreadSanitizer |
| --- | --- | --- | --- | --- | --- |
| 1 | yes | -- | -- | its tests | its tests |
| 2 | no | yes | -- | its tests | -- |
| 3 | no | no | yes | the target over its corpus | -- |
| 4 | no | no | no | -- | -- |

A crate holds `unsafe` where §3's table of binding crates names it
(`atomos_conformance::bindings`, read through
`atomos_conformance::exception_crates`); it binds a foreign library where
one of its own dependencies, normal or development, links a C library or
reaches one through normal dependencies outside the workspace, at any
depth: a package links one where it is named `-sys`, Cargo's convention
for a binding, and has a build script, which is what links it, so that the
pure Rust `linux-raw-sys` does not. The graph is the one that builds for
`x86_64-unknown-linux-gnu`, as both targets do (`cargo metadata
--filter-platform`), so that a dependency of another platform alone --
`tempfile`'s on `windows-sys` -- binds nothing (47 crates on 2026-12-25:
the GTK and GStreamer apps, the users of the compressors' and Wayland's
bindings, the test kits). Every fuzz target runs over every input its
committed corpus holds, as the `replay` stage runs it.
ThreadSanitizer runs rule 1, and the tests of a named list of the crates
that start threads of their own as their job, each with its reason
(`selection::CONCURRENT`: the engine's worker pools, the image writer's
compressors, the fetchers, the services that serve a connection a thread,
and more): safe Rust has no data race, so that what it can find is in the
`unsafe` code those threads drive -- the exceptions', the adopted crates'
and the standard library's channels, locks and atomics. The binding
crates' races would be the libraries' own -- every race it reported on the
exceptions' tests was at a C library's frame (libaudit through PAM, Mesa's
EGL, OpenSSL's Argon2 threads; measurement 0390). That is its blind spot:
a library not built for it is not seen into, and a race there is reported
at a foreign frame or not at all; nor does it report a lock-order
inversion of `std`'s `Mutex`, which waits on a futex.

**The breakers.** Each job first writes a crate of its own under
`target/sanitizers/planted/`, in safe Rust, and runs its sanitizer's test
of it: under AddressSanitizer a recursion without a bound, which the
runtime reports as a `stack-overflow` in `planted::descend`; under
ThreadSanitizer an allocation of 2 TiB, past the 1 TiB the runtime serves,
reported as `allocation-size-too-big` in `planted::reserve` -- a data race
needs `unsafe`, which a crate holds only by the owner's grant
(D-20261223-0809-4), so that ThreadSanitizer's breaker proves its runtime
linked, writing where the job reads and naming Rust's frames, not a race
found. Both were run under their targets on atomos-build8 (measurement
0390, runs 6 and 7). Neither proves a crate under test instrumented: the
stack overflow is caught by the runtime's handler of the fault, and the
allocation by its allocator, so that a crate built without the sanitizer
would still pass its breaker while no find in it is possible; only an
`unsafe` fixture -- a read past a buffer -- would prove the instrumentation,
and D-20261223-0809-4 admits none. A job that does not see its breaker's
report cannot find what it is for, and fails; so does one whose frames name no function, as without
`llvm-symbolizer` they name a module and an offset alone.

**The runtime's options.** Each unit -- a crate's tests, a fuzz target, the
planted crate -- writes its reports into a directory of its own
(`log_path`). AddressSanitizer runs with `detect_leaks=0`: a leak is no
undefined behaviour in Rust, a child a test forks and ends by `exit` on
purpose holds only the thread that forked, so that LeakSanitizer takes the
harness's heap for lost, and the C++ libraries' own allocations at exit are
theirs (all nine reports of the fuzz corpora were leaks). Both run with
`allocator_may_return_null=1`, as a test of an allocation's failure asks
for one. A fuzz input runs under the replay stage's limits but the address
space's, which AddressSanitizer's shadow memory cannot live under.

**The verdict.** Each report is read (`atomos_ci::sanitizers::report`),
filed under its culprit, the first frame past the runtime's own that is
atomos's, else the first with a source, and judged: a find, which fails the
job and becomes a row of `ci/sanitizer-finds.tsv` (above), or a C library's,
said with no verdict (decision 0259 §10). An AddressSanitizer report is a
find wherever a frame of its stacks is Rust's -- a library reading past a
buffer Rust's code handed it is that code's defect -- and a C library's
only where none is; a ThreadSanitizer report is a C library's where its top
frame is, its blind spot. A unit that fails with no report -- a test that
lowers the address space, one that hands the target's name to a C
compiler through bindgen, which knows it not -- is said, and stage 2 judges it on the
target it is written for.

**Its share of the router's VM.** Measured before the first run
(REQ-CI-438; measurement 0390): a processor of the router's VM compiles
about 3.5 times slower than one of atomos-build8, and a day's round, its
builds counted as from new, takes about 6.2 hours of one for
AddressSanitizer and 0.2 for ThreadSanitizer -- 4.4 % of the VM's 144
processor-hours a day, the most of it the binding users' tests and
builds. Its disk is the bound: the builds hold about 70 GB, where the VM
has 7.2 GB free, so that the round does not run there until its disk is
grown or the round made smaller (the owner's question of M0.135). The
job's unit has systemd's default weight, above fuzzing's and the
mutants', whose share it takes first.
