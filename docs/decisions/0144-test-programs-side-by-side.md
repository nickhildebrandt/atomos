# 0144 -- A test step's programs run side by side, and a stage's checks too

**Date:** 2026-12-20 · **Status:** amended; accepted (the builder's, under Q-334:
"the order of the tests and how they run in parallel are the builder's to
improve at any time, without asking"; Q-546); **amended 2026-12-28** by
decision 0427: a test that starts a process runs in a process of its own ·
**Paragraphs:** §7, §10 ·
[measurement 0133](../measurements/0133-where-stage-2-s-time-goes.md) ·
**Amended by:**
[0427](0427-quality-assurance-and-integration-as-one-whole.md),
2026-12-28 (a test that starts a process runs in a process of its own)

## Context

Stage 2 took 40 to 55 minutes on a build VM of 64 cores, and the project
lands as fast as stage 2 lets it. Measurement 0133 found the time spent
waiting, not compiling: cargo starts a step's test programs one after
another, each when the one before it has ended, and every step of the
stage ran one after another too. Coverage's 402 programs took 675 s with
12.9 cores busy on average, `affected`'s 508 s with 2.5, its 137 oracle
groups 1,064 s with 1.5, and the contract stage's 57 checks, each a few
seconds of one core, 177 s.

## Decision

1. **cargo says how it starts each program; atomos starts them.** Every step
   that runs cargo's tests (`cargo_test_step`, `bounded_test_run`, the
   oracle groups, coverage's run) runs its cargo command with
   `ci/test-programs.py record` as cargo's runner (`--config
   target.<host>.runner`, the host's own triple, which goes before a runner
   given in the environment or a configuration file): cargo builds what the
   step needs, as before, and hands the runner each program with its
   arguments, its directory and its whole environment, which the runner
   notes and does not start. Nothing about starting a test program is worked
   out beside cargo. A step fails where cargo says it ran more or fewer
   programs than the runner noted. A step whose command, up to its programs'
   arguments, another step among those run together has (an oracle group of
   a crate naming its tests, the same features and environment as another
   group of it) takes that step's programs with its own arguments
   (`ci/test-programs.py again`), which fails, and cargo is asked, where a
   program was not handed exactly the other step's arguments. A step also
   fails where cargo says it ran doc tests, which rustdoc runs whatever the
   runner does (no step runs them today), and where its command starts no
   cargo, which would run its tests itself.
2. **No two builds of one binary run together.** A crate's binary, which its
   integration tests start by `CARGO_BIN_EXE_<name>`, is linked to one path
   by every build of the crate: `cargo test --workspace` and `cargo test -p
   <crate>` resolve its dependencies' features apart, and an oracle group
   may add a feature of its own, so a later step's build replaced the binary
   an earlier step's tests would start -- before, each step ran before the
   next was built. The runner notes which file each such binary is when
   cargo hands it a program; where a step's build replaced one that a step
   waiting to run starts, that step runs first, built again by its own
   command -- cargo links its binaries anew when nothing needs building --
   and the step that replaced it is built again after. A program whose
   binary is not the file it was recorded with is not started, and fails its
   step, saying so. A test starts its own crate's binaries by
   `CARGO_BIN_EXE_<name>` alone, never a binary of the test build's
   directory -- `target/debug`, coverage's `llvm-cov-continuous` -- by its path,
   whose replacement by a step built beside it no step would see.
   The `lint` stage's rule of §10 own binaries (`atomos-conformance`,
   formerly the contract stage's `check_own_binaries`) holds it; the one test that
   names such a path, `atomos-manual-build`'s, lays out a tree of its own
   from its own crate's binary, and `ci/own-binaries.tsv` lists it with
   why, as it lists the CI's planner, which names each stage's build
   directory and starts nothing from it. The
   release build the effect stage's acceptance tests start is no test
   step's.
3. **`ci/test-programs.py run` starts them**, every program of every step
   run together: the slowest first, by the median of its last five passing
   times in the tier on this machine, one never timed before all of them;
   and as many at once as the machine has cores for, as the effect stage
   admits acceptance tests by their memory. Each program needs the most
   cores it kept busy in those runs -- its processes' CPU time over its wall
   time, as `wait4` counts it -- and where it never passed there its share
   of the machine, the cores over the most programs at once, whole and one
   at the least: a program not yet measured runs beside as many others as
   the shares fit, and the machine's runnable threads (below) hold the
   room once its threads come (amended 2026-12-23). Such a first run is
   measured under contention, its CPU time over its wall time low -- a
   program that can keep 30 cores busy may be measured at 2 -- and two
   things hold that: the runnable threads admit no program while the
   machine is full, whatever need it was measured at, and its need is the
   most of its last five runs, so that one run on a quieter machine raises
   it for the runs after. A test run alone (below, amended 2026-12-28) that
   the history never measured waits for no settling: its threads are one
   test's (`--test-threads 1`), and it needs what its program, as cargo
   recorded it, was measured at, its share where that never passed either.
   The half second before each of the 1,590 such runs cost a machine's
   first run of the workspace's L1-L2 step about 890 s: 1,560 s, the
   load of its last minute 26 at its start on one build VM of 64 cores,
   where develop's runner, without the list, took 670 s (load 190). With
   no settle for them, the first run on an empty history took 1,533 s
   (3,099 runs, load 223 at its start, past the cores, so that the
   programs waited for room), develop's runner 4,104 s on another such
   VM under load 304: under the never-measured step's bound of 1,800 s
   (`STEP_UNMEASURED`), so the settle of the programs that do need it
   stays half a second. The listings the list asks for took 1.2 s of it
   (376 programs, 16 at once). The order and the
   cores are the machine's, not a tree's:
   `$XDG_STATE_HOME/atomos-ci/<machine>/programs.tsv`, in the history of
   the machine the CI's driver keeps (decision 0200), the XDG base
   directories' place for a history of what was done (a relative
   `XDG_STATE_HOME` none, as the specification says), written under an
   exclusive `flock` of `programs.tsv.lock` by the runs of every tree at
   once. A program is known in it by its package, its build directory's
   name, its file's name without cargo's hash and its arguments -- what it
   runs, not where it was built -- so a tree's first gate, a new lane's,
   QA's clean tree's or a build VM's after an eviction emptied its
   `/srv/work` (the machine's home survives one), finds its programs
   measured and runs them side by side as a second gate does, where a
   history in each tree's `target/` had them run one at a time. Its deadline
   (point 4) is drawn from the same lines kept in the tree's own
   `programs.tsv`: a program of the same name that another branch split, or
   hung, ends no run here sooner; its runs kept elsewhere only lengthen the
   half hour of a program the tree never ran (amended 2026-12-26). A history
   that cannot be written is said on standard error and fails no step; the
   steps' files are written first. The
   next that fits starts where the next in order does not, while the cores
   the running programs need, or the threads the whole machine ran or waited
   for in the last half second (`procs_running`) where they were more, leave
   room for it; one always runs, and a quarter as many as there are cores at
   most (`ATOMOS_TEST_PROGRAMS_JOBS`, refused, failing the steps, where it
   is no count of at least one). Each program runs in a process group of its
   own, its standard input closed, and is killed by the kernel where the
   runner dies first (`PR_SET_PDEATHSIG`: a runner killed outright, by the
   OOM killer or a timeout's KILL, ends no group), to its deadline (point 4)
   counted from its own start; past it the group is sent TERM, and KILL a
   minute later. A signal to the run ends every group -- KILL to every one
   left after ten seconds, none waited for without a bound -- the programs
   it cut short named so and kept out of the history. What each program said
   is shown in the order cargo started them, after cargo's `Running` line,
   and a program that failed is named after it, as cargo names it (`error:
   test failed`). `check_test_programs`, in the contract stage, runs the
   runner on planted programs: their output in the recorded order and
   directory, a failure named, a program past its deadline ended with its
   group and one deaf to TERM killed, the order, the room and a
   whole-machine program alone, a never-measured program's share and its
   start once the one before it settled, a run a signal ended named by the
   program that had run longest (amended 2026-12-23), the deadline rule,
   the cores kept, a program that cannot start, the history kept short,
   written under its lock and
   failing nothing where it cannot be written, the deadline the tree's and
   not the machine's -- whose runs only lengthen the half hour of a program
   the tree never ran (amended 2026-12-26) -- a count that is none
   refused, `again` and `record` (`--quiet` after the arguments refused), a
   binary built again found and
   not started, a signal ending every group, and a runner killed outright
   leaving no program. Each of these was broken on purpose once and the
   check failed. The shell's half has a check of its own,
   `check_test_steps`, on planted steps and a planted cargo that starts its
   programs through the runner it is given, as cargo does: a step refused
   where cargo ran a program past the runner, ran doc tests, or was not
   started at all; a group taken `again` rather than asked of cargo twice; a
   step whose binary another's build replaced run first, built again; a test
   that fails, one that hangs and a runner that says nothing each failing
   its step (`step_status_of`); a step the bound ended named by the program
   that had run longest, its seconds and those never started; an interrupt
   ending the programs (`interrupts_end_group`); a batch begun inside an
   open one refused; a count that is none failing its steps; two trees'
   programs kept in the machine's history and each in its own. A breaker
   of the contract stage takes each of those guards away, and the check
   fails; each runs the planted case that holds its guard alone
   (`TEST_STEPS_CASES`), so that the thirteen cost 38 s, not 594
   (atomos-build10 at a load of 3 a core, three runs, 2026-12-23).

4. **Each program has its own deadline, by the steps' rule.** Three times
   the most it took in its last five runs in the tier in this tree, five
   minutes at the least, a hang raising it no further than half an hour or
   three times the most a run that did not hang took -- the rule a step's
   deadline has always had (`deadlines_of`), over the program's own runs. A
   program never measured in the tree in the tier has half an hour, or
   three times the most its passing runs took where that is more -- in the
   machine's history, every tree's and tier's, and in the tree's own of
   other tiers and of other machines -- and never more than its step's
   deadline; a program that needs more than half an hour and that none of
   those has measured is cut at its first run and held there after, and so
   is split, each part below half an hour (amended 2026-12-26). A history
   the runner cannot read it says and counts as none. The steps run
   together are bounded by the sum of theirs. A step's time is its
   programs' together -- what they took one after another -- so the times
   kept before still measure it. A program's deadline is its own because
   its step's would let one program of a hundred hang for the whole step's
   three times.
5. **The contract stage's checks run side by side** (`checks_side_by_side`):
   each check a subshell of its own, as many at once as the cores the CI's
   driver granted the stage (`ATOMOS_CI_JOB_CORES`, decision 0200) -- one
   budget, the driver's ledger, for the stages and their checks -- what
   each said -- its output and its errors in one, in the order said, so
   that a failure stays beside the notes it came between -- shown
   in the order of the stage, on standard error, where its failures always
   were, and its findings and skips counted as the stage's. The skip list's
   breaker, which the first skip of a run asks, is asked once before the
   checks start: each subshell would otherwise ask it again, and a broken
   list be said once a check that skips. An interrupt ends the checks still
   running, each with every process it started; a planted case with one
   check at a time (`CHECKS_AT_ONCE`) holds both. Where each check's files
   are is held in the runner's positional parameters: a local variable of
   the runner is any function's it calls that assigns the name undeclared,
   as fifteen checks assign `file`, and their counts went elsewhere.
   `check_side_by_side` holds it to planted checks, one of them assigning
   those names, with a breaker for the order, one for the counts, one for
   the interrupt and one for the skip list's breaker.

## Why not ...

- **cargo-nextest.** It does what point 3 does, a process per test. But it
  is a runner the workspace does not otherwise use (decision 0104 refused it
  for the desktop's tests for that reason, and for a compositor per test),
  it would run every test in a process of its own, which a desktop test
  binary of one compositor cannot be, and a `harness = false` target and a
  program's own threads would be another's to schedule. Recording cargo's
  own start keeps every program exactly as cargo starts it.
  **Amended 2026-12-28** by [decision 0427](0427-quality-assurance-and-integration-as-one-whole.md), its
  points 2 and 14: a test that starts a process runs alone, in a process of
  its own, while its program's other tests run side by side as before --
  these reasons do not apply to it, and one race class, a child inheriting
  another test's descriptors across its fork, was mended one instance at a
  time eight times in nine days. The block raceclasses1 builds it and
  writes its form here.
- **One `cargo test -p <crate>` per crate, side by side.** `-p` resolves the
  features of the crates named, not the workspace's: each would build its
  own variant of the dependencies, and two cargo commands in one target
  directory wait for each other's lock.
- **A fixed number of programs at once, or `make -l`'s load alone.**
  Measured (0133): at 8, 32 and 64 at once the desktop apps' window tests
  failed -- a wait within the test's timeout, lost while 100 to 170 threads
  ran on 64 cores beside the replication model's 50. A fixed number does not
  know what the programs keep busy, and a load that is looked at only when
  the next starts misses a program whose threads come a moment after its
  start, as the model's do: its measured need is counted from its start.
- **Coverage's instrumented run standing in for `affected`'s run** -- the
  coordinator's E6 of the simplification audit (2026-12-20): stage 2 runs
  the affected tests once, instrumented, with the five `cfg(coverage)`
  sites of `atomos-engine`'s `sandbox` removed, for "about 450 s and one
  debug build" a run. **This decision departs from E6, and the coordinator
  settles it** (amending E6 or this point). E6's 450 s was the plain run's
  median when cargo ran its programs one after another. Side by side,
  measured (0133), the plain L1--L2 run takes 69 to 74 s and its build
  some 40 s warm: E6 would now save about 110 s of a 570 to 660 s stage,
  not 450 s of 2,450. Against that saving: the instrumented build is
  another build -- the five `cfg(coverage)` sites run only there, and
  removing them changes what the sandbox does in every build, which E6
  accepts; the property tests are left out of coverage's run -- a line
  only one of them reaches is covered in one run and not in the next, and
  a gate that passes by chance is no gate (`stage_coverage`) -- so they
  would need a plain run of their own, or an instrumented run whose
  profiles are thrown away; and an instrumented test is slower, so a
  timing it waits on is another. The oracle groups run plain either way.
  The CI-in-Rust design (research `ci-in-rust.md` §4.2 and §4.4) keeps the
  instrumented build apart for these reasons and measures coverage over
  the affected crates instead, which saves most of coverage's own run for
  a block that touches few crates; that is where the gain now is.
- **A compiler cache (sccache).** The builds are not the time: a cold
  instrumented build of the workspace took about 100 s on a build VM, a
  warm one seconds. A cache would also have to be shown to change no
  output (§13) before it could be trusted. Not taken until the builds are
  what the stage waits for.

## Status: until the CI is Rust

The owner decided on 2026-12-20 that the CI becomes `cargo xtask` in Rust
(Q-612, M3.94 superseded), "without Bash duct tape". `ci/test-programs.py`
and its shell half are what the CI runs until then, not a second way
beside it: the CI-in-Rust plan (research `ci-in-rust.md` §4.4 and §7)
lands this decision first and takes it as the specification of its test
runner, `stages::tests`, in its slice CI-6, which deletes this code in
the commit that replaces it. What the port must keep, each held by a test
there as by a breaker here: recording by cargo as its own runner, the
count of cargo's `Running` lines against the programs recorded, doc tests
and a command without cargo refused, `again` on the exact arguments, the
clash rule (point 2) and the binary refused that another build replaced,
the order, the admission by measured cores -- a share of the machine for
one never measured -- with the machine's runnable threads as the floor, a
run a signal ended named by the program that had run longest, the
per-program deadlines (point 4), a process
group a program with its standard input closed, and the history's
format: one line a run, tab-separated -- when, the tier, the commit, the
seconds, `ok`, `failed` or `hung`, the cores, the program's key -- in the
machine's state directory, written under its lock, for the order and the
cores -- and the half hour of a program the tree never ran, which its runs
lengthen (amended 2026-12-26) -- and in the tree's, for the deadlines.

*Amended 2026-12-22 by the coordinator* (roadmap M0.159): point 4's rule
is written once, in Rust, as `atomos_ci::deadline` -- the steps' and the
acceptance tests' `deadlines_of` asks the driver for it (`cargo xtask
deadlines`) rather than keep it in awk, a differential against that awk
on the histories the build machines recorded showed the same answers, and
the driver holds every job it starts to the same rule, between bounds
each stage declares, sized from the stages' measured runs ([measurement
0194](../measurements/0194-stage-durations-and-the-bounds-of-a-job.md)):
a test step's five minutes and half an hour would have ended 17 healthy
stage runs. `ci/test-programs.py`'s copy for each program
(`Measured.deadline`, whose bound of the never measured and whose ceiling
differ) is deleted when the runner moves to Rust in CI-6 (roadmap M0.87),
which calls the same function: its bounds carry the two apart. *Amended
2026-12-31* (the coordinator's ruling of 2026-12-26 on the review of
roadmap M0.465, its decision 3): no copy of the rule is kept beside it.
The review asked the copy gone before CI-6: the runner needed the driver
anyway, for the record of a program its deadline cuts, and the copy had
grown a branch of its own and repeated every text a `DEADLINE` line
shows, held equal to the Rust by two hand-kept tables, so that an edited
text would have drifted with nothing red. CI-6's first piece had taken
the copy away already (the amendment of 2026-12-24 below): the runner is
the driver's own, `atomos_ci::programs`, and draws every program's
deadline by `atomos_ci::deadline::of_program` itself, from the histories
it reads once for the run (`kept::Measured::deadline`,
`kept::elsewhere`). It asks no other program for them, and the batch
task the ruling named (`cargo xtask deadlines --programs`) is not built.

*Amended 2026-12-23* (roadmap M0.232, [measurement
0133](../measurements/0133-where-stage-2-s-time-goes.md)'s addendum of that
day): a program never measured on the machine needs its share of it -- the
cores over the most programs at once, whole, one at the least
(`shared_out`) -- not the whole machine, and starts once the program never
measured that started before it has ended or run for the half second the
machine's runnable threads are looked at over (`settled`), so that the
room is judged with that one's threads in it: sixteen started in one
moment would be the fixed number this decision refuses ("Why not"). Point
3 gave such a program the machine to itself, and a machine's first run of
a stage was as slow as cargo's; that was rare while every tree on a machine
shared one history. Since the lanes run as users of their own on the build
VMs (2026-12-22), each with its own history of each tier -- a departure of
the coordination's VM tools, which are to share each VM's history between
its users (roadmap M0.181) and did not on the VMs measured, reported to the
coordinator, whose tools they are -- and the VMs are many and new, such
runs are common: coverage's programs, one at a time in
cargo's order, took 2,204 s on a build VM, and where the step's bound was
the half hour of a step never measured, as in QA's tier on atomos-build9 on
2026-12-22, the bound ended them and named the program cargo's order had
reached as though it hung -- the wake program's, which passes in 0.16 s.
So a run a signal ended is named by the program that had run longest
then, with its seconds and how many programs never started
(`cut_short_longest`). Each rule is held by a planted case of
`check_test_programs` or `check_test_steps` that fails where the rule is
taken away. The share stays where the histories are shared again: a new
VM, or a history lost, still has none. And `check_test_programs`'s case of a
program deaf to TERM judges its planted orphan ended once it is gone or a
zombie, within five seconds (`has_ended`): right after its group's SIGKILL
the kernel still answered `kill(pid, 0)` for 226 of 300 such orphans, 96 of
them still running, 119 zombies and 11 gone by the time `/proc` was read,
which failed the contract stage in 13 runs of 11 lanes.

*Amended 2026-12-24* (CI-6's first piece, roadmap M0.87): the runner is
Rust, `atomos_ci::programs` -- `cargo xtask programs record`, `stale`,
`again` and `run`, which `ci/legacy.sh`'s test steps call -- and
`ci/test-programs.py` and `check_test_programs` are deleted with it. Each
rule this section lists is kept and held by a test of the driver's
(atomos-ci's unit tests, atomos-xtask's `tests/programs.rs`), the step
logs' lines and the recording's form unchanged, so that what reads them
-- the steps' shell half, the quarantine's reader -- reads them as before,
and a program's key is the one the first runner wrote (the SHA-256 of its
arguments, taken by the driver's one way to a digest, a `sha256sum` over
all of a run's programs at once, as the driver chooses no cryptography of
its own), so that the machines' histories keep ordering. `programs run`
names each of its values (`--jobs`, `--floor`, ... `--machine-bound`), as
the driver's command-line standard asks. Three things
are done otherwise, each for a reason of the driver's: the network of a
program's own is made by util-linux's `unshare` and `setpriv` around the
driver's own stage, `cargo xtask programs enter`, which binds the program
to its runner and brings its loopback up (the driver forbids `unsafe`,
and the first runner made the namespace between a fork and an exec); a
program's end is waited for, never looked for after a pause -- the
machine's load is read on a clock, as nothing says it changed, and the
deadlines and a noted signal at each look; and a program past its deadline
is killed `crate::process::GRACE` (ten seconds) after it was asked to end,
the driver's one grace, not sixty. Five smaller ones follow from the port.
A program file that is none to run -- not there, or no user's to run --
is not started, as before, but where the kernel refuses one that is
(a file system mounted `noexec`, a file of no format it runs), a stage of
the chain has started and says so, and the run is kept as failed. The
machine's cores are `std::thread::available_parallelism`, which counts a
control group's quota besides the processors the runner may run on. A
step cut short by a signal is named as the amendment of 2026-12-23 names
it (`cut_short_longest`), and a program never measured needs its share
(`shared_out`) and waits for the one before it to settle (`settled`), the
three rules and the `.done` line's seconds and programs never started
ported with the runner, each held by a test that fails without it. And the runner marks
every descriptor its starter left open to close as it starts a program
(`close_range(2)`), as the first runner's `close_fds` closed them, so
that no test program joins the CI's jobserver (decision 0200). And the
group of a program asked to end -- past its deadline, or with the run
-- is killed as the program is reaped, so that a child deaf to the end
asked of it never outlives it, where the first runner reaped the program
alone; one that ended by itself is left its own, as before.

*Amended 2026-12-24* (testleftovers, roadmap M0.400; foldac's report,
open item 1): a program that ends and leaves a process running fails its
step. A test that started `sleep 1200` and returned passed, and nothing
said that a process outlived it: a process group holds no process that
made a session of its own, and the run's reaper only noted, at the run's
end, what its jobs had left. The stage, `cargo xtask programs enter`,
now stays: it makes itself the reaper of the program's orphans
(`PR_SET_CHILD_SUBREAPER`), starts the program through a second stage of
the driver's, `cargo xtask programs bond`, which binds the program to the
stage as the stage is bound to the runner, and waits for it, reaping each
orphan that ends meanwhile. As the program ends, whatever it left still
running -- a child not waited for, a double fork's grandchild, a process
in a session of its own -- is named on the program's log
(`atomos_ci::orphans`) and killed, and the stage ends with the program's
status where that failed and 125 where it passed; a process the kernel is
ending already (killed, not yet waited for) outlives nothing and is not
named. A control group would hold no more -- what another process starts
for the program is in neither -- and needs a delegation a person's
machine need not give, where a reaper of orphans is any process's own
property, so the stage is the same for a slot's user on a build VM and on
a person's machine. A program the stage cannot wait for fails, said; one
a signal ended is said so and ends the stage with 128 and the signal's
number, as a shell says it.

*Amended 2026-12-24* (testleftovers, archreview-r50 R50-9(a)): a step's
recording holds, beside how cargo started each program, the target of its
crate cargo built it from -- its kind and its name -- as the lists' one
identity of a test names a test's program. Cargo hands its runner no word
of it, and a crate's library and its main binary build their unit tests
into files of one name, so the recording pass asks cargo for its artifact
messages on its standard output
(`--message-format=json-render-diagnostics`, its diagnostics on its
standard error as before) and `cargo xtask programs targets` writes each
program's target from the message
whose `executable` is its file; a step whose program no message names, or
names as an example or a benchmark, fails, naming it. The judging of a
failed test reads the target from there (`ci/quarantine.tsv`, CONTRIBUTING
§10).

*Amended 2026-12-26 by the coordinator* (roadmap M0.465, from foldtrainp
pin 3's coverage hang): point 4 gave a program never measured its step's
deadline, so that a long program's first run is not taken for a hang. A
step's deadline is three times all its programs' time together, and so it
let one program hang for all of the step, which point 4 itself gives as
the reason a program's deadline is its own: a coverage run on
atomos-build12 (tier `commit`, b13c564975) hung 68 minutes in one test of
the atomos-cli library's program, under its step's 14,918 s, because the
tree had run that program in the `feature` tier alone, while the machine's
history held seven runs of it of 38.8 to 90.3 s. A program the tree never
ran in the tier is now ended at half an hour -- the runner's `--ceiling`,
`STEP_UNMEASURED`, the ceiling a hang raises a measured program's to -- or
at three times the most its passing runs kept elsewhere took where that
is more, never past its step's deadline, five minutes at the least. Its
runs kept elsewhere are those of every tree and every tier in the
machine's history, and the tree's own in other tiers and of other
machines, the most of them all: a program is known to a history by its
package, its build directory, its file and its arguments (point 3), which
a tier changes none of, and a bound that only lengthens ends fewer
healthy runs the more runs it reads. They only ever lengthen it, so
another tree's runs make no hang of a healthy one, and point 3's rule
stands that only the tree's own runs shorten a deadline. The hung program
would so have been ended at 30 minutes, a long program measured anywhere
the runner reaches is given what its runs ask, and one never run
anywhere half an hour -- as long as a step never measured.

The review of the block found the price, and the coordinator accepted it
(option (a) of its finding 1): a program that needs more than half an
hour and that no history has measured is cut at its first run, kept as
hung, and held to the half hour from then on, since its own runs decide
once it has one. Such a program is split, each part below half an hour.
The condition the coordinator set: a machine that is new or lost its
history must not cut a program the project has measured longer. The
runner reads every history it reaches for that: the machine's, the
tree's own in other tiers, and the tree's histories of other machines
beside its own (`target/test-times/<machine>/`). A run kept in two of
them counts once, two runs alike in one twice. What it cannot reach is a
history that outlives a build VM: a new VM, or one whose `/srv/work` an
eviction emptied, starts with neither the tree's `target/` nor the
machine's state, and nothing in the repository or brought to the VM
holds programs' times -- such a VM's first run holds a long program to
the half hour.

A program cut says, on its step's `DEADLINE` line, its bound and
what it was drawn from, as `atomos_ci::deadline`'s `Basis` says it, before
the test still running the line named already; and before its first
signal the runner keeps, after its output in the step's log, what each
process and thread of its group was doing -- name, state, wait channel,
system call and kernel stack where `/proc` lets the runner's user read it,
read within two seconds of its own (`atomos_ci::stacks`), whatever cannot
be read said and failing nothing -- and the last twenty lines it had said:
a hang left only its tests' words before (the coordinator, 2026-12-26). A
program the run's own signal ends -- the steps' bound together, or an
interrupt -- gets none: each record takes up to two seconds, and the run's
programs are given ten together before they are killed. The rule is
`atomos_ci::deadline::of_program`, by which the runner draws each program's
deadline (`atomos_ci::programs`, `kept::Measured::deadline`) and writes
what a late program's was drawn from on its step's `.done`; its tests hold
it: a program never run anywhere, one the machine ran fast, one it ran
slowly and one past whose step that would be, each given its bound and said
with what it was drawn from; one the tree ran fast held to its tree's runs;
the machine's runs of every tier read, a failed or hung one none; on a
machine without a history, two programs the tree measured longer, in
another tier and on another machine, each left to its end; and a cut
program's record kept before its first signal, after its output, with
its last lines, a record's reader past its bound cut and said, and the
grace counted after the record however long it took.

*Amended 2026-12-28 by the coordinator* (raceclasses1, roadmap M0.558;
the quality concept's study, strand D's brief R3 part 1, taken by the
owner, D-20261228-0320-5; the test system the coordinator's,
D-20261227-1953-6): **a test that starts a process runs in a process of
its own.** "Why not" refuses a process per test, and keeps a program's
tests in its one process, for a desktop test program's one compositor and
a `harness = false` target's tests, which need its main thread. Neither
reason applies to a test that starts a process, and the side by side of
one process is the cause of a class of its own: a program such a test
starts is a fork that holds every descriptor of the process until it
executes, those of the tests beside it too -- a file another test still
writes cannot be executed (`ETXTBSY`), a listener another closed still
takes connections, a pipe another closed does not end. The class was
mended one test at a time eight times between 2026-12-13 and 12-21
(0aced341da1, d027f1dcb71, 4c537f4242c, 129aefe2549, 9e797d50b5d,
6fa85eb5c20, db630326667, 2859f69de81; [the escape
ledger](../escapes.md), ESC-13).

So `ci/forking-tests.tsv` lists every test that starts a process, with
the features of its crate it is compiled with, and the runner
(`atomos_ci::programs::forking`) leaves each out of its program's runs
side by side (`--skip`) and runs it alone where the step asks for it,
`<test> --exact --test-threads 1`, as the verdict runs a failed test
again. Which tests a step asks for is the program's own answer (`--list`,
under the step's words), asked of a program with a listed test alone,
the listings taken as many at once as programs run: a test only a listed
one's name took away (`--skip` without `--exact` takes away every test
whose name holds it) runs in a run of its own, named exactly, and a run
asked for no test is none. A row goes with its test: a program whose
listing lacks a test the list names of its target, where the step's words
choose none of its tests and cargo built it with the row's features (as
its artifact message says them), is not started, the test named -- a renamed
test's row would otherwise stay behind, and the test run unlisted. A
`harness = false` target that starts a process is listed whole: its
tests run one after another in its one process (`--test-threads 1`),
none beside another, for the reasons above.

Every program the runner starts is told which it is
(`ATOMOS_TEST_PROCESS`, `shared` or `alone`), and the testkit's one way
to start a program, `atomos_testkit::run::command`, refuses in a process
whose tests share it, naming the test and the list (CONTRIBUTING §5d
rule 55). The verdict tells each repetition of a failed test the same, so
that a start refused beside other tests is broken, never flaky; where it
cannot read the list it says so and tells every repetition `shared`.

The list was made from the testkit's own record of every program a test
started -- the workspace's test programs, its network and feature-gated
steps run once each -- from every fork any code of a test made, the test
programs run under `strace` one test after another, and from the oracles'
ignore, every oracle asking a program. Its counts, and the runner's cost
measured over the workspace's L1-L2 step, are roadmap M0.558's; point 3's
amendment below is what the cost asked of the admission. A program
another way starts -- the code under test's own `Command`, its
`pidfd_spawn` -- is not seen by the testkit; review holds it, and a
kernel's filter on the side-by-side processes' forks would (the report
of raceclasses1).

## Consequences

- The same tests run, with the same arguments, in the same directories and
  environments, and each failure, hang and skip is said and counted as
  before; what changed is only that programs run beside each other. §5d's
  rules 31, 36, 37 and 40 require every test to be safe beside others,
  since the tests of one program always ran side by side; a test that
  relied on a program of another crate not running at the same time was
  relying on what no rule promised. A test that waits on time rather than
  on the event it needs loses its race more often on a busier machine:
  two of the five runs side by side in measurement 0133 failed on one --
  the Calculator's completion list read before the frame clock filled it,
  mended on `develop` by waiting for the rows (ad5426099), and the Sound
  Recorder's bus watch, whose arms a played recording reaches only where
  `GStreamer`'s messages come before the test ends, now each held by a
  test that hands the watch its messages. The review's gates found three
  more defects of tests on `develop`, each mended at its cause and held
  by a test: the Clocks' alarm client kept the boot's identity, or found
  itself gone, only where another test ran the main loop after the read
  -- a wait on time, as above; `atomos-update`'s machine bound its
  sockets under coverage's build directory, past `SUN_LEN` in a worktree
  of a longer name (rules 31 and 40), which develop mended first, in the
  block for `SUN_LEN`; and `atomos-engine`'s line for a pinned
  download was reached only where another test of the program had
  installed the log's listener. Each such test is mended at its cause
  where it shows, never given a slower gate.
- A step's log reads as before, its programs' output in cargo's order; the
  note a step passes with says how many programs it had, their time
  together and the slowest's.
- Each program's time is kept in the machine's history,
  `$XDG_STATE_HOME/atomos-ci/<machine>/programs.tsv`, shared by
  every tree gated on it, which orders and admits; and in the tree's
  `target/test-times/<machine>/programs.tsv`, beside the steps' and
  stages' times, which gives the deadlines.
