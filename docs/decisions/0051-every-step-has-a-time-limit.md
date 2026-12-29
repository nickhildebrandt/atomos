# 0051 -- Every step of a build has a time limit, its own

**Date:** 2026-12-06 · **Status:** amended; accepted 2026-12-06 (Q-303); being built
(M15.9) · **Paragraphs:** §6, §11, §14 ("The build sandbox") · round 16 ·
**Amended by:** [0311](0311-no-plugins-and-no-webassembly.md) (a plugin's manifest)

## Context

A build has no time limit anywhere. A maintainer script that waits for
input that never comes, a fetch that stalls, or a program that loops holds
the build until somebody notices, and the build service that publishes
updates runs unattended. The owner decided (Q-303):

- every step of the whole build has a timeout: the build's own phases, each
  module's steps, plugins and theirs;
- each step declares its limit itself. There is no global default to fall
  back on, and a step without a limit is an error at check and at build;
- the limit is neither too tight nor too loose. No step should take hours,
  and a limit in hours is justified where it is set;
- the abort names the step, the module or plugin, the package and the
  script that ran last.

## Decision

**A limit is part of what a step is.** `atomos_modulekit::step::Step::new` takes
one, so a module cannot make a step without it, and the compiler is the
check for the modules built in. A plugin's manifest (decision 0049) names
one for each step it declares; a manifest without is refused when the
project is checked, before anything runs. The build's own phases -- fetch,
verify, read the indexes, audit, pack, assemble, write each output -- carry
theirs in the one list that names them (`progress::Stages`).

**A limit is a type, not a number.** `Limit::seconds(n)` takes less than an
hour, and a constant that says more does not compile. `Limit::long(duration,
why)` is the only way to an hour or more, and `why` is kept: `atomos validate`
lists every long limit with its reason, so each is justified where it is set
and visible where it is read.

**Work that grows with what it is asked to do says by how much.** A step
that installs packages adds, to the limit its module declares, an allowance
for each package from the archive's signed index: its installed size at a
measured rate. The limit is still the step's own, worked out from its
inputs, not a default.

**How limits are sized:** five times the slowest of three measured runs on
the reference machine, rounded up, never under 30 seconds -- a slower build
machine, a cold cache and a loaded host fit inside; a hang does not. The
measurements are kept in `docs/measurements/`.

**How a limit is enforced:** one watchdog thread for the build knows the
running step and its deadline.
- When a sandbox run is in progress, the watchdog finds the program running
  as the deadline passes, from the processes in the sandbox -- `dpkg`'s
  maintainer script names the package and the script
  (`/var/lib/dpkg/info/<package>.postinst`) -- then ends every program of
  the run by killing the namespace's first process. The sandbox clears its
  tree as after any failed run.
- Work in the build's own process cannot be interrupted safely. There the
  watchdog ends the build with the same report and a failing exit status.
  What it left is cleared by the next build, as after a killed one.
- The report reads, for example: `step "Install Linux kernel and microcode"
  (module kernel, from `kernel` at line 12) exceeded its limit of 2 min:
  package linux-image-6.12.118+deb13-amd64, script postinst
  (/var/lib/dpkg/info/linux-image-6.12.118+deb13-amd64.postinst) was
  running`.

## Consequences

- Every `Step::new` call names a limit: 44 in the modules, and the tests.
- No module needs a test of its own that its steps carry a limit below an
  hour, or a long one with its reason: `Limit`'s constructors are `const`,
  and a constant that breaks the rule does not compile. A sandbox test holds
  that a program past its step's limit is ended and reported by name.
- The watchdog is `atomos_engine::watchdog`: it watches what the build says
  to its `Progress`, so every stage the route shows is held to its limit
  and none is held twice. The sandbox hands it the helper of each run in
  progress, under a lock and before the helper is reaped, so that an id it
  kills by is never another process's.
- The command line ends a build stuck in its own process with the report,
  as an error, and exit status 1.
- The plugin interface (decision 0049) gains the field before it is built.

## Amended 2026-12-23: no plugin manifest

atomos has no plugins ([decision 0311](0311-no-plugins-and-no-webassembly.md),
the owner, 2026-12-23), so the plugin manifest's limit and the field the
plugin interface was to gain fall. A module someone adds to atomos's
code makes its steps through `Step::new` like every module, and the
compiler is the check for it as well.

## Amended 2026-12-27: a build's waits for its files

The coordinator's ruling on the packagefloor review, 2026-12-27
(M15.139, [measurement 0452](../measurements/0452-the-packages-on-a-slow-line.md)).
A step that installs packages was given its fetching at a mebibyte a
second, and on a line under 8 Mbit/s the stage ended a build whose
packages still came. The fetcher holds every body to its own floor and
says why it gives one up; a second wall that guesses the line's speed
can only end a build that still gains.

- **What a stage's clock leaves out.** The time the build waits for its
  files, as its fetch scheduler counts it (`atomos_oci::fetch::Waits`): a
  wait begins when a step asks for a file not yet in its place, and is
  credited, to every stage under way, all its time but a silence past
  the longest the fetcher goes without a byte and still fetches
  (`fetch::Settings::silence`, 42 min 30 s for one source). A step's
  limit counts its own work alone: its unpacking allowance is 600 ms a
  mebibyte, and no fetching.
- **Why a deadline that moves is still a deadline.** Each credit is
  bounded by bytes received: a wait's credit stops once neither its files
  nor their host have sent a byte for longer than the fetcher's bound,
  and the fetcher gives up a body that comes slower than its share of the
  floor or stands still. So a wait that hears nothing ends the stage as
  any hang does, and the report names the file, its bytes and their
  rate. The watchdog takes the most it was ever credited, so a
  deadline never moves back.
- **Where it holds.** Every build the watchdog holds is given its
  scheduler's waits -- the image's, its assembly, its recipes and the
  programs' -- as `watchdog::within` takes them, so none can be held to
  a wall its fetcher does not keep. A long limit is still justified where
  it is set; a wait is no limit and is listed nowhere.

## Amended 2026-12-29: a loaded machine

Roadmap M15.152 (stepclock), [measurement
0530](../measurements/0530-a-step-s-waits-for-a-loaded-machine.md). A
limit is sized on the reference machine so that "a slower build machine,
a cold cache and a loaded host fit inside; a hang does not". A wall clock
does not keep that: on a build machine at a load of 416 on 64 processors
ten image builds were ended while their steps still progressed ("Build
the image's caches", limit 30 s, median 1.2 s over 183 green builds), and
a person's slow machine with a busy disk gets there as well. In
measurement 0530 a program given a fifth of a processor took 15 to 21 s
for 2.7 s of work.

- **What a stage's clock leaves out besides.** The time the build
  sandbox's programs waited for the machine, as the kernel accounts it to
  a control group of each run's own (`atomos_engine::stalls`): its
  pressure stall information's `full` time -- every program of the run
  that was not idle waiting at once -- for a processor (`cpu.pressure`),
  and for the disk (`io.pressure`) while the programs' bytes still move.
  The kernel counts each processor's time to one of the two at most, so
  the two together never count a second twice; of the waits for files and
  for the machine, each look credits the larger.
- **Why a hang is still a hang.** Time asleep -- on input, a lock, a
  socket, a timer -- is no stall: an idle task is in neither count, and a
  sleeping script is ended at its limit under any load. A program's own
  time on a processor is in neither either: one that spins is ended by
  its own processor time. `some`, the time at least one program waited,
  is not counted: two programs of a run on one loaded processor keep it at
  every second (measurement 0530). A wait for the disk across which no
  byte of the programs moved (`/proc/<pid>/io` of each program while it
  runs) is not credited, and a stage held by a disk that stopped
  answering ends at its limit, its report saying it waited for the disk
  while it moved none of their bytes. The waits are looked at every
  second, and a look's span is credited where any byte moved in it: a
  disk that stops after it moved some is credited that look, a second at
  the most, and the stage ends within it of its limit. And the machine's
  waits are credited ten times a stage's limit at the most: a step that
  never stops waiting -- a script reading the disk in a loop, its bytes
  moving all the while, or a program at the lowest priority on a
  saturated machine -- is ended within eleven times its limit, its
  report saying what was credited at the most. Ten, because a fifth of a
  processor drew a step out five to seven times (measurement 0530), and a
  busier machine is to fit. Nor is the part of a wait for the
  disk that is the run's memory being paged back in (`memory.pressure`'s
  `full`, taken off it): a run thrashing its memory moves bytes and
  progresses not at all. The sandbox's own processes, which run the
  programs and reap them, are kept from the person building (made
  undumpable, `docs/build/sandbox-security.md` R5), so their bytes and a
  reaped program's with them are not read: a credit missed, never one too
  many. The credit is the most it ever was,
  so a deadline never moves back; the report names what was credited and
  for what, beside what was running.
- **Where it holds.** Only where a group of each run's own can be made: the
  build's group delegated to it by the service manager (`systemd-run
  --user --scope -p Delegate=yes`), whether the build holds it alone or
  not -- the same condition as the steps' memory (M15.107) less its
  "alone". The build does not lay groups in its own group where that is
  not delegated to it: a group it may write all the same -- a person's
  terminal's unit -- is the service manager's to keep, and a group made in
  it would be one the manager neither made nor removes; nor does it climb
  to a delegated group above its own, whose processes and groups are
  another program's. The machine's own pressure (`/proc/pressure`) counts every
  other program's waits -- its processor's `full` is nought by definition
  -- and would credit a sleeping stage the load around it; per-thread run
  delay (`schedstat`) is lost as a program ends and counts two programs'
  waits in the same second twice; delay accounting is off unless root
  turns it on. Where no such group can be made, nothing of the machine is
  credited, said once in the log at debug level, and a stage's clock is
  the wall's as before. No limit is raised, and nothing is added for a
  person to set.
- **Where it is given one.** A program an acceptance test runs to its end
  (`atomos_testkit::run`) is started in a group of its own beneath its
  test's `builds/` group, made and marked delegated to it as it starts,
  so an image build of the acceptance tests lays its runs' groups there.
- **What it does not reach yet.** The build's own phases that run in its
  own process (packing, compressing, writing outputs) have no group of
  their own and stay on the wall's clock; `atomos recipes` and a build's
  assembly without a record (`atomos_engine::build::recipes`,
  `assemble`) count the wall's clock alone; a build a person starts in a
  terminal gets no run groups until it asks its user's service manager
  for a delegated scope of its own (the coordinator's ruling of
  2026-12-29: it shall; where no user manager answers, the wall's clock,
  said in one line), the follow-up block `buildscope`.
