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

## Amended 2026-12-27: what a limit counts, and why a stage overran

Six desktop builds at once on one build machine ended "Remove package
tooling", a stage that works in memory and waits for nothing, at its 30
seconds on the clock; nothing said why (02-stagewait, [measurement
0459](../measurements/0459-a-stage-under-six-builds-at-once.md)). A limit
on the clock judged the host, not the stage. So:

- **A limit counts what the stage's work is.** Each of the build's own
  phases says in the one list that names them (`progress::Stages`) whether
  its limit counts the clock -- a phase that waits on what is outside the
  build's process: a sandbox's programs, the network, a file written out;
  or one that works on every processor, the audit and the inventory --
  or the processor time of the thread that runs it -- a phase that works
  in memory on that one thread: the kernel taken out, the programs and the
  vault laid in, the package tooling taken out (`watchdog::Counted`). A
  host full of other work stretches the second kind on the clock, never
  in its work; another build in the same process, or the build's other
  threads, count in none of it. A step of the plan keeps the clock.
- **The clock stays the far outer bound.** A stage held to processor time
  is held besides to `watchdog::STRETCH` times its limit on the clock,
  twenty: what a stage that hangs, and so computes nothing, meets. The
  most such a stage was seen stretched is a hundredfold, the package
  tooling's half second past 30 seconds; twenty times the limit holds
  that stretch of work as long as a fifth of the limit, and ends a hang
  of a 30-second limit at ten minutes.
- **Measured at the source.** The watchdog reads, as each stage begins and
  ends, the build's user and system time (`/proc/self/stat`), that of the
  programs it ran -- reaped, and still running under it, each counted once
  --, its threads' waits for a processor (`schedstat`, each thread's, an ended thread's
  added as it ends), for a stage on a thread of its own that thread's time
  on a processor and wait for one, and its control group's pressure stall
  information for the processors, the disks and memory -- through the
  shared reader of those counts, `atomos_syscall_process::accounting` --
  and the build's record keeps each stage's figures beside its time on
  the clock.
- **The report says which it was.** A stage past its limit says, in one
  sentence with those figures, whether it computed -- its programs'
  processor time counted with its own, so that a stage whose sandbox
  computed is never said to have computed nothing --, waited for a
  processor, waited for the disks, or none of them most of its time; a
  stage that waits on a sandbox keeps its limit on the clock until each
  sandbox run is counted in a control group of its own (02-sandboxspent);
  and every thread
  of the build's process is captured in the log, with its state and the
  kernel's function it waits in.
- **With the waits for the build's files.** A stage held to processor
  time spends none of it waiting for a file, so its limit is credited no
  wait; its bound on the clock is moved by the waits as every stage's
  clock is (the amendment above), and a stage that overran says both
  what its waits were credited and what it spent.

The limits themselves are not raised: a limit of processor time is sized
as every limit is, five times the slowest measured, never under 30 seconds.
