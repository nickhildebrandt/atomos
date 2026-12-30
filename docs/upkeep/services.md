# Services: what the project runs on and rents

The runbook of the kind *service* ([decision
0412](../decisions/0412-upkeep-the-record-beside-every-part-one-watch-one-runbook-per-kind.md),
[the maintainers' part](README.md)): the web space and the domain at the
owner's provider, where the website, the documentation and the releases
lie (D-20261227-1526-9); the machines the CI, the watch and the releases
run on, and their end; the router's VM, which runs the fuzzing, the
mutants and the daily jobs; the public mirror of the repository; the
address reports go to; and every scheduled job. A service's record holds
public facts only: never an account's name, a password, a key or a
person's data.

## Trigger

- **A date**: a contract's or a domain's end, a renewal, the web space's
  certificate; the build machines are deleted on 2027-02-28.
- **A job that stopped**: a scheduled job whose last good run is older
  than twice its period, or that never ran.
- **A machine lost or replaced**: a build VM evicted or deleted, a new
  machine to set up.

## Roles

- **The owner**: holds the contracts, the domain and the web space, and
  chooses the machine the project runs on after 2027-02-28 (PF3).
- **The coordinator**: keeps the machines, installs the jobs' timers and
  the coordination's own, and judges a job that stopped.
- **QA**: keeps the bundle of `develop` the router's VM follows fresh.

## Before

1. Read where each job runs and what it needs: [the scheduled
   jobs](../ci.md#scheduled-jobs), written from `atomos_ci::schedule`.
2. Read what a new machine needs: [the build machine](../building.md) and
   `ci/tools.tsv`, the one list of the host's tools ([the host's
   tools](../host-tools.md)).
3. For a contract: its end and its notice period, as public facts.

## Steps

### A job that stopped

1. For a job that keeps a snapshot (`advisory-snapshot`,
   `toolchain-snapshot`): `cargo xtask validate schedule` given the job says whether
   its snapshot is current and whether its timer runs the program
   checking; it refuses every other job, which keeps no snapshot. A timer
   running an older copy is installed again: `cargo xtask schedule
   install`.
2. For every job: `cargo xtask schedule run` given the job runs it at once, and
   its output names why it failed; the timer's own runs are in the user
   journal of the machine it runs on (`journalctl --user -u
   atomos-<job>.service`, the unit [the scheduled
   jobs](../ci.md#scheduled-jobs) names for each).
3. For the fuzzing and the mutants, read `ci/continuous-jobs.tsv`: a job
   whose last good run is old has stopped working; until the block
   watchall makes that a date item, only this step finds it.

### A new machine

1. Set it up in one step: `cargo xtask doctor` says what it lacks
   of `ci/tools.tsv`, `cargo xtask setup` installs it, `ci/host-setup.sh`
   does what needs the system.
2. `cargo xtask schedule install` writes the timers of the jobs that run
   there; `cargo xtask schedule run advisory-snapshot` and `cargo xtask
   schedule run toolchain-snapshot` make its snapshots current before its
   first stage. On the router's VM, `cargo xtask build units
   --into ~/.config/systemd/user upstream-watch`, run from its checkout of
   `develop`, lays the watch's service and timer as files of their own,
   each bounded by the job's measured run, and `systemctl --user
   daemon-reload` and `systemctl --user enable --now
   atomos-upstream-watch.timer` start them.
3. Run stage 1 on it once (`cargo xtask validate`) before it judges anything.

### The machines' end on 2027-02-28

The build machines are deleted on 2027-02-28; no test servers are rented
after 1.0 (D-20261223-0809-5). Which machine of the project's own then
runs the watch, the gates, stage 3 and the release build is the owner's
question PF3; until he answers, every job of [the scheduled
jobs](../ci.md#scheduled-jobs) whose place is a build machine has no place
after that day, and the steps of "A new machine" are what moves each.

### A contract or the domain

1. Its renewal is a date item 60 days ahead (the block watchall reads the
   service's record, the block upkeepregister's form); until then the
   owner's calendar holds it.
2. The web space's certificate is renewed by the provider; its end is
   checked by the same date item.

## Checks after

- `cargo xtask validate schedule advisory-snapshot` and `cargo xtask
  validate schedule toolchain-snapshot` on a machine that keeps them, and
  `cargo xtask schedule run` given each other job moved ending 0;
- `cargo xtask validate schedule --checkout <checkout>`: the job's
  program is built from the schedule's code the checkout holds;
- stage 1 on a new machine ends 0;
- the job's next run is good, and `ci/continuous-jobs.tsv` records it.

## Automatic or a person's

The jobs run by their timers; a job that stopped is found by a person
today, and by the watch once the block watchall lands. Contracts, the
domain and the choice of machines are the owner's.

## Undo

A machine is set up again from nothing by its one step (`cargo xtask
setup`, `ci/host-setup.sh`, `cargo xtask schedule install`): its setup is
its undo. A job installed wrongly is installed again.

## Records written

- the timers `cargo xtask schedule install` writes, and the units `cargo
  xtask build units` lays for another place, from `atomos_ci::schedule`,
  and [the scheduled jobs](../ci.md#scheduled-jobs) written from it;
- `ci/continuous-jobs.tsv`, written by `cargo xtask __continuous import`;
- `ci/tools.tsv` for a tool a machine needs;
- the service's record (the block upkeepregister).

## Signs of failure

- Stages 1 and 2 fail on a snapshot older than a day: the snapshot's
  timer has stopped on that machine.
- `cargo xtask validate schedule` says the timer runs a program that is not
  this one.
- `ci/continuous-jobs.tsv`: the fuzzing has recorded no campaign, and the
  mutants' last good run is 2026-12-13.
- A gate tool ends with 75: no build machine was reachable.

## Deadlines

- a contract, the domain, the web space's certificate: 60 days' notice;
- the build machines: 2027-02-28;
- a scheduled job: twice its period without a good run is a job stopped.

## Examples

- **The toolchain snapshot's timers on 2026-12-24**: a machine restarted
  under the Rust release brought its timer back, and it had to be stopped
  again by hand ([sources.md](sources.md), the Rust toolchain).
