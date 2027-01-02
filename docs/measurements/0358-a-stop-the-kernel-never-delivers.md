# 0358 -- A stop the kernel never delivers: a halt held by a unit in its own PID namespace

**Date:** 2026-12-24 (fasthalt)
**Question:** Why did a machine that halts on purpose take about 92 s from
its reason to `reboot: System halted` (foldk's report, 2026-12-24: the
vault test's machine handed a wrong passphrase, 254 -> 346 s and
326 -> 418 s of its run, at 2 GiB and at 16 GiB alike), which unit's stop
held it, on what, and by which bound? And once mended: how long do a halt
and an ordinary shutdown take?

**Answer:**

- **The minimum's unit held every halt and shutdown during its wait for
  the clock.** `atomos-update-floor.service` runs `atomos-time wait 120`
  as its second step since 7474d9b8e6 ("waiting for the clock takes no
  privilege", 2026-12-23): inside its sandbox, where each command of a
  unit of root's runs the first process of a PID namespace of its own
  (`PrivatePIDs=yes`, CONTRIBUTING §12b). The kernel gives such a process
  no signal from outside its namespace that it has no handler for, but
  `SIGKILL` and `SIGSTOP` (`pid_namespaces(7)`, "The namespace init
  process"); `atomos-time wait` installs none, so systemd's `SIGTERM` was
  dropped, and the stop waited by one of two limits, as systemd's own
  lines say:
  - **A stop that comes during the wait** waits for the unit's stop limit,
    systemd's default of 90 s (`DefaultTimeoutStopSec=`; the unit sets
    none): `Job atomos-update-floor.service/stop running (8s / 1min 31s)`,
    then `State 'stop-sigterm' timed out. Killing.` and `Killing process
    503 (atomos-time) with signal SIGKILL` -- the debug run below. foldk's
    92 s is this wait: the 90 s, and the halt after it.
  - **A stop that comes before the wait** -- during the unit's first step,
    a shell reading the TPM, which drops the `SIGTERM` the same way --
    lets that step end and then starts the wait as the next step, under
    the stop: systemd runs a oneshot's next command when one ends during
    a stop (`Running next main command for state stop-sigkill` in the
    debug run), and the stop's limit became the one a step is started
    with, `TimeoutStartSec=5min` (`Job atomos-update-floor.service/stop
    running (2s / 5min)` from the stop's first seconds). No signal is
    sent to a step started during a stop at all, so the wait ran its
    whole 120 s: `atomos-time` said so at 129.52 s, so it began at
    9.52 s, after the halt began (the keyring's reason, 8.94 s). That is
    the 122.04 s below.
- **The mend is the stop signal, not a timeout.** With
  `KillSignal=SIGKILL` on the unit -- the end `SIGTERM`'s default action
  gives the same program outside a namespace -- the same machine on the
  same tree halts **1.58 s** after its reason, against **122.04 s**
  before: one A/B, nothing else changed. Every unit whose commands each
  run the first process of a PID namespace of its own and whose program answers
  no `SIGTERM` is the same case: the unit module now writes
  `KillSignal=SIGKILL` for all of them (`Stopped::AsAnything` there), and
  the build's audit refuses any unit of any image in such a namespace that
  is stopped by another signal and does not say why its program answers it
  (`X-AtomosStopAnswered=`). Judged by the program, not by the namespace
  alone: one that handles `SIGTERM` is not the case. The power service,
  root's case that keeps running in its own namespace because its program
  reads `SIGTERM` from a signal descriptor (`Root::answers_its_stop`), is
  stopped by `SIGTERM` and says why; stopped by `SIGKILL`, its clean exit
  with status 0 became a kill systemd records as a failure
  (`ExecMainCode=2`, `ExecMainStatus=9`, `ActiveState=failed`: the QEMU
  tests `power::a_desktop_session_s_power_service_answers_on_systemd_s_socket_and_is_started_by_it`
  and `power::a_kiosk_s_power_service_answers_on_systemd_s_socket_and_says_the_machine_s_defaults`,
  red on the first tree with this mend, 2026-12-28).
- **An ordinary shutdown** (the power button, logind's
  `Powering off...` to `reboot: Power down`) took **3.02 s** on the tree
  before and **2.24 s** on the mend, the floor's wait long over in both:
  the hold showed only within the first two minutes of a boot whose clock
  was not yet set, or during any other such unit's run.
- **The neighbours share the bound.** atomos-init's own halts stop in
  milliseconds once they say why: a boot that cannot continue 45.4 ms, a
  required module that does not load 34.5 ms, from `cannot start this
  system` to the kernel's last word. Setup started on a version on trial
  measured 15.03 s, of which 15 s is init's named wait for a disk with
  its slot before it says its reason (its line has no stamp, and was then
  timed from the stamped line before it); from the line after it, as the
  claim now times it, 2 ms. The desktop's ordinary power-off at the
  end of a person's session took 2.63 s. A version whose tries run out
  does not halt: init reports and starts again after its minute
  (`RESTART_AFTER`, a wait for the person to read it), a try counted off,
  and the version before boots -- not a stop on purpose, so no bound of
  this kind; a unit's `FailureAction=reboot` on trial is systemd's stop,
  the one mended here.
- **What stays on the screen.** The reason is said once, in red, by the
  program that failed (the keyring's line), and is followed by systemd's
  whole stop: about 260 lines on the mend (841 -> 1102 of the console),
  495 before, 232 of them the stop job's status line redrawn. A VGA text
  console shows 25, so what a person reads after the halt is
  `systemd-shutdown`'s last lines -- the device-mapper's detach attempts,
  `Halting system.`, `reboot: System halted` -- never the reason. Not
  changed here: it is the owner's (the report's product question).
  atomos-init's halts leave their reason on the screen: init maps the
  consoles onto it first, and only the kernel's last word -- on Setup's
  stop, one line of init's before it -- follows.

## Input

The QEMU test `vault_opened::a_virtual_machine_opens_its_vault_from_its_hypervisor`
(crates/atomos-cli/tests/qemu/vault_opened.rs) on the vaulted office
fixture: a first machine boots with its passphrase handed in by the
hypervisor and is powered off by its power button; a second machine boots
the same disk with a credential that is not the passphrase, and halts by
the keyring's `FailureAction=halt`. Both trees carried the claim that
judges the stop (`atomos_testkit::timed::stopped_within`, then held to
`Timeout::Answer`'s half minute, the kernel's stamps from the reason's
line to the kernel's last word).

- **Before:** develop c533a1e053 with the claim alone (fasthalt's tests,
  nothing of its mend), run `atomos-fasthalt-qemu-20261224T182727-1988225`
  on atomos-build15; the failure kept the consoles (the second machine's,
  `wrong/serial.log`, 119,461 bytes, SHA-256
  `7e24d7ae2c881855386eff0b53418281235c603cc062b5040b2810644f34c246`, is
  not in the repository: it carries e-mail addresses the kernel prints).
- **After:** the same base with fasthalt's mend staged, run
  `atomos-fasthalt-qemu-20261224T184822-2753393` on atomos-build12; the
  consoles read on the VM during the run
  (`/var/tmp/atomos-qemu-3bce94-ff8bc3152d48/`).
- First seen in QA's kept console of 2026-12-24 16:31
  (`atomos-qa-7-gate-20261224T163125-1076743-captures`, `wrong/serial.log`),
  which ended 52 s into the same stop job.

The neighbours (same tree as the mend, its review's fixes in; runs
`atomos-fasthalt-qemu-20261224T193906-265879` on atomos-build11 and
`atomos-fasthalt-qemu-20261224T193904-264101` on atomos-build5, each with
a line printing what `stopped_within` measured, taken out again): the
testkit's QEMU tests `a_boot_that_cannot_continue_says_so_and_stops`,
`soft_dependencies::a_module_a_driver_needs_that_fails_stops_the_boot_naming_its_file`
and `setup_try::setup_started_while_a_version_is_on_trial_gives_back_its_try_and_the_version_is_blessed`,
and `desktop_session::a_desktop_machine_boots_into_its_person_s_session_where_every_app_draws`.

## Hardware

Azure Spot D64alds_v7 build VMs (64 vCPU AMD EPYC, KVM, 128 GiB),
Debian 13, the guests 2 GiB with swtpm, Debian's systemd 257 in the image.

## Command lines

Each run [as a QEMU test is run](README.md#running-a-records-commands),
from a checkout of the tree the run names:

```
cargo test --locked -p atomos-cli --features qemu \
  --test qemu -- vault_opened::a_virtual_machine_opens_its_vault_from_its_hypervisor
cargo test --locked -p atomos-testkit \
  --features network,qemu --test qemu -- a_boot_that_cannot_continue_says_so_and_stops \
  setup_try::setup_started_while_a_version_is_on_trial \
  soft_dependencies::a_module_a_driver_needs_that_fails_stops_the_boot --nocapture
cargo test --locked -p atomos-cli --features qemu \
  --test qemu -- a_desktop_machine_boots_into_its_person_s_session_where_every_app_draws --nocapture
```

## Raw numbers

Before (build15), the second machine's console (`wrong/serial.log`):

```
[    7.800222] systemd[1]: Starting atomos-update-floor.service - Read this machine's minimum version from its TPM...
[    8.936086] atomos-keyring[466]: atomos-keyring: the vault does not open: ...
[    9.532654] systemd[1]: Stopped nftables.service - nftables.
         ... 232 status lines: Job atomos-update-floor.service/stop running (2s / 5min) ... (2min / 5min)
[  129.523877] atomos-time[523]: atomos-time: the clock is not synchronised after 120 s: no source met the quorum yet
[  129.557635] systemd[1]: atomos-update-floor.service: Supervising process 535 which is not our child. ...
[  129.587770] atomos-update[535]: atomos-update: the minimum version this machine's TPM holds is of 2026-01-01, ...
[  129.598395] systemd[1]: Stopped atomos-update-floor.service - Read this machine's minimum version from its TPM.
[  130.156108] systemd[1]: Shutting down.
[  130.974608] reboot: System halted
```

The claim's verdict: `no stop within 30s of "atomos-keyring: the vault does
not open" by the kernel's clock, but after 122.04 s ... its slowest stretch
since: 119.99 s, from "[ 9.532654] systemd[1]: Stopped nftables.service -
nftables." to "[ 129.523877] atomos-time[523]: atomos-time: the clock is
not synchronised after 120 s ..."`. The first machine's power-off:
`[ 167.208710] systemd-logind[473]: Powering off...` to
`[ 170.226152] reboot: Power down`, 3.02 s.

After (build12):

```
[    5.972613] systemd[1]: Starting atomos-update-floor.service - Read this machine's minimum version from its TPM...
[    6.720765] atomos-keyring[457]: atomos-keyring: the vault does not open: ...
[    7.088677] atomos-update[526]: atomos-update: the minimum version this machine's TPM holds is of 2026-01-01, ...
[    7.109375] systemd[1]: Stopped atomos-update-floor.service - Read this machine's minimum version from its TPM.
[    7.631177] systemd[1]: Shutting down.
[    8.296287] reboot: System halted
```

1.58 s from the reason to the halt; no stop job's status line. The first
machine's power-off: `[ 136.285603] ... Powering off...` to
`[ 138.521122] reboot: Power down`, 2.24 s.

Once the wait's process ended -- by itself before, by `SIGKILL` after --
systemd ran the unit's next step (`atomos-update floor held`, which only
reads) before the unit stopped. The wait's step is `ExecStart=-`, whose
failure is ignored, and a oneshot's step that ends during a stop is
followed by the next. With the mend the first step, a shell without
`-`, ends by `SIGKILL` as a failure, which ends the unit; the wait, ended
by `SIGKILL`, is followed by the read alone, which takes milliseconds.
Outside a namespace `SIGTERM`'s default action ends a step the same way,
so the mend changes nothing of it.

Which limit, read in systemd's own lines (debug run, atomos-build19,
`atomos-fasthalt-qemu-20261224T193339-35225`: a scratch test that boots
the wrong machine alone with `systemd.log_level=debug` on the kernel's
command line, on the tree before the mend's `KillSignal=`; slower by its
twelve thousand lines of console, so its stamps are late, not its order):

```
[   48.618317] (mos-time)[500]: Successfully forked off '(sd-pidns-child)' as PID 503.
[   55.906408] systemd[1]: atomos-update-floor.service: stopping held back, waiting for: atomos-update-raise.service
[   56.000615] systemd[1]: atomos-update-floor.service: Changed start -> stop-sigterm
               Job atomos-update-floor.service/stop running (8s / 1min 31s) ... (1min 30s / 1min 31s)
[  140.190611] systemd[1]: atomos-update-floor.service: State 'stop-sigterm' timed out. Killing.
[  140.208208] systemd[1]: atomos-update-floor.service: Killing process 503 (atomos-time) with signal SIGKILL.
[  140.276751] systemd[1]: atomos-update-floor.service: Main process exited, code=killed, status=9/KILL (success)
[  140.296857] systemd[1]: atomos-update-floor.service: Running next main command for state stop-sigkill.
[  142.277408] systemd[1]: atomos-update-floor.service: Failed with result 'timeout'.
[  147.921762] reboot: System halted
```

The same bound measured apart from atomos, with a transient unit of a
user's manager on atomos-build2 (a oneshot ignoring `SIGTERM` in the
machine's namespace, `TimeoutStartSec=5min`): `TimeoutStopUSec=1min 30s`,
and its stop ended by `SIGKILL` after 90.04 s
(`State 'stop-sigterm' timed out. Killing.`); with `TimeoutStopSec=10s`,
after 10.21 s.

A side attempt with transient units of a user's manager on atomos-build5
(`systemd-run --user -p PrivatePIDs=yes`) is not evidence: the user manager
supervises such a process as not its child and stopped every variant at
once, `SIGTERM` or not, leaving the process running past the unit.

The neighbours, as measured: `cannot start this system` to the kernel's
last word 45.403 ms (a boot that cannot continue), 34.491 ms (a required
module), 15.033356 s (Setup on trial: `[ 2.010402] vda: vda1 ...`, then
init's unstamped reason after its 15 s wait for the slot,
`[ 17.041736] atomos-init: atomos Setup stopped before it gave back the
try ...`, `[ 17.043758] reboot: System halted`); the desktop's
`Powering off...` to `reboot: Power down` 2.633332 s.

**A race decides whether the stop waits** (the fix round, on develop
cdf07dda3a, run `atomos-fasthalt-qemu-20261225T014151-80129`, the console
`broken/serial.log`). The breaker boot -- the same machine, the minimum's
unit handed `KillSignal=SIGTERM` again by a `systemd.unit-dropin.`
credential, which systemd received ("Received regular credentials:
atomos.vault, systemd.unit-dropin.atomos-update-floor.service") -- halted
1.44 s after its reason:

```
[    5.853656] systemd[1]: atomos-update-floor.service: Supervising process 511 which is not our child. We'll most likely not notice when it exits.
[    5.891236] atomos-keyring[471]: atomos-keyring: the vault does not open: ...
[    5.999450] systemd[1]: atomos-update-floor.service: Killing process 511 (atomos-time) with signal SIGKILL.
[    6.012567] systemd[1]: atomos-update-floor.service: Deactivated successfully.
[    6.014765] systemd[1]: atomos-update-floor.service: Unit process 511 (atomos-time) remains running after unit stopped.
```

Under `PrivatePIDs=yes` the process systemd forks forks the command's, the
first of the new namespace, and hands it on. Where systemd takes it while
its first parent still holds it, it is "not our child": systemd waits at a
stop for no such process, sends what is left `SIGKILL` at once, and the
stop is quick whatever the signal. Where the first parent has gone and the
process is systemd's own child, systemd waits for its stop signal to end it
-- the holds above, the debug run's `Child 503 belongs to
atomos-update-floor.service`. Which one a step gets is a race, so a
machine without the mend holds its halt in some boots and not in others;
foldk's two, the baseline and the debug run held, the breaker boot here
did not. The mend holds both: `SIGKILL` reaches a child, and an alien is
killed at once. The breaker boots again while its console says the race
went the alien way, at most three times.

## Conclusion

A unit whose commands each run the first process of a PID namespace of
its own is stopped by a signal that reaches them: `SIGKILL`, or `SIGTERM` for a
program that asked for it -- a handler, or a signalfd -- which the unit
says (`X-AtomosStopAnswered=`). The unit module writes the first for every
such service whose program answers no `SIGTERM`, and the declaration for
the ways of stopping whose program does; the audit's rule of a stop
(`every_stop_reaches_its_service`) holds every unit of every image to one
of the two, and the claim `hardening:stops_reach_their_services` asks it
of systemd on the running machine. The QEMU tests hold a halt on purpose
and an ordinary shutdown to two things: systemd says of no unit that its
stop waited (`State 'stop-sigterm' timed out`, a stop job shown running),
which needs no clock and says what was wrong; and the kernel's last word
comes within `atomos_testkit::timed::STOP_BOUND` of the reason, half a
minute taken from these numbers -- a third of the shortest hold, systemd's
90 s, and more than ten times the slowest stop not held, 2.63 s: a
liveness bound (§5d rule 45), which a hold breaks and load does not. A
reason without a stamp -- atomos-init's -- is timed from the first stamped
line after it, so init's named waits before it are not the stop's: Setup's
15.03 s above is a stop of 2 ms. The breaker is a boot of the same
machine with the minimum's unit stopped by `SIGTERM` again, through a
drop-in handed as a credential, whose halt the claim refuses.

## Amended 2026-12-27: the vault test asks the trial without a clock instead

**What went.** Decision 0152 §7 had taken the halt away, so the vault
test's breaker became a power-off of the machine handed a wrong
passphrase while the minimum's unit still waited for the clock, the
clock kept unset by drop-ins the test image lays over the root at boot
(train D's `test(vault): the opened vault is powered off while the floor
still waits`). The base the train was folded onto then brought
d3aca3df14f, `fix(update): a new version proves itself without a time
server` (decision 0078 as amended 2026-12-26, REQ-UPDATE-230): the check of
the minimum waits for the clock only for a version of an earlier day than
the minimum, in its own process (`atomos-update floor held`), and its unit
has no step `atomos-time wait 120` any more. In the effect run of pin
a474931de2 (2026-12-27, `wrong/serial.log`) the unit started at 13.32 s
and finished at 14.69 s, the keyring said its reason at 19.35 s and the
power button was pressed at 19.52 s: the wait this measurement found
holding every halt and shutdown is gone from every start whose version is
of the minimum's day or later, and the test refused its own premise ("the
minimum's unit had ended before the machine powered off").

**What the test asks now** (the coordinator's ruling, 2026-12-27): the
promise d3aca3df14f made. The vaulted machine, handed a wrong passphrase
and with nothing to set its clock, holds its version to the minimum with
no wait for the clock called while the check ran; powered off as soon as
the check ended -- a power cut between the verdict and a clock -- its stop
is still held to this measurement's claim (`stopped_within`,
`STOP_BOUND`), unchanged; and started again on the same TPM, its clock set
by the hypervisor's, it raises its minimum to its version's day at that
first start that knows the time, so the cut lost nothing.

**What no longer breaks the mend in QEMU.** No unit of that boot is made
the stop's hold any more, so no boot with the mend taken back is left in
the vault test. The mend stays held by the audit's rule
(`every_stop_reaches_its_service`, broken by its own tests in
`crates/atomos-engine/tests/audit.rs`), by the claim
`hardening:stops_reach_their_services` on the running machine, and by the
unit module's tests. Seen in the same run, not asked by the test: the
raise of the minimum (`atomos-update-raise.service`) still runs
`atomos-time wait 300` as its condition, the first process of a PID
namespace of its own, and was killed by `SIGKILL` at the power-off
(`Control process exited, code=killed, status=9/KILL`) -- a stop the
mend still decides.

## Amended 2026-12-29: a stop's cut-short units judged by systemd's own evidence

**What changed.** The acceptance tests judge every stop of a machine from
its journal (roadmap M0.605, `atomos_testkit::stops`): after the stop's
first entry no unit may fail. A unit of root's stopped in its own PID
namespace, as this measurement found, and a oneshot whose start is under
way, are ended by the stop's own `SIGTERM` or `SIGKILL` and left failed with
the result `signal`; a mount still mounting as the stop begins leaves the
stop's job of it failed. Each is true -- the unit did not do its work, which
its next start does -- and this measurement's decision stands: never made a
success.

**The coordinator's ruling** (2026-12-29, the shutdownjudged review, fix
round 1): such a failure is said apart, and is no finding, by one generic
rule that rests on systemd's own evidence -- a job of the stop stops the
unit, and the unit's process exit names the stop's signal and its result
`signal`, or its start was under way as the stop began and its stop job
failed -- not by the claims naming each unit. A unit of atomos's own cut
short so is printed with the time its start had been under way, from its
job's start to its failure by journald's times since the boot, so that a
slow one is seen; no verdict is made on it. Every unit cut short in its
start is printed so, whatever its name, so that none of atomos's own is
missed -- the mount of a pool's dataset is atomos's and named by its
path.
