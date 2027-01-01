# 0573 -- Several checks start the fallback through a target

**Date:** 2026-12-31
**Question:** Why does systemd say `atomos-update-fallback.service:
multiple trigger source candidates for exit status propagation
(atomos-ingress.service, atomos-time.service), skipping` -- at warning, in
a start of the family's laptop (realuse-r3) and of a machine `atomos test`
broke (realuse-r19's captures) -- and can each check of the boot's
assessment that falls back still start the fallback, at its failure, with
the fallback naming no unit as its trigger? (The brief quietstart, item 3;
roadmap M22.420.)
**Answer:** **The warning comes where the fallback starts while two or
more of the units that name it in their `OnFailure=` are failed; a target
between them ends it.** systemd 257 sets a started unit's `MONITOR_*`
variables from the one unit of its `OnFailure=` and `OnSuccess=` sources
that could have started it, and where more than one could, says the
warning and sets none. One check failed: `MONITOR_UNIT` names it, and
nothing is said. The fallback started by itself -- as its timer starts it
-- with two failed checks: the warning. Each check naming a target in its
`OnFailure=`, the target wanting the fallback: the fallback started at a
check's failure, kept active at a second check's after a run that ended
well, run again at a second check's after a run that failed, never the
warning, and `MONITOR_UNIT` and `TRIGGER_UNIT` empty -- what
`atomos-update trial` reads a check's start by already.
**Consequence:** every check of the boot's assessment that falls back names
`atomos-update-check-failed.target` in its `OnFailure=`, and that target
wants `atomos-update-fallback.service`, which no unit names in its
`OnFailure=` (the updates module, docs/modules/updates.md). The warning
said that two checks had failed; their own lines (`Failed with result`)
still say so.

## Setup

- **Where:** a build VM's slot user's own service manager, systemd
  257.13-1~deb13u1 (Debian 13's, the image's), through `vm-run.sh`, as
  [measurement 0415](0415-a-raise-the-clock-starts-later.md) measured
  systemd's units: stand-in units under `$XDG_RUNTIME_DIR/systemd/user`,
  shell commands standing in for the fallback and the checks, taken away
  after. Read back from the user manager's journal (`journalctl --user`).
  The VMs: Azure, 64 vCPU AMD EPYC 9V45, Debian 13's kernel 6.12; the
  measurement is of systemd's behaviour, which no figure of the hardware
  enters.
- **The command lines:** `vm-run.sh ~/tcc/atomos-quietstart -- bash -c
  "$(cat triggerprobe.sh)"` and the same with `triggerprobe3.sh`; each
  script writes its units by `printf` into the runtime directory, runs
  `systemctl --user daemon-reload`, starts the units by `systemctl --user
  start`, reads `journalctl --user --since @<start>` and takes its units
  away (the scripts are under Evidence, whole).
- **The first probe** (`triggerprobe.sh`): `qsx-fallback.service`, a
  oneshot with `RemainAfterExit=yes` that logs its run with `MONITOR_UNIT`
  and `TRIGGER_UNIT` and fails where a file says so; today's form,
  `qsx-a.service` (fails) and `qsx-b.service` (succeeds), each
  `OnFailure=qsx-fallback.service`, `qsx-b` started first so that both are
  loaded, as `boot-complete.target` loads every check; the target's form,
  `qsx-c.service` and `qsx-d.service` (both fail), each
  `OnFailure=qsx-failed.target`, the target `Wants=qsx-fallback.service`.
  Cases: (1) today's form, the fallback started by itself; (2) today's
  form, `qsx-a` fails; (3) the target's form, the fallback started by
  itself; (4) the target's form, `qsx-c` fails, the fallback's run ends
  well, then `qsx-d` fails; (5) as 4, the fallback's run failing.
- **The second probe** (`triggerprobe3.sh`): today's form with both
  checks failing: `qsy-a.service` fails, then `qsy-b.service` fails while
  the fallback is active from `qsy-a`'s, then the fallback stopped and
  started by itself, as its timer starts it.

## Results

**The first probe:**

| case | the fallback | `MONITOR_UNIT` | said |
|---|---|---|---|
| 1, today's form, started by itself | ran | empty | nothing |
| 2, today's form, one check failed | ran | `qsx-a.service` | nothing |
| 3, the target's form, started by itself | ran | empty | nothing |
| 4, the target's form, two checks failed, the run good | ran once (at `qsx-c`'s failure), active after `qsx-d`'s | empty | nothing |
| 5, as 4, the run failing | ran twice (at each failure), failed | empty | nothing |

**The second probe:** `qsy-a` failed and started the fallback, which ran
with `MONITOR_UNIT=qsy-a.service`; `qsy-b` failed with the fallback active
from that run, which it did not start again; the fallback started by
itself then: `qsy-fallback.service: multiple trigger source candidates for
exit status propagation (qsy-a.service, qsy-b.service), skipping.`, and it
ran.

## Evidence

`~/tcc/offload-logs/evidence/quietstart/`: `triggerprobe.sh` and
`triggerprobe.log` (atomos-build2, run
`atomos-quietstart-run-20261231T001449-2095917`), `triggerprobe3.sh` and
`triggerprobe3.log` (atomos-build21, run
`atomos-quietstart-run-20261231T001617-2145680`), each run by
`vm-run.sh <worktree> -- bash -c "$(cat <script>)"`; and
`triggerprobe-unloaded.log` (atomos-build2, run
`atomos-quietstart-run-20261231T001153-1982457`), the first probe before
`qsx-b` was started first: a unit never loaded is no source, which is why
it said nothing there either.
