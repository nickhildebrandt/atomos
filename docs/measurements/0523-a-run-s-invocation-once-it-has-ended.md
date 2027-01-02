# 0523 -- A run's invocation once it has ended

**Date:** 2026-12-29
**Question:** A line a program writes on its stream just before its run
ends is often read by journald after the run has ended. Does such a line
carry its run's invocation (`_SYSTEMD_INVOCATION_ID`) and its unit
(`_SYSTEMD_UNIT`), so that a read of the run's lines by its invocation
finds it -- the read of the clock's QEMU test, red twice on develop
bac338b08a0 with the run `success` and its lines by its invocation none,
and of the cluster's authorities' failing start (foldtrainr3, 2026-12-29)
(roadmap M0.618, decision 0256 §1)?
**Answer:** **No: once the run has ended, its stream's line keeps its
unit and carries no invocation -- or the invocation of the unit's next
run, where one has begun.** With journald held while each of three runs
of the journal's retention ran and ended, the read by the run's
invocation found none of their lines and the read by the unit after a
cursor taken before the start found every one. What was measured is a
stream journald took up only once its run had ended: its line carried
the invocation that the link PID 1 keeps for the unit's run,
`/run/systemd/units/invocation:<unit>`, named when journald took the
stream up -- none, the link gone once the run has ended and the unit is
inactive, or the next run's once that has begun. A unit that stays
active after its program ended (`RemainAfterExit=yes`) keeps its link,
and its run's line its invocation. Whether journald reads the link again
for the later lines of a stream it took up while the run lasted is not
measured here (section "Why"), and no reader may count on either.

**Not reproducible:** the probe the run ran was the block's own and never
committed.

The run's log is not in the repository: the build machine's own lines in
it name the measuring account's home folder.

---

## Input and hardware

- The tree: block `endedruns` on `refs/qa/foldtrainb4-0028ffb71`
  (0028ffb7161), its test images built from it; the guest's systemd is
  the images' Debian 13 package, journald and PID 1 as shipped (its
  version line was not recorded by the run; 0431 names Debian's 257).
- atomos-build17: 64 processors, the run's guest started
  [as a QEMU test is run](README.md#running-a-records-commands), the
  host's load per core 0.87 at the start.
- The test: `clocked::a_machine_started_with_its_clock_days_ahead_is_stepped_back_once_and_slewed_after`,
  with a probe of the block's own added for this run alone, never
  committed.

## Method

Each probe ran as root in the booted guest, in one login:

1. A cursor taken (`atomos-testd journal-cursor`, which synchronises
   journald first), then journald held: `kill -STOP` of its main process
   (`systemctl show -P MainPID systemd-journald`), released on every way
   out (`trap ... EXIT`).
2. While held, the run: the retention's unit, `atomos-time-retain-journal.service`
   (root, `Type=oneshot`; its program writes on its stream), started and
   waited for by `systemctl start`, three times in the test's own order
   with its days changed; and once, before them, four transient units
   (`systemd-run`): a oneshot that echoes and ends (`endedruns-plain`); a
   oneshot with `RemainAfterExit=yes` (`endedruns-kept`); a oneshot run to
   its end (`endedruns-next`), then the same unit started again as a
   service that echoes and stays.
3. The unit's state, its `InvocationID` and the links of
   `/run/systemd/units/` listed while journald was still held; then
   journald released (`kill -CONT`), `journalctl --sync`, and the lines
   read three ways: by `_SYSTEMD_INVOCATION_ID=<the run's>`, by
   `_SYSTEMD_UNIT=<unit>` after the cursor, and as JSON with
   `_SYSTEMD_UNIT`, `_SYSTEMD_INVOCATION_ID`, `_PID` and `_TRANSPORT`.

The probe of the transient units, as the guest ran it:

    cursor=$(/usr/lib/atomos/atomos-testd journal-cursor) || exit 1
    j=$(systemctl show -P MainPID systemd-journald); kill -STOP $j
    trap 'kill -CONT $j' EXIT
    timeout 60 systemd-run --quiet --wait --unit=endedruns-plain \
        -p Type=oneshot echo 'endedruns plain'
    timeout 60 systemd-run --quiet --unit=endedruns-kept \
        -p Type=oneshot -p RemainAfterExit=yes echo 'endedruns kept'
    timeout 60 systemd-run --quiet --wait --unit=endedruns-next \
        -p Type=oneshot echo 'endedruns next first'
    timeout 60 systemd-run --quiet --unit=endedruns-next \
        sh -c 'echo endedruns next second; sleep 60'
    sleep 1
    systemctl show -P InvocationID endedruns-kept endedruns-next  # and states
    ls -l /run/systemd/units/ | grep -F endedruns
    kill -CONT $j; trap - EXIT; journalctl --sync
    journalctl -q --after-cursor="$cursor" -o json \
        --output-fields=MESSAGE,_SYSTEMD_UNIT,_SYSTEMD_INVOCATION_ID,_PID,_TRANSPORT \
        | grep -F endedruns

The retention's runs, each in place of the test's own start:

    cursor=$(/usr/lib/atomos/atomos-testd journal-cursor) || exit 1
    j=$(systemctl show -P MainPID systemd-journald); kill -STOP $j
    trap 'kill -CONT $j' EXIT
    timeout 120 systemctl start atomos-time-retain-journal.service
    inv=$(systemctl show -P InvocationID atomos-time-retain-journal.service)
    ls -l /run/systemd/units/ | grep -F retain
    kill -CONT $j; trap - EXIT; journalctl --sync
    journalctl -q -o cat _SYSTEMD_INVOCATION_ID=$inv | wc -l
    journalctl -q -o cat --after-cursor="$cursor" \
        _SYSTEMD_UNIT=atomos-time-retain-journal.service | wc -l

## Results

| Run | State while held | Link while held | By invocation | By unit after the cursor | Fields of the lines |
|---|---|---|---|---|---|
| retention, kept 59 days | inactive/dead, `success` | none | 0 | 1 | `_SYSTEMD_UNIT`, no invocation, `stdout` |
| retention, kept 1 day | inactive/dead, `success` | none | 0 | 2 | the same, both lines |
| retention, as built | inactive/dead, `success` | none | 0 | 1 | the same |
| `endedruns-plain` | gone (transient, ended) | none | -- | -- | `_SYSTEMD_UNIT`, no invocation |
| `endedruns-kept` | active/exited | to its run | -- | -- | `_SYSTEMD_UNIT` and its own invocation |
| `endedruns-next`, first run | ended; second run active/running | to the second run | -- | -- | `_SYSTEMD_UNIT` and **the second run's** invocation |

PID 1's own lines about each unit (`Starting ...`, `Deactivated
successfully.`) came by the native protocol from `init.scope`, as always;
they carry `UNIT=` and `INVOCATION_ID=` of their own and were never in
question. The test itself held with the block's reading -- the unit after
the cursor -- under the hold: each keep's assertions, the removal of the
file of 2026-12-01 and the run's word of the boot's clock passed.

## Why

journald's stream keeps the unit systemd names in its header for a root
peer (measurement 0431); the invocation it gives a line is the one the
link `/run/systemd/units/invocation:<unit>` names when journald takes the
stream up -- here, held from before each start, only after the run had
ended -- and PID 1 keeps that link while the unit is active and moves it
to each new run, as the links listed while journald was held show. A held
or loaded journald takes a run's last lines after the run: the unit is
then right and the invocation missing, or another run's. Whether journald
reads the link again at each later line of a stream it took up while the
run lasted, the method does not tell: no stream here was taken up during
its run.

## What follows

A run that ends is read by its unit after a cursor taken before its
start (`atomos_config::expectations::reading::run_of`, the test daemon's
`journal::said_since`), a program that says its lines by datagram by its
identifier; a run that goes on by its unit and its main process (`_PID`).
The repository's rule C-JOURNAL-1 fails every selection by
`_SYSTEMD_INVOCATION_ID=` (roadmap M0.618). For a unit not run as root the
stream's unit itself is not sure (measurement 0431: 2 and 12 of 1000
lines without it), which the test daemon's `journal::said_since` meets by
the lines of no unit that may be the unit's, and M0.206 by the program's
own wait for journald.

The run's log (`probe1.log`) was kept with the block's evidence, not in
the repository (above).
