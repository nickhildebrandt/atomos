# 0415 -- A raise the clock starts later

**Date:** 2026-12-26
**Question:** Can the raise of the minimum version (decision 0078), skipped
at a start because its condition waited five minutes for a clock that did
not come, be said as outstanding after that skip and started again in the
same start once the clock comes, by systemd's own units -- no polling, no
privilege -- and without running the minimum's read again where it failed?
(The brief raiseunsaid of 2026-12-26, roadmap M9.95.)
**Answer:** **Yes, by four of systemd 257's behaviours, each measured.**
`ExecStopPost=` runs after an `ExecCondition=` skip, with
`SERVICE_RESULT=exec-condition`, so a judge of what is outstanding runs
after every pass, the skipped one among them. A path unit on the time
service's mark of the clock synchronised, reaching a target that wants
the raise, starts the skipped oneshot once, also where the mark is there
before the path unit starts; the mark made again starts nothing more. And
`Requisite=` on the minimum's read, ordered after it, waits for that read
at the boot as `Requires=` does and fails with it, while a later start of
the raise -- the clock's -- finds a failed read and fails at once rather
than run it again, which `Requires=` does. And a reload starts the target
again as it re-reads the path unit -- seven of ten reloads ran the oneshot
again where it did not stay active, none where it did
(`RemainAfterExit=yes`), a pass its condition skipped staying inactive for
the mark to start (added 2026-12-26 for the review of the block, after a
QEMU round's reloads ran the raise to its start limit).
**Consequence:** `atomos-update-raise.service` carries
`ExecStopPost=atomos-update floor outstanding <clock>`, is wanted by
`atomos-time-synchronised.target` beside `multi-user.target`, and needs the
minimum's read by `Requisite=`, and stays active once it ran
(`RemainAfterExit=yes`); the time module writes the target and its
path unit (`PathExists=/run/atomos-time/synchronised`).

The probes' logs (`pathtarget.log`, `requisite.log`,
`reloadprobe-plain.log`, `reloadprobe-remain.log`, `jobprobe.log`) are not
in the repository: they name the build machines' account and its home. The
results below are read from them, and the probes' scripts lie beside the
record.

## Setup

- **Where:** a build VM's slot user's own service manager, systemd
  257.13-1~deb13u1 (Debian 13's, the image's), from the root of a checkout
  of the block's tree: the first probe on atomos-build7, the second on
  atomos-build8, the third on atomos-build11 and atomos-build2, the fourth
  on atomos-build5. Stand-in units under `$XDG_RUNTIME_DIR/systemd/user`,
  shell commands standing in for the raise, the read and the clock, files
  in a fresh directory under `/tmp` for the clock and the mark; each probe
  takes its units away after.
- **The first probe** (`pathtarget.sh`): `rsx-raise.service`, a oneshot
  whose `ExecCondition=` waits `$WAIT` s (3, then 20) for a clock file and
  exits 3 without it, an `ExecStart=` that logs `raised` and an
  `ExecStopPost=` that logs `SERVICE_RESULT`, `EXIT_CODE`, `EXIT_STATUS`;
  `rsx-synchronised.target` wanting it; `rsx-synchronised.path` with
  `PathExists=` on a mark file and `Unit=` the target. Seven steps: (1) the
  raise started with no clock; (2) the path unit started, no mark; (3) the
  clock and the mark made; (4) the mark taken away and made again; (5) a
  fresh round, the raise started while the path unit starts and the mark
  and then the clock come during its wait; (6) the mark made again after a
  successful run; (7) the path unit started with the mark there.
- **The second probe** (`requisite.sh`): `rqx-floor.service`, a oneshot
  with `RemainAfterExit=yes` that logs `floor` and fails where a file says
  so; `rqx-raise.service`, `Requisite=` (then `Requires=`) and `After=` on
  it, logging `raise` and its `ExecStopPost=`; `rqx-boot.target` wanting
  both. Cases: (A) the target started, the read good; (D) the raise
  started again later; (B) the target started, the read failing; (C) the
  raise started later, the read failed; (C2) as C, the read now able to
  succeed; (E) B and C with `Requires=`.
- **The third probe** (`reloadprobe`): `rlx-raise.service`, a oneshot that
  logs `ran`, wanted by `rlx-synchronised.target`, which
  `rlx-synchronised.path` (`PathExists=` on a mark there) reached; then
  `systemctl --user daemon-reload` ten times, a second apart, the runs
  counted. Once as it is, once with `RemainAfterExit=yes` and an
  `ExecCondition=` on a clock file, started first without it.
- **The fourth probe** (`jobprobe.sh`): a oneshot ordered after one that
  sleeps 3 s, both started with `--no-block`; `systemctl show -P Job` and
  `systemctl list-jobs --no-legend` of the first, before, while queued and
  after: what the mend of `time:synchronised_target` waits on.

## Results

**The first probe:**

| step | the raise | its `ExecStopPost=` | the target, the path unit |
|---|---|---|---|
| 1, no clock | skipped: `start` exits 0, `Result=success`, `ConditionResult=no`, `ExecMainStartTimestampMonotonic=0` | ran: `result=exec-condition code= status=` | -- |
| 2, path unit, no mark | -- | -- | target inactive |
| 3, clock and mark | raised once | `result=success code=exited status=0` | target active, path unit active (running) |
| 4, mark made again | not again (1 run in all) | -- | path unit running |
| 5, mark during the wait | one run, after its wait | `success` | both active |
| 6, mark again after a run | not again (1 run) | -- | -- |
| 7, path unit after the mark | raised at once | `success` | target active |

**The second probe:**

| case | the read | the raise |
|---|---|---|
| A, `Requisite=`, one transaction, read good | ran once | ran 1.03 s after the read began, after it |
| D, later start, read active | not run | ran |
| B, one transaction, read fails | ran once, failed | not run (dependency) |
| C, later start, read failed | **not run** | `start` exits 1: "A dependency job ... failed" |
| C2, as C, read could now succeed | **not run** | exits 1 |
| E, `Requires=`, B then C | ran at B, and **ran again** at C | exits 1 |

`ExecStopPost=` did not run where the raise's start failed by dependency.

**The third probe:**

| oneshot | after the path unit reached the target | after ten reloads |
|---|---|---|
| as it is | 1 run | 8 runs: seven reloads of ten started it again |
| `RemainAfterExit=yes`, started first without the clock | skipped, inactive (`Result=success`, its `ExecStopPost=` `exec-condition`); then 1 run as the mark came, active | 1 run |

**The fourth probe:** `show -P Job` printed nothing with no job, `98`
while the oneshot's start was queued behind the sleeping one, and nothing
after; `list-jobs --no-legend` printed nothing, then `98 jpx-after.service
start waiting`, then nothing.

**The mark's directory:** `/run/atomos-time` is `atomos-time.service`'s
`RuntimeDirectory=` with `RuntimeDirectoryPreserve=yes`, kept until the
machine stops and never made anew, and the path unit is the system
manager's, as root, whom no directory refuses: neither way measurement
0364 found a path unit's watch fails reaches it.

## Evidence

[0415-a-raise-the-clock-starts-later/](0415-a-raise-the-clock-starts-later/),
the lab's scripts as they ran: `pathtarget.sh` (atomos-build7, run
`atomos-raiseunsaid-run-20261226T070500-626733`), `requisite.sh`
(atomos-build8, run `atomos-raiseunsaid-run-20261226T081930-4131372`),
`reloadprobe-plain.sh` (atomos-build11, run
`atomos-raiseunsaid-run-20261226T112142-3711994`; its script is the log's
own command line, taken from it), `reloadprobe-remain.sh` (atomos-build2,
run `atomos-raiseunsaid-run-20261226T112241-3757976`; its last case, a
restart by hand, ran after its units were taken away and is not read),
and `jobprobe.sh` (atomos-build5, run
`atomos-raiseunsaid-run-20261226T103351-1564189`; taken from its log's
command line as well), each run from the root of a checkout as the
first is,
`bash -c "$(cat docs/measurements/0415-a-raise-the-clock-starts-later/pathtarget.sh)"`.
