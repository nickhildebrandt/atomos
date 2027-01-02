# 0392 -- How a stopped unit stays stopped

**Date:** 2026-12-25
**Question:** A breaker that stops a unit must keep it stopped while its
claim is asked: `memory:zram/swap` held while it was broken on 2026-12-24
and 2026-12-25, its swap started again 12 to 40 ms after the breaker's
stop. Which of systemd's means holds a stopped unit against every start
that pulls it in, for every unit a breaker stops -- atomos's own, whose
files are under `/etc/systemd/system`, Debian's under `/usr/lib`, a
generator's, a template's instance, a transient unit -- and which starts
bring a stopped unit back at all?
**Answer:**

- **systemd's runtime mask holds nothing over a unit of `/etc`.**
  `systemctl mask --runtime` links the unit to `/dev/null` under
  `/run/systemd/system`; a unit of the same name in the administrator's
  directory, read first, overrides the link. The mask is made, says so
  (exit 0), and the unit stays `loaded`, not `masked`. Over a unit of the
  runtime directory itself it is refused (`File ... already exists`).
  Over a unit of the vendor's directory it holds, and a unit that
  requires the masked one cannot start (`Unit ... is masked`, exit 1).
- **A drop-in whose condition is that it is not there holds them all.**
  `<runtime>/<unit>.d/<name>.conf` with `ConditionPathExists=!<its own
  path>` is read for a unit wherever its file lies -- over a unit of the
  persistent directory, of the runtime directory, of an instance of a
  template (that instance alone) and of a transient unit -- and every
  start of the unit is skipped while it is there: asked directly, by a
  unit that wants it, by one that requires it (which itself starts), by
  one that upholds it, by its timer. The manager says each skip in the
  journal (`bha.service skipped, unmet condition check
  ConditionPathExists=!...`), lists the drop-in among the unit's
  (`DropInPaths`) once it has read it, and none once it is taken away and
  read again, after which the unit starts as before.
- **A start does not reach through a unit that is already active.** A
  stopped unit wanted by an active target was not started again by the
  start of a unit that requires the target (case 0, control). That is the
  measured fact. Why -- the target's start job redundant and dropped, the
  stopped unit's job, which hung on it alone, collected with it, as
  systemd's `transaction.c` does (`transaction_drop_redundant`,
  `transaction_collect_garbage`) -- is an explanation from that source as
  known, **not measured** and not read again for this measurement. What
  was measured to bring a stopped unit back is a start whose chain to it
  holds no active unit -- a unit that wants, requires or upholds it
  directly, its timer, its socket -- not a unit that merely requires
  `sysinit.target` while the target is active. A path unit and a name on
  the bus it is activated by start it too by systemd's documentation
  (systemd.path(5), systemd.service(5) `BusName=`): **not measured** here,
  and held by the drop-in alike, since it skips every start whoever
  queues it. So the swap's
  return in the effect stage was a start that reached it directly; the
  drop-in holds it whatever reached it, and the daemon's line of a claim
  that held while broken says what the manager said since the hold.
- **A restart on failure does not bring a stopped unit back**: `Restart=`
  answers a unit's own end, never a stop.
- **A socket in front of a held service fails, and stays failed.** Each
  connection asks the service's start, which the hold skips; once the
  socket's trigger limit is reached (`TriggerLimitBurst=` starts within
  `TriggerLimitIntervalSec=`; the probe's 31 connections within a second
  reached the default) the manager says
  `Trigger limit hit, refusing further activation.` and the socket is
  `failed` (`trigger-limit-hit`), and it does not listen again once the
  hold is gone and the service started. So the daemon notes which units
  that trigger a held unit are active when it holds it, and starts them
  with it at the mend. A path unit has a trigger limit too, by
  systemd.path(5) (**not measured**); a timer skipped stays as it was
  (measured: the timer case of the second probe).
- **Not measured: a start queued while a stop runs.** The drop-in's
  condition is tested when a start job runs, not when it is queued; a start
  the bus or a socket queues as the unit's process ends replaces a stop
  still running (`Job for <unit> canceled.`, the red of 2026-12-24 a
  supplicant's stop met before it was held by a mask). The daemon asks
  such a stop once more, which nothing can replace: the queued start, and
  every one after it, is skipped.
- **A later drop-in can undo the hold.** A drop-in read after the hold's
  that empties `ConditionPathExists=` resets the hold's condition with
  every other, and the unit starts; one read before it does not. systemd
  reads a unit's drop-ins in the order of their names, across
  directories: the hold's, `atomos-held.conf`, sorts after the image's
  numbered drop-ins (the modules' `10-atomos.conf` among them, which
  empties `ConditionPathExists=` where it lays a unit's conditions). Not
  every drop-in sorts before it -- a measured image's
  `atomos-.service.d/atomos-measurement.conf`, a breaker's
  `zz-atomos-broken.conf` -- and none of those resets a `Condition...=`.

**Consequence:** atomos-testd holds every unit a breaker stops by such a
drop-in, `/run/systemd/system/<unit>.d/atomos-held.conf` -- a copy of the
test image's, whose condition names the copy by `%n` -- shown read before
the stop and shown gone after the mend's start, which starts the active
units that trigger it as well (docs/boot/testd.md, "How each claim is
broken"); not by a mask, which would hold Debian's units and leave
atomos's own free.

## Setup

- **Machine:** Azure Spot VMs atomos-build10 and atomos-build11 (64 vCPU
  AMD EPYC 9V45, 251 GiB), Debian 13, Linux 6.12.122+deb13-cloud-amd64,
  **systemd 257 (257.13-1~deb13u1)**, the systemd of every atomos image.
- **Manager:** the lane's own user manager (`systemctl --user`), whose
  directories stand for the system's in the same order of precedence:
  `$HOME/.config/systemd/user` for `/etc/systemd/system`,
  `$XDG_RUNTIME_DIR/systemd/user` for `/run/systemd/system`,
  `$HOME/.local/share/systemd/user` for `/usr/lib/systemd/system`
  (systemd.unit(5), "Unit File Load Path"). No root, no package installed.
- **Units:** `bha.service` (`ExecStart=/bin/sleep 600`), the one held;
  `bht.target` (`Wants=bha.service`, standing for `sysinit.target` and
  `swap.target`); `bhb.service` (`Requires=bht.target`, a oneshot);
  `bhc.service`/`bhr.service` (`Requires=bha.service`); `bhw.service`
  (`Wants=bha.service`, a oneshot); `bhu.service` (`Upholds=bha.service`);
  `bha.timer` (`OnActiveSec=1`).

## Commands

Each run on the build machine from the block's tree by `bash -c "echo
<base64> | base64 -d | bash"`, the script in base64. The scripts lie in
[0392-how-a-stopped-unit-stays-stopped/](0392-how-a-stopped-unit-stays-stopped/)
(`probe.sh`, `probe2.sh` to `probe5.sh`), the lab's as they ran, the
paths in their comments written from `$HOME`; their whole outputs, which
name the machine's account, are not in the repository, each named by its
size and SHA-256 in
[not-in-the-repository.tsv](0392-how-a-stopped-unit-stays-stopped/not-in-the-repository.tsv).
The first:

```sh
set -u
systemctl --version | head -1
P=$HOME/.config/systemd/user; R=$XDG_RUNTIME_DIR/systemd/user; L=$HOME/.local/share/systemd/user
mkdir -p "$P" "$R" "$L"
u() { systemctl --user "$@"; }
st() { printf '%s=%s/%s ' "$1" "$(u show -P LoadState "$1")" "$(u is-active "$1")"; }
printf '[Service]\nExecStart=/bin/sleep 600\n' > "$P/bha.service"
printf '[Unit]\nWants=bha.service\n' > "$P/bht.target"
printf '[Unit]\nRequires=bht.target\nAfter=bht.target\n[Service]\nType=oneshot\nRemainAfterExit=no\nExecStart=/bin/true\n' > "$P/bhb.service"
printf '[Unit]\nRequires=bha.service\nAfter=bha.service\n[Service]\nExecStart=/bin/sleep 600\n' > "$P/bhc.service"
u daemon-reload
# 0: the class, unheld
u start bht.target; st bha.service; u stop bha.service; u start bhb.service; sleep 0.3; st bha.service
# 1: runtime mask over a unit of the persistent directory
u mask --runtime bha.service; st bha.service
u stop bha.service; u start bhb.service; sleep 0.3; st bha.service
u unmask --runtime bha.service; u stop bha.service
# 2: a drop-in whose condition names itself, over the same unit
D=$R/bha.service.d/zz-held.conf; mkdir -p "$R/bha.service.d"
printf '[Unit]\nConditionPathExists=!%s\n' "$D" > "$D"; u daemon-reload
u start bha.service; st bha.service
u start bhc.service; st bhc.service; st bha.service; u stop bhc.service
u show -P DropInPaths bha.service
rm "$D"; rmdir "$R/bha.service.d"; u daemon-reload; u start bha.service; st bha.service
# 3: runtime mask over a unit of the vendor directory
u stop bha.service; mv "$P/bha.service" "$L/bha.service"; u daemon-reload; u start bha.service
u mask --runtime bha.service; st bha.service
u stop bha.service; u start bhb.service; sleep 0.3; st bha.service; u start bhc.service
u unmask --runtime bha.service
# 4: a unit of the runtime directory itself
u stop bha.service; mv "$L/bha.service" "$R/bha.service"; u daemon-reload; u start bha.service
u mask --runtime bha.service
```

The second ran each way a stopped unit comes back -- a unit that wants it,
one that requires it, one that upholds it, its timer, and nothing (a
restart on failure) -- once unheld and once held by the drop-in, then
released it and read the manager's words for a skipped start. The third
held an instance of a template (`bhi@one.service`, beside an unheld
`bhi@two.service`) and a transient unit (`systemd-run --user`), and laid a
later drop-in with an empty `ConditionPathExists=` over the held instance,
whose effect it could not read (`Conditions=[unprintable]`). The fourth
laid such a drop-in once after the hold's name (`zz-reset.conf`) and once
before it (`50-reset.conf`) over a held `bhe.service` and read its state
after a start; its socket case stopped the service while a connection was
still pending, which started it again before the hold, and is read from
the fifth instead. The fifth held a service behind its socket
(`bhs.socket`, `ListenStream=`; the service accepting each connection
from the socket it is given), connected once unheld after a stop, then 31
times held, and released the hold and started the service.

## Raw results

First probe (atomos-build10):

```
systemd 257 (257.13-1~deb13u1)
== 0 control: the class, unheld
bha.service=loaded/active
bha.service=loaded/inactive
after b: bha.service=loaded/inactive
== 1 runtime mask over a unit of the persistent directory (as /etc)
Created symlink '/run/user/1040/systemd/user/bha.service' → '/dev/null'.
mask rc=0
bha.service=loaded/inactive
after b: bha.service=loaded/inactive
== 2 runtime drop-in whose condition names itself, over the same unit
direct start rc=0
bha.service=loaded/inactive
c (requires a) rc=0
bhc.service=loaded/active bha.service=loaded/inactive
/run/user/1040/systemd/user/bha.service.d/zz-held.conf
released start rc=0
bha.service=loaded/active
== 3 runtime mask over a unit of the vendor directory (as /usr/lib)
bha.service=loaded/active
mask rc=0
bha.service=masked/active
after b: bha.service=masked/inactive
Failed to start bhc.service: Unit bha.service is masked.
c (requires a) rc=1
== 4 runtime drop-in over a unit of the runtime directory itself
Failed to mask unit: File '/run/user/1040/systemd/user/bha.service' already exists
mask rc=1
```

Second probe (atomos-build11):

```
=== held: no
wants: bha.service=active
bhr.service=active requires: bha.service=active
upholds: bha.service=active
timer: bha.service=active
restart-on-failure: bha.service=inactive
=== held: yes
wants: bha.service=inactive
bhr.service=active requires: bha.service=inactive
upholds: bha.service=inactive
timer: bha.service=inactive
restart-on-failure: bha.service=inactive
=== held, then released and started: no hold left
bha.service=inactive
/run/user/1040/systemd/user/bha.service.d/zz-held.conf
bha.service=active
drop-ins left: []
=== the manager's own words for a skipped start
[  984.220691] atomos-build11 systemd[2110]: bha.service skipped, unmet condition check ConditionPathExists=!/run/user/1040/systemd/user/bha.service.d/zz-held.conf
```

Third probe (atomos-build15): the instance's and the transient unit's
`DropInPaths` listed their drop-ins, `bhi@two.service` none; after a stop
and a start of both instances, `one=inactive two=active`.
`systemctl show` cannot print the `Conditions` property
(`Conditions=[unprintable]`), so the daemon proves a hold read by
`DropInPaths`, and names its drop-in `atomos-held.conf`: after every
drop-in of the image's, whose names begin with a number, so that no
image's drop-in empties the condition after it.

Fourth probe (atomos-build14), its reset case:

```
== a later drop-in that empties the condition
with a later reset: bhe.service=active
with an earlier reset: bhe.service=inactive
```

Fifth probe (atomos-build10), the journal's last twelve lines that name the probe's units at its end:

```
== unheld: a connection starts the stopped service again
bhs.socket=active bhs.service=active
bhs.service=inactive bhs.socket=active bhs.service=active
== held: the connection's start skipped
bhs.service=inactive bhs.socket=failed bhs.service=inactive
bhs.socket=failed bhs.service=inactive
socket result: trigger-limit-hit
== released, the service started
bhs.socket=inactive bhs.service=active
bhs.service skipped, unmet condition check ConditionPathExists=!/run/user/1040/systemd/user/bhs.service.d/zz-held.conf
[... the same line eight times more ...]
bhs.socket: Trigger limit hit, refusing further activation.
bhs.socket: Failed with result 'trigger-limit-hit'.
Started bhs.service.
```

(`inactive` after the release: the probe reset the failed socket with
`reset-failed` before it started the service; nothing started the socket
again.)

## On an image's system manager

The QEMU test `held::a_unit_a_breaker_stops_stays_stopped_when_a_unit_that_wants_it_starts`
(atomos-cli, run on atomos-build15 at 2026-12-25 14:53, the tree this
measurement lands with) repeats the cases on the system manager of an
atomos image, for `atomos-time.service`, whose file is atomos's own under
`/etc/systemd/system`: stopped, a transient unit that requires the active
target that wants it did not start it again; a transient unit that wants
it did (`Started atomos-time.service`); broken by `atomos-testd` on its
line, both that start and a direct `systemctl start` were skipped, the
journal saying each as
`atomos-time.service - Keep the clock over NTS from servers that prove who
they are skipped, unmet condition check
ConditionPathExists=!/run/systemd/system/atomos-time.service.d/atomos-held.conf`
-- a unit with a description is said by it, and the drop-in's `%n` as
systemd expanded it -- and `ActiveState=inactive`. The same run (at
2026-12-25 18:00 on atomos-build20, the drop-in copied from the test
image's `/usr/lib/atomos/held-stopped.conf`) held `dev-zram0.swap`, the
unit zram-generator writes under `/run/systemd/generator`, against a
transient unit that wants it and against its own start, the kernel
swapping to nothing, and read the journal's fields the daemon says a held
claim by: the skip under `UNIT` with its `__MONOTONIC_TIMESTAMP`, and a
start under `MESSAGE_ID` 7d4958e842da4a758f6c1cdc7b36dcc5.

## What it does not show

A swap's or a mount's state follows the kernel's as well
(`/proc/swaps`, the mount table): a `swapon` or `mount` run outside
systemd makes the unit active whatever holds it, which no breaker of
atomos's and no unit of the image does.
