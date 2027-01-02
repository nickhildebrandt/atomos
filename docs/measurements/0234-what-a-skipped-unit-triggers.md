# 0234 -- What a skipped unit triggers, and a oneshot that runs nothing

**Date:** 2026-12-23
**Question:** Can a unit that decides whether the machine starts again
leave that decision to systemd without a shell and without a `+`?
Specifically:

- Does a unit that its `ExecCondition=` skipped trigger its `OnSuccess=`
  (and its `SuccessAction=`)?
- Does a unit that ends with a status its `SuccessExitStatus=` lists
  trigger them?
- Does a unit that one of systemd's own `Condition*=` skipped trigger them?
- Does systemd accept a oneshot with `SuccessAction=` and no command?
- Does a runtime directory a confined unit leaves under an empty `/run` of
  its own (`TemporaryFileSystem=`) reach a unit conditioned on it?

**Answer:**

- **An `ExecCondition=` skip and a `SuccessExitStatus=` end both trigger
  `OnSuccess=`.** systemd logs "Triggering OnSuccess= dependencies", and
  the handler sees `MONITOR_SERVICE_RESULT=exec-condition` or
  `MONITOR_EXIT_STATUS=3`.
- `SuccessAction=` fires in the same branch of `unit_notify` (read in the
  source, below). So `ExecCondition=` on a unit with `SuccessAction=reboot`
  restarts the machine for every skip as well.
- **A `Condition*=` skip triggers nothing.** The unit never leaves
  `inactive`, and systemd says "skipped, unmet condition check …".
- **A oneshot with `SuccessAction=` and no command is accepted**
  (`systemd-analyze verify` exit 0). One with neither is refused ("Service
  has no ExecStart=, ExecStop=, or SuccessAction=. Refusing.").
- **The confined decider's reason, left in its preserved runtime
  directory, starts the conditioned unit, and no reason skips it.**

Consequences:

- atomos-update's restarts are built this way (decision 0067 as amended
  2026-12-23, roadmap M4.145): `atomos-update-reboot.service` runs no
  command, has `SuccessAction=reboot`, and starts on
  `ConditionDirectoryNotEmpty=/run/atomos-update-restart`, which the
  writers and the fallback fill only where they decided a restart.
- backup's `atomos-restore-order-restart-<pool>` has the same form,
  `ConditionPathExists=` the check's mark.
- The unit module refuses a unit that restarts the machine unless it is
  such a oneshot (`Succeeding::Restarts`).

**Repeat this measurement whenever the systemd that atomos ships changes**
(257 since Debian 13). The script below runs unchanged in any user
manager.

---

## Input and hardware

- **Hardware:** Azure build VM `atomos-build5`, Debian 13. Kernel
  6.12.122+deb13-cloud-amd64, systemd 257 (257.13-1~deb13u1), as atomos
  ships it.
- **Where:** the user manager of the lane's slot account, so no reboot
  could follow. `SuccessAction=` in a user manager can only end that
  manager (`exit`), which would end the run measuring it. So
  `SuccessAction=` was not run. It was read in the source, where it shares
  `OnSuccess=`'s condition (below). The system-mode question, whether a
  oneshot with only `SuccessAction=reboot` is accepted, was asked of
  `systemd-analyze verify`, which loads the unit as the system manager
  would.
- **First run:** 2026-12-23 09:22 on atomos-build12, the same units
  without the reason pair, same results. The run recorded here is the
  repeat of 2026-12-23 14:05.

## The units

A handler records what started it:

```ini
# tc234-after@.service
[Service]
Type=oneshot
ExecStart=/bin/sh -c 'echo "%i ran MONITOR_EXIT_STATUS=$MONITOR_EXIT_STATUS MONITOR_SERVICE_RESULT=$MONITOR_SERVICE_RESULT" >> <out>/log'
```

Three units start it on success:

```ini
# tc234-skip.service: skipped by its ExecCondition=
[Unit]
OnSuccess=tc234-after@%p.service
[Service]
Type=oneshot
ExecCondition=/bin/sh -c 'exit 1'
ExecStart=/bin/true

# tc234-three.service: ends 3, which SuccessExitStatus= counts a success
[Unit]
OnSuccess=tc234-after@%p.service
[Service]
Type=oneshot
SuccessExitStatus=3
ExecStart=/bin/sh -c 'exit 3'

# tc234-cond.service: skipped by a condition of systemd's
[Unit]
OnSuccess=tc234-after@%p.service
ConditionPathExists=/nonexistent-tc234
[Service]
Type=oneshot
ExecStart=/bin/true
```

The adopted form: two confined deciders, one that leaves nothing and one
that leaves a reason, and the unit conditioned on the reason:

```ini
# tc234-decides-none.service (tc234-decides-one.service alike, its
# command `echo written > %t/tc234-reason/written`)
[Unit]
OnSuccess=tc234-restart.service
[Service]
Type=oneshot
PrivateUsers=yes
TemporaryFileSystem=%t
RuntimeDirectory=tc234-reason
RuntimeDirectoryPreserve=yes
ExecStart=/bin/sh -c 'ls -A %t'

# tc234-restart.service
[Unit]
ConditionDirectoryNotEmpty=%t/tc234-reason
[Service]
Type=oneshot
ExecStart=/bin/sh -c 'echo "restart ran" >> <out>/log'
```

## Commands

```sh
systemctl --user daemon-reload
for u in tc234-skip tc234-three tc234-cond tc234-decides-none; do
  systemctl --user start $u.service; sleep 1
done
ls -A $XDG_RUNTIME_DIR/tc234-reason       # after decides-none: empty
systemctl --user start tc234-decides-one.service; sleep 1
ls -A $XDG_RUNTIME_DIR/tc234-reason       # after decides-one: written
cat <out>/log
journalctl --user --no-pager --since -2min -u 'tc234-*'
systemd-analyze verify <dir>/tc234-reboot.service    # below
systemd-analyze verify <dir>/tc234-nothing.service   # [Service] Type=oneshot alone
```

```ini
# tc234-reboot.service, as atomos-update-reboot.service is written
[Unit]
Description=Start the machine again where a reason is left
ConditionDirectoryNotEmpty=/run/tc234-reason
SuccessAction=reboot
[Service]
Type=oneshot
```

The run went on the build machine as one script. The units, the reason
directory and the handler's log were removed afterwards.

## Results

The handler's log:

```text
tc234-skip ran MONITOR_EXIT_STATUS= MONITOR_SERVICE_RESULT=exec-condition
tc234-three ran MONITOR_EXIT_STATUS=3 MONITOR_SERVICE_RESULT=success
restart ran
```

The journal, the manager's lines, in order:

```text
Starting tc234-skip.service...
tc234-skip.service: Skipped due to 'exec-condition'.
Condition check resulted in tc234-skip.service being skipped.
tc234-skip.service: Triggering OnSuccess= dependencies.
Starting tc234-after@tc234-skip.service...
Finished tc234-after@tc234-skip.service.
Starting tc234-three.service...
Finished tc234-three.service.
tc234-three.service: Triggering OnSuccess= dependencies.
Starting tc234-after@tc234-three.service...
Finished tc234-after@tc234-three.service.
tc234-cond.service skipped, unmet condition check ConditionPathExists=/nonexistent-tc234
Starting tc234-decides-none.service...
Finished tc234-decides-none.service.
tc234-decides-none.service: Triggering OnSuccess= dependencies.
tc234-restart.service skipped, unmet condition check ConditionDirectoryNotEmpty=/run/user/1063/tc234-reason
Starting tc234-decides-one.service...
Finished tc234-decides-one.service.
tc234-decides-one.service: Triggering OnSuccess= dependencies.
Starting tc234-restart.service...
Finished tc234-restart.service.
```

- The three triggering units each ended with `Result=success`.
- The reason directory was empty after `decides-none`, and held `written`
  after `decides-one`.
- `tc234-cond` started no handler, and no "Triggering" line followed it.
- `ConditionResult=`, read right after each start, is not evidence here:
  it read `no` for `tc234-restart` too, before the job the `OnSuccess=`
  queued had run.

`systemd-analyze verify`:

```text
tc234-reboot.service                   exit 0
tc234-nothing.service: Service has no ExecStart=, ExecStop=, or SuccessAction=. Refusing.
                                       exit 1
```

The VM's own unrelated warning about `mde_netfilter_v2.socket` is left
out.

Under QEMU, the same form restarted the machine and was skipped:

- The refused push of `floor::an_update_of_a_day_before_the_minimum_is_refused_though_newer_than_the_version_that_runs`
  logged `atomos-update-reboot.service - … skipped, unmet condition check ConditionDirectoryNotEmpty=/run/atomos-update-restart`
  right after the writer's `Triggering OnSuccess= dependencies.`, and the
  machine stayed up.
- `pushed::a_machine_a_generation_behind_is_pushed_each_barrier_and_each_marked_good_first`
  and
  `floor::a_version_on_trial_below_the_minimum_is_never_marked_good_and_starts_again_at_once`
  started the machine again through it (2026-12-23).

## The source: v263 read, not run

systemd v263 (tag `v263`, commit
`43cffb16c8aa4da3a4511c8636e3ec925fab15c3`), `src/core/`, read on
atomos-build5 on 2026-12-23. No v263 build was run: no build VM carries
one, and atomos ships 257.

- `service.c:1055-1059`, `service_verify`: a service with no start or stop
  command is refused unless `SuccessAction=` is set. "SuccessAction= will
  be executed unconditionally if no commands are specified. Hence, either a
  command or SuccessAction= are required."
- `unit.c:2900-2901`, `unit_notify`: `OnSuccess=` is started on any change
  to `inactive` from a state that is not `failed`, `inactive` or
  `maintenance`. A unit an `ExecCondition=` skipped goes from activating to
  inactive.
- `unit.c:2917-2919`: `SuccessAction=` runs on any change from a state
  that is not inactive or failed to `inactive`, the same transition.
- A unit a `Condition*=` skipped never leaves `inactive`, so neither line
  is reached.

In 257 the measured behaviour matches this reading. v263 keeps it.
