# 0454 -- What holds a cluster member's start

**Date:** 2026-12-27
**Question:** On develop (`39b0d1362b`) k3s's unit is `Type=notify`,
`TimeoutStartSec=infinity` and wanted by `multi-user.target` with
systemd's default dependencies; it wants the unit that lays the
cluster's authorities down, and both are started again on failure, "so
that one failed laying down -- a keyring not ready yet -- is tried again"
(decision 0148 before its amendment of 2026-12-27). Does the machine's
start wait for k3s -- and for which of k3s's states? What does a start of
k3s do whose authorities could not be laid down, wanted and restarted as
on develop, and required and never restarted as the block k3sordered
writes it? And does a drop-in take a unit's credentials back by an empty
`LoadCredential=`, which the claim `k3s:with_its_authorities` breaks
with?
**Answer:** **`multi-user.target` waits for k3s's readiness, and for
nothing else of it; a required unit that failed ends k3s's start at once
and for good.** A target that wants a `Type=notify` unit that never says
it is ready is ordered after it and did not start within 8 s; with the
unit's `DefaultDependencies=no` it is ordered after nothing of it and
started in 14 ms. A start that fails into a restart (`Restart=on-failure`)
holds no target either way: with the default dependencies its start job
ended as the start failed and the target started in 70 ms, without them
the target started in 17 ms while the unit's job still ran. What held a
member's boot on develop is a k3s that runs and is not ready -- a member
with etcd's data whose other voters are down -- and that held it without a
bound. A unit that requires a oneshot that failed is refused in 72 ms,
inactive, never started again; develop's form -- the oneshot wanted, the
start failing on what it did not lay down -- is refused in 86 ms and then
restarted for as long as the fault lasts (`activating`/`auto-restart`).
An empty `LoadCredential=` in a drop-in resets the list: the unit was given
only the credential the drop-in named after it.

---

## Input and hardware

- **systemd:** 257.13-1~deb13u1, Debian 13's, the release the images
  carry, its user manager on `atomos-build10` (the targets, restarts and
  requirements) and `atomos-build3` (the credentials), each a 64-vCPU
  Azure Spot VM, as the slot user `lane41` of the block k3sordered.
- **The units:** written into the user manager's runtime directory
  (`$XDG_RUNTIME_DIR/systemd/user`), each standing for one of a member's:
  a target that wants a service as `multi-user.target` wants k3s; a
  `Type=notify` service that never says it is ready (`sleep 3600`), one
  that says it after 3 s (`systemd-notify --ready`), and one whose
  `ExecStartPre=` fails, restarted after 1 s; a oneshot that fails, as the
  authorities' unit does where the keyring gives nothing. The script and
  both logs are kept with the block's captures
  (`~/tcc/offload-logs/k3sordered-captures/measure.sh`, `measure2.sh`,
  `measure.log`, `measure2.log`).
- **Measured** by `systemctl --user start` under `timeout`, its exit and
  the time it took, and by `systemctl --user show` of `After`,
  `ActiveState`, `SubState`, `Result`, `NRestarts` and
  `ActiveEnterTimestampMonotonic`.

## Results

| Case | Start | Took | Then |
| --- | --- | --- | --- |
| Target wants a unit never ready, default dependencies | exit 124 (timeout 8 s) | 8,005 ms | target `After=` the unit; target inactive, unit activating |
| The same, `DefaultDependencies=no` | exit 0 | 14 ms | target `After=` nothing of it; target active, unit activating |
| Target wants a unit whose start fails and restarts, default dependencies | exit 0 | 70 ms | target active, unit `activating`/`auto-restart`, no job left |
| The same, `DefaultDependencies=no` | exit 0 | 17 ms | target active, unit in `start-pre` |
| Unit ready after 3 s, `DefaultDependencies=no` | exit 0 | -- | target entered at 44,579,062,693 µs, the unit at 44,582,135,236: 3.07 s later |
| The same with a drop-in `DefaultDependencies=yes` | exit 0 | -- | target entered at 44,585,595,936 µs, the unit at 44,585,594,325: the target after it |
| `Requires=` and `After=` a oneshot that fails | exit 1 | 72 ms | unit inactive (`Result=success`: it never ran), `NRestarts=0`, inactive 3 s later; the oneshot failed, `exit-code` |
| `Wants=` and `After=` it, `ExecStartPre=` failing, `Restart=on-failure` (develop's form) | exit 1 | 86 ms | unit `activating`/`auto-restart` |
| `LoadCredential=cluster:...`, a drop-in `LoadCredential=` then `LoadCredential=ungiven:...` | exit 0 | -- | the credentials directory held `cluster` without the drop-in, `ungiven` alone with it |

## What follows

- **k3s's place under `multi-user.target`:** k3s is wanted by it with
  `DefaultDependencies=no` and the two of systemd's default dependencies
  that end it at a shutdown (`Conflicts=` and `Before=shutdown.target`,
  the unit module's `Ordering::Unwaited`): the machine's start -- and
  `systemd-boot-check-no-failures` after it, before `boot-complete.target`
  -- never waits for its readiness, whatever holds that back. This answers
  both causes the brief names, the keyring's and the network's: neither
  holds the machine's start through k3s.
- **The authorities' unit:** the vault's gate, which it requires and
  starts after as every unit the keyring gives a secret, is the whole wait;
  `Restart=no`; k3s `Requires=` and `After=` it, and its own restart --
  a crash, or no member to join yet -- never runs into an authorities'
  unit that failed: its start is refused as a dependency's, said.
- **The claim's breakers** take a drop-in in `/run`: an empty
  `LoadCredential=` resets the authorities' credentials, and
  `DefaultDependencies=yes` gives k3s back the order this table shows a
  target meets.
- **Not measured here:** when k3s itself says it is ready with its other
  voters down. Read: k3s notifies systemd once its API server and its etcd
  are ready (k3s's `pkg/cli/server`), which a member with etcd's data
  reaches only with a quorum; decision 0148 says the same of its start
  ("takes as long as too few members are there"). The claim
  `k3s:apart_from_the_start` holds the order it depends on, on every
  member, at every run; the disturbance `alone` of `atomos test`, built in
  the same block's fix round, boots a member with every other member
  stopped and holds k3s `activating` while its targets are reached, and
  started once one member is back (the manual's "How a machine is
  tested").
