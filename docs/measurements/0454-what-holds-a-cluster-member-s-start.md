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

**Amended 2026-12-31** (block vaultevent; the coordinator's ruling of
2026-12-31 03:25 on the coldstart study's K12): **the vault's gate waits
for the keyring's readiness, however long it takes; its own 10 s bound
only its one look.** A gate in develop's form, ordered after a
`Type=notify` keyring that said it was ready 25.07 s after its start,
started 3.4 ms after that readiness and passed, and the unit that needs a
secret started after it; the same keyring past its own start limit of
5 s failed (`timeout`), the gate then failed and the unit that needs a
secret was refused as a dependency's. Only the keyring's own start limit
ends the wait ("The vault's gate" below).

---

## Input and hardware

- **systemd:** 257.13-1~deb13u1, Debian 13's, the release the images
  carry, its user manager on `atomos-build10` (the targets, restarts and
  requirements) and `atomos-build3` (the credentials), each a 64-vCPU
  Azure Spot VM, as the slot user `lane41` of the block k3sordered.
- **The units:** written into the user manager's runtime directory
  (`$XDG_RUNTIME_DIR/systemd/user`), each standing for one of a member's: a
  target that wants a service as `multi-user.target` wants k3s; a
  `Type=notify` service that never says it is ready (`sleep 3600`), one that
  says it after 3 s (`systemd-notify --ready`), and one whose
  `ExecStartPre=` fails, restarted after 1 s; a oneshot that fails, as the
  authorities' unit does where the keyring gives nothing. The scripts,
  [measure.sh](0454-what-holds-a-cluster-member-s-start/measure.sh) and
  [measure2.sh](0454-what-holds-a-cluster-member-s-start/measure2.sh), are
  in the record's lab as they ran; their logs, `measure.log` (13318 bytes,
  SHA-256
  `b6fd9fa1b74141d3172936ea6665a56caa7cb6b7a8fa81244af1a18a9fe15127`) and
  `measure2.log` (2941 bytes, SHA-256
  `95a2d53dcd6f734ddcbe9b2a23a584f965a7900006228b1238b669035e015e4a`), are
  kept with the block's captures, not in the repository.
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

## The vault's gate (2026-12-31)

- **systemd:** 257.13-1~deb13u1, its user manager on `atomos-build13`, as
  the slot user `lane06` of the block vaultevent.
- **The units**, written into the user manager's runtime directory as
  above, each standing for one of a machine's:
  - the keyring (`atomos-keyring.service`): `Type=notify`,
    `NotifyAccess=all`, `TimeoutStartSec=` the case's limit, its program
    a shell that sleeps 25 s, makes the path that stands for the
    keyring's socket that gives secrets, and says `READY=1`
    (`systemd-notify --ready`);
  - the vault's gate (`atomos-vault-opened.service`), in develop's form:
    `Wants=` and `After=` the keyring, `StartLimitIntervalSec=infinity`,
    `StartLimitBurst=1`, `Type=oneshot`, `RemainAfterExit=yes`,
    `TimeoutStartSec=10s`, its program `test -e` of that path;
  - a unit that needs a secret, as the unit module writes one:
    `Requires=` and `After=` the gate, `ConditionPathExists=` that path,
    a oneshot.
- **Measured** by `systemctl --user start` of the unit that needs a
  secret under `timeout 120`, its exit and the time it took, and by
  `systemctl --user show` of `Result`, `ActiveState`, `ConditionResult`,
  `InactiveExitTimestampMonotonic` and `ActiveEnterTimestampMonotonic`.

| Case | Start | Took | Then |
| --- | --- | --- | --- |
| Keyring ready after 25 s, its limit 1 min | exit 0 | 25.21 s | keyring started at 39,692,055,955 µs and ready at 39,717,127,659 (25.07 s); the gate started at 39,717,131,020 (3.4 ms after the readiness) and passed at 39,717,229,376; the unit that needs a secret active at 39,717,244,432 |
| The same keyring, its limit 5 s | exit 1 | 5.29 s | keyring `Result=timeout`, failed; the gate started 5.18 s after the keyring and failed (`exit-code`); the unit that needs a secret never started (a dependency failed) |

What follows: the gate's `TimeoutStartSec=10s` is no wait for the vault.
Where the TPM opens the vault, the keyring's own limit of a minute ends
the wait, and past it the vault cannot open at that start, the signed PCR
policy opening it only before `sysinit.target`
([decision 0065](../decisions/0065-the-signed-pcr-policy.md)); how long a
TPM takes to answer after a loss of power is roadmap M7.132's.

