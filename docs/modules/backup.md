# backup

## Summary

The machine's pools backed up, from a read-only snapshot, with nothing stopped
(round 15, [the backup](../planning/backup.md), V6). restic, Debian's, backs
each pool up to the target the configuration names, over SFTP: every
subvolume of the pool snapshotted read-only into a directory of atomos's on the
pool's top level -- outside every subvolume, so that nothing backed up holds
its own snapshot -- restic run over the snapshots, and the snapshots taken
away again, whatever the run did. The system runs on throughout. Each run says
in the journal how many snapshots of the machine the repository holds.

**Not built on ZFS yet** ([decision 0054](../decisions/0054-zfs-the-one-filesystem.md)):
what is below is btrfs's -- a pool's top level, its subvolumes snapshotted --
and the pools are ZFS's since M19.4, which mounts no top level. Until the
backup takes ZFS's own snapshots (M19.6) nothing is backed up, every claim of
the backup's says it is not built, and `unbuilt-backup` warns.

**Where the vault opens at boot alone**: the keyring gives each pool's unit
its two keys as it starts (decision 0033), and nothing else would. Where a TPM
opens the vault -- not until the installer seals it -- nothing of the backup is
written, the claims say it is not built, and `unbuilt-backup` warns.

**And its restore** ([Q-300](../QUESTIONS.md#settled),
built as recommended): `atomos-restore-<pool>.service` gives each subvolume of
the pool the files of the newest backup of it, and nothing else -- `restic
restore --delete`, so that the subvolume is what it was. Nothing starts it but
the operator, with the services stopped, or the installer, before them, into a
pool it made from the configuration. `atomos-restore-check-<pool>.service`
restores the newest backup into a directory of atomos's beside the subvolumes
instead, has restic verify every file it wrote, and takes it away again: what
the claims ask, touching nothing the machine runs on.

## Parameters

[`backup`](../schema/README.md) on the machine, naming a target the
project's `backups` declares once -- its `name`, its SFTP address `to` and its
`host_key` ([Q-297](../QUESTIONS.md#settled)). `to` is that name and nothing
else: every machine is one of a project ([Q-271](../QUESTIONS.md#settled)),
and an address written there is refused, told to declare the target in the
project and name it. A `host_key` in the machine's `backup` is refused too:
it is the target's ([Pitfalls](#pitfalls)).

| Field | What it decides here |
| --- | --- |
| `to` | Where: the target's address, which `/etc/atomos/backup/settings` names as the account, the host, the port and the directory; the machine's repository is the directory's `<machine>`; a class's device's is the name it made itself at boot, `<class>-<eight digits of its machine ID>`, written as `<class>-????????` and filled by the programs from `/etc/hostname` (rule 5) |
| `backups[].host_key`, the target's | `/etc/atomos/backup/known_hosts`, the only host key the SSH client accepts there |
| `key`, `repository` | The vault's entries the keyring gives each pool's unit, as the credentials `key` and `repository` |
| `every` | Each pool's timer, spread over an hour: `1d`, the default, `OnCalendar=daily`; `7d`, `weekly`; any other whole number of days up to `30d`, `*-*-1/<days>` -- the first of each month and every so many days after, so that two backups are never further apart than written. A duration that is not whole days, or longer than 30, is refused |

| Target | What it writes |
| --- | --- |
| `installation`, `vm`, the vault opened at boot | `restic`, `openssh-client`, the settings and the host key, `/usr/lib/atomos/backup-a-pool` and `restore-a-pool`, its part of the keyring's table, and per pool `atomos-backup-<pool>.service` and its timer, `atomos-restore-<pool>.service` and `atomos-restore-check-<pool>.service`; the storage module mounted each pool's top level at `/run/atomos-pools/<pool>`, which it does not on ZFS (M19.6) |
| the vault opened by a TPM | Nothing |

## Prerequisites

[`apt`](apt.md) installs the packages; [`systemd-unit`](systemd-unit.md)
writes the unit and the timer; [`storage`](storage.md) mounts the pool's top
level; the [keyring](../boot/atomos-keyring.md) gives the keys.

## Declared ports

None: it reaches out, to the target's SSH port.

## Hardening

**The target is checked by its host key**, pinned from the configuration: the
first connection trusts nobody who answers (`StrictHostKeyChecking=yes`,
`known_hosts` the module's alone, no global one, `BatchMode`). **A key, never
a password**, reaches it; the repository's key is the vault's too. Both are
given by the keyring as credentials and written nowhere on the machine.
**One repository per machine** under the target's directory, each encrypted
with its own key. What else the machine's account may reach on an SFTP target
is the target's to confine -- a chroot for the account, or `restrict` and a
forced `internal-sftp -d` in its `authorized_keys` -- and not atomos's to
promise: two machines backing up there as one account can each read, and
delete, the other's repository files, though not decrypt them. The atomos
target confines each machine to its own (the backup's step 4).

**A class's devices each back up to a repository of their own**
([rule 5](../planning/projects.md#a-single-machine-or-a-class)), never to one
all write into: under the name each made itself at boot. Their keys are the
class's, as everything its image carries is every device's (rule 4): one
device can decrypt another's repository, and only a key the installer makes
per device would change that.

The unit runs **under the baseline as a user of the moment**, keeping of
root's power what a snapshot takes -- `CAP_SYS_ADMIN` to take one away,
`CAP_FOWNER` to take one of a subvolume a service owns -- and
`CAP_DAC_OVERRIDE`, to read everything, which is what backing up is. It may
write the pool's top level alone, where the snapshots are; restic's cache is a
cache directory of its own. The top level is mounted `nodev`, `nosuid` and
`noexec`, under `/run/atomos-pools`, which is **root's alone**
(`DirectoryMode=0700`, claimed as `backup:pools_private`): below a pool's top
level each subvolume is guarded by its own mode alone, not by the directories
above where it is mounted -- a service's state under `/var/lib/private` among
them -- so nobody but root reaches it there.

## Tests

**Mechanism (L1).** `crates/atomos-modules/tests/backup.rs`: the settings, the
host key under the port it is reached on, the keyring's two lines and no
other, the unit's program, credentials, writable path, required mount and
capabilities, the timer's interval, the top level's mount, and the program's
snapshot and cleanup; a class's repository, named in the settings as its
device is before boot and filled by both programs before they use it; and
where a TPM opens the vault, none of it.

**Derived claims**, per pool: `backup:scheduled/<pool>`, the timer active on
the interval written (`TimersCalendar`, as systemd normalises it), broken by
stopping it; `backup:ran/<pool>`, a backup started and run to its end under
its confinement, broken by a drop-in that makes it fail;
`backup:restorable/<pool>`, the newest backup restored beside the pool and
every file verified, broken the same way; `backup:key/<pool>`
and `backup:repository/<pool>`, each credential given by the keyring, as it
says in this boot's journal. Once: `backup:target` and `backup:host_key`, what
the settings and `known_hosts` say -- each said of its line in the project
file, the target's address and its host key, where the target declares
them -- and `backup:pools_private`, the top levels'
directory root's alone, broken by opening it to everybody. Where PostgreSQL
runs, `backup:checkpointed`, systemd's word that this boot's checkpoint
finished, and `backup:postgres_whole`, its write-ahead log in its data
directory and no tablespace of its own. Where the vault does not open at boot,
each is said to be not built.

**Scenario (L3–L4).** `a_virtual_machine_backs_its_pool_up_to_an_sftp_target`:
the test runs `sshd` on the host, as its own account, on a port of the
loopback, with a host key and a client key it makes; the project names it as
the target at QEMU's address for the host; the machine's vault holds the
client key and a repository key, and the hypervisor hands it the vault's
passphrase. The machine boots, every claim holds, the backup ran when its claim
asked and not before, the run said what the repository holds, and on the host
the machine's repository is restic's -- its `config` and a snapshot. What it
cost: [measurement 0080](../measurements/0080-the-first-backup.md).

**And through `atomos test`**
(`atomos_test_plays_a_backup_and_its_restore_through_the_world_s_target`):
the prober stands for the target ([the world's backup target](../boot/testd.md#the-worlds-backup-target)),
the machine backs its pool up there and restores it beside itself, and the
breaking run breaks each claim and mends it.

## Pitfalls

**A snapshot is the subvolume as it was at that moment**: what a service had
not written out is not in it, as after a power cut. PostgreSQL is told to
write out what it holds first -- `atomos-backup-checkpoint.service`, a
`CHECKPOINT` as its superuser over the socket, which the databases' pool's
backup wants and waits for -- and recovers the rest from its write-ahead log
as it starts, as after a power cut. Wanted, not required: a server that does
not answer leaves a power cut's snapshot, which is better than none.

**The first run makes the repository**: a target that already has one under
the machine's name, made with another key, refuses the run.

**An address in the machine's `backup.to` is refused**, at its line, with
its host key beside it or not -- as a machine's file wrote it before every
machine was one of a project (Q-271). It is not translated: the target it
would become is a declaration of the project's, under a name the machine's
file does not have, and a file only refers to what the project declares.
Declare the target once in the project's `backups` -- `name`, `to`,
`host_key` -- and name it here:

```yaml refused backup.to
# archive.atomos.yaml
backup:
  to: sftp://restic@nas.example.com/srv/restic
  host_key: ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleOnlyNotAKeyAtAll
  key: vault:backup-ssh
  repository: vault:backup-repository
```

## Example

```yaml
# atomos.project.yaml
name: office
sites:
  - name: berlin
    timezone: Europe/Berlin
machines:
  - name: files
    instances: one
backups:
  - name: nas
    to: sftp://restic@nas.example.com/srv/restic
    host_key: ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleOnlyNotAKeyAtAll
```

The machine's file names it, with its keys from the vault:

```text
backup:
  to: nas
  key: vault:backup-ssh
  repository: vault:backup-repository
```

## See also

- [the backup](../planning/backup.md) — the plan, step by step
- [`storage`](storage.md) — the pools, and their top level's mount
- [the keyring](../boot/atomos-keyring.md) — who gives the keys
