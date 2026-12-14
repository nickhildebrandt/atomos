# backup

## Summary

> **What is built here, not what is decided.** restic is dropped
> ([Q-454](../QUESTIONS.md#settled), 2026-12-14): the sender of roadmap
> M10.24 replaces it with ZFS raw sends pulled by the hub, and this page
> changes with that block.

The machine's pools backed up from ZFS's snapshots, with nothing stopped
(round 15, [the backup](../planning/backup.md), V6, M19.6). restic, Debian's,
backs each pool up to the target the configuration names, over SFTP: every
dataset of the pool snapshotted by one `zfs snapshot`, which takes them all
at one moment ([decision 0054](../decisions/0054-zfs-the-one-filesystem.md));
each snapshot mounted read-only by systemd at a fixed place of its own,
`/run/atomos-backup/<pool>/<dataset>`; restic run over those places alone,
never over the live data, by a unit that holds no power over the pool; and
the snapshots let go again, however the run ended. The system runs on
throughout. Each run says in the journal that it read the snapshots alone,
and how many snapshots of the machine the repository holds.

**Every dataset atomos makes on the pool** is backed up: the ones the
configuration declares, the journal's, PostgreSQL's and the runtime vault's,
each a service's data whole -- a dataset holds no other, the name grammar
having no `/`. The pool's datasets, a line each with where it is mounted,
are `/etc/atomos/backup/datasets/<pool>`.

**A backup is three parts, and only the one that reaches no network holds
power over the pool** (privilege separation). restic parses what a remote
sends, so it holds nothing it could do harm with:

| Unit | What it does | What it holds |
| --- | --- | --- |
| `atomos-backup-snapshot-<pool>.service` | `prepare-a-backup <pool>`: what a run cut short left let go, then every dataset snapshotted by one `zfs snapshot`; `release-a-backup <pool> snapshots` as it stops or fails (`ExecStopPost=`). After PostgreSQL's checkpoint, where the pool holds its databases | `CAP_SYS_ADMIN`, `/dev/zfs`; no network, no credential |
| `run-atomos\x2dbackup-<pool>-<dataset>.mount`, one per dataset | systemd mounts the snapshot read-only (`ro,nodev,nosuid,noexec`), bound to the unit above (`BindsTo=`) | -- |
| `atomos-backup-<pool>.service`, started by the timer | `backup-a-pool <pool>`: restic over the places, into the repository | `CAP_DAC_READ_SEARCH` alone; no device; `SystemCallFilter=~@mount` beside the baseline's list |

The snapshots are mounted by systemd rather than by the backup's own units
because a unit under the baseline has a mount namespace of its own, and a
mount made there is seen by nothing else: mounted by mount units, they are
in the machine's namespace, where restic's unit finds them as it starts --
and restic needs no power to mount. They are mounted below
`/run/atomos-backup`, which systemd makes root's alone (`DirectoryMode=0700`):
below a place, each file is guarded by its own mode alone, not by the
directories above where the dataset is mounted, so nobody but root and the
backup reaches them there.

**The snapshots never outlive the run.** Once restic's unit has ended,
however it ended, nothing needs the mounts, and systemd stops them and then
the unit that took the snapshots (`StopWhenUnneeded=`), which lets them go;
the next run lets go what a lost power left before it takes its own; and
`atomos-backup-release-<pool>.service` does as the machine starts, after
the pool's import. A snapshot ZFS still holds busy is tried again, ten times
a second apart.

**Where the vault opens at boot alone**: the keyring gives each pool's unit
its two keys as it starts (decision 0033), and nothing else would. Where a TPM
opens the vault -- not until the installer seals it -- nothing of the backup is
written, the claims say it is not built, and `unbuilt-backup` warns.

**And its restore** ([Q-300](../QUESTIONS.md#settled),
built as recommended): `atomos-restore-<pool>.service` gives each dataset of
the pool the files of the newest backup of it, and nothing else -- `restic
restore --delete`, so that the dataset is what it was. Nothing starts it but
the operator, with the services stopped, or the installer, before them, into a
pool it made from the configuration.

**A restore is checked** (M19.6), split as the backup is:
`atomos-restore-check-staging-<pool>.service` (`stage-a-restore-check
<pool>`, as root with `CAP_SYS_ADMIN` alone, `/dev/zfs`, no network) makes
a dataset beside the pool's, never mounted by ZFS (`-u`),
`<pool>/atomos-restore-check`, encrypted with a key of the moment that is
never written, and destroys it as it stops; systemd mounts it at
`/run/atomos-restore-check/<pool>`; and `atomos-restore-check-<pool>.service`
-- the owners' and modes' powers a restore takes, none to administer the
system, `@mount` refused -- has restic check the repository, its index, its
packs and its trees, then restores the newest backup of each dataset into
it; restic verifies every file it wrote against the hashes the backup holds
for it, and the paths restored are held to the paths the backup lists, none
missing and none more. What a check cut short leaves is destroyed before the
next one and as the machine starts, and nobody can read it. It touches
nothing the machine runs on.

## Parameters

[`backup`](../schema/README.md) on the machine, naming a target the
project's `backups` declares once -- its `name`, its SFTP address `url` and its
`host_key` ([Q-297](../QUESTIONS.md#settled)). `to` is that name and nothing
else: every machine is one of a project ([Q-271](../QUESTIONS.md#settled)),
and an address written there is refused, told to declare the target in the
project and name it. A `host_key` in the machine's `backup` is refused too:
it is the target's ([Pitfalls](#pitfalls)).

| Field | What it decides here |
| --- | --- |
| `to`, and the target's `url` | Where: the target's address, which `/etc/atomos/backup/settings` names as the account, the host, the port and the directory; the machine's repository is the directory's `<machine>`; a class's device's is the name it made itself at boot, `<class>-<eight digits of its machine ID>`, written as `<class>-????????` and filled by the programs from `/etc/hostname` (rule 5) |
| `backups[].host_key`, the target's | `/etc/atomos/backup/known_hosts`, the only host key the SSH client accepts there |
| `login_key`, `repository_key` | The vault's entries the keyring gives each pool's unit, as the credentials `key` and `repository`. Unwritten, atomos makes each and keeps it in the vault as `backup_login_<machine>` and `backup_repository_<machine>`; the repository's key is never made anew by atomos: every backup in the repository is encrypted under it, and restic changes it only with the old one at hand |
| `every` | Each pool's timer, spread over an hour: `1d`, the default, `OnCalendar=daily`; `7d`, `weekly`; any other whole number of days up to `30d`, `*-*-1/<days>` -- the first of each month and every so many days after, so that two backups are never further apart than written. A duration that is not whole days, or longer than 30, is refused |

| Target | What it writes |
| --- | --- |
| `installation`, `vm`, the vault opened at boot | `restic`, `openssh-client`, the settings and the host key, `/usr/lib/atomos/prepare-a-backup`, `stage-a-restore-check`, `backup-a-pool`, `restore-a-pool` and `release-a-backup`, its part of the keyring's table, and per pool its datasets' list, `atomos-backup-snapshot-<pool>.service`, a mount unit per dataset, `atomos-backup-<pool>.service` and its timer, `atomos-backup-release-<pool>.service`, `atomos-restore-<pool>.service`, `atomos-restore-check-staging-<pool>.service`, its mount unit and `atomos-restore-check-<pool>.service` |
| the vault opened by a TPM | Nothing |

## Prerequisites

[`apt`](apt.md) installs the packages; [`systemd-unit`](systemd-unit.md)
writes the units and the timer; [`storage`](storage.md) makes and mounts the
pool's datasets; the [keyring](../boot/atomos-keyring.md) gives the keys.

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

Every unit runs **under the baseline**, as a user of the moment -- but
three. The one that makes the dataset a check restores into runs as root
(the unit module's case `Root::Storage`, said in the unit: ZFS gives a
dataset's root to whoever makes it), with no socket of any family. The
restore and its check run as **`atomos-restore`**, a service account of
their own the module makes through the account module (§12b): never root,
whose process that reaches systemd or D-Bus -- as one reaching the target
may -- is an administrator, whatever its capabilities, and could ask the
keyring for its credentials again; and never a user of the moment, whose
uid the next service is given with whatever a restore cut short left.
What a restore cut short leaves belongs to that account, and to nothing
else that runs. Each holds what it holds below and nothing more. The one
that takes the snapshots keeps `CAP_SYS_ADMIN` and `/dev/zfs`, which a
snapshot takes, and reaches no network; a snapshot belongs to nobody, and
the program it runs makes no dataset. It and the unit that lets go what a
run cut short left say so in their units (`X-AtomosLeavesNothing=`), as a
user of the moment that reaches ZFS must; and the unit module refuses one
whose commands make a dataset whatever it says, which holds of them by
construction: making the check's dataset is `stage-a-restore-check`, a
program of its own, run as root. restic's keeps `CAP_DAC_READ_SEARCH`, to read
everything, which is what backing up is, and nothing else: it writes no data
of the machine -- restic's cache is a cache directory of its own -- opens no
device, and is refused every call that mounts. The restore's check keeps
the powers writing owners and modes as they were takes (`CAP_CHOWN`,
`CAP_FOWNER`, `CAP_DAC_OVERRIDE`, `CAP_FSETID`), and writes only the dataset
made for it. `CAP_CHOWN` and `CAP_FOWNER` are what restic needs as an
account of its own: run by anybody but root, it takes a change of owner the
kernel refuses for one it need not make and goes on -- Debian's restic 0.18
says "not running as root, ignoring permission error" to its debug log
alone -- so without them every restored file would be the account's, said
by nothing; and once a file is another's, its mode, its times and its
extended attributes are the owner's to set. The restore itself keeps `CAP_SYS_ADMIN` beside those, for the
extended attributes of the system's namespaces; nothing starts it but a
person.

**The run holds itself to what it read.** It refuses to run where its
bounding set holds the power to administer the system; it reads back what is
mounted at each dataset's place and refuses unless it is that dataset's
snapshot, read-only; and it refuses a backup restic made that names more
than the snapshots' place. The check refuses to restore where what is
mounted is not the dataset made for it.

## Tests

**Mechanism (L1).** `crates/atomos-modules/tests/backup.rs`: the settings, the
host key under the port it is reached on, the pool's datasets, the keyring's
two lines and no other; the split -- the snapshot unit's program, release,
capability, device and no network, each snapshot's mount bound to it, and
restic's unit with its credentials, the mounts it requires, reading alone,
no device and `@mount` refused -- the timer's interval, the release as the
machine starts, the restore's writable datasets, and the check split the
same way; a class's repository, named in the settings as its device is
before boot and filled by both programs before they use it; and where a TPM
opens the vault, none of it. The restore's account made through the account
module, and the built image held to the audit of who its services run as
-- every unit the keyring gives a credential to unable to ask it again as
root, which a restore given back to root breaks. A pool's datasets said
otherwise than the planner says them are refused
(`crates/atomos-modules/tests/build.rs`).

**The programs, run** (`crates/atomos-modules/src/backup.rs`, beside them):
each under a stand-in machine -- `zfs` and `restic` that keep what they did
in files, and a mount table written as systemd mounts -- every dataset
snapshotted by one call, a leftover let go first; restic given the
snapshots' place alone, and the run touching no dataset; a run holding the
power to administer the system, a place with nothing or the live dataset
mounted, a backup of another place, none made, a list of none, an unknown
word, each refused; the making of the snapshots or of the check's dataset
cut short at every change, after which the release and the next start leave
nothing; a snapshot held busy tried again; a restore's check that holds,
and one refused where its dataset is not mounted, for a path more than the
backup lists and for a damaged repository; and a restore into each
dataset's place.

**Derived claims**, per pool that holds a dataset:
`backup:scheduled/<pool>`, the timer active on the interval written
(`TimersCalendar`, as systemd normalises it), broken by stopping it;
`backup:ran/<pool>`, a backup started and run to its end under its
confinement, broken by a drop-in that makes it fail;
`backup:released/<pool>`, a run and, once the snapshot unit has stopped,
no snapshot of the backup's on the pool and nothing mounted at its places,
broken by a drop-in that takes the snapshot unit's release away;
`backup:from_snapshots/<pool>`, the run's own word, in the journal of that
run, that it read the snapshots alone, broken by a drop-in that binds the
live dataset where its snapshot belongs; `backup:unprivileged/<pool>`,
restic's unit keeping no `CAP_SYS_ADMIN`, no `/dev/zfs` and no call of
`@mount`, as systemd reads it, and its run, broken by a drop-in that gives
it `CAP_SYS_ADMIN` and `@mount`;
`backup:restorable/<pool>`, the newest backup restored beside the pool and
checked, broken by a drop-in that makes it fail; `backup:restorer/<pool>`,
both units that restore it running as `atomos-restore`, as systemd reads
them, and the account one with no home and no shell, broken by a drop-in
that gives the restore back to root; `backup:key/<pool>` and
`backup:repository/<pool>`, each credential given by the keyring, as it says
in this boot's journal. Once: `backup:target` and `backup:host_key`, what
the settings and `known_hosts` say -- each said of its line in the project
file, the target's address and its host key, where the target declares
them. Where PostgreSQL runs, `backup:checkpointed`, systemd's word that this
boot's checkpoint finished, and `backup:postgres_whole`, its write-ahead log
in its data directory and no tablespace of its own. Where the vault does not
open at boot, each is said to be not built.

**Scenario (L3–L4).** `a_virtual_machine_backs_its_pool_up_to_an_sftp_target`:
the test runs `sshd` on the host, as its own account, on a port of the
loopback, with a host key and a client key it makes; the project names it as
the target at QEMU's address for the host; the machine's vault holds the
client key and a repository key, and the hypervisor hands it the vault's
passphrase. The machine boots, every claim holds, the backup ran when its claim
asked and not before, the run said what the repository holds, and on the host
the machine's repository is restic's -- its `config` and a snapshot. What it
cost: [measurement 0080](../measurements/0080-the-first-backup.md).
`a_backup_taken_while_a_service_writes_holds_its_datasets_at_one_moment`
(M19.6): a ledger written to two datasets, a line to the one and then to the
other, while the pool is backed up; read back on the host by restic, the
newest backup names the snapshots' place alone and holds both ledgers as at
one moment -- each without a gap, the first at most a line ahead.
`a_restore_of_the_newest_backup_is_checked_and_a_damaged_backup_fails_it`
(M19.6): a file of known content and its hash backed up, the restore's check
holding on the machine and the file restored on the host as it was kept;
then every pack damaged on the target, and the check asked again fails.

**And through `atomos test`**
(`atomos_test_plays_a_backup_and_its_restore_through_the_world_s_target`):
the prober stands for the target ([the world's backup target](../boot/testd.md#the-worlds-backup-target)),
the machine backs its pool up there and restores it beside itself, and the
breaking run breaks each claim and mends it.

## Pitfalls

**A snapshot is the dataset as it was at that moment**: what a service had
not written out is not in it, as after a power cut. PostgreSQL is told to
write out what it holds first -- `atomos-backup-checkpoint.service`, a
`CHECKPOINT` as its superuser over the socket, which the databases' pool's
backup wants and waits for -- and recovers the rest from its write-ahead log
as it starts, as after a power cut. Wanted, not required: a server that does
not answer leaves a power cut's snapshot, which is better than none.

**The first run makes the repository**: a target that already has one under
the machine's name, made with another key, refuses the run.

**An address in the machine's `backup.to` is refused**, at its line -- as a
machine's file wrote it before every machine was one of a project (Q-271);
a `host_key` beside it is no field of a machine's file at all. It is not translated: the target it
would become is a declaration of the project's, under a name the machine's
file does not have, and a file only refers to what the project declares.
Declare the target once in the project's `backups` -- `name`, `url`,
`host_key` -- and name it here:

```yaml refused backup.to
# archive.atomos.yaml
backup:
  to: sftp://restic@nas.example.com/srv/restic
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
    url: sftp://restic@nas.example.com/srv/restic
    host_key: ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleOnlyNotAKeyAtAll
```

The machine's file names it; atomos makes its two keys and keeps them in the
vault, `backup_login_files` and `backup_repository_files`:

```text
backup:
  to: nas
```

## See also

- [the backup](../planning/backup.md) — the plan, step by step
- [`storage`](storage.md) — the pools and their datasets
- [the keyring](../boot/atomos-keyring.md) — who gives the keys
