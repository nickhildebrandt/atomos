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

**Where the vault opens at boot alone**: the keyring gives each pool's unit
its two keys as it starts (decision 0033), and nothing else would. Where a TPM
opens the vault -- not until the installer seals it -- nothing of the backup is
written, the claims say it is not built, and `unbuilt-backup` warns.

## Parameters

[`backup`](../schema/README.md) on the machine, naming a target of the
project's `backups` or, in a machine's file without a project, an SFTP address
and its host key ([Q-297](../QUESTIONS.md#q-297--how-a-backup-is-written-in-the-configuration)):

| Field | What it decides here |
| --- | --- |
| `to` | Where: `/etc/atomos/backup/settings` names the account, the host, the port and the directory, and the machine's repository is the directory's `<machine>` |
| `host_key` | `/etc/atomos/backup/known_hosts`, the only host key the SSH client accepts there |
| `key`, `repository` | The vault's entries the keyring gives each pool's unit, as the credentials `key` and `repository` |
| `every` | Each pool's timer: `daily` or `weekly`, spread over an hour |

| Target | What it writes |
| --- | --- |
| `installation`, `vm`, the vault opened at boot | `restic`, `openssh-client`, the settings and the host key, `/usr/lib/atomos/backup-a-pool`, its part of the keyring's table, and per pool `atomos-backup-<pool>.service` and its timer; the storage module mounts each pool's top level at `/run/atomos-pools/<pool>` |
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
**One repository per machine** under the target's directory.

The unit runs **under the baseline as a user of the moment**, keeping of
root's power what a snapshot takes -- `CAP_SYS_ADMIN` to take one away,
`CAP_FOWNER` to take one of a subvolume a service owns -- and
`CAP_DAC_OVERRIDE`, to read everything, which is what backing up is. It may
write the pool's top level alone, where the snapshots are; restic's cache is a
cache directory of its own. The top level is mounted `nodev`, `nosuid` and
`noexec`, under `/run`.

## Tests

**Mechanism (L1).** `crates/atomos-modules/tests/backup.rs`: the settings, the
host key under the port it is reached on, the keyring's two lines and no
other, the unit's program, credentials, writable path, required mount and
capabilities, the timer's interval, the top level's mount, and the program's
snapshot and cleanup; and where a TPM opens the vault, none of it.

**Derived claims**, per pool: `backup:scheduled/<pool>`, the timer active on
the interval written (`TimersCalendar`, as systemd normalises it), broken by
stopping it; `backup:ran/<pool>`, a backup started and run to its end under
its confinement, broken by a drop-in that makes it fail; `backup:key/<pool>`
and `backup:repository/<pool>`, each credential given by the keyring, as it
says in this boot's journal. Once: `backup:target` and `backup:host_key`, what
the settings and `known_hosts` say. Where the vault does not open at boot,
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

## Pitfalls

**A snapshot is the subvolume as it was at that moment**: what a service had
not written out is not in it, as after a power cut. PostgreSQL's
`CHECKPOINT` before the snapshot is the backup's next step
([the backup](../planning/backup.md), step 3).

**The first run makes the repository**: a target that already has one under
the machine's name, made with another key, refuses the run.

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
