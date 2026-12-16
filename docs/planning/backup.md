# Backup

> **Superseded 2026-12-14** by [Q-454](../QUESTIONS.md#settled): restic is
> dropped for ZFS raw sends pulled by a hub that holds no key
> ([decision 0058](../decisions/0058-the-backup-role.md), roadmap M10).
> This decomposition records the restic design built under V6; its code,
> tests and the test world's SFTP target are removed (2026-12-15), and what
> replaces it is [the `backup` module](../modules/backup.md).

2 November 2026 · decomposition, built a step at a time · V6

The owner's answer (round 15, [decided](decided.md#backup)): **restic from
Debian 13**, backing up from a **read-only btrfs snapshot** with nothing
stopped; PostgreSQL's data, its write-ahead log and every tablespace in one
subvolume, **checked at build time**, a `CHECKPOINT` before the snapshot and
no `pg_dump`; **any SFTP target**, and **a second atomos machine** through
`restic-rest-server --append-only` behind Caddy on 443; **certificates
only**, every key from the vault; the interval per pool or once for all;
**pruning apart**, with credentials of its own, never from the host that
backs up; each run logging the repository's size and its number of
snapshots, an unexpected shrink an alarm; **restoring files**, the pool's
layout rebuilt from the configuration; and **a backup and a restore played
through whole** in `atomos test`. This page is the cut, and what each step
costs where round 15's 3.4 asks that it be said before it is built.

What Debian 13 has, checked: `restic` 0.18.0 (24 MB installed) and
`restic-rest-server` 0.13.0 (12 MB). restic's SFTP backend runs the `ssh`
client, so a machine that backs up to SFTP carries `openssh-client`. restic
encrypts its repository with a key it derives from a password: that is the
repository's, a secret from the vault like any other, and not a way in --
what reaches the target is a certificate or a key (round 15).

## The steps

### 1. The configuration

**Built**, as Q-297 recommends. Where a project backs up, named once in its project file, and on each
machine that it backs up there, in its own -- proposed as
[Q-297](../QUESTIONS.md#settled)
recommends, and built so unless the owner answers otherwise:

```text
# atomos.project.yaml
backups:
  - name: nas
    url: sftp://restic@nas.example.com/srv/restic
    host_key: ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleOnlyNotAKey
```

```text
# gw01.atomos.yaml
backup:
  to: nas
  every: 1d
```

The login key and the repository's key, `login_key` and `repository_key`,
are vault references where written; unwritten, atomos makes each and keeps it
in the vault as `backup_login_<machine>` and `backup_repository_<machine>`,
and never renews the repository's. `to` may instead name a machine of the project that serves the REST target,
reached with a client certificate from the instance's CA, and needs no entry
beyond its name. `every` once for all pools, or per pool beside the pool. The
check step refuses a target nothing names, an address or a host key in a
machine's `backup` -- the target's, declared in the project (Q-271) -- a key
not from the vault, and a host key that is not one.

**Cost:** none on the machine.

### 2. The snapshot and the run

**Built** ([`backup`](../modules/backup.md); [measurement 0080](../measurements/0080-the-first-backup.md)),
where the vault opens at boot. Per pool, `atomos-backup-<pool>`: each subvolume snapshotted read-only into a
directory of atomos's on the pool's top level -- outside every subvolume, so
nothing backed up contains its own snapshot -- restic run over the snapshots,
the snapshots deleted after; nothing stopped. Its timer per the `every`.
Claimed: the timer active, and a backup run to its end into the test world's
target. **Changed with the pools to ZFS** (M19.6, [decision
0054](../decisions/0054-zfs-the-one-filesystem.md)): every dataset of the
pool snapshotted by one `zfs snapshot`, at one moment, by a unit that
reaches no network; each snapshot mounted read-only by systemd at
`/run/atomos-backup/<pool>/<dataset>`, and restic run over those places
alone by a unit that holds no power over the pool; the snapshots let go as
nothing needs them any more, by the next run and as the machine starts.
Claimed besides: no snapshot left after a run, the run read the snapshots
alone, and restic's unit can neither administer the system nor mount. **Cost (3.4):** `restic` on every machine with a `backup` block, 24
MB; a snapshot costs nothing until the dataset changes; restic reads only
what changed since the last run, and compresses and encrypts what it sends --
a processor's minutes on the first run of a large pool, seconds after.

### 3. PostgreSQL

**Removed 2026-12-16** (owner, voice) with the native PostgreSQL module:
PostgreSQL runs only through CloudNativePG in k3s (Q-362, roadmap M5.9),
whose backup is its own. The record of what was built follows.

**Built** ([`backup`](../modules/backup.md)). In atomos the condition holds by
construction: a machine that backs up has a pool, PostgreSQL keeps its
databases in a dataset of their own on the first one, and the schema has no
field that puts the write-ahead log or a tablespace elsewhere -- so the build
cannot make a machine that breaks it, and the running server is asked
(`backup:postgres_whole`). The `CHECKPOINT` is a oneshot as the server's
superuser over the socket, which the databases' pool's backup wants and waits
for (`backup:checkpointed`). The build refuses a machine whose PostgreSQL keeps its write-ahead log or a
tablespace outside its data's dataset; before the snapshot a `CHECKPOINT`,
which blocks nothing. The snapshot is the state after a power cut, which
PostgreSQL recovers from at its start. Claimed with step 2's restore.

### 4. The targets

How the atomos target keeps each machine to its own repository is asked:
[Q-298](../QUESTIONS.md#settled).

SFTP: the host key pinned from the configuration, the key from the vault.
The atomos target: `restic-rest-server --append-only` on a machine that
serves it, behind Caddy on 443, each machine reaching it with its client
certificate and reaching its own repository alone. **Cost:** 12 MB on the
target machine, and its disk.

### 5. Pruning apart

Who prunes, with what key, and what an unexpected shrink is, is asked:
[Q-299](../QUESTIONS.md#settled).

`restic forget --prune` run by the target machine, or a machine the project
names for it, with credentials of its own; never by the machine that backs
up, whose credentials cannot delete. After every backup and every prune the
repository's size and its number of snapshots in the journal; one that
shrank without a prune, at the critical level, and claimed.

### 6. Restoring

Where a restore runs, and what it waits for, is asked:
[Q-300](../QUESTIONS.md#settled).
**Built as it recommends** ([`backup`](../modules/backup.md)): a unit per pool
on the machine, which the operator or the installer starts, and its check,
which restores beside the pool, verifies every file, and is claimed. On ZFS
(M19.6) the check restores into a dataset of its own encrypted with a key of
the moment, checks the repository first, and holds the paths restored to
the paths the backup lists.

`atomos restore`: the pool's layout made from the configuration, as the
installer makes it, and each dataset's files restored into it from the
snapshot named, or the newest.

### 7. The test

**Built, and removed with restic (2026-12-15)**: the prober stood for the
target, and `atomos test` played a backup and a restore through it.

`atomos test` plays it through whole: an SFTP target in the test world, a
backup of the machine's pools, a restore of them into a pool made empty, and
every claim asked again.
