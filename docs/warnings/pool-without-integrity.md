# pool-without-integrity

**A pool finds its checksum errors and does not repair them.** · Category:
reliability · Kind: [held until acknowledged](README.md#four-kinds) --
[acknowledged in the configuration](README.md#acknowledging-a-finding),
naming the pool as its subject.

## What it says

A pool is one disk, which survives none by the table (Q-509): ZFS checks
every block it reads against its checksum, and a pool with one copy of each
finds a block that rotted on its disk and cannot repair it. It is said once
for each such pool, naming it, and its text ends `-- and the risk analysis
requires it to be redundant: <reasons>`, naming why: what others depend on
it for, the site's backups it holds, or a dataset of it that holds a
database.

## Where it is raised

Only where the risk analysis requires the pool's redundancy: on a machine
others depend on ([the risk analysis](../schema/rules.md)). That is a machine
that

- is reached from the internet at a service of it -- WireGuard alone does
  not count;
- serves a network, and so carries others' traffic;
- hosts services; or
- holds its site's backups: a pool of it `holds: [backups]`;

and on any machine, a pool one of whose datasets `holds: database`
(zfs-tuning §10.4). On any other machine a pool of one disk raises nothing: a
machine nobody else depends on needs no mirror (Q-337), and one with a single
disk could not have one; what it keeps is answered by a backup, which
[`data-without-backup`](data-without-backup.md) asks for.

## Why it is held

Integrity is detection and repair together (§12). A pool of one disk detects
a block that changed under it and answers the read with an error: what the
block held is gone, unless a backup has it. With two disks ZFS keeps a
second good copy and mends the bad one from it, at the moment it is read and
at every scrub; and the machine keeps running when one of them fails. So a
pool of one disk on a machine others depend on says so in so many words,
and is acknowledged with a reason before anything is built. A pool of more
disks written to survive none is
[`pool-redundancy-lowered`](pool-redundancy-lowered.md)'s, one finding for
its one cause.

A virtual machine's pool is the common case: one partition on one virtual
disk, whose redundancy is the hypervisor's storage to give.

## What to do

Give the pool a second disk. Where the
pool is one disk on purpose — a virtual machine on redundant storage, a
machine whose data is all in a backup — acknowledge the warning with that
reason, naming the pool:

```yaml
acknowledge:
  - warning: pool-without-integrity
    subject: data
    digest: <the digest its refusal says>
    because: the hypervisor keeps the virtual disk on mirrored storage
```
