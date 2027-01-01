# data-without-backup

**The machine keeps data, and nothing backs it up.** · Category: reliability
· Kind: [held until acknowledged](README.md#four-kinds) -- [acknowledged in
the configuration](README.md#acknowledging-a-finding).

## What it says

The machine keeps data on a pool, and no hub of its site pulls it. A site's
hub is the machine with a pool that `holds: [backups]`: it pulls every single
machine of its site that has a pool ([`backup`](../modules/backup.md),
[decision 0058](../decisions/0058-the-backup-role.md), Q-454). It is raised
where no other machine of the machine's site has such a pool, and the
machine is not the hub itself -- and on every class (`instances: many`)
with a pool, hub or none: a hub pulls a machine at its fixed address, and a
class's devices have none, so no hub ever pulls them. Nothing else copies a
device's pools either, and the class's finding says what that means: a
device lost takes what they hold, a person's home too where a pool holds
one, each such home named by its path.

## Why it is held

A lost disk, a theft, a deletion by mistake or ransomware take what the pool
keeps for good. Redundancy is no backup: a mirror copies a deletion or an
encryption to its second disk in the same instant, and goes with the machine
when the machine goes. Only a copy elsewhere, taken at moments and kept
apart from the machine, brings the data back --
[`pool-without-integrity`](pool-without-integrity.md) is about the one
missing copy, this finding about the other, each with its own remedy.

## What to do

Give the site a hub: a machine of the site with a pool that `holds:
backups`, which then pulls this one -- every pool of a machine it pulls
encrypted:

```yaml
# the hub: a machine of the same site
pools:
  - name: backups
    disks: 2
    holds: [backups]
```

A class's devices are never pulled, and nothing holds a copy of their
pools: what a device's pool keeps lives on that device alone.

Where what the pool keeps is kept elsewhere as well, or is made again,
acknowledge the warning in its file with that reason:

```yaml
acknowledge:
  - warning: data-without-backup
    digest: <the digest its refusal says>
    because: the pool holds the build cache alone, which every build makes again
```
