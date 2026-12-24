# unbuilt-pool-acceleration

**No pool is accelerated by faster disks yet.** · Category: not built yet ·
Kind: [held until acknowledged](README.md#four-kinds) -- [acknowledged in
the configuration](README.md#acknowledging-a-finding).

## What it says

A pool writes `accelerate` ([the schema](../schema/README.md#storage-says-how-many-disks-never-which)) --
a special vdev for its metadata, its synchronous writes or a read cache on
faster disks -- and nothing lays one out yet: the pool is created on its
members alone, and a machine without the faster disks `true` requires is
not refused.

## Why it is held

The installation's plan reads each disk's medium and lays auxiliary
devices out by it (zfs-tuning §4.2; roadmap M19.17, the plan, and M19.18,
creating its layouts). Until it does, the field changes nothing, and a
field accepted and not acted on is a decision made silently unless it is
said (§6a).

## What to do

Acknowledge it, once in the machine's file: the pool works without the
faster disks, slower where they would have helped. Or take `accelerate`
out until the plan is built.

```yaml
acknowledge:
  - warning: unbuilt-pool-acceleration
    because: the special vdev is laid out once the plan is built (M19.18)
```
