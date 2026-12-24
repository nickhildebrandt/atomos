# unbuilt-dataset-properties

**A dataset's workload and properties are not set on the machine yet.** ·
Category: not built yet · Kind: [held until
acknowledged](README.md#four-kinds) -- [acknowledged in the
configuration](README.md#acknowledging-a-finding).

## What it says

A dataset writes `holds` -- what it holds, `media`, `archive`,
`database`, `vm` or `logs` -- or a `zfs` block of its own properties
([the schema](../schema/README.md#storage-says-how-many-disks-never-which)), and nothing sets them on the
machine yet: the dataset has its pool's root's properties alone.

## Why it is held

The properties per workload -- record size, compression, caching, the
log's bias -- come from one table, set where the dataset is made and held
by a claim (zfs-tuning §5.2; roadmap M19.20). Until that is built, the
fields change nothing, and a field accepted and not acted on is a
decision made silently unless it is said (§6a). The risk analysis reads
`holds: database` already: a pool that holds a database is required to be
redundant.

## What to do

Acknowledge it, once in the machine's file: the datasets work with their
pool's properties, slower or larger where the profile would have helped.

```yaml
acknowledge:
  - warning: unbuilt-dataset-properties
    because: the profiles per workload are set once M19.20 is built
```
