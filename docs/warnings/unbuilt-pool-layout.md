# unbuilt-pool-layout

**A pool is created in one device where the table lays out several.** ·
Category: not built yet · Kind: [held until acknowledged](README.md#four-kinds)
-- [acknowledged in the configuration](README.md#acknowledging-a-finding).

## What it says

A pool's count of disks is one the decision table lays out in several
top-level devices for the number it survives
([the schema](../schema/README.md#storage-says-how-many-disks-never-which))
-- two mirrors of four solid-state disks, RAIDZ2 vdevs of six to ten
rotational disks from twelve, of six to eight solid-state ones from nine,
dRAID from 48 -- and the machine creates it in one: a mirror of every disk,
or one RAIDZ of all of them. It is said once, at the first such pool's
`disks`.

## Why it is held

The installation's plan reads each disk's medium and lays the widths out
(zfs-tuning §4.1; roadmap M19.17, the plan, and M19.18, creating its
layouts). Until it does, a pool of these counts is created wider than the
table allows -- a resilver reads every member of one wide RAIDZ, and a
database on four disks written to survive one gets RAIDZ1 rather than two
mirrors. A pool keeps the layout it is created with: the plan built later
does not lay an existing pool out again.

## What to do

Acknowledge it, once in the machine's file, where the pool may stay as it
is created: a test machine, a pool a later installation creates again.
Or keep the pool to a count the table lays out in one device -- one to
three disks, or five to eight -- until the plan is built.

```yaml
acknowledge:
  - warning: unbuilt-pool-layout
    because: the test pool is created again once the plan lays its widths out
```
