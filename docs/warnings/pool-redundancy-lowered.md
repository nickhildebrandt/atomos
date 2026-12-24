# pool-redundancy-lowered

**A pool survives fewer failed disks than the standard.** · Category:
reliability · Kind: [held until acknowledged](README.md#four-kinds) --
[acknowledged in the configuration](README.md#acknowledging-a-finding),
naming the pool as its subject.

## What it says

A pool writes `survives` below the number the decision table gives its
count of disks ([the schema](../schema/README.md#storage-says-how-many-disks-never-which)): how many of its
disks it may lose and keep its data. It is said once for each such pool,
naming the layout it gets -- a stripe, a mirror, a RAIDZ of that parity --
and the table's number, for each medium its disks may be where the medium
decides: four disks are RAIDZ2 on rotational disks and two mirrors on
solid-state ones. Where the risk analysis would require the pool to be
redundant -- what others depend on the machine for, its site's backups, a
dataset of it that holds a database once `holds` is built (M19.20) -- its
text ends with those reasons.

## Where it is raised

On every pool that writes `survives` below the table, on every machine: a
weakening of atomos's standard is held until it is acknowledged, whatever
the machine does (Q-509, the storage design's C4, Q-479). A pool of one disk
survives nothing by the table itself and raises
[`pool-without-integrity`](pool-without-integrity.md) instead, where the
risk analysis requires it redundant.

## Why it is held

The table is the owner's (Q-509): a three-way mirror at three disks, RAIDZ2
from four rotational disks, as TrueNAS, Klara, Oracle and OpenZFS advise.
A resilver of a large rotational disk takes a day or more, and a second
disk failing in that time -- likelier then, as the rebuild reads every
other disk whole -- loses every dataset of a pool that survives one. A pool
written to survive fewer is a decision someone makes for room or for
speed, and says why.

## What to do

Take `survives` out, for the standard, which atomos keeps current as it
learns. Where the pool is lowered on purpose -- mirrors for a database's
speed, once the installation's plan lays them out (M19.18; `validate`
refuses a layout of several top-level devices until then), room on a small
machine whose data a backup holds -- acknowledge it with that reason,
naming the pool:

```yaml
pools:
  - name: data
    disks: 5
    survives: 1
acknowledge:
  - warning: pool-redundancy-lowered
    subject: data
    because: a second pool and the site's hub keep its copies; room for the archive
```
