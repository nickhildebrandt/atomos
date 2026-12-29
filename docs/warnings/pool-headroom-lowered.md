# pool-headroom-lowered

**A pool keeps a written share of itself free, not its medium's.** · Category:
reliability · Kind: [held until acknowledged](README.md#four-kinds) --
[acknowledged in the configuration](README.md#acknowledging-a-finding),
naming the pool as its subject.

## What it says

A pool writes `headroom`: the share of itself it keeps free of every
dataset, in place of the one atomos reads of its medium -- a tenth of a
pool of rotational disks and a twentieth of one of flash
([storage](../modules/storage.md#the-headroom)). Below a tenth it keeps
less than a rotational disk's standard; on flash, a share above a
twentieth keeps more than its standard, and one below it less. It is
said once for each such pool, naming the share written and both of the
media's.

## Where it is raised

On every pool that writes `headroom`, on every machine: a weakening of
atomos's standard is held until it is acknowledged, whatever the machine
does ([Q-509](../QUESTIONS.md#settled), the storage design's C4). A share of
a tenth or more is turned away instead: a machine's file knows its disks'
count and not their medium, so the standard written is the most a medium
keeps, and more would freeze a share while the standard moves on.

## Why it is held

The headroom is the owner's (Q-509), as OpenZFS, TrueNAS and Oracle advise:
OpenZFS asks for more than a tenth of a pool free, and its allocator turns
to a slow best fit once a metaslab is down to about four per cent, so a
pool fuller than that writes slower; and copy-on-write needs room even to
delete, so a pool its datasets filled and its snapshots hold is let out
by the room its headroom keeps, which the room watch names last, after
the snapshots its backup sent and more disks, with the command that gives
it back. A pool written to keep a share of its own is a decision someone
makes for room, and says why.

## What to do

Take `headroom` out, for the standard, which atomos keeps current as it
learns. Where the pool keeps less on purpose -- a large pool of flash whose
twentieth is more than its data will ever need free, a machine whose data
a backup holds -- acknowledge it with that reason, naming the pool:

```yaml
pools:
  - name: data
    disks: 3
    headroom: 2%
acknowledge:
  - warning: pool-headroom-lowered
    subject: data
    because: 40 TB of archive written once; 800 GB kept free is room enough
```
