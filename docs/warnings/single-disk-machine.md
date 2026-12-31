# single-disk-machine

**The machine may be one disk: losing it loses the machine and what it
keeps.** · Category: reliability · Kind: [held until
acknowledged](README.md#four-kinds) -- [acknowledged in the
configuration](README.md#acknowledging-a-finding), with no subject.

## What it says

The image writes `boot.disks: 1`, and its pools fit that one disk: none,
or one pool of one disk. Its boot set's weakening and its pool's are then
one fact (the storage design's §3.1): the one disk failing takes the
machine down and what it keeps with it, and a block that rots on it is
read as an error and not repaired. Where the risk analysis would require
the machine redundant -- or its pool, a database on it among the reasons --
its text ends with those reasons, and its impact is high, as the pool's own
finding's is; where nothing requires it -- a machine that provides nothing
-- low (the storage design's §3.1). Its facts name the pool on the disk, or that there is none:
an acknowledgement of a machine of no pool answers nothing once a pool is
put on its disk, and the digest in the example below is that of the pool
`data`.

## Where it is raised

On every machine that writes `boot.disks: 1` and whose pools fit one disk.
It is said once, in the place of
[`boot-without-redundancy`](boot-without-redundancy.md) and of its pool's
[`pool-without-integrity`](pool-without-integrity.md): one acknowledgement
for the one disk.

## Why it is held

A machine of one disk keeps nothing twice: neither the system that starts
it nor the data it holds. Where that is right -- a laptop with one slot for
a disk, whose data its site's hub backs up -- someone says so, once.

## What to do

Give the machine a second disk and take `boot` out, for mirrored boot and
a mirrored pool. Where one disk is right, acknowledge it with that reason:

```yaml
boot:
  disks: 1
pools:
  - name: data
    disks: 1
acknowledge:
  - warning: single-disk-machine
    digest: 3cde5c7336e674cac79d6e668357cf272a1a7f1659e48024d3dba95a40fe973f
    because: the laptop has one M.2 slot; its data is backed up to the site's hub
```
