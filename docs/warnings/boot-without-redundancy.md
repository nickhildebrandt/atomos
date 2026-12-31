# boot-without-redundancy

**One disk carries the boot region, and the machine does not start without
it.** · Category: reliability · Kind: [held until
acknowledged](README.md#four-kinds) -- [acknowledged in the
configuration](README.md#acknowledging-a-finding), with no subject.

## What it says

The image writes `boot.disks: 1` ([the boot set](../schema/fields.md)):
one disk of the machine carries the boot region -- the ESP and both slots
with their verity -- where the standard is two, mirrored boot (Q-508;
decisions 0003 and 0061 as amended 2026-12-20). Where the risk analysis
would require the machine redundant -- what others depend on it for, its
site's backups -- its text ends with those reasons, and its impact is
medium; where nothing requires it -- a machine that provides nothing -- low
(the storage design's §3.1).

## Where it is raised

On every machine that writes `boot.disks: 1` and whose pools do not fit
that one disk: a second pool, or a pool of several disks, which then are
data-only disks without a boot region. A machine whose pools fit the one
disk -- none, or one pool of one disk -- raises
[`single-disk-machine`](single-disk-machine.md) instead, once for both.

## Why it is held

The machine starts from a disk of its boot set alone. With one, a failed
boot disk leaves the machine down however many disks its pools survive,
until a boot disk is put back with atomos Setup; and a data-only disk never
takes the boot region later without moving its data (the storage design's
§3.2). A weakening of atomos's standard is always said (Q-479), and held
until someone says why it is right.

## What to do

Take `boot` out, for two boot disks, which the settings then name. Where
one is right -- a spare boot disk kept on site, a machine whose pools a
second machine keeps -- acknowledge it with that reason:

```yaml
boot:
  disks: 1
acknowledge:
  - warning: boot-without-redundancy
    digest: 0fc616e9c2d89e08e401fc99a12fbd0e692175b59f742b106e4816b405336b60
    because: a spare boot SSD is kept on site; Setup puts it back in minutes
```
