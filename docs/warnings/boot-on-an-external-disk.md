# boot-on-an-external-disk

**A copy of the boot region may be on a disk anybody can take out.** ·
Category: the hardware · Kind: [held until acknowledged](README.md#four-kinds)
-- [acknowledged in the configuration](README.md#acknowledging-a-finding), the
machine's file; `atomos install` and atomos Setup write nothing until it is.

## What it says

A disk the settings name in `boot` is one anybody can put in or take out --
USB, an MMC or SD card, Thunderbolt, FireWire, a disk the kernel calls
removable -- as the machine that installs it finds it. It is raised where the
installation knows what carries each disk: by `atomos install` and atomos
Setup before they write anything, never by a build, which knows no machine's
disks.

## Why it is held

The boot set's disks carry the ESP and both slots, which the machine starts
from (Q-508, [decision 0003](../decisions/0003-esp-on-every-pool-disk.md) as
amended, the storage design's §3.4). On a disk that can be taken out, two
things are open to whoever stands at the machine:

- **The start carried away.** The disk is taken out in a second, and the
  machine does not start without it -- whatever its other disks hold.
- **Its ESP written elsewhere.** The ESP is a disk's own, and nothing signs
  what it holds beside the UKI -- the machine's settings, the list of its
  pools' members: whoever takes the disk out writes them on any computer and
  puts it back.

A disk of the boot set that carries nothing else is never admitted there,
acknowledged or not: the installer refuses it. Only a disk that carries a
member of a pool whose configuration says `external: true` -- a machine whose
pool is on a stick or a card by design, which
[`pool-on-external-disks`](pool-on-external-disks.md) acknowledges -- may
carry a copy of the boot region too, where this acknowledgement says why the
machine starts from it.

## What to do

Name a disk fixed in the machine in the settings' `boot`. Where the machine
starts from its external pool's disk on purpose -- a mini PC whose only disk
is an SD card -- acknowledge the warning with the reason:

```yaml
acknowledge:
  - warning: boot-on-an-external-disk
    because: the mini PC has one disk, an SD card, and stands in a locked rack
```

The image declares the acknowledgement to its installation
(`/usr/lib/atomos/installation`, [the Setup module](../modules/setup.md)),
and the build's record carries its reason with the hardware's.
