# below-image-minimum

**The machine falls short of its image's minimum.** · Category: the
hardware · Kind: [refused](README.md#four-kinds) -- an error, never
acknowledged.

## What it says

The machine has less than its image needs at the minimum in one dimension
-- memory, processors, a capability, disks or network ports ([the
requirements](../requirements.md), [decision
0099](../decisions/0099-hardware-requirements-per-image.md)). `atomos
doctor --image` says it once for each shortfall, with what the image needs
and what the machine has, and exits with 4:

```text
error[below-image-minimum]: memory: 2048 MiB at the minimum, and the machine has 1024 MiB
```

Where the disks or the network ports fall short and the running system has
no driver for a storage or an Ethernet controller of the machine, the
shortfall names the controller as the likely reason: what the kernel does
not drive, it does not show (M8.46):

```text
error[below-image-minimum]: disks: 2 disks of 30.0 GB, 20.0 GB at the minimum, and the machine has 1 disk of 20.0 GB, and likely more behind the storage controller 1000:0097 at PCI 0000:03:00.0, which the running system has no driver for, so the disks behind it are not seen
```

A socket a network is bound to by its PCI slot, `pci-0000:04:00.0`, whose
Ethernet controller the image has no driver for, is short of the minimum's
ports as well: the network bound to it cannot come up. The installer holds
the sockets the machine's settings name to it, and `atomos doctor --image`
those the configuration names, which the build's record carries
(`hardware_configuration.sockets`); either judges them only where the image
runs, whose drivers are then the ones read, and says them as not judged
where another system runs.

It is raised where the machine's hardware is known -- `atomos install`
before it writes anything, `atomos doctor`, and the machine before an
update is written -- never by a build, which knows no machine's hardware.

## Why it is refused

Below its minimum the image does not run: the processor lacks an
instruction its programs are built for, the memory does not hold what
starts, there is no TPM to seal the vault to. The installer refuses the
machine rather than write a system that cannot start. An update is
refused only for a shortfall it adds -- a new version that needs more than
the one the machine runs -- never for one the running version already
proves the machine carries, so that a reader that misreads can never hold
a machine back from the update that fixes the reader.

## What to do

Give the machine what the image needs -- more memory, a processor of the
level named, the capability switched on in the firmware's setup where it
is there and off -- or build the image for hardware the machine is, with
a smaller minimum. What falls short of the *recommended* level alone is no
error: it is a held finding of its own, `below-recommended-memory` and its
siblings, acknowledged with a reason.
