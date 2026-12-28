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
level named, the capability switched on in the firmware settings where it
is there and off -- or build the image for hardware the machine is, with
a smaller minimum. What falls short of the *recommended* level alone is no
error: it is a held finding of its own, `below-recommended-memory` and its
siblings, acknowledged with a reason.
