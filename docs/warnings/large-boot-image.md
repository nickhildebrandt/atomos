# large-boot-image

> **Going** (Q-404, [decision 0063](../decisions/0063-one-machine-type.md),
> roadmap M20.2): there is no network boot, so no UKI carries its system,
> and this warning is removed with the carried path.

**The boot image is large enough that a machine may not start it.** ·
Category: configuration sense · Acknowledgeable: Yes, with a reason —
[acknowledging a warning](README.md#acknowledging-a-warning).

## What it says

The boot image of a machine booted over the network -- the UKI, with the root
filesystem inside it -- is more than 640 MiB; or 1 GiB or more, which it says
apart.

Raised for that machine alone. Every other machine reads its system from its
slot on a disk ([decision
0061](../decisions/0061-the-system-on-partitions-of-its-own.md)), and its UKI
is a kernel, a small initramfs and a command line, about forty megabytes. A
machine booted over the network has no disk and so no slot, and its UKI
carries the system as every UKI did before (Q-404).

## Why it warns

Starting a UKI takes room in one piece, several times over, and most of it
below 4 GiB ([measurement 0089](../measurements/0089-the-memory-a-large-uki-boots-in.md)):

- The firmware keeps the image it loads below 4 GiB, and so does systemd's
  EFI stub its copy of the initrd -- on x86 it allocates below 4 GiB
  whatever memory lies above.
- The kernel's EFI stub then puts the kernel at a place it picks at random,
  and copies the initrd once more, into one piece -- above 4 GiB where the
  firmware finds none below. Where the kernel broke the one piece large
  enough, the stub says `Failed to load initrd: 0x8000000000000009` and the
  machine starts nothing: on one boot, and not on the next.

On a machine with 3 GiB below 4 GiB and little above -- 4 GiB of memory, as
QEMU lays it out and many small machines do -- a UKI of 700 MB started on
every one of ten boots and one of 850 MB failed one boot in five or more;
four times the image and the kernel have to fit. 640 MiB leaves a tenth of
those 3 GiB to spare. A machine with plenty of memory above 4 GiB starts
larger ones, since the kernel's copy goes there.

From 1 GiB on, OVMF -- the firmware `atomos test` starts its machines on,
and that of most hypervisors -- does not load the image at all
(`BdsDxe: failed to load Boot0001 ... Not Found`), whatever memory the
machine has; a real machine's firmware may refuse it too. A PE image itself
can be 4 GiB less a byte.

## What to do

Make the image smaller where it can be: fewer packages, the large data on a
pool rather than in the root filesystem. Where it has to be this large, give
the machine memory above 4 GiB -- 8 GiB or more -- start it once on the
hardware it is for, and acknowledge the warning with that reason. `atomos
test` gives an image the memory it needs ([`atomos test`](../cli.md)); an
image of 1 GiB or more it cannot start.
