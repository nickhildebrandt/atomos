# disk-of-another-machine

**A disk the settings name holds another machine's atomos installation.**
· Category: the hardware · Kind: [refused](README.md#four-kinds) -- an
error, never acknowledged.

## What it says

atomos Setup, started from the project's medium by the entry of one
machine, found among the disks that machine's settings name one that holds
the atomos installation of another machine: an atomos table -- its ESP
holds an atomos machine's ID, or a partition is a pool's member -- whose
own GUID is not the one atomos draws for the chosen machine and the disk's
serial, whatever its settings name, another host or none (roadmap M8.50,
[atomos Setup](../modules/setup.md)). Before anything is written, and
before any disk is said to be written over, Setup refuses, naming the disk
and what it holds, ends 1 and says how to leave it:

```text
error: /dev/sda (sda: QEMU HARDDISK, 24.0 GiB, serial TEST-DISK-1), the disk TEST-DISK-1 of the pool data, holds the atomos installation of other, whose partition table atomos wrote for another machine than box: atomos Setup never writes over another machine's installation, and nothing has been written -- name box's own disks in its settings (`disk-of-another-machine`)
       Nothing more happens here: hold the power button until the machine turns off.
```

Where the disk's settings name no machine -- another class device's, or
settings damaged or gone -- it says `holds an atomos installation that
names no machine` in their place.

Setup reaches no catalogue, so the finding is said by its identifier at
the end of the error, as the installer says a hardware shortfall.

## Why it is refused

The choice of a machine in the medium's menu is the consent to write over
the disks its settings name ([decision
0133](../decisions/0133-the-installer-lays-out-the-disk-s-own-sectors.md) as
amended 2026-12-27), and the person at the machine may not be the
administrator who wrote the medium. A disk that holds another machine's
installation is that machine's system and its pools' members: writing over
it ends that machine, which no choice of this one consents to. A serial
written wrong, a disk moved between machines, or the wrong entry chosen
all meet it. Whose installation it is the table says, not the settings: a
class's device's settings name no machine, and settings may be damaged or
gone. The machine's own disk -- its table bears the GUID atomos draws for
it and the disk's serial -- is installed again; a blank disk, or one that
holds another system's partitions, is written over, named first.

## What to do

Name the chosen machine's own disks in its settings
(`EFI/atomos/<machine>/settings.yml` on the medium, written by `atomos
installer write`), or choose the entry of the machine whose installation
the disk holds. Setup never writes over another machine's installation; a
disk meant to change machines is installed by `atomos install` with the
disk attached to the build PC, which names what it writes over and asks
for the machine's name typed out ([`atomos install`](../../manual/src/concepts/how-a-machine-is-installed.md#confirmed-by-its-name)).
