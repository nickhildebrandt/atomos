# hardware-selection-not-detected

**The hardware selection was not detected on the machine that installs it.**
· Category: the hardware · Kind: [operational](README.md#four-kinds) --
recorded and shown, never acknowledged: it is about one installation, which
nothing in the configuration can answer for.

## What it says

`atomos install` wrote disks for a machine that is not the one it runs on,
or whose settings name sockets this machine does not have, and says why: a
disk the build PC carries to the machine -- one anybody can take out, a
file, or `--for-another-machine` -- and each socket the settings name that
is not here. It is raised once, before anything is written
([decision 0133](../decisions/0133-the-installer-lays-out-the-disk-s-own-sectors.md)).

## Why it warns

The settings file is the hardware selection: which socket each network is
on, by its hardware address or its PCI slot, and which disk each pool is
made of, by its serial ([the installer](../planning/the-installer.md)). It is
the configured machine's. Installed on the machine itself, the installer
finds each disk by its serial and holds the machine's hardware to what the
image needs ([decision 0099](../decisions/0099-hardware-requirements-per-image.md));
installed from the build PC onto a disk it carries to the machine, nothing of
that was detected on the machine that will run it. A network bound to a
socket the machine does not have does not come up, and a disk that is not
the one the settings name is not the pool's.

## What to do

Before the disks go into the machine and it first starts, check on the
machine:

1. that each socket the settings name is there -- the hardware address on
   the port, or the PCI slot the card is in -- and is the one cabled to that
   network;
2. that each pool's disk is the one its serial names, in the machine;
3. that the machine carries the image: `atomos doctor` on it says so, and
   its updates refuse what it cannot carry.

To have the selection detected rather than trusted, install on the machine
itself. The warning is never acknowledged: it says what one installation
did not check, and goes once the installation is made where the hardware is.
