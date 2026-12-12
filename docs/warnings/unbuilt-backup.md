# unbuilt-backup

**The machine is not backed up yet.** · Category: not built yet ·
Acknowledgeable: Yes, with a reason — [acknowledging a
warning](README.md#acknowledging-a-warning).

## What it says

The configuration names where the machine's pools are backed up -- and
either its vault is opened by a TPM, which only the installer seals, or its
pools are ZFS's, whose snapshots the backup does not take yet.

## Why it warns

The backup is given its keys by the keyring, which opens the vault at boot
([`backup`](../modules/backup.md)); a vault a TPM opens is not opened until the
installer seals it to the machine, and the installer is not built. So nothing
of the backup is written, and a file that says the machine is backed up, and
a machine that is not, is a decision made silently unless it is said.

The backup takes btrfs's snapshots of each pool's top level, and the pools
are ZFS's ([decision 0054](../decisions/0054-zfs-the-one-filesystem.md)): its
own snapshots are roadmap M19.6. Until then nothing is backed up either, and
the backup's claims are said not to be built.

## What to do

Acknowledge it while the installer is not built, and back the machine up some
other way meanwhile -- or open the vault at boot by its passphrase or its
hypervisor.
