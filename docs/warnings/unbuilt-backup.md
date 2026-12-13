# unbuilt-backup

**The machine is not backed up yet.** · Category: not built yet ·
Acknowledgeable: Yes, with a reason — [acknowledging a
warning](README.md#acknowledging-a-warning).

## What it says

The configuration names where the machine's pools are backed up -- and its
vault is opened by a TPM, which only the installer seals.

## Why it warns

The backup is given its keys by the keyring, which opens the vault at boot
([`backup`](../modules/backup.md)); a vault a TPM opens is not opened until the
installer seals it to the machine, and the installer is not built. So nothing
of the backup is written, and a file that says the machine is backed up, and
a machine that is not, is a decision made silently unless it is said.

## What to do

Acknowledge it while the installer is not built, and back the machine up some
other way meanwhile -- or open the vault at boot by its passphrase or its
hypervisor.
