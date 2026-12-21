# unbuilt-backup

**The machine is not backed up yet.** · Category: not built yet · Kind:
[held until acknowledged](README.md#four-kinds) -- [acknowledged in the
configuration](README.md#acknowledging-a-finding).

## What it says

A pool of its site holds the backups, whose hub would pull the machine --
and its vault is opened by a TPM, which only the installer seals.

## Why it is held

The backup is given its keys by the keyring, which opens the vault at boot
([`backup`](../modules/backup.md)); a vault a TPM opens is not opened until the
installer seals it to the machine, and the installer is not built. So nothing
of the backup is written and the hub does not pull it, and a site whose hub
pulls every machine but this one is a decision made silently unless it is
said.

## What to do

Acknowledge it while the installer is not built, and back the machine up some
other way meanwhile -- or open the vault at boot by its passphrase or its
hypervisor.
