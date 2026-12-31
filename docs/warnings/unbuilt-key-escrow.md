# unbuilt-key-escrow

**A backup opens with the key of the installation that made it alone.** ·
Category: not built yet · Kind: [operational](README.md#four-kinds) --
recorded and shown, never acknowledged: there is nothing to choose, so
nothing to acknowledge.

## What it says

The machine's vault opens at boot -- by its TPM, a passphrase or its
hypervisor -- and its site's hub backs it up.
Its pools' keys are derived from its installation's own key: atomos Setup
makes that key at random as it installs the machine, and no image carries it
(D-20261224-0120, [decision
0258](../decisions/0258-the-vault-sealed-to-the-tpm-at-installation.md), as
amended). A backup is a raw send of the pool, encrypted with those keys, and
nothing carries them with it until the escrow of every key is built (roadmap
M10.16, the block 47-keyescrow).

Until then a backup opens on the installation that made it, or with that
installation's key recovered from the escrow on its disk by the project's
recovery key. A machine installed anew has a key of its own, and its
backups before the new installation do not open on it; a machine lost with
its disk leaves backups that open with nothing.

Since 2026-12-27 this holds for a machine whose passphrase or hypervisor
opens its vault too: its keys are its installation's own as well, kept on
its ESP under the image's key, and a new installation of that image does
not open its backups.

## Why it warns

A backup that only its own installation opens is no answer to the loss of
that installation -- the case a backup is mostly kept for. The owner chose
keys per device over keys an image shares, as no image may carry what opens
another machine's data; the gap that leaves until the escrow is built is
said on every command that reads the machine, never left for a restore to
find.

## What to do

Nothing in the configuration ends it, and nothing acknowledges it: the
escrow of every key (M10.16) does, on every machine at once. Until then,
keep the project's recovery key where a restore after a reinstallation can
reach it, and keep the disk of an installation that is replaced until its
backups are no longer needed: its escrow there gives its key back (atomos
Setup's recovery of the vault, planned in M8.24, decision 0258).
