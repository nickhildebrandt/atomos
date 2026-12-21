# unbuilt-ssh-host-key

**The SSH host key is not kept from one boot to the next.** · Category: not
built yet · Kind: [held until acknowledged](README.md#four-kinds) --
[acknowledged in the configuration](README.md#acknowledging-a-finding).

## What it says

SSH keeps its host key in the vault, which is not opened at boot.

## Why it is held

Until the vault opens at boot, the machine makes a new host key at every boot,
and a client that knew the old one refuses it.

## What to do

Acknowledge it while the installer is not built.
