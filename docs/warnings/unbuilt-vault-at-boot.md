# unbuilt-vault-at-boot

**The vault is not opened at boot.** · Category: not built yet · Kind: [held
until acknowledged](README.md#four-kinds) -- [acknowledged in the
configuration](README.md#acknowledging-a-finding).

## What it says

The configuration references secrets in a vault that a TPM opens at boot.

## Why it is held

A TPM opens what the installer seals to it, and the installer is not built:
the vault is not opened, and nothing that needs a secret from it has one.
On a machine that serves a network, the internal CA's root its clock is
certified from is one of them (Q-263): it is the vault's either way, and
until the vault opens the clock is served over plain NTP, not NTS.

## What to do

Acknowledge it while the installer is not built, or open the vault with a
passphrase, or from the hypervisor on a virtual machine.
