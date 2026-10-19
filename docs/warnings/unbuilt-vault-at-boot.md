# unbuilt-vault-at-boot

**The vault is not opened at boot.** · Category: not built yet ·
Acknowledgeable: Yes, with a reason — [acknowledging a
warning](README.md#acknowledging-a-warning).

## What it says

The configuration references secrets in a vault that a TPM opens at boot.

## Why it warns

A TPM opens what the installer seals to it, and the installer is not built:
the vault is not opened, and nothing that needs a secret from it has one.

## What to do

Acknowledge it while the installer is not built, or open the vault with a
passphrase, or from the hypervisor on a virtual machine.
