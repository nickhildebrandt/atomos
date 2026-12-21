# unbuilt-storage-pools

**An encrypted pool's keys are not loaded at boot.** · Category: not built
yet · Kind: [held until acknowledged](README.md#four-kinds) --
[acknowledged in the configuration](README.md#acknowledging-a-finding).

## What it says

The configuration declares an encrypted pool, and its vault is opened by a
TPM on an installation (`vault.unlock: tpm`, the default there).

## Why it is held

The machine creates each pool at its first start, on the disks the
installer marked as its members (Q-370, [`storage`](../modules/storage.md)).
An encrypted pool's keys are derived from the vault and given by the keyring
at boot (decision 0054), and the early key that opens the journal's and the
runtime vault's datasets is opened the way the vault is (Q-399). A vault a
TPM opens is one the installer seals to the machine, and the installer is not
built (roadmap M8.4): until then no key is loaded, nothing kept on the pool
is mounted, a service that keeps its state there does not start, and the
journal stays in memory.

## What to do

Acknowledge it while the installer does not seal the vault; or open the vault
by `passphrase`, with which every key loads at boot.
