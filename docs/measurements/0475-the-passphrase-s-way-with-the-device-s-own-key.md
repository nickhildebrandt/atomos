# 0475 -- The passphrase's way with the device's own key

**Date:** 2026-12-27
**Question:** Where a passphrase opens the vault, a start used to derive the
image's unlock key from the passphrase by Argon2id once, open the vault the
image carries with it and derive the early key from that key. Now every
device keeps its own key K, wrapped on the ESP under a key HKDF-derived from
the image's unlock key, and the vault's master key wrapped under K
(D-20261224-0120; [decision
0258](../decisions/0258-the-vault-sealed-to-the-tpm-at-installation.md) as
amended 2026-12-27). Does the device's key make a start slower?
**Answer:** **No measurable difference: the median of 11 rounds was
288.6 ms before and 287.1 ms after, at the default cost on one processor.**
The one Argon2id derivation is the start's work on both ways. What the device's key adds is
two AES-256-GCM-SIV openings of 32 bytes and three HKDF-SHA256 expansions.
That is microseconds (measurement 0241 timed the opening by the unlock key
at 24 to 38 µs), well inside the spread of the derivation itself (from 282
to 298 ms here). This is a bound inferred from the derivations, not a timed
boot: nothing else on the boot path changed.

---

## Input

`what_the_passphrase_s_way_costs_on_the_device` in
`crates/atomos-vault/tests/vault.rs`, added by this block. It makes a vault at
`Cost::DEFAULT` (`m=131072, t=3, p=4`), writes it, and installs one device by
the passphrase's way (its key wrap and master wrap, read back from what the
installation writes). It then runs 11 rounds, each with these two in turn:

- **before**: `Vault::open` by the passphrase and `Vault::early_key`. That is
  one Argon2id derivation of the image's unlock key at the header's cost,
  the master key unwrapped, and the early key derived from the image's key.
  This is what a start the passphrase opened spent before this block.
- **after**: `Vault::open_on_device_by_passphrase` by the same passphrase and
  `Vault::early_key`. That is the same one derivation, the device's key wrap
  opened with a key derived from the image's key, the master wrap opened
  with the device's key, the vault's seal checked, and the early key derived
  from the device's key. This is what such a start spends now.

Each round asserts that the two early keys differ: the device's key, not the
image's, gives the early key.

## Hardware

`atomos-build12`: AMD EPYC 9V45, 64 vCPUs, 251 GiB, Linux
6.12.122+deb13-cloud-amd64. Other lanes ran there too: the load per core was
1.19 at the start and 2.31 at the end.

## Method

`taskset -c 0 cargo test --release --locked -p atomos-vault --test vault
what_the_passphrase_s_way_costs_on_the_device -- --ignored --nocapture`,
once, on atomos-build12 from the root of the block's tree. The run was
pinned to one processor, as a machine of one vCPU (the acceptance tests'
default) runs it. (Its log, 9,402 bytes, SHA-256
`1a6bba920fcac6a1faf76767e3761090081cfd4920b7ffe5c0493543f9fa00fd`, is
not in the repository.)

## Raw numbers

| Round | Before | After |
| ---: | ---: | ---: |
| 1 | 291.5 ms | 288.4 ms |
| 2 | 287.0 ms | 295.3 ms |
| 3 | 289.8 ms | 287.1 ms |
| 4 | 289.4 ms | 298.4 ms |
| 5 | 296.7 ms | 284.0 ms |
| 6 | 288.6 ms | 286.4 ms |
| 7 | 284.8 ms | 282.7 ms |
| 8 | 286.4 ms | 282.9 ms |
| 9 | 282.4 ms | 287.5 ms |
| 10 | 294.4 ms | 288.7 ms |
| 11 | 287.7 ms | 286.5 ms |
| **Median** | **288.6 ms** | **287.1 ms** |

## What it means

- **The device's own key costs a start nothing it can tell.** The medians
  differ by 1.5 ms, less than the derivation's own spread from round to round
  (14 ms before, 16 ms after). A start the passphrase opens still derives
  once. The early unit hands the keyring the device's key, as it handed the
  image's before, so the keyring derives nothing again.
- **Where it would show:** only Argon2id's cost changes a start's time, and
  the header sets that cost. The key wrap adds nothing that grows with the
  cost.
