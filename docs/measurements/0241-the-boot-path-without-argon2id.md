# 0241 — The boot path without Argon2id

**Date:** 2026-12-23
**Question:** The TPM sealed the vault's 64-hex passphrase, and every start
stretched it with Argon2id: once in the keyring, to open the vault, and once
more in the early unit, to open the early key the pool kept beside it
(decision 0258, interim). Now the TPM seals the vault's unlock key K, and the
vault's wrapping key and the early key are HKDF-SHA256 of K (decision 0258,
amended 2026-12-23; roadmap M8.39). What did the boot path spend, and what
does it spend now?
**Answer:** **A bound by the derivations, not a boot timed: each Argon2id
derivation at the default cost takes 0.27 to 0.30 s of one processor and
128 MiB here; the path before spent two of them on a machine the TPM opens
whose first pool is encrypted, and one on any other machine the TPM opens.
Opening the vault with K and deriving the early key now takes 24 to 38 µs,
whatever the vault's header asks.** So the boot path to the vault opened is
shorter by at most what those derivations took -- inferred, since nothing
else on it changed, not measured as a boot. Where a passphrase is typed or
handed over, a start derives once where it derived twice.

---

## Input

`what_the_default_cost_costs` in `crates/atomos-vault/tests/vault.rs`, as
extended by this block: a vault made at `Cost::DEFAULT` = `m=131072, t=3,
p=4`, written, then opened twice the way a start opens it --

- **by the passphrase**: `Vault::open` and `Vault::early_key`, one Argon2id
  derivation of the unlock key at the header's cost, an unwrapping, two
  HKDF expansions: what the keyring spent per derivation before, and what
  the early unit spends now where a passphrase is typed or handed over;
- **by the unlock key**: `Vault::open_with` and `Vault::early_key`, the
  unlock key as the TPM unseals it: what a start the TPM opens spends now.

The old early-key derivation (`EarlyKey::open`, removed here) was the same
`password::derive` at the same cost under a salt of its own: one derivation
as the vault's.

## Hardware

`atomos-build14`: AMD EPYC 9V45, 64 vCPUs, under the load of other lanes
(load average 87 to 116 during the runs).

## Method

On the build machine, from a checkout of this tree, a release build:
`taskset -c 0 cargo test --release --locked -p atomos-vault --test vault
what_the_default_cost_costs -- --ignored --nocapture`, five times, pinned to
one processor as a machine of one vCPU (the acceptance tests' default) runs
it; then three times unpinned. The derivation computes its lanes one after
another (`atomos_cryptography::password`), so the pinned and the unpinned
runs agree.

## Raw numbers

Pinned to one processor:

| Run | Made (one derivation) | Opened by the passphrase | Opened by the unlock key |
| --- | ---: | ---: | ---: |
| 1 | 298.2 ms | 296.6 ms | 34.3 µs |
| 2 | 299.0 ms | 295.6 ms | 38.0 µs |
| 3 | 291.4 ms | 271.2 ms | 24.4 µs |
| 4 | 283.6 ms | 279.1 ms | 25.9 µs |
| 5 | 278.9 ms | 283.1 ms | 32.1 µs |

Unpinned:

| Run | Made | Opened by the passphrase | Opened by the unlock key |
| --- | ---: | ---: | ---: |
| 1 | 307.5 ms | 309.4 ms | 36.8 µs |
| 2 | 294.3 ms | 268.5 ms | 34.3 µs |
| 3 | 263.7 ms | 244.8 ms | 37.9 µs |

## What it means

- **A start the TPM opens spends no Argon2id**: about four orders of
  magnitude less on the vault and the early key, and no 128 MiB at once
  where a machine of a gibibyte boots. On a machine with an encrypted first
  pool the keyring and the early unit no longer each derive: what the two
  derivations took, 0.55 to 0.59 s here, is the bound by which the boot path
  is shorter -- the derivations measured, the boot not.
- **The cost no longer depends on anything on the disk.** The early key's
  line on the pool -- which anyone holding the disk could rewrite to ask
  the ceiling's cost (archreview-r10 R10-16) -- is gone, and the unlock-key
  path reads no cost from the vault's header either: a test opens a vault
  whose header asks past the ceiling with K, the same early key.
- **Where a passphrase is typed or handed over**, the early unit derives the
  unlock key once and gives it to the keyring: one derivation per start
  where there were two.

## What is not measured here

The boot of a QEMU machine before and after, by systemd's own timestamps
of `atomos-early-unlock.service` and `atomos-keyring.service`: the tree
before this change is not one this block may build beside its own, so no
"before" boot was taken, and the Answer is a bound by the derivations, not
a boot time. The machine the TPM opens with an encrypted first pool is
booted twice with K by
`early_sealed::an_encrypted_pool_its_tpm_opens_derives_one_early_key_at_every_start`;
the boot measured before and after is left in roadmap M8.39.
