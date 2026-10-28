# 0071 — The vault at 128 MiB

**Date:** 2026-10-28
**Question:** The owner's answer to Q-245 lowers Argon2's memory for a vault
made today from a gibibyte to 128 MiB, as decision 0001 provides for a machine
that cannot afford the gibibyte: a machine of 1 GiB could not open its own
vault at boot. What does a derivation cost now?
**Answer:** **0.17 to 0.20 seconds, and 128 MiB.** Against 1.40 s and a
gibibyte at the old default (measurement 0048): seven times faster, an eighth
of the memory, twice the floor RFC 9106's second option sets. A vault made
before keeps its gibibyte, which its header says.

---

## Input

`what_the_default_cost_costs` in `crates/atomos-vault/tests/vault.rs`, at
`Cost::DEFAULT` = `m=131072, t=3, p=4`, in a release build, three runs in a
row.

## Hardware

An AMD Ryzen 7 PRO 8700G, 16 threads, 60 GB; the owner's desktop running
beside it.

## Method

`cargo test --release -p atomos-vault --test vault what_the_default_cost_costs
-- --ignored --nocapture`, three times: a vault made -- one derivation -- and
opened again -- another.

## Raw numbers

| Run | Made | Opened |
| --- | ---: | ---: |
| 1 | 196.2 ms | 193.8 ms |
| 2 | 195.3 ms | 169.9 ms |
| 3 | 172.0 ms | 188.8 ms |

## What it means

- **A machine of a gibibyte opens its vault**: 128 MiB beside the kernel, the
  keyring and the root filesystem it holds in memory, where a gibibyte was
  everything it had.
- **Trying passphrases costs an attacker an eighth of what it did**, per guess
  and per lane: what Q-245 accepted, and why the floor stays where decision
  0001 put it.
- **Every boot is a second faster** where a vault opens at boot.

## What is not measured here

A machine of 1 GiB booting with a vault made at 128 MiB, which the acceptance
tests' machines, of 2 GiB, do not show.
