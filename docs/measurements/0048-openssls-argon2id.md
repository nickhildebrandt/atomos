# 0048 — What a gibibyte of Argon2id costs through OpenSSL

**Date:** 2026-10-19
**Question:** The vault's key derivation is OpenSSL's Argon2id now (decision
0040), rather than the `argon2` crate's. Is the key the same, and what does a
derivation at the shipped cost take?
**Answer:** **The same key, and 1.40 s rather than 1.09 s** at `m` = 1 GiB,
`t` = 3, `p` = 4 — 28 % longer, the lanes computed one after another in both.
The cost stays: lowering `m` to keep to decision 0001's second would weaken the
derivation, which §4 changes only by a decision.

---

## Input

`what_the_default_cost_costs` in `crates/atomos-vault/tests/vault.rs`, run
with `--release --ignored`: `Vault::create`, `Vault::written` and
`Vault::open`, of which create and open each derive the opening key once at
`Cost::DEFAULT`.

## Hardware

An AMD Ryzen 7 PRO 8700G, 16 threads, 60 GB; the owner's desktop running
beside it (load about 0.7 to 2.3). OpenSSL is Debian's `libssl3t64`
3.5.7-1~deb13u3, compiled for every x86-64; the `argon2` crate 0.6.0 was
compiled for x86-64-v3, as everything this workspace compiles is.

## Raw numbers

| Derivation | Create | Open |
| --- | --- | --- |
| `argon2` 0.6.0 | 1.093 s · 1.086 s · 1.088 s | 1.092 s · 1.091 s · 1.086 s |
| OpenSSL 3.5.7 | 1.400 s · 1.406 s · 1.398 s | 1.401 s · 1.396 s · 1.394 s |

## The same key

`a_vault_written_before_openssl_opens_as_it_was_written` opens a vault and a
runtime vault written on the same day by the `argon2`, `hkdf` and `base64ct`
crates (`crates/atomos-vault/data/` and `tests/fixtures/conversion/`) with
OpenSSL's Argon2id, HKDF and base64. A key derived differently opens neither.
*2026-12-20:* that test and its two files are gone with the read of a vault
sealed before Q-236 (no compatibility before 1.0). The times above stand;
that the crates and OpenSSL derive the same key is no longer held by a test.

## What it means

- **The unlock takes 1.4 s**, at boot and in every command that opens a vault.
  The attacker's cost is the parameters', unchanged.
- **Threads could win it back**: OpenSSL computes the lanes in parallel once
  its thread pool is given a size, `OSSL_set_max_threads`, which the `openssl`
  crate offers only as a raw binding — `unsafe` code, which §3 allows in
  `atomos-init` alone. Not taken, and not measured: `openssl kdf` refuses
  `threads:4` for the same reason, and with one thread takes the 1.39 s the
  vault does. **Amended 2026-12-27** (roadmap M4.245): taken, and measured
  in [measurement 0462](0462-argon2id-s-lanes-on-threads.md). Since
  decision 0261 the binding is atomos-openssl, whose `raw` module is where
  every OpenSSL call's `unsafe` lives, so the pool's size is one more call
  there; the derivation computes its four lanes on four threads.
- **No debug-build exception is needed any more.** The workspace compiled
  `argon2` and `blake2` with optimisation in debug builds
  ([measurement 0008](0008-the-vault-derivation-cost.md)); OpenSSL is
  Debian's, optimised however the test is built, and the entries are gone.
  The vault's 22 tests take 0.7 s in a debug build.
