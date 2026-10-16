# 0033 — The runtime vault

**Date:** 2026-10-16 · **Status:** accepted · **Questions:** Q-016, Q-128 ·
**Plan:** [the vault at boot](../planning/the-vault-at-boot.md), pieces 4 and 5

## Context

[Decision 0012](0012-the-vault-format.md) gave the vault two halves: the one a
build carries, opened with a passphrase, and one the machine keeps — "the
runtime vault has its own master key, wrapped by the build-time one". It left
the runtime half for later: where it lives, how its master key is wrapped, how
it is made on a first boot. Q-128 decided those: a subvolume of its own on the
first pool, for the agent alone, and a key derived with HKDF, under a label of
its own, from the build-time vault's master key — so that a rebuild from the
same vault file opens it, its passphrase changed or not. What the machine keeps
there first is its SSH host key.

## Decision

**The same file, one line shorter.** A runtime vault is written as the vault
is ([0012](0012-the-vault-format.md), [0019](0019-the-vault-sealed-whole.md)):
its master key wrapped, one line per entry sealed with the master key against
its name, and a last line sealing every line above it. Its first line says
which half it is — `atomos runtime vault` — and that line is what its master
key is sealed against, where the vault's is sealed against its header. There is
no header: nothing is derived from a passphrase. One half is never read as the
other: each refuses the other's first line.

```text
atomos runtime vault
Hk2j…                       <- its master key, wrapped with the runtime key
ssh_host_ed25519_key\t9qL…  <- one line per entry
sealed 4fTw…                <- every line above, sealed with its master key
```

**The runtime key is HKDF-SHA256 of the vault's master key**, with no salt —
the master key is a random key already — and the label `atomos runtime vault`
as its information, so that it is no other key the master key could give. A
vault opened, under any passphrase, gives its runtime key; another vault gives
another, and a runtime vault it does not open is refused as another vault's
(`Foreign`), never read. The key is never printed and is wiped when it goes, as
the vault's keys are.

**`hkdf`**, RustCrypto's, over the `sha2` this workspace already has: what Q-128
names, from the family the vault's other primitives come from, maintained and
widely used. It brings `hmac` with it, on the same `digest` as `sha2`, so no
second version of anything. *Alternative:* HKDF written here over `sha2` — two
short functions, but a key derivation is not the place for code of our own
when a vetted one is a dependency away. *To drop it:* the derivation is one
function; another KDF would make every runtime vault made before it a foreign
one, so it is replaced only with a way to rewrap.

## What checks it

Tests in `atomos-vault`: a runtime vault made with one vault's key opens with
the key the same vault file gives again, and not with another vault's; it is
sealed whole — an entry put back from an older file, a line taken away, the
seal taken away, none opens; and a vault's file is never read as a runtime
vault, nor the other way round.

## Consequences

The runtime half's place on the pool, how the agent opens it or makes it on a
first boot, and how it hands a service its entry follow with the agent; they
are added here when they are built.
