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

**The agent holds it.** Given the directory its subvolume is mounted at, the
agent opens the runtime vault's file there with its vault's runtime key, or —
on a first boot, where there is none — makes it. It is written whole or not at
all: to a file beside it, onto the disk, then over it, and the directory onto
the disk too. A directory that is not on a pool — btrfs, which the image's own
filesystem is not — is the empty directory a mount that did not happen leaves:
the runtime vault is then held in memory for this boot, and the agent says on
the console that what the machine keeps is gone when it stops. A machine with
no pool keeps nothing, as Q-114 has it, and says nothing about it. A name both
halves hold stops the machine, saying which (Q-128): one of them must give it
up, and which is a person's to say.

**Who is given what, and who keeps what, is a table the build writes** —
`/etc/atomos/credentials.d/`, a file for each part of the image that asks, a
line for each unit: `give` a unit a credential, by the name its
`LoadCredential=` asks for it, from an entry of either half; `keep` an entry a
unit hands over, in the runtime half. Names only. Nothing outside the table is
given or kept, and an entry is kept once — a machine's key is made once, and
nothing replaces it.

**Two sockets, root's alone, in the agent's runtime directory.** `give` is
systemd's: a unit says `LoadCredential=<credential>:/run/atomos-agent/give`,
systemd connects when it starts the unit and reads the credential into that
unit's own credential directory — in memory, never on a disk. systemd names its
end of the connection `<random>/unit/<unit>/<credential>`, and that name is
believed only because the kernel says the process on the other end is the
machine's first, as root: anybody else could name their end so. What a unit is
not given is nothing — an empty credential, never another's. `keep` takes an
entry's name and a secret from a unit, and the unit is what the kernel says:
the process on the other end, and the control group systemd started it in —
never what it says it is. `atomos-agent keep <entry> <file>` is that unit's end:
it hands the file over and takes it, with its public half, from where it was.

**`rustix`** comes into the agent for the kernel's word on a socket's other end
and the filesystem a directory is on; it is in the build already
([0011](0011-rustix-for-the-sandbox.md)).

## What checks it

Tests in `atomos-vault`: a runtime vault made with one vault's key opens with
the key the same vault file gives again, and not with another vault's; it is
sealed whole — an entry put back from an older file, a line taken away, the
seal taken away, none opens; and a vault's file is never read as a runtime
vault, nor the other way round.

Tests in `atomos-agent`, over real sockets: a first boot makes the runtime
vault and the next opens it; another vault's image refuses it; a name in both
halves stops the start; systemd — asked as systemd asks, its end named for the
unit — is given a unit's credential from either half, and a unit the table
gives nothing, another credential, or the same name from a process that is not
systemd gets nothing; a unit the table names hands over what is kept, once,
and not what the vault holds, nor more than 64 KiB, nor what it may not keep.

## Consequences

The runtime half's subvolume on the first pool and the host keys that are the
first thing kept follow with the image's side; they are added here when they
are built.
