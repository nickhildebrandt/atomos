# 0033 — The runtime vault

**Date:** 2026-10-16 · **Status:** superseded in part; amended; accepted; the HKDF
OpenSSL's since 2026-10-19 ([0040](0040-openssl-everywhere.md)), the key the
same · **Questions:** Q-016, Q-128 · **Plan:** [the vault at
boot](../planning/the-vault-at-boot.md), pieces 4 and 5 · **Superseded in
part by:** [0040](0040-openssl-everywhere.md);
[0125](0125-atomos-syscall.md) · **Amended 2026-12-24 (D-20261224-0120)**:
the device vault's key is derived from the vault's unlock key, not its
master key
([below](#amended-2026-12-24-d-20261224-0120-the-device-vaults-key-from-the-unlock-key))
· **Amended by:** roadmap M3.33 (2026-12-25,
from Q-356: the runtime vault named the device vault, its first line and
its key's label with it)

> **Amended 2026-12-24** (the owner's D-20261224-0120; built by devicekey,
> [decision 0258](0258-the-vault-sealed-to-the-tpm-at-installation.md) as
> amended): the device vault's key is HKDF-SHA256 of the vault's **unlock
> key** K, under the same label `atomos device vault`, no longer of its
> master key. Where the TPM opens the vault, K is the device's own, made at
> random as it is installed, so that no two installations of one image
> share a device vault's key; where a passphrase or the hypervisor opens
> it, K is the passphrase's Argon2id derivation at the vault's header. What
> this record says of a vault opened "under any passphrase" giving one
> device vault's key, and of a rebuild opening it "its passphrase changed
> or not", no longer holds: a rebuild opens the device vault where it keeps
> K -- the same seal, or the same passphrase and header. The format, the
> first line, `Foreign` for another key's device vault, and the wiping
> stand.
>
> **Amended 2026-12-27** (devicekeypassphrase, decision 0258 as amended
> 2026-12-27): where a passphrase or the hypervisor opens the vault, K is
> the device's own too, made at installation and kept on the ESP wrapped
> under the image's unlock key, which the passphrase gives; no two
> installations of one image share a device vault's key on any way. A
> rebuild opens the device vault where the device keeps K -- its seal, or
> its key wrap and the image's passphrase.

> **Amended 2026-12-25** (roadmap M3.33; Q-356, and Q-357 as Q-487 changed
> it): **the runtime vault is the device vault**, so that "runtime" means
> Q-356's runtime data alone -- records of registered kinds, changed through
> the management API -- and the vault's half a device keeps for itself is
> named for the device it is kept on, as the device key [decision
> 0098](0098-versions-pushed-without-a-management-server.md) plans is
> ([the configuration's rules](../schema/rules.md#three-kinds-of-data)).
> Its first line, and the information its key is derived under, are
> `atomos device vault`; the code says `DeviceVault`, `DeviceVaultKey`,
> `Vault::device_vault_key` and the keyring's `device_vault`, and the
> claims `vault:device_vault_kept`, `vault:device_vault_on_pool` and
> `vault:device_vault_dataset`. Nothing is kept compatible before 1.0
> ([decision 0082](0082-no-compatibility-before-1-0.md)): a file whose first
> line is any other -- the one this record first gave among them -- is
> refused at that line as not a device vault, as a vault's file is, and the
> keyring makes none over it. Everything below that says "runtime vault"
> and "runtime key" says the device vault and its key; the dataset, its
> mount point and the keyring's sockets keep their names.

> **Superseded in part 2026-12-20** by [decision 0125](0125-atomos-syscall.md)
> (the owner's A-2 of 2026-12-18; marked by reconciliation R-51): the
> kernel's interface is reached through `atomos-syscall` -- rustix 1.1.6
> adopted and trimmed, every `unsafe` of it in its `raw` module -- and no
> longer through the `rustix` crate this record names; what it says of the
> calls themselves stands.

## Context

[Decision 0012](0012-the-vault-format.md) gave the vault two halves: the one a
build carries, opened with a passphrase, and one the machine keeps — "the
runtime vault has its own master key, wrapped by the build-time one". It left
the runtime half for later: where it lives, how its master key is wrapped, how
it is made on a first boot. Q-128 decided those: a subvolume of its own on the
first pool, for the keyring alone, and a key derived with HKDF, under a label of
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

**The keyring holds it.** Given the directory its subvolume is mounted at, the
keyring opens the runtime vault's file there with its vault's runtime key, or —
on a first boot, where there is none — makes it. It is written whole or not at
all: to a file beside it, onto the disk, then over it, and the directory onto
the disk too. A directory that is not on a pool — btrfs, which the image's own
filesystem is not — is the empty directory a mount that did not happen leaves:
the runtime vault is then held in memory for this boot, and the keyring says on
the console that what the machine keeps is gone when it stops. A machine with
no pool keeps nothing, as Q-114 has it, and says nothing about it. A name both
halves hold stops the machine, saying which (Q-128): one of them must give it
up, and which is a person's to say.

**Who is given what, and who keeps what, is a table the build writes** —
`/etc/atomos/credentials.d/`, a file for each part of the image that asks, a
line for each unit: `give` a unit a credential, by the name its
`LoadCredential=` asks for it, from an entry of either half; `keep` an entry a
unit hands over, in the runtime half; and, since Q-263, `issue` a unit a
server's certificate the keyring makes from the internal CA at every start.
Names only. Nothing outside the table is
given or kept, and an entry is kept once — a machine's key is made once, and
nothing replaces it.

**Two sockets, root's alone, in the keyring's runtime directory.** `give` is
systemd's: a unit says `LoadCredential=<credential>:/run/atomos-keyring/give`,
systemd connects when it starts the unit and reads the credential into that
unit's own credential directory — in memory, never on a disk. systemd names its
end of the connection `<random>/unit/<unit>/<credential>`, and connects from the
process it starts the unit with, before that process is the unit's program: as
root, and in the unit's control group already. The name is believed only where
the kernel says the same — root, and in the unit the name gives — because
anybody could name their end so. What a unit is not given is nothing — an empty
credential, never another's. (A first version believed only the machine's first
process. systemd 257 never connects from it: a transient unit of a user's
systemd, pointed at a socket that wrote down who connected, showed the unit's
own process, in the unit's control group, before any machine booted.) `keep` takes an
entry's name and a secret from a unit, and the unit is what the kernel says:
the process on the other end, and the control group systemd started it in —
never what it says it is. `atomos-keyring keep <entry> <file>` is that unit's end:
it hands the file over and takes it, with its public half, from where it was.

**`rustix`** comes into the keyring for the kernel's word on a socket's other end
and the filesystem a directory is on; it is in the build already
([0011](0011-rustix-for-the-sandbox.md)).

## What checks it

Tests in `atomos-vault`: a runtime vault made with one vault's key opens with
the key the same vault file gives again, and not with another vault's; it is
sealed whole — an entry put back from an older file, a line taken away, the
seal taken away, none opens; and a vault's file is never read as a runtime
vault, nor the other way round.

Tests in `atomos-keyring`, over real sockets: a first boot makes the runtime
vault and the next opens it; another vault's image refuses it; a name in both
halves stops the start; systemd — asked as systemd asks, its end named for the
unit — is given a unit's credential from either half, and a unit the table
gives nothing, another credential, a process in another unit naming its end
for this one, one in no unit, or one of another user gets nothing; a unit the
table names hands over what is kept, once, and not what the vault holds, nor
more than 64 KiB, nor what it may not keep. A test of the engine's holds the
keyring's sockets, its marks, the vault's file and the tables to the paths the
build writes into the image's units.

On a booted machine, the acceptance test `a_machine_keeps_the_host_key_its_first_boot_made`
starts a virtual machine with a pool, SSH and a vault its hypervisor opens,
twice from one disk: the first boot makes the host key and the keyring keeps it,
the second makes none, and `ssh-keyscan` from outside is shown the same
Ed25519 key both times, and no key of another kind.

## Consequences

**The subvolume** -- a dataset since decision 0054, `<pool>/atomos-keyring`,
never encrypted with a key the vault derives, which the keyring it is for
gives: on an encrypted pool it has the machine's early key, opened the way the
vault is before the vault opens (Q-399), and the runtime vault seals what is
in it besides. Where the vault opens at boot and
the machine has a pool, the first pool has one more: `atomos-keyring`, a name
with a hyphen, which no dataset a configuration declares can have. A virtual machine's is
made by the build with the pool, so a virtual machine's first pool holds at
most fifteen of the configuration's own, not sixteen; an installation's is the
installer's. It is mounted at `/var/lib/atomos-keyring/vault` — `nodev`,
`nosuid`, `noexec`, the directory above it root's alone — and the keyring starts
after it, given that directory. Claims: the keyring says it keeps on this
machine (`vault:runtime_kept`), and the directory is that pool's dataset, ZFS
(`vault:runtime_on_pool`, `vault:runtime_dataset`).

**The host key**, the first thing kept, is [`ssh`](../modules/ssh.md)'s: made by
Debian's unit, Ed25519 alone, where the keyring marks no key held, and handed over
by the same unit once made — confined by the baseline, which Debian's is not;
given as its credential to the host key agent, an `ssh-agent` of its own that
`sshd` asks to sign, so that the key is never in `sshd`'s memory (2026-12-14:
[the host key agent](../modules/ssh.md#the-host-key-agent)). **SSH on a machine
with a pool needs a `vault:` block** — the check step says so — because the key
is kept in the vault. Where nothing opens the vault at boot yet (a TPM, which
the installer seals), the summary says the host key is not built yet and the
machine makes a new one at every boot.

**Every other service the same way.** A module that gives a unit a file of the
vault's writes a table under `/etc/atomos/credentials.d/` and a drop-in with
`LoadCredential=`; nothing else is needed, and nothing reaches a disk.
NetworkManager stays with its secret agent (decision 0032).

## Amended 2026-12-24 (D-20261224-0120): the device vault's key from the unlock key

The owner, by voice, 2026-12-24 01:20: the vault's root key is random per
installed device, never anything an image carries. The master key travels in
the image, so a device vault's key derived from it was every installation's of
one image alike; it is derived from the unlock key K instead, under the same
label. Q-128 is amended with it, and REQ-VAULT-52 says so. The tests:
`atomos-vault`'s `two_devices_of_one_image_open_its_vault_each_with_its_own_key_and_share_no_key`
(each device's device vault opens under its own key alone) and the QEMU test
`early_sealed::two_installations_of_one_image_each_make_a_key_of_their_own_and_open_no_pool_of_the_other`.
