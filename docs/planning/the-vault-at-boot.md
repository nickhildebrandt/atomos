# The vault at boot, in the order it can be built

11 October 2026 · decomposition, not a decision

> **Changed 2026-12-13** (Q-405, [decision 0063](../decisions/0063-one-machine-type.md)): the vault opens by
> the TPM on every machine, a virtual machine's through its vTPM. The
> `hypervisor` way goes, and the passphrase stays only as the recovery path
> (the recovery key, M18.28), never as the regular way a machine starts
> (roadmap M20.4).
>
> **Changed 2026-12-23** ([decision 0258](../decisions/0258-the-vault-sealed-to-the-tpm-at-installation.md)
> as amended, D-20261223-0242): piece 3 is built, not as below: atomos Setup
> seals the vault's unlock key once, at installation, as a sealed data object
> of the TPM's on every ESP, and the early unit alone opens it, before any
> pool is read, and hands the unlock key to the keyring, which never opens
> the seal (changed 2026-12-29, roadmap M4.60; before, the keyring opened it
> itself before `sysinit.target`) -- no `LoadCredentialEncrypted=`, no
> credential handed to it, nothing sealed again on the machine. Setup's own sealing waits for Setup
> (M8.24, M8.30); `atomos test` stands in for it.
>
> **Changed 2026-12-29** (hypervisorout, roadmap M20.4): the `hypervisor` way
> is removed -- the schema refuses `unlock: hypervisor` at its line, the
> keyring reads no credential and no unit imports `atomos.vault` -- and a
> virtual machine's vault opens by its virtual TPM. Piece 1's credential,
> below, went with it; the passphrase at boot remains until 05-tpmalone
> (Q-484).

The owner has decided how a machine opens its vault (Q-115), how the keyring
speaks to NetworkManager and how a virtual machine opens unattended
(Q-120), and what the configuration says about it (Q-123, whose configuration
half is built). The vault's file and cryptography are built too
([decision 0012](../decisions/0012-the-vault-format.md), [0019](../decisions/0019-the-vault-sealed-whole.md)).
When this was written nothing that runs on the machine was: `atomos-keyring` was
a stub, no image carried a vault, and the two network secrets a configuration
routes through the vault reached nothing. Pieces 1, 2, 4 and 5 are built.

This page cuts the rest into pieces that can each be built, tested on a booted
machine and committed on their own. It decides nothing that is the owner's to
decide; what it settles follows from the rules and the answers above, and says
which.

## What follows from the rules, not from a choice

- **The image carries the vault file as it is**, every entry, at
  `/usr/lib/atomos/vault`. The build cannot open it — nobody types a passphrase
  at a build, and the check step reads only the names (0012) — so it cannot
  carry a subset. What a stolen image holds is what a stolen vault file holds:
  the names, and entries sealed under a key the image does not have.
- **The keyring asks systemd's password agents itself.** §3 forbids our code to
  call a program, `systemd-ask-password` included; systemd's
  [password agent protocol](https://systemd.io/PASSWORD_AGENTS/) is a file in
  `/run/systemd/ask-password` and a datagram socket, which the keyring speaks
  directly. Debian's console agent answers on the console; the image adds the
  same agent on the serial line, which Q-115 names.
- **The keyring runs as root, early, and alone with the keys** (Q-115, Q-120):
  ordered before NetworkManager, `Type=notify` so that what waits for it waits
  for an open vault, and confined as every unit is (§12).
- **A vault that does not open stops the machine and says why** (Q-115, §6a):
  a wrong passphrase is asked again — the derivation is the delay — and a
  seal the TPM does not open halts the machine with the reason on its
  console. Never a fallback to asking.

## The pieces

### 1. The image carries the vault, and the keyring opens it

**Built** ([decision 0031](../decisions/0031-the-vault-opened-at-boot.md)), and
proven on a booted machine both ways: from the credential the harness hands
it, and with the harness typing at the prompt on the serial line.

- A step that puts the vault file into the image when the configuration
  references an entry, its content in the step's cache key (the vault beside
  the configuration is a file the build reads, §13).
- The unit `atomos-keyring.service`, and with `passphrase` the serial line's
  password agent.
- The keyring: the passphrase from the password agents -- and, until
  2026-12-29, with `hypervisor` the credential `atomos.vault` systemd imported
  from the hypervisor (SMBIOS type 11, Q-123); then `Vault::open`, then ready.
  `tpm`: piece 3.
- **Proven on a booted machine**: the QEMU harness gained a hypervisor
  credential, and a VM built with `vault: { unlock: hypervisor }` opened its
  vault — and refused to come up with a wrong one; since 2026-12-29 such a VM
  opens by its virtual TPM. The passphrase way is proven by the harness
  answering the prompt on the serial line.
- The `vault.unlock` field gets its claims, and leaves
  [`unassertable-schema-fields.md`](../unassertable-schema-fields.md).

### 2. NetworkManager asks, and the keyring answers

**Built** ([decision 0032](../decisions/0032-networkmanager-asks-the-keyring.md)),
and proven on a booted machine both ways against a provider in the harness:
NetworkManager asks the keyring for the PPPoE password, is given it, and the
session comes up with it.

- `zbus` and its executor entered as the narrow exception Q-120 named
  (CONTRIBUTING §15.8); since 2026-10-19 the keyring speaks D-Bus through
  Debian's libdbus, synchronous, and the exception is withdrawn
  ([decision 0041](../decisions/0041-libdbus.md)).
- The profiles' maker writes which profile's which secret is which vault
  entry; the keyring answers NetworkManager's `GetSecrets` for those and nothing
  else, and only to NetworkManager.
- The harness is the provider: a PPPoE concentrator of its own on the card's
  datagram socket, which lets in that account with that password alone.

### 3. A TPM seals it, with the installer

`LoadCredentialEncrypted=` hands the keyring the opening key the installer sealed
(Q-115). Built with the installer, which is what writes the credential, and
proven with a software TPM in the harness.

**Built otherwise** (2026-12-22, amended 2026-12-23;
[decision 0258](../decisions/0258-the-vault-sealed-to-the-tpm-at-installation.md)):
the keyring opens the seal atomos Setup made itself, through the TPM, with
no credential between them; proven on booted machines whose software TPM
`atomos test`'s stand-in for Setup sealed to.

### 4. A service reaches its own entry, through the socket

**Built** ([decision 0033](../decisions/0033-the-runtime-vault.md)). The table
of entries and the units allowed them, the socket, and the kernel's word for
who is on the other end (Q-115). The way a service is given its entry is
systemd's own (Q-128): `LoadCredential=` names the keyring's socket, systemd asks
when the unit starts — from the unit's own process, as root, in the unit's
control group — and the keyring answers the unit the table allows, which it
knows from the name systemd gives its end and the kernel's word that the
process is in that unit. Built with its first customer, `sshd`'s host key,
because a socket with no client is a protocol nobody has held to anything.

### 5. The runtime vault, and the host key in it

**Built** ([decision 0033](../decisions/0033-the-runtime-vault.md),
[`ssh`](../modules/ssh.md)), and proven on a booted machine: a virtual machine
with a pool boots twice from one disk and is shown the same host key from
outside both times, made once. Writes to the vault on the machine (Q-016): a
dataset of its own on the first pool, a master key wrapped by one derived
from the build-time vault's, and the host key — Ed25519 alone — handed to
`sshd` as a systemd credential through the keyring's socket. An installed
machine's pool waits for the installer.

## What is blocked on what

Pieces 1 to 5 are built. Setup's own sealing of piece 3 needs atomos Setup
(M8.24, M8.30), and so does an installed machine's pool. An encrypted first pool, which holds the runtime
vault, opens with a key derived from the vault's unlock key and stored nowhere
— the device's own key where the TPM opens the vault, made at random as it is
installed ([Q-131](decided.md#q-131--an-encrypted-first-pool-opens-with-a-derived-key)
as amended 2026-12-24; decision 0258 as amended 2026-12-24). **Amended
2026-12-27** (devicekeypassphrase, decision 0258 as amended): the device's
own key on every way, the passphrase's and the hypervisor's too, kept on
every ESP wrapped under the image's unlock key, which the passphrase gives
and which opens that wrap alone.
