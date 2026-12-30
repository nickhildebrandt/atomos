# The first boot

What a machine does the first time it starts, and what it must do on every
start after that. It was written down before any of it was built, because two
things in the image pointed at it — the host keys the `ssh` module deliberately
does not ship, and the network secrets that stay in the vault — and because the
wrong version of this is invisible until somebody's client says the host
identification has changed. What is built is said step by step below; what is
left is the installer's half of the machine ID — writing it to every ESP it
makes — and whether a unit is to record the first boot at all (Q-149).

Master prompt section 25 leaves exactly two things to the machine: its
**identity** and its **own keys**. Everything else is decided at build time.

## Three things that are all true at once

1. **A host key in the image is the same on every machine built from one
   configuration.** One stolen disk and every other machine's traffic is
   readable. So the `ssh` module removes the keys the package made in the build
   sandbox, and always will.
2. **A host key that changes on every boot is indistinguishable from an
   attack.** `/etc` is a RAM overlay over a read-only image, so this is what
   happens by default, and it spends the one warning a person would otherwise
   act on.
3. **A host key in plaintext on the data partition is a host key anybody
   holding the disk has.** Which is what the vault exists for.

Together they decide it: the host keys are **made on the target and kept in the
runtime vault**.

## The order things happen in

Each step waits for the one before it, and the waiting is the design rather
than a detail — a service that answers before its identity exists is the defect
this whole document is about.

| | | |
| --- | --- | --- |
| 1 | `atomos-init` | Finds the system's slot by the root hash on the signed command line, reads it through dm-verity with its parity, mounts it read-only under a tmpfs overlay and hands over to systemd ([decision 0061](../decisions/0061-the-system-on-partitions-of-its-own.md), [how](../boot/atomos-init.md#the-system-from-its-slot-through-dm-verity)); before that, reads the machine ID from the ESP it booted from, or writes a random one there where there is none ([Q-130](decided.md#q-130--the-machine-id-beside-the-pool-on-the-esp), [how](../boot/atomos-init.md#the-machines-id)). Built |
| 2 | The data partition is mounted | Storage: the mounts are built; making the pool is **not** |
| 3 | The vault is unlocked — as the image's `vault.unlock` says: a TPM sealed to the boot PCRs -- a virtual machine's virtual TPM too -- or a passphrase on the console (Q-014, Q-123, Q-405) | Built for the passphrase ([decision 0031](../decisions/0031-the-vault-opened-at-boot.md); the hypervisor's credential it built too was removed 2026-12-29, M20.4) and for the TPM, whose seal atomos Setup makes once at installation and the keyring opens itself before `sysinit.target` ([decision 0258](../decisions/0258-the-vault-sealed-to-the-tpm-at-installation.md) as amended 2026-12-23); Setup's own sealing waits for Setup (M8.24, M8.30), `atomos test` standing in for it |
| 4 | The runtime vault is opened from the first pool's dataset `atomos-keyring`, or made there on a first boot, and holds what the machine keeps (Q-016, Q-128) | Built ([decision 0033](../decisions/0033-the-runtime-vault.md)) |
| 5 | The host key is made — Ed25519 alone — and handed to the keyring, which keeps it; every boot after, the vault holds one and none is made | Built ([`ssh`](../modules/ssh.md)) |
| 6 | The host key agent starts, given the key by systemd from the keyring, as a credential; `sshd` starts after it and signs through it, never holding the key in its memory | Built ([the host key agent](../modules/ssh.md#the-host-key-agent)) |

### Why the machine ID is not in the vault and the host keys are

The machine ID is not a secret — it is in the journal's own file names — and
systemd wants it before anything this project runs but `atomos-init`. It lives
beside the data partition, on the ESP, where `atomos-init` can read it before
systemd starts, and where it is open on a machine whose pool is encrypted
(Q-130: Q-128 first put it on the pool). A host key *is* a secret, is wanted late, and is worth a partition
that cannot be read out of a stolen disk. Two different problems, two different
answers, and saying so here stops somebody from unifying them later on the
grounds that both are "identity".

### `sshd` starts after the vault, or not at all

Debian's `sshd-keygen.service` makes the key — Ed25519 alone, its command
replaced by a drop-in — and asks first whether the vault holds one: the keyring
marks every entry it holds, at `/run/atomos-keyring/kept/<entry>`, before it says
it is ready, and the unit is ordered after it. The same unit hands what it made
to the keyring, which takes it from where it made it, under `/run` --
never the image's `/etc/ssh`. `sshd` is never told a
path on a disk: `LoadCredential=` in a drop-in beside Debian's unit has systemd
ask the keyring for the key when `sshd` starts, into `sshd`'s own credential
directory, in memory, and `HostKey` names that. Three consequences, all of them
intended:

- A machine whose vault does not open answers no SSH: it stops (0031). It has
  no identity to answer with, and inventing one for the occasion is the thing
  this avoids.
- Debian's own unit is the one that makes the key, on a first boot, and does
  nothing on any other. It is not removed: it makes the key the TPM keeps
  too, below.
- A person on the console can still get in. The vault's passphrase prompt is on
  the console, so the machine is never unreachable in the way that matters.

## A machine with no runtime vault: the key sealed to its TPM

A machine with no pool has no runtime half, so step 5 cannot store anything
there. It still has a disk with an ESP and a TPM -- every
atomos machine does ([decision 0063](../decisions/0063-one-machine-type.md))
-- and so somewhere that outlasts a boot:

**The host key is sealed to the TPM and kept on the ESP, beside the machine
ID.** The first boot makes it, as above, and seals it with `systemd-creds` to
the image's signed PCR policy for PCR 11 and to PCR 7 and PCR 12 by their
values ([decision 0065](../decisions/0065-the-signed-pcr-policy.md)); every
boot after opens it before `sysinit.target`, the moment that policy opens what
is sealed to it, and makes none. The third of the three truths above holds
here too: the ESP is FAT, which anybody holding the disk reads, and what lies
there is sealed to a TPM that is not on the disk. How, unit by unit, is
[the host key's lifecycle](../modules/ssh.md#the-host-keys-lifecycle).

**Until 2026-12-21 this machine made a new key at every boot** -- the fallback
Q-049 confirmed for a network-booted machine, reachability before consistency.
Q-404 took network boot away (decision 0063), and with it the only machine
that had nowhere to keep a key; the fallback stayed on every machine without a
pool all the same, and a test laptop offered a new key after a reboot
(2026-12-21). A key that changes at every boot spends the one warning a
person would otherwise act on, which is the second truth above.

**Where nothing opens it**, the machine keeps its identity and offers no SSH
(roadmap M4.276, D-20261223-0423-2; Q-049's reachability before consistency
is superseded with network boot gone): a TPM that is another's or cleared, a
Secure Boot state that changed, a damaged or planted file, or a machine with
no TPM at all opens nothing, and the start makes no key in its place and
changes nothing on the ESP. It says one finding on its console and in the
journal -- the cause it can read, the kept key's public half from the
record beside it, that this start offers no SSH, and the next step that
cause names -- and the claim `ssh:host_key_sealed` fails. Where the state
can come back, the step brings it back and the next start serves the key
again; where it cannot -- a db or dbx update, a TPM cleared or gone -- the
step is installing anew, until the person's act of 06-setupacts takes a new
key without that, never rolling dbx back. **A key is made once**, at an
installation's first start, and never silently (the owner, 2026-12-30;
D-20261227-1526-11): every disk atomos installs carries the installation's
mark on its ESP, which the sealing takes away once the key is put, and a
start makes a key only where it finds no sealed key and that mark -- said
with its public half. A start that finds a key gone and no mark -- the key
taken off the ESP, the ESP damaged -- makes none, offers no SSH and says so
with the key the record names and the way back, the machine's own key put
back ([the ssh module](../modules/ssh.md#a-key-is-made-once)). A change of db or dbx changes PCR 7 and so leaves the
key unopened at every start, until M8.20 seals it again before the update's
reboot ([the ssh module](../modules/ssh.md#a-key-that-does-not-open)).

## The other things that want the vault at runtime

The host keys are the first customer and not the only one. All three are the
same shape — a secret the image must not contain, needed by something that
starts after the vault — and building the first one badly would have to be
undone for the other two:

- **The WLAN passphrase.** `wlan.passphrase` is a `vault:` reference, and the
  NetworkManager keyfile is written without it. Something has to answer
  NetworkManager's request for a secret, which means a secret agent that reads
  one entry (Q-038, hole 3) — built: the keyring answers it ([decision
  0032](../decisions/0032-networkmanager-asks-the-keyring.md)).
- **The PPPoE password.** The same, through the keyring: the profile carries
  `password-flags=1`, which is NetworkManager's word for "an agent owns this",
  and the derived expectations assert both that and that the keyring gave it.
- **Every on-target service that has a secret.** Each reaches the vault for its
  own entry and no other (Q-019), which is what the socket is for.

## What is blocked on what

Step 2 is the pools, which a virtual machine has (its pools are made by
the build) and an installation waits for the installer to have. Step 1's
machine ID is built: `atomos-init` reads it from the ESP, or makes it there,
and the acceptance test boots a virtual machine twice and is shown the same ID
both times, made once; the installer is to write it to every ESP when it makes
the pool ([Q-130](decided.md#q-130--the-machine-id-beside-the-pool-on-the-esp)).
Steps 3 to 6 are built — the vault's file and cryptography
([decision 0012](../decisions/0012-the-vault-format.md)), unlocking it at boot
([0031](../decisions/0031-the-vault-opened-at-boot.md)), and its runtime half
with the host key in it ([0033](../decisions/0033-the-runtime-vault.md)) — and
the acceptance test boots a virtual machine twice and is shown the same host
key both times, made once.

A machine with SSH and a pool says how its vault opens: the check step refuses
one without a `vault:` block, because the key it keeps is kept there.
