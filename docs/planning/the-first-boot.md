# The first boot

What a machine does the first time it starts, and what it must do on every
start after that. Nothing here is built yet: the storage block it rests on does
not exist. It is written down because two things already in the image point at
it — the host keys the `ssh` module deliberately does not ship, and the network
secrets that stay in the vault — and because the wrong version of this is
invisible until somebody's client says the host identification has changed.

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
| 1 | `atomos-init` | Unpacks the image into RAM, finds the data partition, hands over to systemd (built) |
| 2 | The data partition is mounted | Storage: the mounts are built; making the pool is **not** |
| 3 | The machine ID is read from it, or written there on a first boot | Storage: **not built** |
| 4 | The vault is unlocked — as the image's `vault.unlock` says: a passphrase on the console, a TPM sealed to the boot PCRs, or a virtual machine's hypervisor credential (Q-014, Q-123) | Built for the passphrase and the hypervisor ([decision 0031](../decisions/0031-the-vault-opened-at-boot.md)); the TPM's waits for the installer |
| 5 | The runtime vault is available, and writes land in it (Q-016) | **Not built** |
| 6 | The host keys are taken out of the vault, or made and put in it | **Not built** |
| 7 | `sshd` starts | Built, and waiting for 6 |

### Why the machine ID is not in the vault and the host keys are

The machine ID is not a secret — it is in the journal's own file names — and
systemd wants it before anything this project runs. It lives on the data
partition. A host key *is* a secret, is wanted late, and is worth a partition
that cannot be read out of a stolen disk. Two different problems, two different
answers, and saying so here stops somebody from unifying them later on the
grounds that both are "identity".

### `sshd` starts after the vault, or not at all

The unit that produces the host keys is ordered `After=` the vault being open
and `Before=sshd`, and `sshd` requires it. Three consequences, all of them
intended:

- A machine whose vault does not open answers no SSH. It has no identity to
  answer with, and inventing one for the occasion is the thing this avoids.
- Debian's own `sshd-keygen.service` stays enabled and does nothing, because
  the drop-in the `ssh` module writes asks whether a key is there and by then
  one is. It is not removed: it is the fallback below.
- A person on the console can still get in. The vault's passphrase prompt is on
  the console, so the machine is never unreachable in the way that matters.

## The fallback: a machine with no runtime vault

A network-booted machine has the encrypted vault and no runtime half — writes
to it fail loudly (Q-016) — so step 6 cannot store anything. The defined
behaviour is:

**The host keys are ephemeral, made by the distribution's own unit at each
boot, and the machine says so every time.** Not a failure: network boot is the
recovery path, and a recovery image that refuses SSH is a recovery image nobody
can reach. What it must not be is *silent*, so the journal says at every boot
that this machine's SSH identity lasts until it is switched off, and the
expectation set says the same thing where a test can read it.

The alternative — refusing to start `sshd` without a stable key — was rejected
for exactly that reason. A diskless machine with no way in is worse than a
diskless machine whose key an operator was told changes.

**Confirmed** (Q-049): reachability before consistency, and for the reason that
decides it — a host key baked in at build time would be shared by every machine
built from that configuration, which is worse than one that changes.

## The other things that want the vault at runtime

The host keys are the first customer and not the only one. All three are the
same shape — a secret the image must not contain, needed by something that
starts after the vault — and building the first one badly would have to be
undone for the other two:

- **The WLAN passphrase.** `wlan.passphrase` is a `vault:` reference, and the
  NetworkManager keyfile is written without it. Something has to answer
  NetworkManager's request for a secret, which means a secret agent that reads
  one entry (Q-038, hole 3) — built: the vault's agent answers it ([decision
  0032](../decisions/0032-networkmanager-asks-the-agent.md)).
- **The PPPoE password.** The same, through the same agent: the profile carries
  `password-flags=1`, which is NetworkManager's word for "an agent owns this",
  and the derived expectations assert both that and that the agent gave it.
- **Every on-target service that has a secret.** Each reaches the vault for its
  own entry and no other (Q-019), which is what the socket is for.

## What is blocked on what

Steps 2 and 3 are the storage block, which a virtual machine has (its pools
are made by the build). Steps 4 to 6 are the vault: its file format and
cryptography are built ([decision 0012](../decisions/0012-the-vault-format.md)),
and so is unlocking it at boot ([0031](../decisions/0031-the-vault-opened-at-boot.md));
where the runtime half lives, what wraps its key and how the host keys reach
it wait for [Q-128](../QUESTIONS.md#q-128--the-runtime-vault-where-it-lives-what-wraps-its-key-and-the-host-keys-in-it).
Step 7 is built and waiting.

Until then the image behaves as it does today: no host keys ship, Debian's unit
makes a set on each boot, and every reboot is a new SSH identity. That is
correct for a machine with no persistent storage and wrong for one with a data
partition, which is the whole reason this is written down.
