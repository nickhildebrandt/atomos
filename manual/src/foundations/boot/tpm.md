---
type: explanation
---

# TPM 2.0 and measured boot

Secure Boot decides what may start, but it keeps no record of what did, and
it cannot hold a secret. A machine that is to open an encrypted disk on its
own, without a person typing a passphrase, needs somewhere to keep the key
that releases it only to the system its owner meant to run. The Trusted
Platform Module, TPM, is that place: a small, separate processor that
records what the machine started and keeps keys that it hands out only
while those records hold the values they were sealed to. This page explains
how the TPM measures a start, what its registers mean, how a secret is
sealed to them, and where its protection ends.

This page builds on [How a PC starts](how-a-pc-starts.md),
[UEFI Secure Boot](uefi-secure-boot.md) and
[Hashes and hash trees](../cryptography/hashes-and-hash-trees.md).

## What a TPM is

A TPM is a processor with its own memory, its own random number generator
and its own keys, which never leave it in the clear. The Trusted Computing
Group, TCG, an industry consortium, publishes its specification; version
2.0 of 2014, also an international standard as ISO/IEC 11889, replaced
version 1.2, which knew only SHA-1. A TPM comes in three forms:

- a **discrete chip** on the mainboard, connected to the processor by a
  slow bus, LPC, SPI or I2C;
- a **firmware TPM**, a program in the processor's own security processor,
  such as Intel's PTT or AMD's fTPM;
- a **virtual TPM**, a program on a hypervisor that gives a virtual machine
  one, such as `swtpm` for QEMU.

All three speak the same commands. They differ in what an attacker with the
machine in hand can reach.

## Measuring: the PCRs

{{#diagram measured-boot-pcrs}}

A TPM has *platform configuration registers*, PCRs: 24 of them on a PC, each
as wide as a hash, kept in one *bank* per hash algorithm, SHA-256 on every
current machine. A PCR cannot be written. It is zero when the machine is
reset, and the only way to change it is to *extend* it:

```text
PCR[n] (new) = SHA-256( PCR[n] (old) || digest of what was measured )
```

The new value is the hash of the old value and the new measurement put side
by side. Because a hash cannot be run backwards, no sequence of extensions
can bring a PCR to a value it is meant to have unless the same
measurements were made in the same order. A step that measures the next
step before it runs it, all the way from the firmware's first code, gives a
chain in which any changed link changes every PCR value after it. This is
*measured boot*: the TPM does not stop anything from starting, it only
records it in a way that cannot be undone until the next reset.

Each step that extends a PCR also writes an entry into the *event log*,
which the firmware keeps in memory and the system can read: what was
measured, into which PCR, and its digest. Replaying the log, extending each
PCR from its value at reset with each digest in turn, must give the PCR's
current value; if it does not, the log was changed or is missing entries.
If it does, the log's digests are the ones the TPM was given, and nothing
more: an entry's own words of what was measured are covered by its digest
only for the kinds of entry whose digest the TCG PC Client Platform
Firmware Profile defines as the hash of those words. A replay that matches
is therefore no true account of the start by itself: whoever reads the log
checks each entry's words against its digest, kind by kind, and believes
none it cannot check. The firmware's log holds what the firmware and the
boot loader measure; what the running system measures later, such as the
phases of the start systemd extends PCR 11 with, and PCR 15, has a log of
its own.

The Linux TPM PCR Registry of the UAPI Group records what each PCR holds on
a Linux system. The ones that matter most:

| PCR | Holds |
| --- | --- |
| 0 | the firmware's own code |
| 1 | the firmware's settings, and the boot variables `BootOrder` and `Boot####` |
| 2, 3 | option ROMs and their data |
| 4 | the boot loader and every program the firmware started after it |
| 5 | the partition table, the boot manager's configuration, and the firmware's leaving of its boot services |
| 7 | the Secure Boot state: whether it is on, PK, KEK, db, dbx, and which db entry let each program start |
| 9 | the initial file system the kernel loaded |
| 11 | the unified kernel image's parts, measured by systemd's stub, and later the phases of the start |
| 12 | what configures the kernel from outside the image: a command line added to it, credentials |
| 15 | the machine's identity and the volumes it unlocked |

PCR 0 to 5 depend on the firmware and change with a firmware update. PCR 7
depends only on the Secure Boot keys, so it stays the same across updates of
the system and is a good anchor. PCR 11 changes with every new kernel image.

## Keys that never leave

The TPM holds very few keys inside it. Its *storage hierarchy* starts from
a *seed*, a random secret made once inside the chip; from it the TPM
derives a *storage root key*, the same each time it is asked for. Every
other key and every sealed secret is stored outside the TPM, encrypted
under the key it was created under, and can only be loaded back into the same TPM. An
attacker who copies a sealed object off the disk holds an encrypted blob
that no other TPM can open.

The *endorsement key*, from a second seed, identifies the TPM itself; its
manufacturer signs a certificate for it, by which a remote party can tell a
real TPM from a program pretending to be one. A *quote* is the TPM's
signature, by a key it vouches for, over the current PCR values: the basis
of *remote attestation*, where a server checks what a machine started
before it trusts it.

## Sealing to a policy

{{#diagram measured-boot-sealing}}

To *seal* a secret is to store it under the TPM with a *policy*: a list of
conditions that must hold for the TPM to hand it back. A policy is not
stored as a list; it is a hash, built up by extending a digest with each
condition, the same way a PCR is extended. To unseal, the caller starts a
*policy session* and asks the TPM to check each condition in turn; the TPM
extends the session's digest as each one holds, and releases the secret
only if the session's digest at the end equals the policy the secret was
sealed with.

The conditions a machine's start depends on:

- **`PolicyPCR`** names some PCRs and their expected values. The secret
  opens only while those PCRs hold exactly those values.
- **`PolicyAuthorize`** names a public key instead of values. The secret
  opens for any policy that the holder of the private key has signed. A
  system whose PCR 11 changes with every update signs, for each new kernel
  image, the PCR 11 value that image produces; the TPM checks the signature
  and accepts it. One seal then holds for every version its owner signs,
  and for nothing else.

A policy can also ask for a value a person knows, `PolicyAuthValue`, and
the TPM guards such a value against guessing. Every wrong authorization
counts towards its *dictionary attack lockout*, after which it refuses for
a time that grows with the failures, so even a short value withstands
guessing. A start that asks for one cannot happen unattended.

## Counters that only go up

A TPM keeps a little non-volatile memory, *NV indices*, which can be
defined as *counters*: they start at zero and can only be incremented. A
counter in the TPM is a minimum that an attacker cannot lower by copying an
old disk image back, because the TPM is not part of the disk. It is the
standard way to give a system *rollback protection*: a version below the
counter is refused.

## Caveats

- **The bus can be read.** A discrete TPM sends what it unseals over a slow
  bus on the mainboard. With a probe on that bus, researchers have read
  disk keys as the machine started, with tools costing a few euros. A
  session encrypted to the TPM, *parameter encryption*, closes this to a
  probe that only listens; a seal to PCRs alone does not. It does not close
  it to an *interposer*, a chip on the bus that answers in the TPM's place,
  where the key the session is encrypted to was read from the TPM without
  being checked: the interposer hands over a key of its own. A key known
  from elsewhere -- recorded when the machine was installed, or certified
  by the TPM's maker -- keeps it from reading what is unsealed; an
  interposer that changes what is measured on its way to the TPM is out of
  reach of any session.
- **A discrete TPM can be reset on its own.** Whoever resets the chip
  apart from the processor and then extends its PCRs with the measurements
  of a proper start, from a system of their own, unseals what a seal to
  PCRs holds.
- **A machine stolen whole still starts.** Sealing protects a disk taken out
  of its machine, not the machine: whoever carries it away and switches it
  on gets the same measurements and the same unsealed key. What must stay
  closed even then needs a key the TPM does not release by itself, such as
  one a person brings when they log in.
- **Measured is not checked.** A TPM records; it refuses nothing at start.
  What it protects is only what is sealed to it, and only as long as the
  PCRs chosen cover everything an attacker could change. A seal that leaves
  out PCR 12 lets an added command line through; one that leaves out PCR 7
  lets a machine with Secure Boot switched off unseal.
- **The firmware's measurements are the firmware's.** PCR 0 to 7 are only
  as honest as the firmware that extends them, and a flaw in it can
  measure one thing and run another. Firmware updates also change them,
  so a secret sealed to PCR 0 must be sealed again after every one.
- **Implementations have flaws.** TPM-Fail (2019) recovered signing keys
  from timing differences in Intel's firmware TPM and one discrete chip;
  faulTPM (2023) extracted an AMD firmware TPM's secrets by disturbing its
  supply voltage, with hours of physical access.
- **A TPM is not a backup.** A sealed key exists only in that TPM. A broken
  mainboard, a cleared TPM or a firmware update that resets it loses every
  seal, so every sealed secret needs a recovery path that does not depend
  on the TPM.

## Where atomos uses it

- An atomos machine's vault is opened by its TPM, sealed to the Secure
  Boot state in PCR 7, to an empty PCR 12 and to PCR 11 through a policy
  signed for every image of that machine, so that a seal holds across
  updates, as [Trust and keys](../../concepts/trust-and-keys.md) explains.
  What is sealed is the device's own key, made at random as the machine is
  installed, and it is sealed once, at installation, for the start after
  it, PCR 12 empty included; nothing seals it again, and the first start
  writes nothing. Today the stand-in for atomos Setup that `atomos test`
  lays in a test machine seals it; atomos Setup does once roadmap M8.30 is
  built.
- Every session atomos opens is encrypted to the storage key at
  `0x81000001` as the TPM names it: a probe that only listens on the bus
  reads nothing it unseals; an interposer is not held out. Holding the key
  to the one recorded at installation is planned.
- PCR 11 is extended again as soon as the machine leaves its early start,
  so a service that starts later cannot unseal the key.
- A counter in the TPM holds the day of the oldest version a machine still
  accepts, so an older version is refused even when its signature holds, as
  [Updates and boot assessment](../../concepts/updates-and-boot-assessment.md)
  explains.
- A second counter anchors the ledger of the
  [velocity brake](../../concepts/the-velocity-brake.md), and an ordinary
  index beside it records the count it was begun at, so that a ledger put
  back to an older copy is caught.
- The keys atomos keeps in the TPM -- the one that anchors the journal at
  each start, and the attestation key that quotes the PCRs -- are used by
  one service alone, the device signer. No service that talks to the
  network opens the TPM: one that is taken over could otherwise ask the
  TPM to sign whatever it liked, with the machine's own keys. The signer
  has no network of its own, answers only the services the image names
  for each kind of signature, and builds what it signs itself, so a
  service can ask it for a quote, never for a signature over bytes of its
  choosing.
- No machine's start asks for a PIN, and no setting makes it ask for one.
  Today a person's data has no key of its own yet and opens with the
  machine's, and a disk taken out gives what its pools hold unless a pool
  is written `encrypted: true`. Once 04-encrypteddefault and 39-personkeys
  have landed, this holds. The data that matters is the persons' and the
  services' datasets: a person's opens only with that person's login
  (roadmap M6.27), and the services' open by the TPM, so that a machine
  starts again by itself after a power cut. The system itself is public,
  signed and checked, and is not encrypted. A whole stolen machine opens
  what its TPM opens -- the measured start holding out anything changed --
  and a person's data stays closed until that person signs in; a
  reset-and-replay attack on a discrete TPM is not held out. Where a
  machine's desktop signs a person in at boot, the claim does not hold for
  that person's data: whoever starts the stolen machine finds that
  person's session open, and such a session is a finding on every machine.
  [Encryption at rest](../storage/encryption-at-rest.md#where-atomos-uses-it)
  says all that atomos claims against theft.
- `atomos test` gives every machine it starts a virtual TPM, `swtpm`.

## Specifications

- [TPM 2.0 Library Specification](https://trustedcomputinggroup.org/resource/tpm-library-specification/),
  the Trusted Computing Group's specification of the TPM's commands and
  objects
- [TCG PC Client Platform Firmware Profile Specification](https://trustedcomputinggroup.org/resource/pc-client-specific-platform-firmware-profile-specification/),
  what a PC's firmware measures into which PCR, and the event log
- [Linux TPM PCR Registry](https://uapi-group.org/specifications/specs/linux_tpm_pcr_registry/),
  the UAPI Group's record of the PCRs a Linux system uses
- [systemd-measure](https://www.freedesktop.org/software/systemd/man/latest/systemd-measure.html),
  how a signed PCR 11 policy is computed and signed

## Related

- [UEFI Secure Boot](uefi-secure-boot.md), whose state PCR 7 records
- [Unified kernel images](unified-kernel-images.md), whose parts PCR 11
  records
- [Hashes and hash trees](../cryptography/hashes-and-hash-trees.md), the
  hash an extension is made of
- [Digital signatures](../cryptography/signatures.md), what a signed policy
  rests on
- [Virtual machines](../availability/virtual-machines.md), and the virtual
  TPM a guest gets
