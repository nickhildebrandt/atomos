---
type: explanation
---

# UEFI Secure Boot

Whoever can change the first program a computer runs controls everything
that runs after it: a boot loader that has been tampered with can hand the
kernel a changed command line, load a changed kernel, or hide itself from
the system it starts. UEFI Secure Boot closes that door at the firmware.
The firmware starts a program only if it is signed by a key the firmware
trusts, or is listed by its hash, and is not revoked. This page explains
the keys involved, how the firmware decides, who may change the keys, and
what Secure Boot does not cover.

This page builds on [How a PC starts](how-a-pc-starts.md) and
[Digital signatures](../cryptography/signatures.md).

## The four key stores

{{#diagram uefi-secure-boot-keys}}

Secure Boot keeps its trust in four authenticated firmware variables, each a
list of certificates or hashes:

| Variable | Name | What it holds | Who may change it |
| --- | --- | --- | --- |
| `PK` | Platform Key | one certificate, the owner of the platform | the holder of the current PK |
| `KEK` | Key Exchange Keys | certificates allowed to change `db` and `dbx` | the PK |
| `db` | the signature database | certificates and hashes of what may start | a KEK or the PK |
| `dbx` | the forbidden signature database | certificates and hashes of what may never start | a KEK or the PK |

The *Platform Key* is the root: whoever holds it owns the machine's trust.
It signs changes to `KEK`, the keys of those allowed to maintain the lists.
`db` is the allow list. `dbx` is the deny list, and it wins: a program that
`db` allows and `dbx` forbids does not start.

Each change to one of these variables is itself a signed message, an
*authenticated write*, which carries a time stamp; the firmware takes it
only if it is signed by a key one level up and newer than the variable's
last change. So nobody can replace `db` without a key from `KEK`, and nobody
can replay an older `db`.

Most PCs leave the factory with a PK of their vendor, Microsoft's KEK, and
in `db` two Microsoft certificates: one for Windows and one, the *UEFI CA*,
for everything else Microsoft has agreed to sign, such as Linux
distributions' `shim` and the option ROMs of graphics and network cards.
Microsoft's certificates of 2011 reach their end in 2026 and are replaced by
certificates of 2023, which firmware and `db` updates deliver.

## How the firmware decides

{{#diagram uefi-secure-boot-check}}

When Secure Boot is on and the firmware is about to start a PE program, a
boot loader, a kernel or an option ROM, it:

1. Computes the program's *Authenticode hash*: a SHA-256 over the file,
   leaving out the few fields the signature itself goes into.
2. Refuses the program if that hash, or the certificate of any of its
   signatures, is in `dbx`.
3. Starts it if the hash is in `db`, or one of its signatures verifies under
   a certificate in `db` or one that a certificate in `db` issued.
4. Refuses it otherwise.

The signature is a PKCS #7 structure in the PE file's certificate table, the
format Windows uses for signed programs. Signing a file needs no help from
anyone: whoever holds a key whose certificate is in `db` can sign.

## Modes, and taking ownership

The firmware is in one of a few *modes*, which the UEFI Specification names:

- **Setup mode**: no PK is enrolled. The keys may be written without a
  signature, and nothing is checked. A machine whose owner cleared the keys
  in the firmware's menu is in setup mode.
- **User mode**: a PK is enrolled, and Secure Boot is enforced when it is
  switched on.
- **Deployed mode**: like user mode, and the platform cannot be returned to
  setup mode from software.

Enrolling one's own keys -- a PK of one's own, a KEK and a `db` with one's
own certificate -- makes the owner of a machine the only party who can
decide what it starts. Many owners keep Microsoft's KEK and `db`
certificates beside their own, because option ROMs are signed by
Microsoft's UEFI CA, and a graphics card whose ROM does not start leaves a
machine without a picture at boot.

## Shim, and revocation at scale

Linux distributions do not hold a key in every PC's `db`. Instead, Microsoft
signs a small first-stage loader, *shim*, with its UEFI CA, and shim carries
the distribution's own certificate and its own list of *Machine Owner Keys*,
MOK. shim starts only what the distribution, or the machine's owner through
MOK, signed. This lets a distribution's media start on any PC out of the
box, at the cost of trusting Microsoft's signing service and everything it
ever signed.

Revoking what was once signed is the hard part. After the BootHole flaws in
GRUB (2020), every vulnerable shim and GRUB would have needed a `dbx` entry,
and `dbx` lives in a few dozen kilobytes of flash. The answer was *SBAT*,
Secure Boot Advanced Targeting: each signed binary carries a section that
names its component and a generation number, and a minimum generation per
component is enforced. One small entry then revokes all older builds of a
component at once.

## Caveats

- **Secure Boot checks only what the firmware starts.** It says the boot
  loader and the kernel are signed; what the kernel then mounts, and what it
  runs, are outside its view. A system that wants the whole chain checked
  has to extend it itself: the kernel's root file system by a hash on the
  signed command line, as [dm-verity](dm-verity.md) does.
- **Signed is not safe.** A signed program with a flaw stays signed. The
  BlackLotus boot kit (2023) used a flaw in a Windows boot manager that
  Microsoft had signed and not yet revoked, and its patch took more than a
  year to be revoked everywhere, because revoking breaks old media.
- **The keys are only as good as their keeping.** PKfail (2024): hundreds of
  PC models shipped with a test Platform Key whose private half had been
  published, so that anyone could sign a `db` of their choosing for them.
- **Firmware bugs undermine the check.** The firmware enforces Secure Boot,
  and a flaw in the firmware, such as an image parser that runs code before
  any check, bypasses it.
- **Anyone at the firmware's menu may switch it off**, or clear the keys,
  unless the menu has a password. Secure Boot then refuses nothing. That a
  machine was started with Secure Boot off is not visible to the system
  unless something records it, which is what the TPM's PCR 7 does
  ([TPM 2.0 and measured boot](tpm.md)).
- **Revocation changes measurements.** An update to `dbx` changes what the
  TPM measures into PCR 7, so a secret sealed to PCR 7 has to be sealed again
  after it.
- **No version, no rollback protection.** Secure Boot accepts an older
  signed program as readily as the newest one, unless it is in `dbx` or below
  an SBAT minimum.

## Where atomos uses it

- Every atomos machine boots with Secure Boot enforcing, under the
  project's own keys and without shim, and every unified kernel image the
  build makes is signed with the project's `db` key, as
  [Trust and keys](../../concepts/trust-and-keys.md) explains.
- Microsoft's KEK and `db` certificates stay beside the project's own, so
  that option ROMs and another system on the same disk still start, and the
  `db` certificate comes on every medium atomos writes, with a text on
  enrolling it, as
  [Manage Secure Boot keys and the TPM policy](../../guides/secrets/manage-secure-boot-keys.md)
  describes.
- `atomos test` starts every machine it tests in firmware with the project's
  keys enrolled and Secure Boot enforced; there is no unchecked path.
- Revoking old unified kernel images through `dbx` updates signed by the
  KEK is planned.

## Specifications

- [UEFI Specification](https://uefi.org/specifications), version 2.11, its
  part "Secure Boot and Driver Signing"
- [Windows Authenticode Portable Executable Signature Format](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/authenticode),
  how a PE file is hashed and signed
- [SBAT](https://github.com/rhboot/shim/blob/main/SBAT.md), shim's
  specification of Secure Boot Advanced Targeting
- [UEFI Revocation List File](https://uefi.org/revocationlistfile), the
  published `dbx` updates

## Related

- [How a PC starts](how-a-pc-starts.md), the firmware and the programs it
  starts
- [TPM 2.0 and measured boot](tpm.md), which records what Secure Boot let
  through
- [Unified kernel images](unified-kernel-images.md), one signed file for
  kernel, initial file system and command line
- [Certificates and TLS](../cryptography/certificates-and-tls.md), what a
  certificate is and who issues it
