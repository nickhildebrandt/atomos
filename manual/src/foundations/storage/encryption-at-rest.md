---
type: explanation
---

# Encryption at rest

A disk outlives the trust placed in it: it is stolen with a laptop, sent
back under warranty, sold with a retired server, or pulled from a rack by
someone with a moment alone. Encryption at rest stores data so that a disk
read without its key shows nothing of the contents. This page explains the
layers at which a disk can be encrypted, how a filesystem such as ZFS
encrypts each block and keeps its keys, how the key reaches a machine that
starts unattended, and what encryption at rest does not protect against.

This page builds on [Disks, partitions and filesystems](disks-and-filesystems.md),
[ZFS pools and datasets](zfs.md) and
[Authenticated encryption](../cryptography/authenticated-encryption.md).

## What it protects, and what it does not

Encryption at rest answers one threat: someone holds the disk, and the
machine that knows the key is not running or is not theirs. Where the
disk's data is encrypted, it is the reason a disk taken from a lost laptop
is an inconvenience rather than a data breach, and the reason a failed disk
can be returned or thrown away without being shredded; which of atomos's
pools are encrypted today, [below](#where-atomos-uses-it) says.

It does not protect data on a running machine. Once the key is loaded, the
filesystem decrypts for every program that may read the file, an intruder's
program included. Protecting a running machine is the work of permissions,
isolation and updates; encryption at rest is about the machine that is off,
or about the disk without its machine.

## The layers

{{#diagram encryption-at-rest}}

Encryption can sit at four places between a program and the disk's flash
or platters, and each sees different things:

1. **In the disk itself.** A *self-encrypting drive* encrypts everything it
   stores, under a key it keeps inside, unlocked by a password at start
   (the TCG Opal standard). It costs nothing in speed. But the system
   cannot check it: a study of 2019 by Meijer and van Gastel found that
   several widely sold SSDs could be decrypted without the password,
   because of flaws in their firmware.
2. **Beneath the filesystem, by block.** Linux's *dm-crypt*, usually
   with the *LUKS* header format, presents an encrypted partition as a
   plain block device, and any filesystem goes on top. Every sector is
   encrypted on its own, usually with AES in *XTS mode* (IEEE 1619), whose
   output is exactly as long as its input. That is why block encryption
   cannot authenticate: there is no room beside a sector for a tag, so a
   changed sector decrypts to random bytes rather than being refused. The
   filesystem on top sees all of the data and none of the encryption.
3. **In the filesystem, by block or file.** ZFS's *native encryption*, and
   fscrypt in ext4 and others, encrypt inside the filesystem. The
   filesystem knows which blocks belong to which file and dataset, can give
   each dataset its own key, and has room to store an authentication tag
   with every block. It also knows what it must leave readable to work
   without the key.
4. **In the program.** A program encrypts its own data before it ever
   reaches a file. Only the program can then read it, and only for what it
   chose to protect.

The lower the layer, the more it hides and the less it knows; the higher,
the more precisely it can choose keys and the more it has to leave in the
clear for the layers beneath.

## How ZFS encrypts

{{#diagram encryption-at-rest-keys}}

ZFS encrypts per *dataset*. A dataset created encrypted is an *encryption
root*, and its descendants inherit its key unless they become encryption
roots themselves.

- **Two keys, wrapped.** The data is encrypted under a *master key* that ZFS
  generates at random and never shows. What the operator supplies is a
  *wrapping key*, which only encrypts the master key. Changing the wrapping
  key, `zfs change-key`, rewrites one small record and none of the data.
  The wrapping key is given as a passphrase, stretched with PBKDF2, or as
  32 raw bytes from a file or a program (`keyformat=raw`).
- **Authenticated, per block.** Each block is encrypted with AES-256 in
  *GCM* mode (or CCM), with a random initialisation vector of its own,
  under a key ZFS derives from the master key and a salt it renews
  regularly. The authentication code is stored in the block pointer beside
  the checksum. A block changed on disk fails its authentication and is
  refused, not decrypted into nonsense.
- **Checksums without the key.** ZFS checksums the encrypted block, so a
  scrub, a resilver and a raw send work on a pool whose keys are not loaded.
  [Snapshots, send and receive](snapshots-and-replication.md) explains what
  that makes possible.
- **Metadata partly in the clear.** To manage a pool without its keys, ZFS
  leaves some things readable: see the caveats.

## Where the key comes from

The hardest part of encryption at rest is not the cipher but the moment of
starting. A key typed in at every start protects best and suits no machine
that must start again by itself after a power cut. The usual answers:

- **A passphrase**, typed by a person, stretched by a slow key derivation so
  that guessing is expensive. [Passphrases and key stretching](../cryptography/passphrases.md)
  explains it.
- **A key sealed to the TPM**, which the TPM releases only when the machine
  starts the software it expects, so that the disk in another machine, or
  the machine starting something else, gets nothing. It opens for the
  machine, whoever holds it, and so lets the machine start again by itself.
  [TPM 2.0 and measured boot](../boot/tpm.md) explains sealing.
- **A key opened at a person's login**, wrapped by what that person types,
  which opens that person's data alone. The machine starts without it, and
  that person's data stays closed until they log in.
- **A key from the network**, released by a server on the same network only
  while the machine is there.
- **A key file** on another medium, which is as safe as that medium.

## Erasing by forgetting the key

Encrypted data can be erased without touching it: destroy every copy of the
key and the ciphertext becomes noise. This *cryptographic erase* takes a
moment where overwriting a large disk takes hours, and it reaches the flash
cells an SSD has set aside and no overwrite can address. NVMe's *Sanitize*
command does the same for the drive's own internal key. It is only as
complete as the certainty that no other copy of the key exists.

## Caveats

- **ZFS leaves metadata readable.** Without the key, anyone with the disk
  sees the pool's layout, every dataset's and snapshot's name, their
  properties, sizes and times, how much changed between snapshots, and the
  number and sizes of the objects in each dataset. File names, file
  contents and attributes are encrypted. A dataset name that contains a
  person's name leaks it.
- **Block encryption does not authenticate.** dm-crypt with XTS detects no
  change; a block an attacker replaces decrypts to garbage that the
  filesystem on top may or may not notice.
- **The key is in memory while the machine runs.** A running or suspended
  machine can give its keys away to an attacker with physical access, by
  cold-boot or direct memory access attacks, which encryption at rest does
  nothing against.
- **A key sealed to the TPM opens for the machine, not for a person.** A
  thief who takes the whole machine and lets it start gets as far as its
  login, and from there the system's other defences have to hold. Data
  that must stay closed to them needs a key the TPM does not release by
  itself, one its person brings at login.
- **Two layers cost twice.** Block encryption under a mirror encrypts every
  write once per disk; a filesystem that encrypts and mirrors itself does it
  once.
- **Lost keys are lost data.** Encryption at rest that is done well cannot be
  undone without the key, by anybody, including the owner.

## Where atomos uses it

- A pool is encrypted where the project writes `encrypted: true` for it,
  by ZFS's native encryption, AES-256-GCM, each dataset its own encryption
  root; a pool without it holds its data in the clear. atomos never puts
  dm-crypt under a pool.
- What is encrypted is the datasets of a pool written `encrypted: true`:
  a machine's and its services' under keys from the machine's vault, which
  its TPM opens. A person's data has no key of its own yet: it opens with
  the machine's, and a key opened at that person's login (roadmap M6.27)
  comes with 39-personkeys. The system itself is
  not encrypted: it is public, signed and checked block by block as it is
  read, as [dm-verity](../boot/dm-verity.md) explains, and holds nothing an
  attacker is after.
- A pool's key is derived from the machine's vault and handed to ZFS as a
  credential once the TPM has opened the vault; it is written nowhere, as
  [Trust and keys](../../concepts/trust-and-keys.md) explains.
- No machine's start asks for a PIN, and no setting makes it ask for one:
  a machine starts again by itself after a power cut.
- Encrypted datasets are sent raw only, so a backup hub holds ciphertext
  and never a key, as [Backups](../../concepts/backups.md) explains.
- Because names stay readable, no dataset name atomos makes carries
  personal data.
- Retiring a disk erases it by the drive's own sanitize command where it
  has one, and re-encrypting a pool whose key may be compromised is a
  signed act of its own (both planned).

Today a disk taken out of its machine gives what its pools hold unless a
pool is written `encrypted: true`; a started machine opens what its TPM
opens; and a person's data has no key of its own yet. The claim below holds
once 04-encrypteddefault, which encrypts every pool, and 39-personkeys,
which gives a person's data a key opened at that person's login, have
landed.

Against theft atomos claims exactly this. A disk taken out of its machine
stays closed to anyone without the project's recovery key, for the
machine's data, whose key is escrowed on the ESP, or the person's recovery
code, for that person's data; readable on it stay the signed system, with
the names and SSH keys of the local persons it carries, the names and sizes
of the datasets, and the dataset of sealed records. A whole stolen machine
opens what its TPM opens -- the measured start holding out anything
changed -- and a person's data stays closed until that person signs in; a
reset-and-replay attack on a discrete TPM is not held out. No other wall is
claimed.

Where a machine's desktop signs a person in at boot, the claim does not hold
for that person's data: whoever starts the stolen machine finds that
person's session open, and such a session is a finding on every machine.

Today the screen does not lock before the machine sleeps, and a machine
taken asleep wakes into the session that was open, until roadmap M22.11
and M22.109 are built. Ending a person's session once it has stayed
locked for 24 hours, as at logging out, so that the person's keys leave
memory while the machine runs on, is planned (roadmap M22.16).

## Specifications

- [OpenZFS manual, `zfs-load-key(8)`](https://openzfs.github.io/openzfs-docs/man/master/8/zfs-load-key.8.html)
  and the encryption section of [`zfsprops(7)`](https://openzfs.github.io/openzfs-docs/man/master/7/zfsprops.7.html)
- [NIST SP 800-38D](https://csrc.nist.gov/pubs/sp/800/38/d/final),
  *Galois/Counter Mode (GCM) and GMAC*
- [IEEE 1619-2018](https://standards.ieee.org/standard/1619-2018.html),
  *Cryptographic Protection of Data on Block-Oriented Storage Devices* (XTS)
- [The Linux kernel's dm-crypt documentation](https://docs.kernel.org/admin-guide/device-mapper/dm-crypt.html)
- [NIST SP 800-88 Rev. 2](https://csrc.nist.gov/pubs/sp/800/88/r2/final),
  *Guidelines for Media Sanitization*, cryptographic erase among them
- [C. Meijer and B. van Gastel, *Self-encrypting deception*](https://doi.org/10.1109/SP.2019.00088),
  IEEE Symposium on Security and Privacy 2019

## Related

- [Authenticated encryption](../cryptography/authenticated-encryption.md),
  GCM and why authentication matters
- [TPM 2.0 and measured boot](../boot/tpm.md), sealing a key to a machine
- [Passphrases and key stretching](../cryptography/passphrases.md), keys a
  person can remember
- [Snapshots, send and receive](snapshots-and-replication.md), raw streams
