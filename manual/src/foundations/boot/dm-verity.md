---
type: explanation
---

# dm-verity

Secure Boot and a signed kernel image prove that the kernel is the one its
owner signed. The system the kernel then mounts, gigabytes of programs and
libraries, is too large to check by a signature at every start, and a
signature checked once at start says nothing about a block changed on the
disk an hour later. dm-verity checks every block of a read-only file system
as it is read, against a hash tree whose root is trusted, so that the
system the kernel runs is the system that was signed, byte for byte, for as
long as it runs. This page explains the hash tree, how the kernel checks a
read, how the root is trusted, and what dm-verity does not protect.

This page builds on [Hashes and hash trees](../cryptography/hashes-and-hash-trees.md)
and [Unified kernel images](unified-kernel-images.md).

## The device mapper

The Linux *device mapper* builds virtual block devices out of real ones:
it takes a *table* that says how each range of the virtual device maps onto
others, and a *target* that says what happens on the way. dm-crypt
encrypts, dm-raid mirrors, and dm-verity checks. dm-verity came from
Chrome OS, which used it to keep its system partition unchanged, and has
been part of Linux since version 3.4, in 2012; Android's verified boot
rests on it too.

A dm-verity device has two parts on disk:

- the **data device**, the file system image itself, never written once it
  is made;
- the **hash device**, which holds the hash tree of the data device, and
  can be a separate partition or the end of the same one.

The kernel is given, in the table, the *root hash* and the parameters of
the tree. Everything else it reads from the disk and checks.

## The hash tree

{{#diagram dm-verity-tree}}

The data device is cut into blocks, 4096 bytes each by default. Each block
is hashed, with SHA-256 by default, and with a *salt*, a value mixed into
every hash so that a tree made for one device cannot be reused for
another; in the current format, version 1, the salt comes before the
block's bytes. The digests of the data blocks are written one after the
other into hash blocks of the same size: a 4096-byte block holds 128
SHA-256 digests of 32 bytes. Those hash blocks are hashed in turn into the
next level, and so on, until one block remains. Its hash is the root hash.

The tree is small and shallow. For a system slot of 8 GiB:

| Level | Blocks | Size |
| --- | --- | --- |
| data | 2,097,152 | 8 GiB |
| hashes of the data | 16,384 | 64 MiB |
| hashes of those | 128 | 512 KiB |
| the top block | 1 | 4 KiB |
| root hash | | 32 bytes |

So the whole tree is about 0.8 % of the data, and any block of the data is
three hash blocks away from the root.

This is a *Merkle tree*, named after Ralph Merkle, who described it in
1979: one hash at the top commits to every byte beneath it, and any part
can be checked against the top without reading the rest.

## Checking a read

{{#diagram dm-verity-read}}

dm-verity checks nothing when the device is set up. It checks each block
when something reads it:

1. The kernel reads the data block and computes its hash.
2. It reads the hash block that holds that block's expected digest and
   compares the two.
3. It checks that hash block the same way against the next level, up to
   the root hash in the table, but only as far as it has to: a hash block
   once verified is kept in memory and trusted, so most reads cost one hash
   of one block.
4. If every comparison holds, the read returns the data. If one fails, the
   read fails with an I/O error, and the program that asked gets no data
   at all, never changed data.

What happens beyond the error is a choice in the table: the default refuses
the read; `restart_on_corruption` restarts the machine; `panic_on_corruption`
stops the kernel. A system can also be told to correct damage rather than
refuse it, by *forward error correction*. Reed-Solomon codes stored after
the tree let dm-verity repair a damaged block, from the parity of the blocks
interleaved with it, before it checks it. An attacker cannot use the
correction to slip in a change, because the corrected block still has to
match its hash.

## Where the root comes from

The root hash is the only value that has to be trusted; everything else is
checked against it. It therefore has to come from somewhere already
checked. Two ways are common:

- **On a signed command line.** The kernel's command line names the root
  hash and the tree's parameters, and the command line is inside a signed
  unified kernel image. Secure Boot checks the image, the image carries the
  root, the root checks every block: the chain is complete, from the
  firmware to the last byte of the system.
- **Signed by itself.** The kernel can be given a signature of the root
  hash and check it against a key in its own keyring
  (`root_hash_sig_key_desc`). This lets a system mount verity images that
  were not known when its kernel image was built.

systemd names the root hash on the command line `roothash=` and the tree's
options `systemd.verity_root_options=`; with them, the command line holds
everything, and a superblock on the hash device, which an attacker could
write, is not needed.

## Why read-only

dm-verity works because the data never changes: a tree computed once holds
for every read. A file system that is written cannot be checked this way,
because each write would change the root. A system built on dm-verity
therefore splits what it holds:

- the **system**, read-only, checked by verity, replaced whole by an update;
- the **state**, writable, kept somewhere else: a file system in memory
  that is empty at each start, or an encrypted pool for data that must
  last.

This is also why such a system cannot be changed in place, by a package
manager or by hand, and why an update writes a whole new system beside the
old one, as [A/B updates and boot counting](ab-updates.md) explains.

## Caveats

- **Only what is read through verity is checked.** The writable state, the
  configuration a machine keeps on a separate file system, and anything in
  memory are outside it. An attacker who gains control of a running system
  is not stopped by dm-verity; dm-verity only makes sure the next start
  begins from the signed system again.
- **It does not protect against an older signed system.** An attacker who
  can write the disk can put back a whole older slot with its tree and the
  older kernel image that names its root. Every check holds, because each
  was signed. Refusing older versions needs a minimum version kept in the
  TPM or in the firmware.
- **Errors come late.** A block damaged on the disk is found when it is
  read, which may be hours after the start, as an I/O error in whatever
  program reads it. A system that wants to know at start has to read every
  block once, which takes as long as reading the disk.
- **Corruption is not always an attack.** A failing disk produces the same
  error as a changed block. Forward error correction repairs some of it;
  the rest stops the program, or the machine if the table says so.
- **The hash's driver is chosen once, when the table is loaded.** The
  kernel has several implementations of SHA-256 -- a generic one in C, and
  ones that use the processor's own instructions (SHA-NI, AVX2, AVX,
  SSSE3) -- and dm-verity takes the one of the highest priority that is
  registered at the moment its table is loaded, and keeps it for as long
  as the device lives. Where the generic one is built into the kernel and
  the faster ones are modules, nothing asks for a module: the kernel's
  crypto API requests one only when it has no implementation at all. A
  system that sets dm-verity up before those modules are loaded hashes
  every block it ever reads with the generic implementation -- on a
  processor with SHA-NI about three times the work per block -- and a
  module loaded later changes nothing for that device. The kernel says
  which it took: `device-mapper: verity: sha256 using shash "sha256-ni"`.
- **The root hash must be trusted from somewhere.** A root hash on an
  unsigned command line, or a system started with Secure Boot off, makes
  dm-verity check the system against a value the attacker chose.

## Where atomos uses it

- Every atomos machine runs its system read-only from a slot of its own,
  checked through dm-verity, with the root hash and every parameter of the
  tree on the signed command line of its unified kernel image, as
  [Image-based and stateless](../../concepts/image-based-and-stateless.md)
  explains.
- The tree uses SHA-256 on 4 KiB blocks with a salt derived from the
  configuration's name, so that the same configuration builds the same
  tree, and two roots of Reed-Solomon parity, which repair one damaged
  block in every 253 at a cost of 0.8 % of the image.
- `atomos-init`, the initial file system's process 1, sets the verity device
  up itself from the command line's words and finds the slot whose tree
  matches the root hash, on whichever disk it lies.
- Before it loads the table, `atomos-init` loads every implementation of
  SHA-256 the initial file system carries -- each module the kernel's
  `modules.alias` names for the names the crypto API asks by,
  `crypto-sha256` and `crypto-sha256-all` -- so that dm-verity takes the
  best one the processor runs, and says which modules it loaded. A module
  for instructions the processor lacks refuses to load and is passed
  over; where none loads, the generic implementation, built into the
  kernel, hashes, and the machine starts all the same. Every machine
  claims the result (`target:root/hash_driver`): the driver the kernel
  says dm-verity took is the best one it has.
- An update writes a new system and its tree into the slot not in use, as
  [Updates and boot assessment](../../concepts/updates-and-boot-assessment.md)
  explains.

## Specifications

- [dm-verity](https://docs.kernel.org/admin-guide/device-mapper/verity.html),
  the Linux kernel's documentation of the target, its table and its format
- [veritysetup](https://man7.org/linux/man-pages/man8/veritysetup.8.html),
  cryptsetup's tool that formats and opens a verity device
- [systemd-veritysetup-generator](https://www.freedesktop.org/software/systemd/man/latest/systemd-veritysetup-generator.html),
  `roothash=` and `systemd.verity_root_options=` on the command line
- [Discoverable Partitions Specification](https://uapi-group.org/specifications/specs/discoverable_partitions_specification/),
  the partition types of a root file system and its verity tree
- [Merkle 1987](https://doi.org/10.1007/3-540-48184-2_32), *A Digital
  Signature Based on a Conventional Encryption Function*, CRYPTO 1987, the
  hash tree

## Related

- [Hashes and hash trees](../cryptography/hashes-and-hash-trees.md), the
  principle the tree is built on
- [Unified kernel images](unified-kernel-images.md), whose signed command
  line carries the root hash
- [A/B updates and boot counting](ab-updates.md), how a read-only system is
  replaced
- [Compression and memory](../storage/compression.md), the compressed file
  system that lies on the data device
