# The squashfs image

The whole root filesystem, compressed, read-only, in one image. It lies on a
slot of its own on every boot disk, held by dm-verity to the root hash the
signed [UKI](uki.md)'s command line carries
([decision 0061](../decisions/0061-the-system-on-partitions-of-its-own.md),
[the disks](disks.md)); at boot `atomos-init` reads it through dm-verity and
mounts it read-only with a tmpfs overlay on top, which is what makes the
running system stateless and the image replaceable. The
[initramfs](initramfs.md) does not carry it: it carries what finds the slot.

## Why we write it

[Decision 0005](../decisions/0005-own-squashfs-writer.md) settles this, and the
reason is a narrowness rather than an ambition. We do not need a general
squashfs writer. We need one that writes the kind of tree atomos produces: one
block size, one compressor, no device nodes — the rootless build sandbox cannot
create them — written once and never modified. A general-purpose library
carries the cases we will never hit and the defects that live in them, which is
what [measurement 0001](../measurements/0001-squashfs-backhand-vs-mksquashfs.md)
found when it caught `backhand` silently writing wrong file contents.

## The shape of the format

Six things, and each needs the one before it to be finished:

| | What it holds |
| --- | --- |
| Data area | File contents, in 64 KiB blocks, each compressed on its own ([Q-024](../QUESTIONS.md), [measurement 0196](../measurements/0196-the-system-read-from-its-slot.md)) |
| Fragments | The tails of files, several packed into one block |
| Inode table | One record per distinct thing, in a metadata stream |
| Directory table | The names, in a metadata stream |
| Tables | Owners, fragments and extended attributes |
| Superblock | 96 bytes at the front, pointing at all of it |

**Metadata streams** are the structure everything but file data lives in: a
stream chopped into blocks of at most 8 KiB uncompressed, each compressed
separately behind a two-byte length whose top bit says the block was stored as
it is. A record in such a stream is addressed by *which block and how far in*,
never by a byte offset — compressed blocks are of unequal size, so there is
nothing to divide.

## The order things are written in

The chain runs the opposite way from how a person reads a filesystem:

1. **File data**, because a file's inode records where its blocks are.
2. **Leaf inodes**, all of them, before any directory. A hard link is a second
   directory entry pointing at the *same* inode, so the target's inode has to
   exist when the entry is built — and the two names can sit anywhere in the
   tree relative to each other.
3. **Directory inodes, from the inside out.** A directory records where its
   listing is; the listing records where each child's inode is. So children
   first, and the root last — which is why the root's address is the one the
   superblock carries.
4. **The tables**, which collect what the earlier steps accumulated.
5. **The superblock**, at the front of the file and known only at the end. It
   is written by seeking back, which is why writing takes something that can
   seek as well as write.

Inode numbers are assigned before any of this, because a directory records its
parent's number and the parent is written after it.

## Basic and extended inodes

Most inode types come in two forms. The basic one is smaller with narrower
fields; the extended one exists for what the basic one cannot express — a
listing over 64 KiB, a file over 4 GiB, more than one name, or any extended
attributes at all. The choice is made from the values rather than by the
caller: a caller who picked wrong would produce an image that is valid, larger,
and structurally unlike the reference for no reason.

The basic file inode has **no field for a link count**, which is why a hard
link forces the extended form. Written as a basic inode, a hard-linked file is
one the filesystem believes has a single name.

## Files with the same contents

Stored once, as `mksquashfs` stores them: a file whose contents a file before
it has is given that file's blocks and tail, and the superblock says
"duplicates removed". It is still a file of its own -- its inode, owner, mode
and attributes; two files with one content are not one file, which is what a
hard link says, and a hard link is still written as one. The bytes decide,
compared whole: not a digest, and not the first blocks, which is what made
`backhand` give one file another's data
([decision 0004](../decisions/0004-squashfs-writer.md)). Only files whose
length another file has are looked at, by their first and last four kibibytes
before the whole, and the first of each contents keeps them, so the layout is
the paths' order's alone.

A Debian image has some six megabytes of such files -- Intel's microcode for
one family under several names, the `copyright` of every package of one
source -- and a container's image written once per range of ids has all of
itself: three to six per cent of an image, and so of its slot, and nothing
in time ([measurement 0057](../measurements/0057-files-stored-once.md), taken
when the image was still held in memory).

## What determinism means here

The same tree gives byte-identical output, across runs and across machines
([§13](../../CONTRIBUTING.md)). Every ordering is fixed here rather than
inherited from a filesystem: paths are sorted, directory entries are sorted by
name as bytes, the id table is in first-seen order, and the order a caller
*added* nodes in does not reach the image — a tree is a set of paths, and two
callers describing the same filesystem get the same bytes.

Nothing records the clock. The superblock's modification time is zero and each
inode carries the time it was given.

## What is deliberately not implemented

**Device nodes, sockets and FIFOs.** The rootless build sandbox cannot create
them, so an image containing one would describe something the build could not
have seen.

**The export table**, which exists so an image can be served over NFS by inode
number. Nothing here is.

**Reading, beyond what the round-trip test needs.** Also no appending, no
modifying an existing image, and no legacy format versions. Anything outside
the subset is refused with a message rather than half-supported.

## What is refused

| Refused | Because |
| --- | --- |
| A path with `.`, `..` or an empty component | An image has no working directory for a relative name |
| A name of more than 256 bytes | The most the kernel reads from a squashfs directory; past it the rest of the directory reads as damaged |
| A link to a target of more than 4095 bytes | The most Linux holds; the kernel refuses a squashfs link past a page |
| The same path twice | The second would silently win |
| A hard link to something absent, to a directory, to a symlink, or to another link | A hard link is a second name for a file, and none of those is one |
| An attribute prefixed anything but `user.`, `trusted.` or `security.` | The format stores the prefix as a number and has one for three. Dropping the attribute silently would be worse than refusing the tree — and a real Debian tree has one, so see [Q-023](../QUESTIONS.md) |
| More than 65535 distinct owners | Every inode stores the id as a 16-bit index, and the superblock their count in sixteen bits; the 65536th has nowhere to be recorded |

## How it is proven

**By round trip**, which is what decision 0005 makes the correctness property:
unpacking reproduces the tree attribute for attribute. That is the property
`backhand` failed.

The reader the tests use is written **from the format description rather than
from the writer** — two implementations written from each other agree with each
other about a format neither reads correctly.

And then across an implementation boundary: a second set of tests hands the
image to `unsquashfs` and checks what it says — and one hands the same tree,
described once, to `mksquashfs` as well, the differential test decision 0005
asks for. Not the same bytes: the compression and the packing of small files
into fragments are each writer's own. The same filesystem: the reference reader
lists the same names in the same order with the same types, modes, owners,
sizes and link targets, counts the same inodes and ids, and unpacks the same
contents and the same attribute, both saying they stored the tree's two files
of one content once. Those are marked `#[ignore]` and
run by the `mechanism` stage when the tool is installed, because a test that
failed on a machine without it would make `squashfs-tools` a dependency of the
test suite — which is exactly what [§3](../../CONTRIBUTING.md) moved it out of.
When it is absent the stage reports a skip, so the gap is visible rather than
silent.

The metadata reader is **fuzzed**, by name in decision 0005: it is where every
table and every inode enters, from a two-byte length and a body that claims a
size. A block claiming to decompress to more than a block is refused rather
than allocated for.

And finally by **booting it**. Real UEFI firmware loads a UKI built here, the
kernel unpacks our initramfs, mounts this image from its slot through
dm-verity and stacks a tmpfs overlay on it — the arrangement the running system actually
uses. That is the test that found the window-size defect
([measurement 0003](../measurements/0003-unprivileged-boot-harness.md)), which
every reader on the build machine had passed, and it is the only test that asks
the question that finally counts.

## Related

- [decision 0005](../decisions/0005-own-squashfs-writer.md) — why this is ours
- [decision 0008](../decisions/0008-link-libzstd.md) — why the compressor is not
- [measurement 0001](../measurements/0001-squashfs-backhand-vs-mksquashfs.md) — the evidence
- [The disks](disks.md) — the slot it lies on
