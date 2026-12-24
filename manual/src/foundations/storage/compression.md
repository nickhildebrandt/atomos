---
type: explanation
---

# Compression and memory

Most data says the same things many times: configuration files repeat
their keys, programs repeat their instructions, logs repeat their lines.
Lossless compression stores such data in fewer bytes and gives back every
byte exactly. That saves disk space and memory, and because a processor
decompresses faster than a disk reads, it often makes reading faster too.
This page explains how lossless compression works, why zstd and LZ4 have
become the standard choices, and three places it is used: a read-only
system image packed with squashfs, a ZFS pool that compresses every block
it writes, and zram, which compresses memory itself.

This page builds on [Disks, partitions and filesystems](disks-and-filesystems.md).

## How lossless compression works

Two ideas, combined, make every modern general-purpose compressor:

1. **Repeats become references.** Abraham Lempel and Jacob Ziv showed in
   1977 (LZ77) that a text can be written as literal bytes and references
   to something earlier, such as *copy 14 bytes from 300 bytes back*. The longer
   the window the compressor looks back into, the more repeats it finds,
   and the more memory it needs.
2. **Frequent symbols get short codes.** What remains -- literals, lengths
   and distances -- is coded so that frequent values take fewer bits than
   rare ones, by Huffman coding (1952) or by the newer *asymmetric numeral
   systems* of Jarek Duda (2009), which come closer to the theoretical
   limit at Huffman's speed.

Data that has no structure, such as encrypted data, random data or data
compressed already, cannot be made smaller: by Shannon's theory of
information there is nothing left to remove. A good compressor notices
that quickly and stores such a block as it is.

Every compressor trades three things against each other: how small the
result is, how fast it compresses, and how fast it decompresses. A
*compression level* chooses how hard the compressor searches for repeats;
higher levels cost more time when packing and usually little or nothing
when unpacking.

## Two compressors, zstd and LZ4

{{#diagram compression}}

**LZ4**, by Yann Collet (2011), does only the first step, with a small
window and no entropy coding. It compresses at several hundred megabytes a
second per core and decompresses at several gigabytes, and it gives up early
on data it cannot compress. Its ratio is modest.

**zstd**, Zstandard, also by Yann Collet, published by Facebook in 2016 and
specified in RFC 8878, does both steps, with a large window, Huffman coding
for literals and Duda's finite-state entropy coding for the rest. Its levels
run from 1, about as fast as LZ4 with a better ratio, to 19 and beyond,
slow to pack and close to xz in size. At every level it decompresses at
roughly the same high speed, about a gigabyte a second per core. That
makes it the right choice where data is packed once and read many times.

A third parameter is the *block size*: how much is compressed together.
Larger blocks find more repeats and compress better, but reading any byte
means decompressing its whole block. A filesystem's block size is a trade
between the ratio of the whole and the cost of one small random read.

## A compressed, read-only image with squashfs

A system image that nobody changes can be packed once, as tightly as
possible. *squashfs*, in the Linux kernel since 2009, is a filesystem made
for that:

- **The files' data in compressed blocks**, 128 KiB each by default and up
  to 1 MiB, each compressed on its own so that the kernel can read any
  part without unpacking the rest.
- **Fragments**: the tails of files, and small files, packed together into
  shared blocks, so that a thousand small configuration files do not each
  take a block.
- **Compressed tables** of inodes, directories, owners and extended
  attributes.
- **Read-only, by design.** No free-space map, no journal, nothing that ever
  changes. The image's bytes are exactly what its builder wrote, so they can
  be checked against a hash.

The kernel decompresses a block when a program reads it and keeps the
result in its page cache, so each block is decompressed once while it stays
in memory. A Debian system of a few hundred megabytes to a few gigabytes
packs with zstd to between a third and three fifths of its size.

## Compression in ZFS

ZFS compresses each record as it writes it, per dataset, with LZ4, zstd at
a chosen level, or gzip. A record that does not shrink by enough is stored
as it is, so incompressible data costs almost nothing. Compression happens
before encryption and before the checksum, and it makes everything after
it cheaper: fewer bytes to encrypt, to write, to send and to keep in the
read cache. On hard disks LZ4 usually makes a pool faster rather than
slower, because the disk, not the processor, is what waits.

## Compressing memory with zram

{{#diagram compression-zram}}

A machine that runs out of memory has three choices: refuse new work, have
the kernel end a process, or move pages that are not being used somewhere
else -- to *swap*. Swap on a disk is slow, wears flash and, on a machine
whose system is in memory and has no disk to spare, may not exist.

*zram* is a block device in memory whose contents are compressed. Used as
swap, it lets the kernel move idle pages into memory again, compressed:
pages of configuration, logs and idle programs typically shrink to a third
or a quarter, so a gigabyte of idle pages costs a few hundred megabytes.
The kernel prefers it to any slower swap.

zram does not create memory. A page that does not compress costs as much in
zram as outside it, and the compressed pages still count against physical
memory. What it gains is room for what compresses, at the price of
processor time when a page moves in or out.

## Caveats

- **Compression cannot help ciphertext.** Data that is encrypted before it
  is compressed does not shrink; compression has to come first, as it does
  in ZFS.
- **Compression and secrets can leak together.** Where an attacker can add
  text of their choosing next to a secret and see the compressed size, the
  size reveals the secret byte by byte (the CRIME and BREACH attacks on
  TLS). Storage at rest is rarely exposed this way; network protocols are.
- **Large blocks cost random reads.** One 4 KiB read from a 128 KiB
  compressed block decompresses all 128 KiB.
- **High levels are for data written once.** zstd at level 19 packs many
  times slower than at level 3 for a few percent; it pays for an image built
  once and read on many machines, not for a database's every write.
- **zram counts as memory.** It postpones running out of memory for data
  that compresses and does nothing for data that does not; it is no
  substitute for bounding what each service may use.
- **Measured ratios are the data's, not the tool's.** A ratio quoted for one
  kind of data says little about another.

## Where atomos uses it

- Every atomos system is a squashfs image compressed with zstd at level 15
  in 64 KiB blocks, written by atomos's own squashfs writer with libzstd
  linked in. The system is read from its partition, and there a random
  read that misses the cache takes 28 to 36 % less time at 64 KiB than at
  128 KiB, for an image 2 to 4 % larger (Q-024, amended 2026-12-24).
  Measured on real images in 2026 at 128 KiB, one with a full GNOME
  desktop, 2.3 GB, packed to 794 MB, and the format was chosen over EROFS
  for being the smallest that still reads fast, as [Image-based and stateless](../../concepts/image-based-and-stateless.md)
  explains the read-only system.
- Every pool atomos makes compresses with LZ4; measurements of zstd against
  LZ4 per processor class are planned. [Add a ZFS pool](../../guides/storage/add-a-zfs-pool.md)
  is the guide.
- Every atomos machine gives half its memory to zram with zstd as swap by
  default,
  because everything a machine without a pool writes is in memory, and
  bounds what each login may hold, since zram adds no room for data that
  does not compress.

## Specifications

- [RFC 8878](https://www.rfc-editor.org/rfc/rfc8878), *Zstandard Compression
  and the application/zstd Media Type*
- [The LZ4 block format](https://github.com/lz4/lz4/blob/dev/doc/lz4_Block_format.md)
- [The Linux kernel's squashfs documentation](https://docs.kernel.org/filesystems/squashfs.html)
- [The Linux kernel's zram documentation](https://docs.kernel.org/admin-guide/blockdev/zram.html)
- [J. Ziv and A. Lempel, *A Universal Algorithm for Sequential Data Compression*](https://doi.org/10.1109/TIT.1977.1055714),
  IEEE Transactions on Information Theory, 1977
- [OpenZFS manual, `zfsprops(7)`](https://openzfs.github.io/openzfs-docs/man/master/7/zfsprops.7.html),
  the `compression` property

## Related

- [Disks, partitions and filesystems](disks-and-filesystems.md), read-only
  and writable filesystems
- [ZFS pools and datasets](zfs.md), where compression meets checksums and
  encryption
- [dm-verity](../boot/dm-verity.md), the check of every block of a squashfs
  system
- [The kernel, processes and files](../linux/kernel-processes-and-files.md),
  memory and the page cache
