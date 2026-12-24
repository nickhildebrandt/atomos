# 0005 — 128 KiB against 256 KiB, on a real root filesystem

**Date:** 2026-09-24
**Question:** [Q-024](../QUESTIONS.md): 128 KiB ships, from the principle that
an image is compressed once and read countless times. What does that choice
cost?
**Answer:** **1.5 MB of image, which is 5.7 %**, and nothing measurable in
sequential reading. Packing is 20 % faster at 128 KiB. The decision stands, and
its price is now a number.
**Amended 2026-12-22:** the image no longer lies in RAM but in a slot of
its own, read through dm-verity ([decision
0061](../decisions/0061-the-system-on-partitions-of-its-own.md)), and the
random read this record could not measure has been measured in booted
machines: [measurement 0196](0196-the-system-read-from-its-slot.md). There
64 KiB reads a random page in 28 to 36 % less time than 128 KiB, for 1.9 to
3.6 % more image, and 256 KiB reads 1.1 to 1.6 times slower; the RAM this record
weighed is now a slot's disk. Its numbers stand for the tree they were
taken on; its conclusion is put to the owner again there.
**Amended 2026-12-24:** decided: **64 KiB** (D-20261222-2056-14,
[Q-024](../QUESTIONS.md)). This record is the reasoning for an image held
in RAM, which decision 0061 ended; the block size is 0196's, and a
program's start to readiness at 64 against 128 KiB is [measurement
0350](0350-a-program-s-start-to-readiness-by-block-size.md).

---

## Input

The same tree as [measurement 0004](0004-squashfs-writer-against-mksquashfs.md):
`debian:trixie-slim`, manifest digest
`sha256:7792b1f7702a86946cd518db72b6a407302c3e9bc1635634368b878189e8221c`,
3,268 entries, 78,805,251 B apparent, pulled and packed by atomos itself. Same
machine, same compressor, same level — the block size is the only thing that
moves.

## What was measured

| | 128 KiB | 256 KiB | |
| --- | --- | --- | --- |
| Image size | 27,119,616 B | **25,575,424 B** | 5.7 % smaller |
| Pack, three runs | **0.67, 0.70, 0.78 s** | 0.85, 0.86, 0.88 s | 20 % slower |
| Peak memory | 306 MiB | 332 MiB | 8 % more |
| Unpack whole image, one thread | 0.19, 0.23, 0.24 s | 0.18, 0.22, 0.22 s | within noise |

Unpacking is `unsquashfs -p 1` into `/dev/shm`, so that what is being timed is
decompression rather than a disk.

## What was not measured, and why it is the half that matters

**Random access.** A running system does not unpack its root filesystem; it
mounts it and reads a file here and a file there. On a mounted squashfs, a read
of one page costs one *block* of decompression — so at 256 KiB, reading a
hundred bytes of `/etc/hosts` decompresses a quarter of a megabyte instead of
an eighth.

That is the cost the block size is actually about, and measuring it needs the
image mounted, which needs privileges this build does not have and should not
ask for. The [boot test](../boot/atomos-init.md) mounts one inside a guest and
is where such a measurement would belong.

So the number above is the *upper bound on what 128 KiB costs* — 1.5 MB — and
the thing it buys is unmeasured but structural: half the decompression per
random read, on every read, for the life of the machine.

## What it means for an image held in RAM

The root filesystem is a squashfs held in RAM with an overlay on top, so image
size is memory every machine gives up permanently. 1.5 MB of a 27 MB image is
real and small: on a machine with a gigabyte it is a tenth of a per cent.

Against that: every file the system reads at runtime is decompressed out of a
block, and the machine does that for as long as it runs.

## Conclusion

**128 KiB stays**, and Q-024's principle is now stated with a price rather than
as a preference: *compressed once, read countless times* costs 5.7 % of the
image and buys half the work per random read.

Worth revisiting if either side of that changes — an image that grows to
hundreds of megabytes makes the 5.7 % a real amount of RAM, and a measurement
from inside a booted guest would replace the structural argument with a number.

## Related

- [decision 0005](../decisions/0005-own-squashfs-writer.md) — why the writer is ours
- [measurement 0004](0004-squashfs-writer-against-mksquashfs.md) — the same tree, against `mksquashfs`
- [Q-024, Q-028](../QUESTIONS.md)
- [The squashfs image](../output/squashfs.md)
