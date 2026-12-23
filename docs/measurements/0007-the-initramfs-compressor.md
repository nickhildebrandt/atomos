# 0007 — Compressing an archive that is already compressed

**Date:** 2026-09-24
**Question:** the initramfs writer ships zstd at level 19, chosen for a case
where the archive holds real files. Here it holds one 166 MB squashfs that was
already compressed at level 15. What does compressing it again buy?
**Answer:** **0.67 % of the image, for twenty-eight seconds of every build.**
The archive is written uncompressed.
**Amended 2026-12-22:** since [decision
0061](../decisions/0061-the-system-on-partitions-of-its-own.md) the archive
no longer holds the squashfs, only `atomos-init`, the disk drivers and the
rescue shell. [Measurement 0196](0196-the-system-read-from-its-slot.md)
measured it again in booted machines: compressed with zstd it makes the UKI
3.3 MB smaller (7.6 to 15.9 %), costs 1.3 to 2.6 s of every build and gains
no boot time measurable. Uncompressed stays.

---

## Input

`examples/office-gateway.atomos.yaml`, built from a warm cache so that what is
being timed is the packing and the assembly rather than `apt`. The root
filesystem is 12,807 paths and 166,301,696 B packed — a Debian system with a
kernel, its modules, dnsmasq, chrony, nftables, OpenSSH, vim and tcpdump.

The initramfs holds three things: `atomos-init` (463,512 B), three driver
modules (~200 kB, already xz-compressed by Debian), and that squashfs.

## What was measured

| | zstd, level 19 | stored | |
| --- | --- | --- | --- |
| The `.efi` | 177,941,504 B | 179,141,632 B | 1,200,128 B, or 0.67 % |
| Build, three runs | 32.5, 32.0, 33.3 s | **4.50, 4.64, 4.50 s** | 28 s of every build |

Same machine, same warm cache, same image; the compressor is the only thing
that moves. The 28 seconds is entirely the compressor: everything else in the
run is identical, and the run without it is 4.5 s.

## Why it is so little

zstd is being handed data that has already been through zstd. What is left to
find is the 0.67 %, which is the small incompressible overhead of the cpio
headers and the three module files that were compressed with a different
algorithm. There is no version of this where it finds more: the input is
compressed, and compressed data is noise.

## What it costs at the other end

The kernel decompresses the initramfs before anything else runs, into memory it
has not yet measured. An uncompressed archive is copied rather than
decompressed. So the stored archive is also the faster boot, and by more than
the file size suggests — this is exactly the case the writer's `Stored`
compressor was written for, and it is the first one to actually turn up.

## What this does not say

**Nothing about the squashfs's own level.** That is
[measurement 0004](0004-squashfs-writer-against-mksquashfs.md) and it stands:
the image is compressed once and read countless times, and level 15 there is
paid for by every read of every file for the life of the machine. This
measurement is about compressing that result a second time, in a wrapper the
kernel unpacks once and throws away.

**Nothing about a kernel setting.** `CONFIG_RD_ZSTD` was required by the
delivery step while the archive was compressed, and is not required now. The
check went with the requirement rather than staying behind as a rule nobody
could explain.
