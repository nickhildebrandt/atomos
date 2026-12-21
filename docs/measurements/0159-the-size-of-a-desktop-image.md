# 0159 -- The size of a desktop image

**Date:** 2026-12-21
**Question:** How large is a typical atomos Desktop image as atomos
delivers it, and how large is its system once unpacked?
**Answer:** **817.5 MB delivered** (817,534,144 B, 779.7 MiB) for the
example laptop with the atomos Desktop: the read-only root as squashfs with
zstd at level 15 (761.9 MB), the signed kernel image (43.4 MB), the verity
hashes (12.1 MB) and the boot loader (0.13 MB). Unpacked, the root holds
2.03 GB in 26,484 files. The build states a minimum of a 20 GB disk and
1.34 GB of memory. Measured before the desktop's own blocks had landed: the
number will change as the desktop grows, and this record is the one place
the website reads it from.

---

## Input

**The configuration.** `examples/laptop-desktop`, its `laptop.atomos.yaml`
as the repository holds it, built at version `20261221T0724Z`.

**The tree.** `develop` at 688b27f96, with the desktop machine's and this
measurement's blocks laid over it, staged and not yet landed.

**The build.** `atomos build laptop.atomos.yaml --keys <temporary> --new-pcr-policy-key --output <temporary>/out/laptop --yes`,
with keys made for the run and thrown away after it.

## Hardware

The Azure build machine atomos-build5 (32 cores, 128 GiB, local NVMe). A
size does not depend on the machine that builds it.

## Method

Each file of the output is read by its size in bytes (`stat -c %s`), with
nothing compressed further: the root is already squashfs, compressed with
zstd at level 15 by atomos's own writer. The unpacked size is the sum of
the sizes of the root's regular files as `unsquashfs -lln` lists them. The
minimum disk and memory are what the build's summary states.

## Raw numbers

| Part | Bytes | Size |
| --- | ---: | ---: |
| Root, squashfs, zstd 15 | 761,917,440 | 761.9 MB |
| Signed kernel image (UKI) | 43,399,520 | 43.4 MB |
| Verity hashes | 12,091,392 | 12.1 MB |
| Boot loader | 125,792 | 0.13 MB |
| **Delivered, in all** | **817,534,144** | **817.5 MB** |
| Root, unpacked, 26,484 regular files | 2,033,628,591 | 2.03 GB |

The kernel image alone, compressed again with `zstd -19` for comparison,
is 30.1 MB.

## What is not measured here

- What a machine downloads for an update: the same parts as delivered, as
  the update writes whole images into the free slot.
- Any other system's desktop image. No comparison is drawn here.
- The desktop's own apps and shell as they will be at 1.0: the image will
  grow with them, and this record is to be measured again then.
