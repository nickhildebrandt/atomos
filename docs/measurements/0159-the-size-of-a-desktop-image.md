# 0159 -- The size of a desktop image

**Date:** 2026-12-27
**Question:** How large is a typical atomos Desktop image as atomos
delivers it, and how large is its system once unpacked?
**Answer:** **977.2 MB delivered** (977,240,304 B, 932.0 MiB) for the
example laptop with the atomos Desktop: the read-only root as squashfs with
zstd at level 15 (918.8 MB), the signed kernel image (43.7 MB), the verity
hashes (14.6 MB) and the boot loader (0.13 MB). Unpacked, the root holds
2.44 GB in 28,692 files. The build states a minimum of a 20 GB disk and
1 GiB of memory. Of it, the faces of every script and colour emoji (the
module `fonts`) are 26.0 MB delivered, 2.7 %: the same machine without them,
built on the same VM from the tree before them, is 951.3 MB. Measured again
on 2026-12-27, after the desktop's own blocks and the faces had landed in
the tree; the first measurement, of 2026-12-21, is kept below. This record
is the one place the website reads the number from.

---

## Input

**The configuration.** `examples/laptop-desktop`, its `kq7zvx.atomos.yaml`
as the repository holds it.

**The trees.** With the faces: the block fontfaces's staged tree on
`develop` at `fbcd013c92` (2026-12-27). Without them: `develop` at
`fbcd013c92` alone, the tree before the faces. Each was built with its own
release programs, its own manual and its own desktop beside the program, as
a release lays them.

**The build.** `atomos build examples/laptop-desktop/kq7zvx.atomos.yaml --keys <temporary> --new-pcr-policy-key --cache <temporary> --output <temporary>/size-laptop --yes`,
run with `cargo run --locked --release -p atomos-cli --bin atomos`. Its keys
were made for the run and thrown away after it: a Secure Boot db key and
its self-signed certificate (RSA-2048, `openssl req -x509`, as `atomos init`
makes one) and a PCR policy key the build made. The cache was the build
VM's work disk, not its system disk, which a desktop's packages fill.

## Hardware

The Azure build machine atomos-build3 (64 cores, local NVMe), both builds.
A size does not depend on the machine that builds it.

## Method

Each file of the output is read by its size in bytes (`stat -c %s`), with
nothing compressed further: the root is already squashfs, compressed with
zstd at level 15 by atomos's own writer. The unpacked size is the sum of
the sizes of the root's regular files as `unsquashfs -lln` lists them. The
minimum disk and memory are what the build's summary states.

## Raw numbers

| Part | With the faces, bytes | Size | Without them, bytes | Difference |
| --- | ---: | ---: | ---: | ---: |
| Root, squashfs, zstd 15 | 918,847,488 | 918.8 MB | 893,276,160 | +25,571,328 |
| Signed kernel image (UKI) | 43,697,528 | 43.7 MB | 43,697,528 | 0 |
| Verity hashes | 14,569,472 | 14.6 MB | 14,163,968 | +405,504 |
| Boot loader | 125,816 | 0.13 MB | 125,816 | 0 |
| **Delivered, in all** | **977,240,304** | **977.2 MB** | 951,263,472 | +25,976,832, +2.7 % |
| Root, unpacked, regular files | 2,443,951,973 in 28,692 | 2.44 GB | 2,396,353,079 in 28,667 | +47,598,894 in 25 |

Both images install 614 packages: the faces are files of their projects'
releases, not a package (the module `fonts`).

### The first measurement, 2026-12-21

`examples/laptop-desktop` as it was then (`laptop.atomos.yaml`), built at
version `20261221T0724Z` on atomos-build5 from `develop` at 688b27f96 with
the desktop machine's blocks laid over it, before the desktop's own blocks
had landed:

| Part | Bytes | Size |
| --- | ---: | ---: |
| Root, squashfs, zstd 15 | 761,917,440 | 761.9 MB |
| Signed kernel image (UKI) | 43,399,520 | 43.4 MB |
| Verity hashes | 12,091,392 | 12.1 MB |
| Boot loader | 125,792 | 0.13 MB |
| Delivered, in all | 817,534,144 | 817.5 MB |
| Root, unpacked, 26,484 regular files | 2,033,628,591 | 2.03 GB |

The build then stated a minimum of a 20 GB disk and 1.34 GB of memory. The
kernel image alone, compressed again with `zstd -19` for comparison, was
30.1 MB.

## What is not measured here

- What a machine downloads for an update: the same parts as delivered, as
  the update writes whole images into the free slot.
- Any other system's desktop image. No comparison is drawn here.
- The desktop's own apps and shell as they will be at 1.0: the image will
  grow with them, and this record is to be measured again then.
