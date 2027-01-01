# 0159 -- The size of a desktop image

**Date:** 2026-12-31
**Question:** How large is a typical atomos Desktop image as atomos
delivers it, and how large is its system once unpacked?
**Answer:** **1,061.1 MB delivered** (1,061,118,672 B, 1,011.9 MiB) for the
example laptop with the atomos Desktop: the read-only root as squashfs with
zstd at level 15 (1,002.9 MB), the signed kernel image (42.2 MB), the
verity hashes (15.9 MB) and the boot loader (0.13 MB). Unpacked, the root
holds 2.56 GB in 28,888 files. Measured on 2026-12-31 when the colour
emoji became noto-emoji's vector face, `Noto-COLRv1.ttf` of Unicode 18.0,
laid by atomos from one object of its repository (D-20261230-2239), in
place of Debian's bitmap build in `fonts-noto-color-emoji`. **The emoji
take 7.7 MB less of the root, and the image is 7.8 MB, 0.7 %, smaller**:
the same machine built from the tree before is 1,068.9 MB. The emoji face
packed alone is 2.6 MB in place of 10.3 MB. The kiosk example's image
shrinks by the same 7.8 MB, 1.3 %. The measurements before, of the
afternoon and the morning of 2026-12-27 and of 2026-12-21, are kept below.
This record is the one place the website reads the number from.

---

## Input

**The configurations.** `examples/laptop-desktop`, its `kq7zvx.atomos.yaml`,
and `examples/lobby`, its `kiosk01.atomos.yaml` -- a graphical kiosk --, as
the repository holds them.

**The trees.** After: the block emojivector's staged tree on `develop` at
`2e09ef8e6bc` (2026-12-31, 19:03), whose desktop and kiosk lay the vector
face and install no `fonts-noto-color-emoji`. Before: `2e09ef8e6bc` alone,
which installs it. Each was built with its own release programs (`cargo
xtask setup`, then `cargo xtask release programs`), on atomos-build16, a
build VM of 64 cores with local NVMe, before in a clone beside the block
with a target of its own.

**The build.** In a copy of each example's project: a Secure Boot db key and
its self-signed certificate made for the run in the project's
`atomos.project.keys` (RSA-2048, `openssl req -x509`), a PCR policy key by
`atomos key create pcr-policy --machine <machine> --keys <temporary>`, then
`atomos build <machine>.atomos.yaml --keys <temporary> --cache <temporary>
--output <temporary>/out-<example> --yes`; the keys thrown away after.
The method is the one below: sizes by `stat -c %s`, the unpacked root by
`unsquashfs -lln`, the emoji face packed alone by `mksquashfs -comp zstd
-Xcompression-level 15`.

### The measurement of the afternoon of 2026-12-27

**The trees.** After: the block fontfaces's staged tree of its fix round 3
on the train's pin `e7cd0057ba` (2026-12-27, 16:00), whose desktop lays the
fonts library's faces, the documents' among them, and installs no Noto of
Debian's. Before: `e7cd0057ba` alone, whose desktop installs
`fonts-noto-core`, `fonts-noto-mono` and `fonts-noto-cjk` for the PDF
engine and carries none of the library's faces. Each was built with its
own release programs (`cargo build --locked --release --workspace
--bins`), its own manual and its own desktop beside the program, as a
release lays them (`release_lay`).

**The build.** `atomos build examples/laptop-desktop/kq7zvx.atomos.yaml --keys <temporary> --cache <temporary> --output <temporary>/size-laptop --yes`,
run with `cargo run --locked --release -p atomos-cli --bin atomos`. Its keys
were made for the run and thrown away after it: a Secure Boot db key and
its self-signed certificate (RSA-2048, `openssl req -x509`, as `atomos init`
makes one) and a PCR policy key, made by `atomos key create pcr-policy
--machine kq7zvx --keys <temporary>` in the example's project (a build
makes none). The cache was new for each build, on the build VM's work
disk, not its system disk, which a desktop's packages fill.

## Hardware

Azure build machines of 64 cores with local NVMe: on 2026-12-31
atomos-build16 both trees; on the afternoon of 2026-12-27 atomos-build3
the tree after, atomos-build18 the tree before. A size does not depend on
the machine that builds it.

## Method

Each file of the output is read by its size in bytes (`stat -c %s`), with
nothing compressed further: the root is already squashfs, compressed with
zstd at level 15 by atomos's own writer. The unpacked size is the sum of
the sizes of the root's regular files as `unsquashfs -lln` lists them. The
documents' faces packed alone: the four files of their releases, held to
the library's SHA-256, made into one squashfs by `mksquashfs -comp zstd
-Xcompression-level 15` and read by its size.

## Raw numbers

The desktop, `kq7zvx`, 2026-12-31:

| Part | After, bytes | Size | Before, bytes | Difference |
| --- | ---: | ---: | ---: | ---: |
| Root, squashfs, zstd 15 | 1,002,885,120 | 1,002.9 MB | 1,010,589,696 | -7,704,576 |
| Signed kernel image (UKI) | 42,207,080 | 42.2 MB | 42,207,080 | 0 |
| Verity hashes | 15,900,672 | 15.9 MB | 16,023,552 | -122,880 |
| Boot loader | 125,800 | 0.13 MB | 125,800 | 0 |
| **Delivered, in all** | **1,061,118,672** | **1,061.1 MB** | 1,068,946,128 | -7,827,456, -0.7 % |
| Root, unpacked, regular files | 2,564,922,562 in 28,888 | 2.56 GB | 2,571,153,068 in 28,893 | -6,230,506 in -5 |
| Of them, files of faces and their configuration (a path holding `fonts`) | 116,379,690 in 839 | 116.4 MB | 122,609,155 in 843 | -6,229,465 in -4 |
| The emoji face, unpacked | 5,038,236 | 5.0 MB | 11,260,748 | -6,222,512 |
| The emoji face, packed alone, zstd 15 | 2,609,152 | 2.6 MB | 10,317,824 | -7,708,672 |

The kiosk, `kiosk01`, 2026-12-31:

| Part | After, bytes | Size | Before, bytes | Difference |
| --- | ---: | ---: | ---: | ---: |
| Root, squashfs, zstd 15 | 540,651,520 | 540.7 MB | 548,356,096 | -7,704,576 |
| Signed kernel image (UKI) | 42,166,632 | 42.2 MB | 42,166,632 | 0 |
| Verity hashes | 8,581,120 | 8.6 MB | 8,704,000 | -122,880 |
| Boot loader | 125,800 | 0.13 MB | 125,800 | 0 |
| **Delivered, in all** | **591,525,072** | **591.5 MB** | 599,352,528 | -7,827,456, -1.3 % |
| Root, unpacked, regular files | 1,380,677,430 in 18,231 | 1.38 GB | 1,386,905,747 in 18,234 | -6,228,317 in -3 |

Before, Debian's `NotoColorEmoji.ttf` (2.051, SHA-256 `dac5c276...`) lay in
`/usr/share/fonts/truetype/noto`: PNG bitmaps, which squashfs cannot
compress further. After, `Noto-COLRv1.ttf` (2.057, SHA-256 `b8e25ea6...`)
lies in `/usr/share/fonts/noto`: outlines and paints, which zstd packs to
about half. The root's difference is the face's packed difference to
within 4 kB. The kernel image and the boot loader are the same size in
both.

The desktop, 2026-12-27, afternoon:

| Part | After, bytes | Size | Before, bytes | Difference |
| --- | ---: | ---: | ---: | ---: |
| Root, squashfs, zstd 15 | 948,109,312 | 948.1 MB | 984,842,240 | -36,732,928 |
| Signed kernel image (UKI) | 43,813,240 | 43.8 MB | 43,813,240 | 0 |
| Verity hashes | 15,040,512 | 15.0 MB | 15,613,952 | -573,440 |
| Boot loader | 125,816 | 0.13 MB | 125,816 | 0 |
| **Delivered, in all** | **1,007,088,880** | **1,007.1 MB** | 1,044,395,248 | -37,306,368, -3.6 % |
| Root, unpacked, regular files | 2,506,119,251 in 28,469 | 2.51 GB | 2,538,623,433 in 28,751 | -32,504,182 in -282 |
| Of them, files of faces and their configuration (a path holding `fonts`) | 116,384,618 in 840 | 116.4 MB | 148,836,251 in 1,123 | -32,451,633 in -283 |

Before, Debian's three packages laid 137.9 MB of Noto's static faces in
275 files -- the CJK collections in a Regular and a Bold each, Sans and
Serif, and 271 files of 192 other families, most in a Regular and a Bold
-- under `/usr/share/fonts/opentype/noto` and
`/usr/share/fonts/truetype/noto`. After, the library's 25 files under
`/usr/share/fonts/noto` are 105.5 MB unpacked, the variable collections of
Noto Sans CJK and Noto Serif CJK every weight in one file each. Packed
alone with zstd at level 15 in squashfs, the documents' four faces are
27.8 MB (27,832,320 bytes, Noto Serif CJK 27.4 MB of it); the screen's,
26 MB (the measurement of the morning, below). The difference in the
fonts' files is the whole difference of the root, unpacked, to within
53 kB and one file.

### The measurement of the morning of 2026-12-27

With the faces of the screen and without them, before the documents'
faces and before line C's PDF engine brought Debian's Noto: 977.2 MB
delivered with them, 951.3 MB without, built on atomos-build3 from the
block fontfaces's staged tree on `develop` at `fbcd013c92` and from
`fbcd013c92` alone, with `--new-pcr-policy-key`, which the build had then.

| Part | With the faces, bytes | Size | Without them, bytes | Difference |
| --- | ---: | ---: | ---: | ---: |
| Root, squashfs, zstd 15 | 918,847,488 | 918.8 MB | 893,276,160 | +25,571,328 |
| Signed kernel image (UKI) | 43,697,528 | 43.7 MB | 43,697,528 | 0 |
| Verity hashes | 14,569,472 | 14.6 MB | 14,163,968 | +405,504 |
| Boot loader | 125,816 | 0.13 MB | 125,816 | 0 |
| **Delivered, in all** | **977,240,304** | **977.2 MB** | 951,263,472 | +25,976,832, +2.7 % |
| Root, unpacked, regular files | 2,443,951,973 in 28,692 | 2.44 GB | 2,396,353,079 in 28,667 | +47,598,894 in 25 |

Both images installed 614 packages: the faces are files of their
projects' releases, not a package (the fonts library). The build then
stated a minimum of a 20 GB disk and 1 GiB of memory.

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
