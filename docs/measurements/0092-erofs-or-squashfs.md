# 0092 -- EROFS or squashfs for the system image, and the sizes of a boot disk

**Date:** 2026-12-13
**Question:** The system image now lies on a partition of its own, read
through dm-verity (Q-403, [decision 0061](../decisions/0061-the-system-on-partitions-of-its-own.md)).
Is it to be EROFS or squashfs (F3)? Size per compressor, time to build,
sequential and random reads cold and warm, CPU and memory when reading,
maturity in trixie's kernel and in systemd, and what atomos would have to
write -- measured on real atomos images. And how large must the fixed
partitions be: the ESP now that it holds only UKIs, the system's slot for
the largest plausible system, the verity partition, the boot disk?
**Answer:** **squashfs, zstd at level 15, 128 KiB blocks -- atomos's own
writer, unchanged.** It is the smallest of everything that reads fast: with
the same codec EROFS is 5 to 8 % larger (zstd) and 18 to 54 % larger
(lz4hc); only EROFS with LZMA is as small (2 to 4 % smaller on the two large
images), and it reads seven times slower (150 against 1,100 MB/s a core).
Sequential reads are about equal: squashfs-zstd gives 0.75 to 1.2 GB of
tree a second a core, EROFS-lz4hc 0.7 to 1.5. EROFS's one real gain is the
random read that misses the page cache: about 4 microseconds of CPU for a 4 KiB
physical cluster with lz4 against about 130 microseconds for squashfs's 128 KiB zstd
block, dm-verity's hashing included -- the same order as an NVMe disk's own
latency, and nothing once a page is cached. EROFS's zstd is in the kernel
since 6.10 and `mkfs.erofs` packs with it 14 times slower than
`mksquashfs`; no Rust crate writes compressed EROFS, and an own writer
needs a fixed-output compressor the libraries atomos may link do not all
offer. **The sizes:** ESP **1 GiB** (a UKI without the system is 40 MB, at
most about 150 MB with a GPU's firmware; three of them during an update;
FAT32's own floor is 256 MiB); slot **8 GiB** (the largest plausible system
packs to 5.0 GiB, 6.5 GiB on the most pessimistic ratio, 6.8 with every
recommended package); verity **256 MiB** (130 MiB for a full slot with two
roots of parity; room for five); a boot disk **17.5 GiB** (17,922 MiB)
without a pool, 18,050 MiB with the smallest one.
**Amended 2026-12-22:** the hashing in the 130 microseconds a squashfs
miss costs here, and so the "30 times cheaper" comparison with EROFS, was
timed with the kernel's `sha256-ni`; the machines did not use it. Their
initramfs did not carry the SHA-NI driver, so dm-verity took
`sha256-generic` -- [measurement
0196](0196-the-system-read-from-its-slot.md#dm-veritys-hash-and-fec), which
read a booted machine's slot: a median miss of about 570 microseconds at
128 KiB on a loaded build VM, 10 to 26 % less with the driver loaded first.
Since roadmap M15.87, `atomos-init` loads the best SHA-256 driver the
processor has before dm-verity's table. The sizes and the choice of
squashfs stand.

**Not reproducible:** the `laptop` image's tree: its configuration is the test
laptop's, a person's machine's, which is not public.

---

## Input

- `atomos` of `feat/verity-root` (from develop `cdb1b993`), release
  binaries.
- Five real images' root trees, unpacked from their UKIs' squashfs as in
  [measurement 0090](0090-interpreters-and-package-tooling.md):

  | Image | Configuration | Packages | Tree | atomos's squashfs |
  | --- | --- | --- | --- | --- |
  | `runner` | `examples/ci` | 171 | 315.5 MB | 184,213,504 B |
  | `gw01` | `examples/office`, the gateway | 224 | 528.0 MB | 252,252,160 B |
  | `files` | `examples/office`, the file server | 189 | 443.1 MB | 225,452,032 B |
  | `kiosk` | `examples/lobby`, Weston and Chromium | 437 | 1,511.9 MB | 571,699,200 B |
  | `laptop` | QA's stage-3 desktop, GNOME | 603 | 2,302.3 MB | 794,222,592 B |

- Debian trixie, kernel `6.12.121+deb13-amd64`, `erofs-utils` 1.8.6,
  `squashfs-tools` 4.6.1, `cryptsetup-bin` 2.7.5, systemd 257.13.

## Hardware

An AMD Ryzen 7 PRO 8700G, 16 threads, 60 GiB, NVMe; not idle -- other
sessions compiled throughout. Sizes are exact; times are a loaded
machine's, to compare with each other rather than to quote alone.

## Method

No machine was booted and nothing was mounted: the test laptop runs stage
3, and a kernel mount needs privilege this machine's user does not have (no
loop device; neither filesystem mounts in a user namespace). So the
kernel's reading is measured by its parts, each in userspace with the same
algorithms:

1. **Size and build time.** Each tree packed by `mksquashfs` and
   `mkfs.erofs` with each compressor, root-owned, time stamps zero,
   `nice -n 19`, timed through `wait4` (wall, CPU, peak memory):

   ```sh
   mksquashfs <tree> <out> -noappend -no-xattrs -all-root -b 131072 -comp zstd -Xcompression-level 15
   mksquashfs ... -comp xz [-Xbcj x86] | -comp lz4 -Xhc
   mkfs.erofs --all-root -T0 -Uclear --workers=16 -zlz4hc,12 [-C65536 -Eztailpacking] <out> <tree>
   mkfs.erofs ... -zzstd,15 -C65536|-C131072 -Eztailpacking
   mkfs.erofs ... -zlzma,6 -C65536|-C131072 -Eztailpacking
   ```

   EROFS's zstd was not run on the laptop's tree, nor at 128 KiB on the
   kiosk's: 333 s of wall time and 31 CPU minutes for the kiosk at 64 KiB
   said enough.
2. **Sequential read**: every file decompressed once, by one thread, into
   memory (`unsquashfs -p 1`, `fsck.erofs --extract`), warm; for the laptop
   also cold, the image dropped from the page cache first
   (`posix_fadvise(POSIX_FADV_DONTNEED)`, which needs no privilege).
3. **The random read**: what one 4 KiB read that misses the page cache costs
   the CPU. A compressed filesystem decompresses the whole unit that holds
   the page -- squashfs's block, EROFS's physical cluster. A small C program
   cuts 256 MiB of the laptop's files into aligned units of 4, 16, 64 and
   128 KiB, compresses each as the writers do (lz4hc 12, zstd 15, xz preset
   6) and times decompressing every unit once, on one core.
4. **dm-verity's part**: the SHA-256 of every 4 KiB block read from the
   disk. `veritysetup verify` over each laptop image, cold and warm; and the
   kernel's own crypto API from userspace through `AF_ALG` (its `sha256-ni`
   driver, the highest priority here).
5. **Memory when reading**: from the kernel's configuration and the
   filesystems' design, as no mount could be measured.
6. **The UKI without the system**: its sections read from three built UKIs.
7. **The largest plausible system**: its packages resolved against trixie,
   not installed (as in [decision
   0061](../decisions/0061-the-system-on-partitions-of-its-own.md)).

## Results

### Size

Megabytes (10^6 bytes), and how much larger than atomos's own squashfs:

| Filesystem, compressor, cluster | runner | gw01 | files | kiosk | laptop |
| --- | --- | --- | --- | --- | --- |
| **squashfs, zstd 15, 128 KiB -- atomos's writer** | **184** | **252** | **225** | **572** | **794** |
| squashfs, zstd 15, `mksquashfs` | 184 (+0 %) | 252 (-0 %) | 225 (+0 %) | 572 (+0 %) | 794 (+0 %) |
| squashfs, xz | 179 (-3 %) | 242 (-4 %) | 217 (-4 %) | 537 (-6 %) | 742 (-7 %) |
| squashfs, xz with the x86 filter | 177 (-4 %) | 239 (-5 %) | 215 (-5 %) | 528 (-8 %) | 722 (-9 %) |
| squashfs, lz4hc | 202 (+10 %) | 288 (+14 %) | 252 (+12 %) | 695 (+22 %) | 996 (+25 %) |
| EROFS, lz4hc, 4 KiB clusters | 231 (+25 %) | 339 (+34 %) | 291 (+29 %) | 844 (+48 %) | 1,226 (+54 %) |
| EROFS, lz4hc, 64 KiB | 216 (+18 %) | 309 (+22 %) | 269 (+20 %) | 729 (+27 %) | 1,046 (+32 %) |
| EROFS, zstd 15, 64 KiB | 198 (+7 %) | 271 (+7 %) | 241 (+7 %) | 599 (+5 %) | -- |
| EROFS, zstd 15, 128 KiB | 199 (+8 %) | 272 (+8 %) | 242 (+7 %) | -- | -- |
| EROFS, LZMA 6, 64 KiB | 192 (+4 %) | 260 (+3 %) | 232 (+3 %) | 559 (-2 %) | 775 (-2 %) |
| EROFS, LZMA 6, 128 KiB | 191 (+4 %) | 258 (+2 %) | 231 (+3 %) | 549 (-4 %) | 762 (-4 %) |
| EROFS, uncompressed | 317 | 530 | 444 | 1,514 | 2,306 |

atomos's writer and `mksquashfs` agree to a few kilobytes. EROFS loses
most where its clusters are smallest: the 4 KiB physical cluster that makes
its random read cheap costs a quarter to a half more disk.

### Build time

Wall seconds / CPU seconds, 16 threads, a loaded machine:

| | runner | gw01 | files | kiosk | laptop |
| --- | --- | --- | --- | --- | --- |
| squashfs zstd 15 | 4.7 / 28 | 4.0 / 43 | 4.9 / 39 | 23 / 163 | 20 / 244 |
| squashfs xz | 7.2 / 53 | 7.2 / 78 | 9.1 / 72 | 21 / 260 | 32 / 420 |
| squashfs lz4hc | 14 / 23 | 3.5 / 35 | 3.6 / 28 | 14 / 120 | 16 / 212 |
| EROFS lz4hc 4 KiB | 6.1 / 28 | 8.8 / 36 | 6.7 / 31 | 19 / 79 | 18 / 107 |
| EROFS lz4hc 64 KiB | 4.8 / 24 | 7.4 / 39 | 5.3 / 31 | 23 / 124 | 35 / 209 |
| EROFS zstd 64 KiB | 43 / 229 | 58 / 404 | 65 / 372 | 333 / 1,847 | -- |
| EROFS LZMA 64 KiB | 9.8 / 64 | 38 / 120 | 11 / 85 | 52 / 335 | 53 / 456 |

zstd has no call that fills a frame of a given compressed size, so
`mkfs.erofs` compresses by trial: the factor of ten to fourteen.
`mksquashfs` held 0.7 to 2.8 GB while packing, `mkfs.erofs` 0.1 to 0.6 GB;
atomos's own writer packs as part of the build.

### Sequential read

One thread, every file decompressed once, MB of tree a second, warm:

| | runner | gw01 | files | kiosk | laptop |
| --- | --- | --- | --- | --- | --- |
| squashfs zstd 15 | 754 | 1,038 | 907 | 1,089 | 1,188 |
| squashfs xz | 236 | 194 | 198 | 171 | 155 |
| squashfs lz4hc | 772 | 1,232 | 871 | 1,402 | 2,175 |
| EROFS lz4hc 4 KiB | 856 | 898 | 966 | 1,211 | 1,147 |
| EROFS lz4hc 64 KiB | 880 | 716 | 1,034 | 1,470 | 1,397 |
| EROFS zstd 64 KiB | 633 | 524 | 694 | 818 | -- |
| EROFS LZMA 64 KiB | 207 | 170 | 184 | 159 | 159 |
| EROFS uncompressed (the tools' own cost) | 772 | 868 | 823 | 891 | 1,048 |

The tools' own work -- creating every file -- holds all of them near
1 GB/s, so the rows that reach it are bounded by the tool, not the codec;
the random-read table below gives the codecs alone. The laptop cold and
warm, and dm-verity's hashing of the same image (`veritysetup verify`):

| Laptop image | extract cold s | extract warm s | verity cold s | verity warm s |
| --- | --- | --- | --- | --- |
| squashfs zstd 15 (atomos's) | 2.03 | 1.96 | 0.83 | 0.58 |
| EROFS lz4hc 4 KiB | 3.17 | 2.54 | 1.59 | 1.06 |
| EROFS lz4hc 64 KiB | 2.76 | 2.14 | 1.37 | 0.79 |
| EROFS LZMA 64 KiB | 15.27 | 14.32 | 0.78 | 0.56 |

Cold costs a quarter to two thirds of a second more on this NVMe disk, for
both. The hash runs at 1.4 GB of image a second a core, and dm-verity
hashes only the compressed bytes: the smaller image is also less to verify.

### The random read

One core, decompressing every unit of 256 MiB of the laptop's files once:

| Codec | Unit | Ratio | MB/s of output | microseconds a unit |
| --- | --- | --- | --- | --- |
| lz4hc 12 | 4 KiB | 0.538 | 6,555 | 0.6 |
| lz4hc 12 | 16 KiB | 0.492 | 6,311 | 2.6 |
| lz4hc 12 | 64 KiB | 0.460 | 4,702 | 13.9 |
| lz4hc 12 | 128 KiB | 0.450 | 6,354 | 20.6 |
| zstd 15 | 4 KiB | 0.423 | 983 | 4.2 |
| zstd 15 | 16 KiB | 0.387 | 1,260 | 13.0 |
| zstd 15 | 64 KiB | 0.373 | 1,487 | 44.1 |
| zstd 15 | 128 KiB | 0.362 | 1,429 | 91.7 |
| xz 6 | 4 KiB | 0.424 | 135 | 30.3 |
| xz 6 | 16 KiB | 0.371 | 146 | 112.5 |
| xz 6 | 64 KiB | 0.345 | 150 | 436.5 |
| xz 6 | 128 KiB | 0.337 | 154 | 849.9 |

dm-verity's SHA-256: 3.0 microseconds a 4 KiB block through `veritysetup`
(1.37 GB/s), 3.6 microseconds through the kernel's crypto API from userspace (a
system call pair a block included), 2.0 microseconds in OpenSSL alone. So one 4 KiB
read that misses the page cache costs the CPU -- its unit decompressed, the
compressed blocks it occupies hashed, at 3 microseconds a block:

| | Decompress | Hash | In all |
| --- | --- | --- | --- |
| squashfs zstd, 128 KiB block (12 blocks read) | 92 microseconds | 36 microseconds | **≈ 130 microseconds** |
| squashfs lz4hc, 128 KiB (15 blocks) | 21 microseconds | 45 microseconds | ≈ 65 microseconds |
| EROFS lz4hc, 4 KiB physical cluster (≈ 7.5 KiB out) | ≈ 1 microseconds | 3 microseconds | **≈ 4 microseconds** |
| EROFS lz4hc, 64 KiB cluster (≈ 140 KiB out) | ≈ 22 microseconds | 48 microseconds | ≈ 70 microseconds |
| EROFS zstd, 64 KiB cluster (≈ 170 KiB out) | ≈ 120 microseconds | 48 microseconds | ≈ 170 microseconds |
| EROFS LZMA, 64 KiB cluster (≈ 185 KiB out) | ≈ 1,200 microseconds | 48 microseconds | ≈ 1,250 microseconds |

The disk adds its own latency: 50 to 100 microseconds for NVMe, a few hundred for
SATA, milliseconds for a USB stick -- where squashfs's larger read is still
one request. A cached page costs nothing in either: both keep decompressed
pages in the page cache, and dm-verity verifies a block when it comes from
the disk, not again.

### Memory when reading

Not measured -- nothing could be mounted -- but bounded by the kernel's
configuration. Debian builds squashfs with `SQUASHFS_DECOMP_MULTI_PERCPU`:
one decompressor a CPU, each a 128 KiB block buffer and zstd's context of a
few hundred kilobytes, and three 128 KiB fragment buffers
(`SQUASHFS_FRAGMENT_CACHE_SIZE=3`) -- a few megabytes on 16 threads. EROFS
decompresses lz4 in place, into the page cache, with per-CPU buffers of a
few pages; its LZMA streams are bounded
(`EROFS_FS_ZIP_LZMA_DEFAULT_MAX_STREAMS=16`). Both are noise beside a
machine's memory. The userspace tools' peaks (`unsquashfs` 517 MB,
`fsck.erofs` 13 to 19 MB) are their own caches, not the kernel's.

What matters is what the slots change, for either: the system no longer
lives in memory. Today the whole squashfs sits in the initramfs -- 794 MB
of the laptop's RAM for the machine's life ([measurement
0089](0089-the-memory-a-large-uki-boots-in.md)); from a slot, only the pages
read are held, and the kernel may drop them.

### Maturity

| | squashfs | EROFS |
| --- | --- | --- |
| In the kernel | since 2.6.29 (2009); zstd since 4.14 (2017) | since 5.4 (2019, out of staging); lz4 from the start, LZMA 5.16, DEFLATE 6.6, **zstd 6.10 (2024)** |
| trixie's 6.12 | a module; zlib, lz4, lzo, xz, zstd | a module; lz4, LZMA, DEFLATE, zstd, file-backed mounts |
| Read-only roots it carries | live images of every major distribution, Ubuntu's snaps, OpenWrt | Android's read-only partitions on many devices; composefs (bootc images) for its metadata |
| systemd | `systemd-dissect`, `systemd-repart` `Format=squashfs`, mounted by type detection | the same, `Format=erofs` |
| dm-verity beneath | indifferent: it verifies blocks | the same |
| atomos's writer | **its own, in Rust** ([decision 0005](../decisions/0005-own-squashfs-writer.md)), fuzzed, reproducible, a few kilobytes from `mksquashfs` | none |

### Writing EROFS in Rust

No crate writes it compressed: `nydus`'s RAFS v6 writer is EROFS-shaped
but tied to Nydus's own metadata; `composefs-rs` writes uncompressed EROFS
for composefs; the `erofs` crates read. An own writer is the format --
simple: fixed inodes, the directory layout, the compressed index -- and a
**fixed-output** compressor: EROFS packs as much input as fits one physical
cluster. That needs `LZ4_compress_HC_destSize` (in liblz4, but the `-sys`
crates bundle their own C, and atomos writes FFI only in `atomos-init`);
zstd has no such call (the reason `mkfs.erofs` is slow above); liblzma's
`microlzma` encoder has one. So: weeks for the writer, a vendoring or FFI
decision for lz4, fuzzing and its oracles (`fsck.erofs`, `mkfs.erofs`, a
stage-3 mount) -- for a gain in latency on a page-cache miss.

### The UKI without the system

Bytes:

| Section | laptop | runner | kiosk |
| --- | --- | --- | --- |
| `.linux` | 12,195,776 | 12,195,776 | 12,195,776 |
| `.initrd` without `rootfs.squashfs` | 27,731,968 | 27,731,968 | 27,731,968 |
| of which Intel's microcode | 22,539,264 | 22,539,264 | 22,539,264 |
| the stub, `.cmdline`, `.osrel` and atomos's sections | 177,634 | 132,876 | 140,752 |
| **in all** | **40.1 MB** | **40.1 MB** | **40.1 MB** |

What it gains with the slots: the drivers that find the disk and set up
dm-verity -- `dm-verity`, `dm-bufio`, `reed_solomon`, NVMe, AHCI, SCSI
disks, USB storage, xHCI, virtio, SD -- 0.8 MB compressed, and AMD's
microcode, 0.15 MB. What could make it grow: the kernel (12 MB; half again
over Debian's next releases), the microcode (a few MB a year), and firmware
-- the one large thing that could ever join an initramfs, a GPU's for an
early display, is 89 MB for `amdgpu`. So **40 MB now, about 60 MB likely,
about 150 MB at most.**

### The largest plausible system

A full GNOME desktop (`gnome`, `gdm3`), LibreOffice with its German parts
and Thunderbird, every firmware package of trixie, NVIDIA's driver with the
CUDA toolkit, and developer tools (GCC, Clang and LLVM, Rust, Go, Python,
Node.js, OpenJDK 21, CMake, Meson, Git, Valgrind, Docker and Podman),
resolved against trixie:

| | Without recommends (as atomos installs) | With every recommend |
| --- | --- | --- |
| Packages | 1,810 | 2,550 |
| Installed | 11.2 GiB | 15.9 GiB |
| `.deb` files | 3,610 MiB | 4,993 MiB |

By group without recommends (installed / `.deb`, MiB): base 297 / 156,
GNOME 2,544 / 644, office 319 / 80, firmware 870 / 236, NVIDIA and CUDA
5,314 / 1,964, developer tools 2,150 / 530.

Packed by atomos's squashfs writer, by three calibrations:

- **The laptop's `.deb` ratio**: its 603 packages are 540 MiB of `.deb`
  files and pack to 757 MiB, 1.40 times: **5.0 GiB** (6.8 GiB with every
  recommend).
- **The laptop's installed ratio**, 0.345: 3.9 GiB.
- **The most pessimistic image's installed ratio**, the runner's 0.58 --
  mostly binaries: **6.5 GiB**.

With EROFS it would be 5 to 8 % more with zstd, 32 to 54 % more with lz4hc:
6.6 to 7.7 GiB on the first calibration.

## Conclusions

1. **The filesystem stays squashfs, zstd 15, 128 KiB** -- the writer atomos
   has. Smallest at fast reads; sequential reads and verity's hashing equal
   to EROFS's; mature; no new writer. EROFS's 4 KiB clusters would make a
   page-cache miss 30 times cheaper for the CPU (4 against 130 microseconds) at a
   third to a half more disk; that pays on a slow CPU with a fast disk and
   much random reading, which no atomos machine so far is.
   **F3 answered by the owner, by voice, 2026-12-13: squashfs stays, and
   EROFS is not pursued** ([decision
   0061](../decisions/0061-the-system-on-partitions-of-its-own.md), roadmap
   M15.12).
2. **The writer stays behind the boundary that names no filesystem**: the
   slot, its partition type, the verity tree, the UKI's command line and
   `atomos-init`'s mount do not name it (the kernel detects it).
   **Migration path**, recorded and not pursued (F3): an EROFS writer in
   `atomos-image` (lz4hc, 4 or 16 KiB clusters, tail packing) beside the
   squashfs one; oracles against `fsck.erofs` and `mkfs.erofs`; a stage-3
   boot from a slot; a decision for all images or the configuration's word;
   an update then simply writes the other filesystem into the empty slot.
   At lz4hc's +54 % the largest system would want a 10 GiB slot; at 64 KiB
   clusters (+32 %) 8 GiB still holds it.
3. **ESP: 1 GiB.** A UKI is 40 MB now and 150 MB at the plausible worst; an
   update holds three for a moment -- 450 MB -- and atomos's own files
   (systemd-boot, the machine ID, the settings, the db certificate) are
   under a megabyte. FAT32's floor is 65,525 clusters: 256 MiB at the 4 KiB
   clusters atomos writes, and the 260 MB Microsoft names for disks of
   4 KiB sectors; below it the volume is FAT16, which some firmware refuses
   on a fixed disk. 512 MiB would hold today's UKIs many times over but not
   the worst case with room; 1 GiB holds that twice.
4. **Slot: 8 GiB.** The largest plausible system is 5.0 GiB, 6.5 at the
   most pessimistic ratio, 6.8 with every recommend: 8 GiB holds all three,
   and the likely case is 62 % of it.
5. **Verity: 256 MiB.** A full slot is 2,097,152 blocks: its tree 16,513
   blocks (64.5 MiB), its parity at two roots 16,710 (65.3 MiB), with the
   superblock 129.8 MiB. 256 MiB leaves room for up to five roots without a
   new layout.
6. **A boot disk: 17.5 GiB** -- 17,922 MiB with the partition table at
   either end -- and **18,050 MiB with the smallest pool** (128 MiB). A
   16 GB stick cannot be one; a 32 GB disk leaves a pool of about 12 GiB.
   The slot and the verity partition confirmed by the owner, the ESP kept
   at 1 GiB as the builder's call (2026-12-13); the requirement stated as
   every boot disk at least 20 GB, 17.5 GiB fixed for the system and the
   rest for data ([the requirements](../requirements.md)).
