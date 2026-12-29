# 0219 -- What delivering prebuilt pieces costs: units and formats on real trees

**Date:** 2026-12-29 (the study artifactformat measured 2026-12-23, 02:37
to about 06:15; the comparison of zstd-19 against zstd-15 as runs is the
block pieceformat's, below)
**Question:** atomos's release builds everything atomos brings, and
nothing of it is compiled at the person's place (the owner, 2026-12-23
02:37 and about 02:50). In what unit, and in what form, does a release
deliver what it built, so that a person's first download is small, an
update carries little, and the person's build packs nothing? Which of
the known formats -- the build cache's step layers, OCI layers, Nix's
archives, composefs and OSTree, casync, zstd:chunked, EROFS, squashfs --
fits, measured on real trees in at least two versions? And at which
level of zstd does the release compress the runs it ships?
**Answer:** **squashfs's own compressed blocks, one run per distinct file
content, no fragment shared between files, grouped per component as a
pack** ([decision 0306](../decisions/0306-image-native-packs.md)). On the
laptop's image of one night (v3 to v4) the image in FastCDC chunks of
64 KiB carries 30.9 MB, per-file objects 7.7 MB, image-native runs about
7.8 to 8.0 MB (E); the step layers the build caches today hit nothing,
all 31 of 31 keys new. A person's build that lays the release's blocks
instead of compressing took 1.10 s against a cold write of 55.1 s, and
1.53 s for another configuration from the same blocks. No fragments cost
+1.8 % of the image (815.0 against 800.8 MB at zstd-15); zstd-19 saves
1.3 %; the runs' own figures at 64 KiB are the last section's.

(E) marks an estimate or a figure calculated from measured parts; every
other figure was measured.

---

## Input

**atomos laptop images.** The Debian-based test laptop's nightly builds
(`~/tcc/nightly-laptop`), four versions: v1 2026-12-09, v2 2026-12-12
16:55Z, v3 2026-12-12 19:42Z, v4 2026-12-13 08:11Z. The root squashfs
came from the UKIs' `.initrd` cpio for v1 to v3 and from
`laptop.root.raw` for v4. The trees hold 2.12 to 2.31 GB of files; v4 has
34,825 regular files and 605 packages. A component is a Debian package
(the image's dpkg file lists), plus "unowned": atomos's own files and
build state.

These images predate decision 0064's removal of the package tooling as it
stands today, Q-055 as amended on 2026-12-20 and Q-519: they still carry
dpkg's status and documentation trees, so their 800 MB is not today's
image size. Their patterns of change are real. v3 and v4 also carry
PostgreSQL's initialised cluster and dpkg's `status` and `status-old`,
build state different in every build; the native PostgreSQL module has
been removed since (Q-362), so this is no current finding.

**withoutdebian's from-source router and desktop base**, rebuilt with
Buildroot 2026.11 on a build VM, without atomos's own programs:

| Version | What changed |
| --- | --- |
| A | the base |
| K, router only | kernel 6.12.123 to 6.12.122, one point release back (no newer 6.12 existed; for an update's size the direction does not matter) |
| B, router and desktop | util-linux 2.41.5 to 2.41.6, CVE-2026-76642 and CVE-2026-78410 in libmount: exactly 7 files changed (libmount, libblkid, agetty, fsck, mount, sulogin, umount) |

The router tree has 2,641 files in 28 components; the desktop base 3,641
files (418.3 MB) in 75. K moved back to 6.12.123 reproduced A byte for
byte in all four images, with the same module-signing key kept: it says
nothing of a second builder.

## Tools

The tools are scratch, not product code: they live outside the
repository in `~/tcc/offload-scratch/artifactformat/tools`, with the raw
outputs in `~/tcc/offload-scratch/artifactformat/results`
(`local-measurements.txt`, `afcompose-v4-v4b.txt`, `laptop-analysis.md`,
`br-analysis.md`, `vm-*.log`, and the catalogues under `laptop/` and
`br/`).

- **`afmeasure`** (Rust) catalogues a tree: per file; per FastCDC chunk
  (16, 64 and 256 KiB) inside files; over the tree serialised as one
  stream, as casync does; per component archive (one zstd frame of the
  component's serialised files, `zstd::bulk` with no long-distance mode,
  so a window of at most 8 MiB); per image chunk. It also makes zstd
  `--patch-from` deltas (matched by identical path alone), measures
  image-native block sizes, and packs fragments both globally and per
  component.
- **`afcompose`** drives develop's `atomos_image::squashfs::write`,
  unchanged, through its `Compressor` seam: a compressor that looks a
  block up by the SHA-256 of its bytes among the blocks the release
  compressed.
- **`analyse.py`** turns the catalogues into the tables below.

composefs, OSTree, casync, desync, Nix and OCI tooling were not run
themselves: their units and compression were emulated in `afmeasure` with
the parameters of their primary sources. The differences that matter
here -- the unit of compression and the granularity of an object -- are
what the emulation measures.

Levels: transport forms at zstd-19, image forms at the image's zstd-15
unless a table says otherwise.

## Machines

- **The catalogues and the EROFS variants:** a build VM (64 vCPU, shared,
  load 60 to 300), through `vm-run.sh`.
- **The person's side:** an AMD Ryzen 7 PRO 8700G, the owner's
  workstation class, limited to 6 threads (`taskset -c 0-5`) at nice 19,
  with other work running (load 7 to 16).

## Units and formats: first download and update

**The laptop, one night (v3 to v4), the root tree alone** (source:
`results/laptop-analysis.md`):

| Unit or format | First download, MB | Objects | Update, MB | Objects fetched |
| --- | ---: | ---: | ---: | ---: |
| the whole squashfs image: today's update, its root part | 800.7 | 1 | 800.7 | 1 |
| today's step layers, keyed by their chain | all | 31 | all; every key changed (v2 to v3 likewise) | 31 |
| the image in FastCDC chunks of 64 KiB (desync with a seed) | 797.0 | 10,028 | 30.9 | 360 |
| component archives at zstd-19, a changed one fetched whole (about an OCI layer per component; about a Nix NAR per store path, without the cascade) | 686.1 | 606 | 31.6 | 72 |
| per file, content-addressed, zstd-19 each (about OSTree's and composefs's objects, compressed) | 739.2 | 32,295 | 7.7 | 865 |
| per file, FastCDC chunks inside files (about zstd:chunked) | 804.9 | 54,774 | 7.6 | 949 |
| the tree as one stream, FastCDC 64 KiB (casync's catar) | 801.8 | 26,013 | 20.9 | 328 |
| per file, and zstd `--patch-from` the same path | 739.2 | 32,295 | 6.6 | 865 |
| **image-native per file, no fragments (decision 0306)** | 815.0 at zstd-15; about 804 at zstd-19 (E) | 32,295 runs in 606 packs | about 7.8 to 8.0 (E) | 865 runs |
| image-native, fragments per component | 800.7 | 17,879 blocks | 21.7 | 865 runs and 544 fragment blocks |

**Two keys of the step layers.** Two laptop images built three hours
apart on 2026-12-12 (v2 at 16:55Z, v3 at 19:42Z; manifests in
`data/laptop`) have the same 31 steps in the same order, by module and
summary, and the same archive state (`a3cb3aa2f0b9...`); none of the 31
keys is equal, the first step's included. A step's key holds its
parent's (docs/build/plan.md, "A key depends on everything before it"),
and every module's epoch moves with atomos's code, so a delivered step
fits one exact chain: delivered, they would have hit nothing. (v3 to v4
is no such pair: its first step differs and fdisk was added.)

**Other laptop pairs**, MB:

| Pair | Whole | Component archives | Per file | Per-file chunks | casync stream | Image chunks | Per file with patch-from |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| v1 to v4, four days with a Chromium update | 800.7 | 203.2 (105 of 606) | 176.0 | 182.7 | 198.1 | 217.2 | **80.1** |
| v2 to v3, PostgreSQL added | 794.2 | 39.8 | 36.0 | -- | 41.6 | -- | -- |

**A security fix of one library**, util-linux 2.41.6, 7 files, the root
tree, MB (source: `results/br-analysis.md`):

| Tree | Whole | Component archive | Per file | patch-from | Nix-style cascade | casync stream | Image chunks |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| router | 25.3 | 0.37 | **0.49** | 0.04 | 0.80 (2 components) | 0.62 | 1.39 |
| desktop base | 123.2 | 0.37 | **0.49** | 0.04 | 0.80 | 0.62 | 1.55 |

**The router's kernel point release (A to K)**, the root tree: whole
25.3 MB; component archives 2.72 (2 of 28); **per file 0.66** (19
objects); casync 0.70; image chunks 0.95. The kernel itself (bzImage,
8,393,728 bytes) is outside the root tree and travels in the UKI, so the
update is about 9.2 MB in all (E), not 0.66.

**What the tables say, and do not:**

- **Image-native per file** is the "per file" row compressed as the image
  compresses (zstd-15, 128 KiB blocks then). Its update, recomputed from
  the block catalogues, is 7.8 to 8.0 MB: 2.87 MB of whole blocks at
  zstd-15, 4.62 MB of small files at zstd-19, and 0.58 MB of the raw tails
  of large files.
- **Shared fragments make squashfs's pieces non-local**: with them one
  new small file sends its component's fragment blocks again, 18.9 of the
  21.7 MB above (assuming every fragment of a changed component travels
  again; with next-fit packing only those after the first changed tail
  shift). Tails packed per component instead of globally cost +0.84 MB
  (+0.10 %); **no fragments at all cost +14.2 MB (+1.8 %)**:
  `mksquashfs -no-fragments` gives 815.0 MB against 800.8 MB
  (`results/local-measurements.txt`).
- **zstd-19 instead of 15 saves 1.3 %** of the image: 790.5 MB with global
  fragments (`blocks19`). The time to decompress a block does not depend
  on the level, and the release compresses once. "No fragments at
  zstd-19" was so estimated at about +0.5 % on that image (E); the last
  section measures it as runs.
- **The night's 7.7 MB is mostly documentation coming back**: of v3 to
  v4's 898 new paths, 566 are manual pages, 310 `/usr/share/doc` files of
  72 packages and 13 fdisk's -- the image's rules for what it keeps
  changed between the two builds. By content: `/usr/share/doc` 3.66 MB,
  manual pages 1.98 MB, unowned build state with PostgreSQL's WAL segment
  1.13 MB (0.88 MB the segment), program changes about 0.9 MB.
- **The Nix row** is Buildroot's dependency graph: the closure of
  util-linux's reverse dependencies among the packages with files.
  Input-addressed paths change for every dependant, Nix has had no deltas
  since 2.0, and floating content-addressed derivations are experimental.
- **The OCI row:** a layer's digest is that of its compressed bytes, so
  the same layer compressed again is another layer.
- **Binary deltas** are the smallest and are no default: applying one
  yields the uncompressed file, which the receiver would have to compress
  into image blocks, byte-identical to the release's only with the
  release's compressor; and matching by path found nothing where a path
  changed, as all 33 module files did between kernel versions.

**Compact archives win** only on a first build on a slow line: on the
laptop they save 815.0 - 686.1 = 129 MB but cost a full compression at
the person's, 51 to 55 s on 6 threads, measured. The break-even is
129 MB / 53 s = 2.4 MB/s, about 19.5 Mbit/s; true long-window compression
(`--long`, which `afmeasure` did not use) would make the archives smaller
and move it up.

| Goal | Best unit | Measured |
| --- | --- | --- |
| The smallest first download | component archives at zstd-19 | 686 MB, 14.3 % under the image |
| The smallest update | per file, with a binary delta | 6.6 MB a night, 80 MB over four days, 0.04 MB for the util-linux fix |
| The fastest build | image-native | 1.1 to 1.5 s for the writer (below) |

## Formats compared

| Format | Unit | Verification | Delta | Fit for "the person never packs" | Verdict |
| --- | --- | --- | --- | --- | --- |
| The build cache's entry as it is (a step layer, keyed by its chain) | step | the entry's hash | none: a new chain is a new everything (31 of 31 keys new) | no: layers are trees and still need packing | not deliverable |
| composefs, OSTree (per-file objects, fs-verity) | file | fs-verity's digest per file; ZFS has no fs-verity (openzfs#20273) | OSTree's static deltas (bsdiff and rollsum, LZMA); without them a request per changed file | no: objects are uncompressed files, so the image is packed still, or the root becomes overlayfs over a store on a filesystem with fs-verity, which atomos's slots and ZFS do not give | not for the root |
| casync, desync (CDC chunks) | chunk | the chunk's digest; the caibx signed apart | seeds | no: the catar is unpacked and the image packed again | 20.9 against 7.7 MB per file |
| zstd:chunked, eStargz | file chunks in a layer | a table of contents with a SHA-256 per file | partial pulls by range | no: tar layers, unpacked then packed | its idea, a table of contents and ranges, taken |
| EROFS pieces | file extents, 4 KiB aligned | dm-verity's leaves reusable | multi-device, flatdev (kernel 5.16, 6.4) | in principle; its compressed rebuild only on erofs-utils' unreleased development branch (2026-09-16) | larger (below) |
| **squashfs pieces** | a file's run | the run's digest, and dm-verity over the composed image | per-file runs by range; the seed the running slot | yes, measured (below) | **chosen** |
| Nix's NARs | store path | NarHash signed (Ed25519) | none since 2.0; the cascade | no | rejected |
| OCI layers | layer | the compressed blob's digest | none (whole layers) | no | rejected for the root; stays the form of container images |

**EROFS on the v4 tree**, on a build VM, with erofs-utils 1.8.6 taken
from Debian's `.deb` (`dpkg-deb -x`, not installed), `-Eztailpacking`
alone, 16 workers, under heavy load:

| Variant | Size | Against squashfs zstd-15 (800.8 MB) | mkfs time |
| --- | ---: | ---: | ---: |
| squashfs zstd-15, 128 KiB (mksquashfs, 16 and 48 threads) | 800.8 MB | -- | 12.1 s, 10.3 s |
| EROFS zstd-15, 128 KiB pclusters | 858.9 MB | +7.2 % | 210.5 s |
| EROFS zstd-15, 1 MiB pclusters | 839.2 MB | +4.8 % | 360.5 s |
| EROFS zstd-3, 128 KiB | 915.0 MB | +14.3 % | 12.8 s |
| EROFS lz4hc-12, 128 KiB and 64 KiB | 1,043.6 and 1,054.5 MB | +30 % and +32 % | 47.6 s and 31.8 s |
| EROFS uncompressed, chunk-based uncompressed | 2,314.3 and 2,241.3 MB | -- | -- |
| EROFS's rebuild mode: 606 chunk-based component images merged into one metadata image | did not finish | -- | stopped by the run's 5,400 s limit after at least 45 min (`results/vm-erofs.log`) |

Not like for like: `-Efragments` and `-Ededupe` were left off, as they
serialise `mkfs.erofs` (one core for minutes, seen locally), and with
them EROFS would be somewhat smaller; mkfs time decides nothing, as the
release compresses once. The rebuild mode refused a zstd-compressed
source with EOPNOTSUPP ("unsupported datalayout"). What EROFS's
alignment would save a person's build is small: copying 801 MB took
1.23 s and a reflink 0.011 s; computing dm-verity's leaves anew took
0.61 s for 801 MB (Python, one thread), and SHA-256 over the same bytes
0.83 s (sha256sum) -- at most 1 to 2 s a build, against +5 to 7 % on
every download and slot and a second writer.

## Composing without packing

atomos's own writer (`afcompose`) on the laptop's v4 tree, 6 threads of
the 8700G (source: `results/afcompose-v4-v4b.txt`):

| Write | Time | Image | Blocks compressed here |
| --- | ---: | --- | ---: |
| The release: every block compressed and kept by the SHA-256 of its bytes | 45.0 s | 800,661,504 bytes | 17,879 |
| A person, the same configuration, from the release's blocks | **1.10 s** | identical to the cold write | 0 |
| A cold write, the same configuration | 55.1 s | SHA-256 `00bde49d...` | all |
| A person, **another configuration** (PostgreSQL's 1,343 entries removed, the host name and an account changed), from the same blocks | **1.53 s** | identical to its cold write (SHA-256 `8c0e83d5...`) | 335 (5.2 MB: the fragments the change touched, and the changed files) |
| A cold write of that configuration | 51.0 s | | all |

What this shows and does not:

- **It is today's writer**: shared fragments, zstd-15 and 128 KiB blocks;
  it loaded both trees into memory first (8.2 s, not counted) and wrote
  the image into memory. Packs differ -- no fragments, the release's
  level, composition from tables of contents without uncompressed data --
  and none of the differences makes the composing write slower, so 1.1
  to 1.5 s is the writer's bound with the runs in memory; reading about
  800 MB of runs from the store and writing the image out come on top.
- **"Identical"** means the composed image is what a full build of that
  configuration writes, given a deterministic writer and a pinned
  compressor: composing replaces packing without changing a byte. It is
  no check against the image the laptop shipped (800,662,232 bytes used):
  `afcompose`'s tree loader set owners and times to root and 0 and
  dropped extended attributes.
- **mksquashfs** 4.6.1 at zstd-15 took 38.7 s wall and 239 processor
  seconds on 6 threads of this host; on the VM 12.1 s at 16 threads and
  10.3 s at 48.
- A squashfs data block carries no position: only the inode's absolute
  `start_block` and the fragment table do (Linux, `fs/squashfs/file.c`
  L164-200, `squashfs_fs.h` L238-267). So runs copy verbatim and the
  writer writes the tables anew, as it does anyway.
- Small files compress alone without fragments: 31,047 distinct contents
  under 128 KiB, 326.6 MB raw, are 175.4 MB at zstd-19 each.

## zstd-19 against zstd-15 as runs, 64 KiB, no fragments

The image's block has moved to 64 KiB since the study (the block
squashblock; Q-024, [measurement 0005](0005-block-size.md) as amended
2026-12-24); the study measured 128 KiB. A pack's runs are each file's
64 KiB blocks compressed alone, its tail a short block of its own, a
block kept raw where compressing does not shrink it, no fragment shared
(`atomos_image::squashfs::pack`). This compares the two levels on that
layout, and today's shared fragments beside it.

**The run:** the laptop's v4 tree (2026-12-13; 34,825 files, 2,314,803,427
bytes, of them 32,295 distinct contents of 2,265,159,076 bytes, 30,108 of
them under one block, 62,254 blocks in all), each distinct content once,
unpacked by `unsquashfs -no-xattrs`; on the build VM `atomos-build2` (64
threads; a first run on `atomos-build12` stopped before measuring, its
scratch directory refused), libzstd 1.5.7, Debian's, linked as atomos links
it; the scratch tool `~/tcc/offload-scratch/pieceformat/measure`
(`pfmeasure`, not product code: it compresses with `zstd::bulk` per block,
as the writer's `squeeze` does, keeps a block raw where that is not
shorter, and packs tails in path order for the fragments' rows), its
output kept beside it as `measure.log`, 2026-12-29. The figures are the
data area alone: the tables, the same in both layouts but for the fragment
table, are not counted.

| Layout, 64 KiB blocks | Compressed bytes | MB | Against shared fragments at zstd-15 | Time to compress, 64 threads |
| --- | ---: | ---: | ---: | ---: |
| runs, no fragments, zstd-15 | 835,380,871 | 835.4 | +1.18 % | 23.7 s |
| runs, no fragments, zstd-19 | 825,186,874 | 825.2 | -0.05 % | 69.8 s |
| shared fragments, zstd-15 | 825,602,148 | 825.6 | 0 | 31.2 s |
| shared fragments, zstd-19 | 815,268,841 | 815.3 | -1.25 % | 99.2 s |

- **Leaving out the fragments costs 1.2 % at either level** (835.4 against
  825.6 MB at 15; 825.2 against 815.3 at 19); the study measured +1.8 % at
  128 KiB with `mksquashfs`, whose larger blocks leave larger tails.
- **zstd-19 saves 1.2 % on runs** (825.2 against 835.4 MB), which pays the
  fragments back: runs at 19 are as small as today's layout at 15 (-0.05 %),
  so the study's refutation (c) -- a no-fragment image at 19 more than
  1.5 % above today's at 15 -- does not hold at 64 KiB.
- **The cost is the release's alone:** 70 s of 64 threads against 24 for
  the desktop's tree, once per release; a person's build compresses none
  of it.
- **The level chosen:** 19 (`atomos_image::squashfs::pack::LEVEL`).

## Bytes held twice across packs

Asked by the coordinator on 2026-12-29 at 10:05, with the ruling that
keeps whole packs (decision 0306, amended 2026-12-29): a pack holds each of
its contents once, so a content in two packs is stored in both. **The
run:** the same v4 tree as above -- one of the pairs of measurement 0509,
the desktop release of the test laptop -- split into packs as 0509 splits
it, a pack per Debian package by `var/lib/dpkg/info/*.list` with the
merged `/usr` folded (`/bin`, `/sbin`, `/lib*` under `/usr`), and the
regular files of no package one pack; each run its content's 64 KiB
blocks compressed alone at zstd-19, kept raw where that is not smaller.
A scratch tool beside the one above
(`~/tcc/offload-scratch/pieceformat/measure/src/bin/packs.rs`, run by
`run-packs.sh` through `vm-run.sh`, output `../packcount.log`), on a build
VM with 64 threads, libzstd 1.5.7.

| Figure | Count |
| --- | ---: |
| Packs (600 packages with files, and one of no package's 4,559 contents) | 601 |
| dpkg lists, paths in more than one | 605, 0 |
| Runs in the packs | 33,348 |
| Distinct contents | 32,295 |
| Contents in more than one pack | 761 |
| Bytes of the packs' runs | 834,436,890 |
| Bytes of the distinct runs (the figure of the section above) | 825,186,874 |
| **Bytes held twice** (a content in *k* packs counted *k* - 1 times) | **9,250,016, 1.11 %** |

What is held twice is Debian's documentation shared by the binary
packages of one source package: the largest are changelogs
(`/usr/share/doc/git/changelog.gz` 1.05 MB in two packs, libxcb's 0.87 MB
in ten, libssl's 0.84 MB in four). A machine or a cache that keeps runs by
their stored digest fetches each once; a mirror of whole packs holds the
1.11 % twice. The packs of atomos's own recipes, once debianexit's, split
otherwise; the figure is the Debian base's of today.

## Conclusion

The unit is the component and its runs; the form is squashfs's own
compressed blocks, one run per distinct content and no shared fragment,
so that a person's build lays blocks and compresses nothing of atomos's,
and an update carries the changed files' runs. Per-file runs fetch a
quarter of what FastCDC chunks of the image fetch in one night (about 7.8
to 8.0 against 30.9 MB); the step layers' chain keys deliver nothing;
EROFS costs 4.8 to 7.2 % more on every download and slot for a second
saved at composition. The release's level is zstd-19 (decision 0306).
