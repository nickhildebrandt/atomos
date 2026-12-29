# 0013 — Where a warm build goes, and packing it again

**Date:** 2026-10-04
**Question:** A warm build of the example — every step from the cache, nothing
changed — takes about five seconds. What is it doing, and how much of it has to
be done again?
**Answer:** **Two thirds of it was compressing, again, the image it compressed
last time.** With every compressed block kept by the hash of what it holds
(Q-028), the same build takes **1.9 s instead of 5.2 s**, and the image is byte
for byte the same.
**Amended 2026-12-29** (pieceformat; [decision
0306](../decisions/0306-image-native-packs.md)): for atomos's components
the blocks a build keeps are the blocks the release ships. The release
publishes each component as a pack whose runs are the image's own
compressed blocks -- each file's 64 KiB blocks compressed alone, no
fragment shared, at the release's zstd-19 and its pinned libzstd -- so a
person's build lays them and compresses only the configuration's own
files; what this record keeps by hash is then those files' blocks.

---

## Where five seconds went

`examples/office-gateway.atomos.yaml`, built with the release `atomos` against a
cache that already held every step, timed with stamps put into the engine for
the measurement and taken out again. The same breakdown twice in a row:

| Phase | Time |
| --- | --- |
| The registry's three requests and the folded base image | 0.75 s |
| Seventeen steps, every one from the cache | 0.39 s |
| The tree, ready for the packer | 0.02 s |
| **Packing the squashfs: 240 MB at zstd level 15, on 16 threads** | **3.49 s** |
| The UKI around it | 0.19 s |
| Writing it, hashing it as it goes, and the manifest | 0.26 s |
| **Total** | **5.2 s** |

Packing was already on every core ([0012](0012-what-is-compiled.md)); a queue
instead of equal shares was tried and did not help. What helps is not doing it.

## Not doing it

A squashfs compresses its data in blocks, each on its own, so a block whose
bytes are the same compresses to the same bytes. The compressor the build uses
now looks each block up by the SHA-256 of what it holds, and compresses only
what it has not seen — so nothing has to know *which* blocks changed: a changed
file is a changed block, and every other block is found. What it compresses is
kept, sealed like every entry, in the store of step results.

| Build | Time | Steps from the cache |
| --- | --- | --- |
| The first after the change: every block compressed, and kept | 5.17 s | 17 of 17 |
| The next | **1.94 s** | 17 of 17 |
| And the next | **1.92 s** | 17 of 17 |

The three `.efi` files are identical (`cmp`): a block found in the cache is the
block the compressor would have made. That holds because the name a block is
kept under carries the compressor's description — libzstd's own version and the
level — so a block another libzstd made is never mixed into an image.

## What it costs

The compressed blocks of an image in the step store, under the same ceiling and
least-recently-used rule as everything else: about the size of the packed image,
240 MB for the example, of which a changed configuration replaces only the blocks
that changed. The blocks are written without a sync each and the store is tidied
once at the end, because thousands of entries each synced to the disk would make
the first build slower than it saves the second; an entry a crash left
half-written fails its hash and is compressed again.
