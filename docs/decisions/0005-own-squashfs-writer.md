# 0005 — atomos writes squashfs itself, in Rust

**Date:** 2026-09-20 · **Status:** amended 2026-12-29 by 0306 (a pack's
runs); accepted — supersedes
[0004](0004-squashfs-writer.md) · **Paragraphs:** §3, §4, §7, §13; master
prompt sections 4.1 and 17 · **Evidence:** [measurement
0001](../measurements/0001-squashfs-backhand-vs-mksquashfs.md), and
[measurement
0004](../measurements/0004-squashfs-writer-against-mksquashfs.md), which
tests requirements 1 and 5 below against `mksquashfs` on a real Debian root
filesystem and finds both met · **Supersedes:**
[0004](0004-squashfs-writer.md) · **Amended by:**
[0306](0306-image-native-packs.md) (2026-12-29: the writer's blocks are
also a pack's runs, at the release's level, the pack's reader beside it)

> **Amended 2026-12-29** (pieceformat; [decision
> 0306](0306-image-native-packs.md)): **a pack's runs are this writer's
> own data blocks.** The release publishes each component as a pack
> (`atomos_image::squashfs::pack`): one run per distinct file content,
> each 64 KiB block compressed alone by the writer's one `squeeze` -- kept
> uncompressed where compressing does not shrink it, the file's tail a
> short block of its own, no fragment shared -- at the release's zstd-19,
> through the one block form of atomos-archive-encoder. A person's build
> will lay those runs where this writer would have written the same
> blocks, writing the tables itself (roadmap M15.103, which gives this
> writer its mode without fragments), so that the composed image is the
> one this writer writes from the same tree in that mode. There
> is no second writer of squashfs's blocks; the pack's table of contents
> is read by its own reader in the same module, fuzzed, beside the
> round-trip reader of requirement 4.

## Context

[Decision 0004](0004-squashfs-writer.md) chose `mksquashfs` because the one
maintained pure-Rust alternative fails on fidelity, correctness and C. That
answered the question as posed — take the library or take the tool — but it
left both options carrying something we do not want: an external C binary as a
host dependency, or a library that silently writes wrong data.

§4 names a third option, and sets a high bar for it: *maintained, widely used,
proven → take it. Otherwise build it yourself.* Measurement 0001 is the evidence
that neither available option is proven for our input.

The decisive asymmetry is that **we do not need a general squashfs writer.** We
need one that writes exactly the kind of tree atomos produces: a Debian root
filesystem, one block size, one compressor, no device nodes (the rootless build
sandbox cannot create them), written once, never modified. A general-purpose
library carries the cases we will never hit, and the bugs that live in them.

## Decision

**atomos writes squashfs itself, in Rust, with no C dependency.**

> **Amended 2026-12-24** (recordsconform): the container's writer is
> atomos's own Rust, but the image is not written without C: from the next
> day on the compressor is libzstd, linked rather than rewritten
> ([decision 0008](0008-link-libzstd.md)), and since
> [decision 0039](0039-linked-against-debian.md) Debian's, linked
> dynamically. Requirement 6 below and the consequences say so already;
> the title's and this line's "no C" stand for the writer alone.

Requirements on the implementation:

1. **Correctness is proven by round-trip, not by inspection.** Unpacking our
   image must reproduce the source tree byte for byte and attribute for
   attribute — type, mode, uid, gid, symlink target, content, extended
   attributes and hard-link identity. This is the property measurement 0001
   tested, and the property `backhand` failed. It is a test, run on every build
   of a real rootfs, not a claim.
2. **Differential testing against `mksquashfs`** on the same input, comparing
   the unpacked trees and the structural metadata — file order, inode layout,
   fragment packing, the xattr and id tables. `mksquashfs` is the reference
   implementation for the format; it stays in the test environment as the oracle
   long after it stops being a build dependency.
3. **Deterministic** (§13): the same input yields a byte-identical image, across
   runs and across machines. Every source of ordering — directory reads, the id
   table, fragment assignment — is fixed by us rather than inherited from the
   filesystem.
4. **Fuzzed at the boundary** (§7): the reader used by the round-trip test takes
   arbitrary bytes and must not panic.
5. **At least as fast as `mksquashfs`** on our input, measured, with the numbers
   in `docs/measurements/`. The 7.0 s and 1.07 GiB of peak memory from
   measurement 0001 are the baseline to beat. **Met**
   ([measurement 0004](../measurements/0004-squashfs-writer-against-mksquashfs.md)):
   0.73 s against 0.86 s on the same tree, once blocks are compressed on every
   core.
6. **No `unsafe`, and nothing invoked.** The writer runs entirely inside our
   binary (§3). The compressor is linked libzstd
   ([decision 0008](0008-link-libzstd.md)), not a subprocess and not our own.

### Scope: what we deliberately do not implement

Writing only. No reading beyond what the round-trip test needs. One block size,
one compressor family, squashfs 4.0 little-endian. No device nodes, no sockets,
no append, no modification of an existing image, no legacy format versions.
Anything outside that is rejected with a clear error rather than half-supported.

This narrowness is the entire reason the decision is defensible. A general
squashfs writer is a large undertaking; the subset atomos needs is not.

### Resolved: what "the same result as mksquashfs" means

The requirement was stated as producing byte-identical output to `mksquashfs`.
Taken literally that is not an attainable or stable target, and the reason is
worth recording so it is not re-proposed later.

Byte identity requires our compressor to emit exactly the bytes libzstd emits at
level 15. That is an implementation detail of libzstd — its match finder, block
splitting and entropy coding decisions — which is not specified anywhere and
changes between libzstd releases. `mksquashfs` linked against a different
libzstd already produces different bytes from the same input. Pinning ourselves
to it would pin us to one binary build of a C library we are trying not to
depend on.

What this decision requires instead — and what `Q-006` settled — is three
properties: the output is **deterministic** across runs and machines, the
**round-trip is exact**, and the image is **structurally congruent** with a
`mksquashfs` image of the same tree, verified by parsing both rather than by
comparing checksums. We owe `mksquashfs` no compatibility; we use it as an
oracle.

## Alternatives

| Alternative | Why not |
| --- | --- |
| `mksquashfs` as an external tool (decision 0004) | Works and is correct, but keeps a C binary as a host dependency; the reason it was chosen was the absence of a third option, not enthusiasm |
| `backhand` | Silently writes wrong contents, cannot express xattrs or hard links, and its zstd is C. Measurement 0001 |
| Fork and fix `backhand` | Inherits a general-purpose design and its bug surface, and the xattr and hard-link gaps are structural in its `NodeHeader`, not local defects |
| Ship gzip and avoid the compressor question | Costs 7.67 % image size, and image size is the expensive resource here. **Amended 2026-12-24** (recordsconform): it was so while the system lay in the UKI and was read from memory; since [decision 0061](0061-the-system-on-partitions-of-its-own.md) it is read from a slot of 8 GiB, and an image's size is disk and download, not memory. [Measurement 0196](../measurements/0196-the-system-read-from-its-slot.md) measured the packing again from the slot: zstd's level and the stored initramfs hold, squashfs's block size of 128 KiB does not, 64 KiB reading a missed page markedly faster for a few per cent more image |

## Consequences

- `mksquashfs` moves from being a build dependency to being a **test-only**
  oracle. §3 forbids invoking it on any build path at all, so it may appear only
  in test code running on our machines — never in a code path an operator's
  build can reach.
- The image writer keeps the trait from decision 0004. That trait is now the
  seam the differential test runs across, with both implementations behind it.
- The compressor is **not** the hard part after all: libzstd is linked
  ([decision 0008](0008-link-libzstd.md)). The container, its fidelity and its
  speed are where the work and the headroom are.
- This is a larger undertaking than either alternative, accepted deliberately:
  the format is stable and small in the subset we need, the correctness property
  is mechanically checkable, and the result carries no C.
